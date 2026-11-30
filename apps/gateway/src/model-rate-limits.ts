/**
 * ADR-0212 (P12 c) — rate limits keyed on the MODEL, and (P12 b) the admin write of an
 * agent's per-modality prices.
 *
 * A model rate limit binds a subject (user, role, team or fleet, the pillar-1 scopes) to
 * one agent registry entry: at most `maxCalls` dispatches served by that agent inside a
 * sliding window of `windowSeconds`. It is enforced in the one governed-dispatch core
 * (`checkModelRateLimit`, called beside the lifecycle and virtual-key gates), so every
 * dispatch path inherits it. Usage is counted per user
 * (a role, team or fleet limit still counts each user separately, as `rate_limits`
 * does), on the database clock: the usage rows before the limit counted slots, its
 * reservation slots since. A refusal is `429 model_rate_limited`, audited.
 *
 * On by default since ADR-0251 (migration governed_core_resource_rules); an admin can turn
 * enforcement off and on (`PUT /v1/rules/model-rate-limits/enforcement`, step-up, audited).
 * Turning it off, and removing a limit, are relaxations.
 *
 * HARD windows (ADR-0251 P-01b): an allowed dispatch takes a slot in `model_rate_reservations`
 * under a per-(user, model) lock, in the same transaction as the recount, so concurrent
 * dispatches from one user can no longer overrun a limit (`reserveModelRateSlot`).
 */
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import {
  agents,
  auditLog,
  modelRateLimits,
  modelRateReservations,
  orgSettings,
  ORG_SETTINGS_ID,
  usageEvents,
  and,
  eq,
  inArray,
  or,
  sql,
  type Db,
} from "@regulait/db";
import {
  createModelRateLimitSchema,
  setAgentModalityPricingSchema,
  setModelRateLimitEnforcementSchema,
} from "@regulait/shared";
import { loadScopeMemberships } from "./entitlements.js";
import { requireStepUp } from "./step-up.js";

const NIL_USER = "00000000-0000-0000-0000-000000000000";

export interface ModelRateLimitRefusal {
  ok: false;
  status: 429;
  error: "model_rate_limited";
  detail: string;
  ruleId: string;
  retryAfterSeconds: number;
}

async function enforcementEnabled(db: Db): Promise<boolean> {
  const [row] = await db
    .select({ on: orgSettings.modelRateLimitsEnabled })
    .from(orgSettings)
    .where(eq(orgSettings.id, ORG_SETTINGS_ID));
  return row?.on === true;
}

/** a model rate limit that binds one call, as loaded for its window count */
export interface BindingModelRateLimit {
  id: string;
  scope: string;
  maxCalls: number;
  windowSeconds: number;
  /** the moment the limit began counting reservation slots (`model_rate_limits.slots_since`) */
  slotsSince: Date;
}

interface ModelRateArgs {
  userId: string;
  agentId: string;
  agentName: string;
  projectId?: string | null;
}

/**
 * The model rate limits that bind this call, tightest window first. Empty when enforcement is off (then nothing
 * binds, and no slot is taken). Read once per dispatch and passed to both steps below.
 */
export async function bindingModelRateLimits(db: Db, args: { userId: string; agentId: string }): Promise<BindingModelRateLimit[]> {
  if (!(await enforcementEnabled(db))) return [];
  const { roleIds, teamIds } = await loadScopeMemberships(db, args.userId);
  const subject = [
    eq(modelRateLimits.scope, "fleet"),
    and(eq(modelRateLimits.scope, "user"), eq(modelRateLimits.userId, args.userId)),
    ...(roleIds.length ? [and(eq(modelRateLimits.scope, "role"), inArray(modelRateLimits.roleId, roleIds))] : []),
    ...(teamIds.length ? [and(eq(modelRateLimits.scope, "team"), inArray(modelRateLimits.teamId, teamIds))] : []),
  ];
  return db
    .select({
      id: modelRateLimits.id,
      scope: modelRateLimits.scope,
      maxCalls: modelRateLimits.maxCalls,
      windowSeconds: modelRateLimits.windowSeconds,
      slotsSince: modelRateLimits.slotsSince,
    })
    .from(modelRateLimits)
    .where(and(eq(modelRateLimits.agentId, args.agentId), or(...subject)))
    .orderBy(modelRateLimits.windowSeconds, modelRateLimits.id);
}

/**
 * ADR-0251 P-01b HARD WINDOWS: the dispatches this user made to this model inside each window, on the database clock
 * (M-075), counted from two sources that never overlap:
 *  - before the limit's `slots_since`: the `usage_events` agent rows (written after the provider replies), so a new
 *    limit, or a limit whose enforcement was just turned back on, still counts the calls already in its window;
 *  - from `slots_since`: the `model_rate_reservations` slots, taken under the rate lock in the same transaction as the
 *    recount (`reserveModelRateSlot`), so calls still in flight are counted and concurrent calls cannot overshoot.
 * ONE statement for every limit; each source is read up to `maxCalls` rows only, so a count costs O(maxCalls)
 * whatever the traffic, and a count reported in a refusal is at most `maxCalls`.
 */
async function countModelWindows(
  q: Pick<Db, "execute">,
  args: { userId: string; agentId: string },
  limits: readonly BindingModelRateLimit[],
): Promise<number[]> {
  if (limits.length === 0) return [];
  const parts = limits.map((l, i) => {
    const since = sql`now() - make_interval(secs => ${l.windowSeconds})`;
    const from = l.slotsSince.toISOString();
    return sql`(
      (select count(*) from (select 1 from ${usageEvents} u
        where u.user_id = ${args.userId} and u.agent_id = ${args.agentId} and u.object_type = 'agent'
          and u.at > ${since} and u.at < ${from}::timestamptz
        limit ${l.maxCalls}) x)
      + (select count(*) from (select 1 from ${modelRateReservations} r
        where r.user_id = ${args.userId} and r.agent_id = ${args.agentId}
          and r.at > ${since} and r.at >= ${from}::timestamptz
        limit ${l.maxCalls}) y)
    )::int as ${sql.raw(`n${i}`)}`;
  });
  const res = await q.execute(sql`select ${sql.join(parts, sql`, `)}`);
  const row = (res.rows[0] ?? {}) as Record<string, unknown>;
  return limits.map((l, i) => Math.min(l.maxCalls, Number(row[`n${i}`] ?? 0)));
}

/** the first exhausted limit (tightest wins, no summing), or null */
function firstExhausted(limits: readonly BindingModelRateLimit[], counts: readonly number[]): { limit: BindingModelRateLimit; used: number } | null {
  for (let i = 0; i < limits.length; i++) if (counts[i]! >= limits[i]!.maxCalls) return { limit: limits[i]!, used: counts[i]! };
  return null;
}

/** the 429, audited before it is returned (ADR-0212's row, unchanged) */
async function refuse(db: Db, args: ModelRateArgs, limit: BindingModelRateLimit, n: number): Promise<ModelRateLimitRefusal> {
  const reason =
    `model rate limit reached for '${args.agentName}': ${n}/${limit.maxCalls} calls in ${limit.windowSeconds}s ` +
    `(${limit.scope} limit)`;
  await db.insert(auditLog).values({
    userId: args.userId,
    objectType: "agent",
    objectId: args.agentId,
    detail: {
      phase: "model-rate-limit",
      modelRateLimitId: limit.id,
      scope: limit.scope,
      maxCalls: limit.maxCalls,
      windowSeconds: limit.windowSeconds,
      used: n,
      ...(args.projectId ? { projectId: args.projectId } : {}),
      receiptClass: "decision",
    },
    effect: "deny",
    ruleId: "model-rate-limit",
    ruleChain: [{ rule: "model-rate-limit", outcome: "deny", grantId: limit.id }],
    reason,
  });
  return {
    ok: false,
    status: 429,
    error: "model_rate_limited",
    detail: reason,
    ruleId: limit.id,
    retryAfterSeconds: limit.windowSeconds,
  };
}

/**
 * The dispatch-time check, without the lock and without a slot. `null` = proceed. The first exhausted limit refuses
 * (tightest wins, no summing), and the refusal is audited before it is returned. The governed model gate runs it
 * first, so a call over its limit is refused before anyone is asked to sign it off, and then takes its slot under the
 * lock with `reserveModelRateSlot` once the call is allowed.
 */
export async function checkModelRateLimit(
  db: Db,
  args: ModelRateArgs,
  limits?: readonly BindingModelRateLimit[],
): Promise<ModelRateLimitRefusal | null> {
  const bound = limits ?? (await bindingModelRateLimits(db, args));
  if (bound.length === 0) return null;
  const hit = firstExhausted(bound, await countModelWindows(db, args, bound));
  return hit ? refuse(db, args, hit.limit, hit.used) : null;
}

/** the longest window a `model_rate_limits` row can have (its CHECK); older slots are pruned */
const RESERVATION_RETENTION_SECONDS = 30 * 24 * 3600;

/**
 * ADR-0251 P-01b HARD WINDOWS: take this allowed call's slot. In ONE transaction holding a per-(user, model) advisory
 * lock from the count to the slot insert, the windows are counted again and, if no limit is exhausted, one
 * `model_rate_reservations` row is written (pruning this subject's slots older than the longest window in the same
 * statement). Two dispatches of one user to one model decided at the same moment are therefore counted one after the
 * other. A model limit always names its model, so the lock is per model, not per type. No binding limit: no lock and
 * no write (`slotId: null`). An exhausted limit: the audited 429, and no slot.
 */
export async function reserveModelRateSlot(
  db: Db,
  args: ModelRateArgs,
  limits: readonly BindingModelRateLimit[],
): Promise<ModelRateLimitRefusal | { ok: true; slotId: string | null }> {
  if (limits.length === 0) return { ok: true, slotId: null };
  const out = await db.transaction(async (tx): Promise<{ hit: { limit: BindingModelRateLimit; used: number } } | { slotId: string }> => {
    // a statement of its own, so the count below takes its snapshot after the lock is held (READ COMMITTED)
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`regulait.model-rate:${args.userId}:${args.agentId}`}, 0))`);
    const hit = firstExhausted(limits, await countModelWindows(tx, args, limits));
    if (hit) return { hit };
    const res = await tx.execute(sql`
      with pruned as (
        delete from ${modelRateReservations}
        where user_id = ${args.userId} and agent_id = ${args.agentId}
          and at < now() - make_interval(secs => ${RESERVATION_RETENTION_SECONDS})
      )
      insert into ${modelRateReservations} (user_id, agent_id) values (${args.userId}, ${args.agentId})
      returning id`);
    return { slotId: String((res.rows[0] as { id: string }).id) };
  });
  if ("hit" in out) return refuse(db, args, out.hit.limit, out.hit.used);
  return { ok: true, slotId: out.slotId };
}

/**
 * Give a slot back: the call it was taken for was refused after the reservation (a consent that could not be spent),
 * so it never ran. A slot that cannot be removed stays counted, which is the stricter reading.
 */
export async function releaseModelRateSlot(db: Db, slotId: string): Promise<void> {
  await db.delete(modelRateReservations).where(eq(modelRateReservations.id, slotId));
}

const idParam = z.object({ ruleId: z.string().uuid() });
const agentIdParam = z.object({ agentId: z.string().uuid() });

/** Admin-only through the global gate, like every /v1/rules and /v1/agents write. */
export function registerModelRateLimitRoutes(app: FastifyInstance, db: Db) {
  app.get("/v1/rules/model-rate-limits", async () => {
    const [rules, enabled] = await Promise.all([
      db.select().from(modelRateLimits).orderBy(modelRateLimits.createdAt).limit(500),
      enforcementEnabled(db),
    ]);
    return { enforcementEnabled: enabled, rules };
  });

  // Adding a limit only ever restricts, so it needs no step-up; it is audited with the write.
  app.post("/v1/rules/model-rate-limits", async (req, reply) => {
    const body = createModelRateLimitSchema.parse(req.body);
    const [agent] = await db.select({ id: agents.id, name: agents.name }).from(agents).where(eq(agents.id, body.agentId));
    if (!agent) return reply.status(422).send({ error: "unknown_agent", detail: "no model with that id is registered" });
    const row = await db.transaction(async (tx) => {
      const [created] = await tx
        .insert(modelRateLimits)
        .values({
          scope: body.scope,
          userId: body.scope === "user" ? body.userId! : null,
          roleId: body.scope === "role" ? body.roleId! : null,
          teamId: body.scope === "team" ? body.teamId! : null,
          agentId: body.agentId,
          maxCalls: body.maxCalls,
          windowSeconds: body.windowSeconds,
          createdBy: req.authCtx.userId ?? null,
        })
        .returning();
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NIL_USER,
        objectType: "restriction_rule",
        objectId: created!.id,
        detail: { phase: "model-rate-limit-create", via: req.authCtx.via, rule: created, receiptClass: "configuration" },
        effect: "allow",
        ruleId: "model-rate-limit-created",
        ruleChain: [],
        reason: `model rate limit added for '${agent.name}': ${body.maxCalls} calls per ${body.windowSeconds}s (${body.scope})`,
      });
      return created!;
    });
    return reply.status(201).send(row);
  });

  // Removing a limit removes a restriction: settings_relax step-up, audited in the same transaction.
  app.delete("/v1/rules/model-rate-limits/:ruleId", async (req, reply) => {
    const { ruleId } = idParam.parse(req.params);
    const [existing] = await db.select().from(modelRateLimits).where(eq(modelRateLimits.id, ruleId));
    if (!existing) return reply.status(404).send({ error: "unknown_rule" });
    const su = await requireStepUp(db, req, reply, {
      kind: "settings_relax",
      facts: { values: { modelRateLimitRemoved: { ruleId } } },
    });
    if (!su.ok) return reply;
    const deleted = await db.transaction(async (tx) => {
      const rows = await tx.delete(modelRateLimits).where(eq(modelRateLimits.id, ruleId)).returning();
      if (rows.length === 0) return false;
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NIL_USER,
        objectType: "restriction_rule",
        objectId: ruleId,
        detail: { phase: "model-rate-limit-delete", via: req.authCtx.via, rule: existing, relaxation: true, stepUp: su.method, receiptClass: "configuration" },
        effect: "allow",
        ruleId: "model-rate-limit-deleted",
        ruleChain: [],
        reason: `model rate limit removed (${existing.maxCalls} calls per ${existing.windowSeconds}s, ${existing.scope}) — a relaxation`,
      });
      return true;
    });
    if (!deleted) return reply.status(404).send({ error: "unknown_rule" });
    return reply.send({ deleted: true });
  });

  // The org switch. On by default since ADR-0251; both directions need the step-up (turning it on is the
  // owner's opt-in gate, turning it off lifts every limit at once) and are audited old -> new.
  app.put("/v1/rules/model-rate-limits/enforcement", async (req, reply) => {
    const { enabled } = setModelRateLimitEnforcementSchema.parse(req.body);
    const before = await enforcementEnabled(db);
    if (before === enabled) return reply.send({ enforcementEnabled: enabled, changed: false });
    const su = await requireStepUp(db, req, reply, {
      kind: "settings_relax",
      facts: { values: { modelRateLimitsEnabled: enabled } },
    });
    if (!su.ok) return reply;
    await db.transaction(async (tx) => {
      const [locked] = await tx
        .select({ on: orgSettings.modelRateLimitsEnabled })
        .from(orgSettings)
        .where(eq(orgSettings.id, ORG_SETTINGS_ID))
        .for("update");
      await tx
        .update(orgSettings)
        .set({ modelRateLimitsEnabled: enabled, updatedBy: req.authCtx.userId ?? null, updatedAt: new Date() })
        .where(eq(orgSettings.id, ORG_SETTINGS_ID));
      // ADR-0251 P-01b: no slot is taken while enforcement is off, so on turning it back on every limit counts the
      // usage rows up to now and its slots from now (the two window sources never overlap)
      if (enabled) await tx.update(modelRateLimits).set({ slotsSince: sql`now()` });
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NIL_USER,
        objectType: "org_settings",
        objectId: null,
        detail: {
          via: req.authCtx.via,
          changed: { modelRateLimitsEnabled: enabled },
          transitions: { modelRateLimitsEnabled: { from: locked?.on ?? false, to: enabled } },
          ...(enabled ? {} : { relaxed: ["modelRateLimitsEnabled"] }),
          stepUp: su.method,
        },
        effect: "allow",
        ruleId: "org-settings-updated",
        ruleChain: [],
        reason: enabled
          ? "model rate limits turned on — limits keyed on a model now bind"
          : "model rate limits turned off — RELAXED: no model rate limit binds",
      });
    });
    return reply.send({ enforcementEnabled: enabled, changed: true });
  });

  // ADR-0212 (P12 b): an agent's per-modality list prices. A price change moves what spend is
  // attributed, so it is admin-only and audited old -> new in the same transaction. It is not
  // a relaxation of any control, so it needs no step-up (as the text-price PATCH does not).
  app.put("/v1/agents/:agentId/modality-pricing", async (req, reply) => {
    const { agentId } = agentIdParam.parse(req.params);
    const body = setAgentModalityPricingSchema.parse(req.body ?? {});
    const out = await db.transaction(async (tx) => {
      const [existing] = await tx.select().from(agents).where(eq(agents.id, agentId)).for("update");
      if (!existing) return null;
      const patch = Object.fromEntries(Object.entries(body).filter(([, v]) => v !== undefined)) as Record<string, number | null>;
      const transitions = Object.fromEntries(
        Object.entries(patch).map(([k, v]) => [k, { from: (existing as Record<string, unknown>)[k] ?? null, to: v }]),
      );
      const [row] = Object.keys(patch).length
        ? await tx.update(agents).set(patch).where(eq(agents.id, agentId)).returning()
        : [existing];
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NIL_USER,
        objectType: "agent",
        objectId: agentId,
        detail: { phase: "modality-pricing", via: req.authCtx.via, transitions, receiptClass: "configuration" },
        effect: "allow",
        ruleId: "agent-modality-pricing-set",
        ruleChain: [],
        reason: `modality prices of '${existing.name}' set: ${Object.keys(patch).join(", ") || "no change"}`,
      });
      return row!;
    });
    if (!out) return reply.status(404).send({ error: "unknown_agent" });
    return reply.send({
      id: out.id,
      costPerMTokImageIn: out.costPerMTokImageIn,
      costPerMTokImageOut: out.costPerMTokImageOut,
      costPerMTokAudioIn: out.costPerMTokAudioIn,
      costPerMTokAudioOut: out.costPerMTokAudioOut,
    });
  });
}
