/**
 * ADR-0251 — the gateway half of the one governed decision core, for model, connector and A2A calls (the MCP tool
 * path's implementation of the same contract is `governedEvaluate`).
 *
 * It LOADS what the kernel's `composeResourceDecision` needs (the caller's subject scopes, the approval rules and
 * rate limits that bind this resource, the window counts, the attribution mandate, the ABAC verdict) and returns the
 * composed decision. It writes nothing: the call path writes its one decision row, as it already did.
 *
 * Error is deny: any failure while loading or composing returns `governed-core-error`, never an allow.
 */
import { randomUUID } from "node:crypto";
import {
  and,
  count,
  eq,
  gte,
  inArray,
  isNull,
  lt,
  or,
  sql,
  type SQL,
  agents,
  auditLog,
  connectors,
  orgSettings,
  resourceApprovalRules,
  resourceRateLimits,
  resourceRateReservations,
  roleAssignments,
  teamMembers,
  users,
  ORG_SETTINGS_ID,
  type Db,
} from "@regulait/db";
import {
  composeResourceDecision,
  governedCoreErrorDecision,
  matchingResourceApprovalRulesWith,
  RESOURCE_RULE_IDS,
  type AbacDecision,
  type Decision,
  type EntitlementDecision,
  type GovernedActor,
  type GovernedResource,
  type GovernedResourceDecision,
  type ResourceApprovalRule,
  type ResourceApprovalRuleEvaluator,
  type ResourceRateLimit,
  agentResponseAuditFacts,
  agentResponseBody,
  withAgentResponse,
} from "@regulait/policy-kernel";
import { applyAgentResponseEffectsInTx, finishAgentResponse } from "./agent-response-effects.js";
import { perCallResourceApprovalRuleEvaluator } from "@regulait/policy-kernel/resource-approval-rule-cedar";
import { NOT_ADVISORY_SQL } from "@regulait/shared";
import type { AbacPrincipalContext } from "./abac-principal.js";
import { effectivePolicyForCall, policyCallRefusal, policyRefusalDecision } from "./governance-policy-enforcement.js";
import { actorForGrant } from "./in-process-delegation.js";
import { bindingModelRateLimits, checkModelRateLimit, releaseModelRateSlot, reserveModelRateSlot } from "./model-rate-limits.js";
import {
  abacHoldOf,
  modelConsentState,
  queueModelConsent,
  spendModelConsents,
  type ModelCallTarget,
  type ModelConsentState,
  type ModelInvocation,
} from "./model-call-consent.js";
import { PRIVACY_RULE_IDS, processingLimitGate, type PrivacyGateResult, type ProcessingLimitInput } from "./privacy-ops.js";

export interface ResourceRestrictions {
  approvalRules: ResourceApprovalRule[];
  rateLimits: LoadedRateLimit[];
  attributionRequired: boolean;
  /** ADR-0251 slice 4: the Cedar verdict for the call's v5 action (`ModelInvoke`, `ConnectorCall`, `A2aMessage`);
   * null = no active v5 policy, so nothing can apply */
  abacDecision: AbacDecision | null;
  /** ADR-0239 slice 2b: the approval-rule match engine for THIS call (Cedar, one batched request shared by every read
   * of `approvalRules`: the consent binding here and the kernel's composition). Required, so no path can fall back to
   * the hand-written predicate by omission. */
  approvalRuleEvaluator: ResourceApprovalRuleEvaluator;
}


/** the caller's subject scopes as SUBQUERIES (role assignments, incl. IdP-group-derived ones, and team memberships),
 * so the rule loads need no prior round trip for the membership ids (the ADR-0251 latency budget) */
function subjectWhere(t: typeof resourceApprovalRules | typeof resourceRateLimits, userId: string): SQL {
  return or(
    eq(t.scope, "fleet"),
    and(eq(t.scope, "user"), eq(t.userId, userId)),
    and(eq(t.scope, "role"), inArray(t.roleId, roleIdsOf(userId))),
    and(eq(t.scope, "team"), inArray(t.teamId, teamIdsOf(userId))),
  )!;
}
const roleIdsOf = (userId: string) => sql`(select ${roleAssignments.roleId} from ${roleAssignments} where ${roleAssignments.userId} = ${userId})`;
const teamIdsOf = (userId: string) => sql`(select ${teamMembers.teamId} from ${teamMembers} where ${teamMembers.userId} = ${userId})`;

/** the `audit_log.object_type` a decision row of this call type is written under (what the window counts) */
const AUDIT_OBJECT_TYPE = { connector: "connector", a2a: "a2a_agent", model: "agent" } as const;

/** a loaded rate limit, with the moment it began binding (hard windows count reservations from then on) */
export type LoadedRateLimit = ResourceRateLimit & { createdAt: Date };

/**
 * ADR-0251 HARD WINDOWS (P-01 remainder): the calls this subject made inside the window, on the database clock
 * (M-075), counted from two sources that never overlap:
 *  - before the limit existed: the allowed decision rows in `audit_log` (only the call's own row, never a PII-warning
 *    or guardrail side row, review #715 finding 3; never an advisory), so a new limit still counts the calls already
 *    in its window;
 *  - since the limit exists: the `resource_rate_reservations` slots, taken in the same transaction as the recount
 *    under a lock (`decideUnderRateLock`), so calls still in flight are counted and concurrent calls cannot overshoot.
 * A call decided before the limit was created whose audit row lands after it is the one case neither source sees; it
 * is bounded by the calls in flight at the moment an admin adds the limit. Each source is read up to `maxCalls` rows
 * only, so a count costs at most O(maxCalls) whatever the traffic.
 */
async function countWindows(
  q: Pick<Db, "execute">,
  userId: string,
  resource: GovernedResource,
  limits: ReadonlyArray<{ resourceId: string | null; windowSeconds: number; maxCalls: number; createdAt: Date }>,
): Promise<number[]> {
  if (resource.type === "model" || limits.length === 0) return limits.map(() => 0);
  const objectType = AUDIT_OBJECT_TYPE[resource.type];
  const idCol = resource.type === "connector" ? sql`connector_id` : sql`a2a_agent_id`;
  // only the call's OWN decision row (review #715 finding 3). A connector's decision row carries no phase; its
  // `phase: "call"` row is the egress record of the same call (`connector-egress-call`), and its PII and guardrail
  // rows carry their own phase. An A2A call's rows carry `phase: "call"`.
  const ownCallRow = resource.type === "connector" ? sql`a.detail ->> 'phase' is null` : sql`coalesce(a.detail ->> 'phase', 'call') = 'call'`;
  // ONE statement for every limit (one round trip, the ADR-0251 latency budget): two scalar subqueries per limit
  const parts = limits.map((l, i) => {
    const since = sql`now() - make_interval(secs => ${l.windowSeconds})`;
    const at = l.createdAt.toISOString();
    return sql`(
      (select count(*) from (select 1 from ${auditLog} a
        where a.user_id = ${userId} and a.object_type = ${objectType}
          ${l.resourceId !== null ? sql`and a.object_id = ${resource.id}` : sql``}
          and a.effect = 'allow' and a.at >= ${since} and a.at < ${at}::timestamptz
          and a.detail ->> 'receiptClass' = 'decision'
          and ${ownCallRow}
          and ${sql.raw(NOT_ADVISORY_SQL)}
        limit ${l.maxCalls}) x)
      + (select count(*) from (select 1 from ${resourceRateReservations} r
        where r.user_id = ${userId} and r.resource_type = ${resource.type}
          ${l.resourceId !== null ? sql`and r.${idCol} = ${resource.id}` : sql``}
          and r.at >= ${since} and r.at >= ${at}::timestamptz
        limit ${l.maxCalls}) y)
    )::int as ${sql.raw(`n${i}`)}`;
  });
  const res = await q.execute(sql`select ${sql.join(parts, sql`, `)}`);
  const row = (res.rows[0] ?? {}) as Record<string, unknown>;
  // each source is read only up to the limit (all that exhaustion needs), so the cost is bounded by maxCalls, not by
  // traffic; a count reported in a refusal is therefore at most maxCalls
  return limits.map((l, i) => Math.min(l.maxCalls, Number(row[`n${i}`] ?? 0)));
}

/** the longest window a `resource_rate_limits` row can have (its CHECK); older slots are pruned */
const RESERVATION_RETENTION_SECONDS = 30 * 24 * 3600;

/**
 * ADR-0251 hard windows: decide a call that a rate limit binds, and take its slot if it is allowed, in ONE transaction
 * holding a per-(user, resource type) advisory lock from the count to the slot insert. Two calls of one subject decided
 * at the same moment are therefore counted one after the other (a type-wide limit counts across that type's
 * resources, hence the type-wide key). The window is counted once, under the lock, and before the approval step, so a
 * call over its limit is still refused before anyone is asked to sign it off. A call held or refused takes no slot.
 */
async function decideUnderRateLock(
  db: Db,
  args: { userId: string; resource: GovernedResource; limits: LoadedRateLimit[]; compose: (limits: LoadedRateLimit[]) => GovernedResourceDecision },
): Promise<GovernedResourceDecision> {
  const { userId, resource } = args;
  return db.transaction(async (tx) => {
    // a statement of its own, so the count below takes its snapshot after the lock is held (READ COMMITTED)
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`regulait.resource-rate:${userId}:${resource.type}`}, 0))`);
    const counts = await countWindows(tx, userId, resource, args.limits);
    const decision = args.compose(args.limits.map((l, i) => ({ ...l, currentCount: counts[i]! })));
    if (decision.effect !== "allow" || resource.type === "model") return decision;
    // take the slot, and prune this subject's slots older than the longest window, in one statement
    await tx.execute(sql`
      with pruned as (
        delete from ${resourceRateReservations}
        where user_id = ${userId} and resource_type = ${resource.type}
          and at < now() - make_interval(secs => ${RESERVATION_RETENTION_SECONDS})
      )
      insert into ${resourceRateReservations} (user_id, resource_type, connector_id, a2a_agent_id)
      values (${userId}, ${resource.type}, ${resource.type === "connector" ? resource.id : null}, ${resource.type === "a2a" ? resource.id : null})`);
    return decision;
  });
}

export async function loadResourceRestrictions(
  db: Db,
  args: {
    userId: string;
    resource: GovernedResource;
    /** the call's attribution; the ABAC v5 resource bag carries it (ADR-0251 slice 4). Absent = unattributed. */
    projectId?: string | null;
    /** false: leave every limit's `currentCount` at 0, because the caller decides through `governedEvaluateResource`,
     * which counts the window once, under the rate lock (hard windows). Default true (a read of the current counts). */
    counts?: boolean;
    /** ADR-0251 slice 4b: the request's session facts and delegation chain for the ABAC v5 request. Absent facts read
     * as their strict values (fail closed). */
    facts?: GovernedRequestFacts;
  },
): Promise<ResourceRestrictions> {
  const { userId, resource } = args;
  // ADR-0251 slice 4: the Cedar verdict for the call's v5 action, null when no active v5 policy exists. Loaded lazily
  // (abac.js pulls in the simulation surface; a static edge would close an import cycle through the dispatch core).
  const abacVerdict = import("./abac.js").then(({ evaluateAbacForGovernedCall }) =>
    evaluateAbacForGovernedCall(db, {
      userId,
      projectId: args.projectId ?? null,
      principal: args.facts?.principal ?? null,
      actor: args.facts?.actor ?? null,
      target:
        resource.type === "model"
          ? { type: "model", id: resource.id, mode: resource.mode }
          : resource.type === "connector"
            ? { type: "connector", id: resource.id, operation: resource.operation }
            : { type: "a2a", id: resource.id, skillId: resource.skillId },
    }),
  );
  // The verdict runs beside the reads below. When one of those reads rejects first, nothing awaits the verdict, so
  // its own failure would surface as an unhandled rejection. Mark it handled here; the `await` at the end still
  // throws it, and either failure reaches the caller and denies the call.
  void abacVerdict.catch(() => undefined);
  const idCol =
    resource.type === "connector" ? resourceApprovalRules.connectorId : resource.type === "a2a" ? resourceApprovalRules.a2aAgentId : resourceApprovalRules.agentId;
  const [ruleRows, limitRows, [org]] = await Promise.all([
    db
      .select({ rule: resourceApprovalRules, approverName: users.displayName })
      .from(resourceApprovalRules)
      .innerJoin(users, eq(users.id, resourceApprovalRules.approverUserId))
      .where(
        and(
          eq(resourceApprovalRules.resourceType, resource.type),
          or(isNull(idCol), eq(idCol, resource.id)),
          subjectWhere(resourceApprovalRules, userId),
        ),
      ),
    resource.type === "model"
      ? Promise.resolve([] as (typeof resourceRateLimits.$inferSelect)[])
      : db
          .select()
          .from(resourceRateLimits)
          .where(
            and(
              eq(resourceRateLimits.resourceType, resource.type),
              or(
                isNull(resource.type === "connector" ? resourceRateLimits.connectorId : resourceRateLimits.a2aAgentId),
                eq(resource.type === "connector" ? resourceRateLimits.connectorId : resourceRateLimits.a2aAgentId, resource.id),
              ),
              subjectWhere(resourceRateLimits, userId),
            ),
          ),
    db
      .select({ connector: orgSettings.connectorAttributionRequired, a2a: orgSettings.a2aAttributionRequired })
      .from(orgSettings)
      .where(eq(orgSettings.id, ORG_SETTINGS_ID)),
  ]);
  const approvalRules: ResourceApprovalRule[] = ruleRows.map(({ rule, approverName }) => ({
    id: rule.id,
    resourceType: rule.resourceType,
    resourceId: rule.connectorId ?? rule.a2aAgentId ?? rule.agentId ?? null,
    scope: rule.scope,
    writeOnly: rule.writeOnly,
    approverUserId: rule.approverUserId,
    approverName,
  }));
  const bound = limitRows.map((l) => ({ ...l, resourceId: l.connectorId ?? l.a2aAgentId ?? null }));
  const counts = args.counts === false ? bound.map(() => 0) : await countWindows(db, userId, resource, bound);
  const rateLimits: LoadedRateLimit[] = bound.map((l, i) => ({
    id: l.id,
    resourceType: l.resourceType,
    resourceId: l.resourceId,
    scope: l.scope,
    maxCalls: l.maxCalls,
    windowSeconds: l.windowSeconds,
    createdAt: l.createdAt,
    currentCount: counts[i]!,
  }));
  // no org row reads as the strict default (ADR-0180), never as a relaxation
  const attributionRequired = resource.type === "connector" ? org?.connector !== false : resource.type === "a2a" ? org?.a2a !== false : false;
  return { approvalRules, rateLimits, attributionRequired, abacDecision: await abacVerdict, approvalRuleEvaluator: perCallResourceApprovalRuleEvaluator() };
}

export interface GovernedResourceInput {
  userId: string;
  resource: GovernedResource;
  projectId: string | null;
  /** the resource type's own entitlement decision (evaluateConnector / evaluateAgent / evaluateA2a) */
  base: EntitlementDecision;
  approvedApprovalId?: string | null;
  canQueue: boolean;
  /** already loaded by the caller (to build a consent binding first); loaded here when absent */
  restrictions?: ResourceRestrictions;
  /** ADR-0251 slice 4b: used only when `restrictions` is loaded here */
  facts?: GovernedRequestFacts;
}

/**
 * ADR-0251 slice 4b — what a route knows about a governed call that the core below it cannot read for itself: the
 * request's session facts (`abacPrincipalFromRequest`) and the stored delegation chain (`actorForGrant`). Both feed
 * only the ABAC v5 request; each absent fact reads as its strict value there (fail closed).
 */
export interface GovernedRequestFacts {
  principal?: AbacPrincipalContext | null;
  actor?: GovernedActor | null;
}

/** the name a policy allow-list names a model or connector by, when the caller did not pass it (null = unknown: refused) */
async function resourceName(db: Db, resource: GovernedResource): Promise<string | null> {
  if (resource.type === "a2a") return null;
  const table = resource.type === "model" ? agents : connectors;
  const [row] = await db.select({ name: table.name }).from(table).where(eq(table.id, resource.id));
  return row?.name ?? null;
}

/** ADR-0251 — the core's decision for a model, connector or A2A call. Never throws; an error is a deny. */
export async function governedEvaluateResource(db: Db, input: GovernedResourceInput): Promise<GovernedResourceDecision> {
  try {
    // ADR-0357 §4: the effective org → business unit → project policy refuses first, before any window is counted or
    // anyone is asked to approve. A2A has no rule yet, so its call reads nothing. A failed read throws: error is deny.
    if (input.resource.type !== "a2a") {
      const refusal = policyCallRefusal(await effectivePolicyForCall(db, input.projectId), {
        type: input.resource.type,
        name: input.resource.name ?? (await resourceName(db, input.resource)),
      });
      if (refusal) return { ...policyRefusalDecision(refusal), matchedApprovalRuleIds: [] };
    }
    const r =
      input.restrictions ??
      (await loadResourceRestrictions(db, { userId: input.userId, resource: input.resource, projectId: input.projectId, counts: false, ...(input.facts ? { facts: input.facts } : {}) }));
    const compose = (rateLimits: LoadedRateLimit[]) =>
      composeResourceDecision({
        resource: input.resource,
        base: input.base,
        projectId: input.projectId,
        attributionRequired: r.attributionRequired,
        rateLimits,
        approvalRules: r.approvalRules,
        approvalRuleEvaluator: r.approvalRuleEvaluator,
        abacDecision: r.abacDecision,
        approvedApprovalId: input.approvedApprovalId ?? null,
        canQueue: input.canQueue,
      });
    const counted = async () => {
      const counts = await countWindows(db, input.userId, input.resource, r.rateLimits);
      return compose(r.rateLimits.map((l, i) => ({ ...l, currentCount: counts[i]! })));
    };
    // ADR-0251 slice 4: an ABAC `require_approval` verdict REFUSES here too; the kernel (composeResourceDecision)
    // decides it, so the path below counts the window without the lock and a refused call takes no slot.
    // HARD WINDOWS. No limit binds: composed as before, no lock, no write. A limit binds and the call would otherwise
    // be allowed: the window is counted under the rate lock and the call takes its slot in the same transaction. A call
    // that would be held or refused anyway takes no slot, so its window is counted without the lock (the count still
    // runs first, so a call over its limit is refused before anyone is asked to sign it off).
    // ADR-0354 slice 2b: the decision carries the governing ABAC policy's graduated response (advise, correct,
    // block_session, disable) when that policy produced it; the effect is never changed by it
    const answered = (d: GovernedResourceDecision) => withAgentResponse(d, r.abacDecision?.response);
    if (r.rateLimits.length === 0 || input.resource.type === "model") return answered(compose(r.rateLimits));
    const unlimited = compose(r.rateLimits.map((l) => ({ ...l, currentCount: 0 })));
    if (unlimited.effect !== "allow") return answered(await counted());
    return answered(await decideUnderRateLock(db, { userId: input.userId, resource: input.resource, limits: r.rateLimits, compose }));
  } catch (err) {
    return governedCoreErrorDecision(input.resource, err);
  }
}

export interface ModelGateRefusal {
  ok: false;
  status: number;
  error: string;
  detail: string;
  ruleId: string;
  retryAfterSeconds?: number;
  /** ADR-0251: the queued (202 `approval_pending`) or failing consent this answer names */
  approvalId?: string;
  auditLogId?: string | null;
  /** ADR-0354 slice 2b: what a correct / block_session / disable policy tells the agent (structured data only) */
  agentResponse?: ReturnType<typeof agentResponseBody>;
}

/**
 * ADR-0251 slice 2 — the core's restriction layer on a MODEL dispatch, run once in the shared dispatch core after
 * the caller's own `evaluateAgent` allowed (so `base` is that allow; a deny never reaches here). Steps: the model
 * rate limit (ADR-0212's `checkModelRateLimit`, its 429 and audit row unchanged; enforced by default since migration
 * governed_core_resource_rules), then approval rules. P-01b: an allowed call takes its slot under the rate lock
 * (`reserveModelRateSlot`), so the model windows are hard under concurrency like the connector and A2A ones.
 *
 * P-01 remainder: a matching approval rule HOLDS the call in the one approvals queue (202 `approval_pending`, a
 * `model_call` approval per required approver, `model-call-consent.ts`), and the identical re-submitted call is
 * released once every consent is approved, spending each exactly once before any provider work. The attribution
 * mandate on this path stays where it was (compat `requireProjectAttribution`, native `dispatchAttributionRequired`).
 * An ABAC forbid, or an ABAC hold (which the kernel refuses), answers 403 `forbidden`. Error is deny.
 */
export async function governedModelGate(
  db: Db,
  args: {
    userId: string;
    agentId: string;
    agentName: string;
    mode: string;
    projectId: string | null;
    /** the request the consent is bound to; absent = the bare mode (an internal caller with no payload) */
    invocation?: Omit<ModelInvocation, "mode"> | undefined;
    provider?: string | null | undefined;
    model?: string | null | undefined;
    /** ADR-0251 slice 4b: the request's session facts, from the route; absent = strict values */
    principal?: AbacPrincipalContext | null | undefined;
    /** ADR-0188 S4: the delegation grant an in-process agent dispatches under; its stored chain feeds ABAC */
    delegationGrantId?: string | null | undefined;
  },
): Promise<ModelGateRefusal | null> {
  const resource: GovernedResource = { type: "model", id: args.agentId, name: args.agentName, mode: args.mode };
  const target: ModelCallTarget = { agentId: args.agentId, agentName: args.agentName, provider: args.provider ?? null, model: args.model ?? null };
  let decision: GovernedResourceDecision;
  let consent: ModelConsentState | null = null;
  // ADR-0354 slice 2b: the stored delegation chain, also the agent a `disable` response quarantines
  let actor: GovernedActor | null = null;
  try {
    const rateArgs = { userId: args.userId, agentId: args.agentId, agentName: args.agentName, projectId: args.projectId };
    // P-01b: the binding limits are loaded once. An allowed call counts its window once, under the rate lock, as it
    // takes its slot; any other outcome counts it without the lock first (below), so the rate limit still answers
    // before an approval hold or an ABAC refusal and a call over its limit is never put to an approver.
    const rateLimits = await bindingModelRateLimits(db, rateArgs);
    // a grant that cannot be read throws here, and the catch below refuses the call (error is deny)
    actor = args.delegationGrantId ? await actorForGrant(db, args.delegationGrantId, { costKnown: true }) : null;
    const restrictions = await loadResourceRestrictions(db, {
      userId: args.userId,
      resource,
      projectId: args.projectId,
      facts: { principal: args.principal ?? null, actor },
    });
    // ADR-0239 slice 2b: an engine error binds no consent here; the kernel refuses the call on the same error
    const verdict = matchingResourceApprovalRulesWith(restrictions.approvalRuleEvaluator, resource, restrictions.approvalRules);
    const matched = verdict.kind === "matched" ? verdict.rules : [];
    // ADR-0251 slice 4c: an ABAC hold is one more required consent, bound to the policy version
    const abacHold = abacHoldOf(restrictions.abacDecision);
    if (matched.length || abacHold) {
      consent = await modelConsentState(db, {
        userId: args.userId,
        target,
        projectId: args.projectId,
        invocation: { input: "", ...args.invocation, mode: args.mode },
        matchedRules: matched,
        abacHold,
      });
    }
    decision = await governedEvaluateResource(db, {
      userId: args.userId,
      resource,
      projectId: args.projectId,
      base: { effect: "allow", ruleId: "agent-entitlement", reason: `model '${args.agentName}' allowed by its entitlement decision`, ruleChain: [] },
      approvedApprovalId: consent?.allConsented ? consent.bindings[0]!.approvedApprovalId : null,
      canQueue: true,
      restrictions,
    });
    if (decision.effect === "allow") {
      // P-01b HARD WINDOW: an allowed call takes its slot under the rate lock (the count there refuses a call over its
      // limit: 429, audited), before any consent is spent, so a refusal here leaves every consent unspent
      const slot = await reserveModelRateSlot(db, rateArgs, rateLimits);
      if (!slot.ok) return slot;
      // THE REPLAY: every required consent is spent once, before any provider work
      if (!consent?.allConsented) return null;
      // all or nothing, and a refusal is audited in the same transaction as any consent it retires
      const spent = await spendModelConsents(db, { userId: args.userId, target, projectId: args.projectId, mode: args.mode, state: consent, decision });
      // a call refused at the replay never runs, so it gives its slot back; a slot that cannot be removed stays counted
      if (spent && slot.slotId) await releaseModelRateSlot(db, slot.slotId).catch(() => undefined);
      return spent;
    }
    const limited = await checkModelRateLimit(db, rateArgs, rateLimits);
    if (limited) return limited;
    if (decision.effect === "require_approval" && consent?.missing) {
      // THE HOLD: the approver whose consent is still missing is asked (each named approver in turn)
      const held = { ...decision, approverUserId: consent.missing.approverUserId };
      return await queueModelConsent(db, { userId: args.userId, target, projectId: args.projectId, mode: args.mode, decision: held, state: consent });
    }
  } catch (err) {
    decision = governedCoreErrorDecision(resource, err);
  }
  // a deny (or a hold with nothing this path can queue: fail closed) is refused and audited
  const coreError = decision.ruleId === RESOURCE_RULE_IDS.coreError;
  const refused = decision;
  // ADR-0354 slice 2b: a block_session / disable response's halt commits with this row or not at all; the session end
  // runs after it commits (agent-response-effects.ts, as on the MCP paths)
  const { row, effects } = await db.transaction(async (tx) => {
    const decisionAuditId = randomUUID();
    const fx = await applyAgentResponseEffectsInTx(tx as unknown as Db, {
      response: refused.response,
      userId: args.userId,
      actor,
      decisionAuditId,
      surface: "model",
    });
    const [r] = await tx
      .insert(auditLog)
      .values({
        id: decisionAuditId,
        userId: args.userId,
        objectType: "agent",
        objectId: args.agentId,
        detail: {
          phase: "governed-core",
          mode: args.mode,
          ...(args.projectId ? { projectId: args.projectId } : {}),
          ...(refused.matchedApprovalRuleIds.length ? { matchedApprovalRuleIds: refused.matchedApprovalRuleIds } : {}),
          // ADR-0354: the response the call was answered with, and the side effects of block_session / disable
          agentResponse: agentResponseAuditFacts(refused),
          ...(fx ? { responseEffects: fx.facts } : {}),
          receiptClass: "decision",
        },
        effect: "deny",
        ruleId: refused.ruleId,
        ruleChain: refused.ruleChain,
        reason: refused.reason,
      })
      .returning({ id: auditLog.id });
    return { row: r, effects: fx };
  });
  const told = await finishAgentResponse(db, refused.response, effects);
  return {
    ok: false,
    status: coreError ? 503 : 403,
    error: coreError ? "governed_core_error" : refused.effect === "require_approval" ? "approval_required" : "forbidden",
    detail: refused.reason,
    ruleId: refused.ruleId,
    auditLogId: row?.id ?? null,
    ...(told ? { agentResponse: told } : {}),
  };
}

/**
 * ADR-0224 addendum (2026-11-20) — the core's processing-limit step (records of processing), the one check path for
 * model dispatch, connector calls and MCP calls. Each call path runs it directly after its PII-mode rung (the cascade
 * decides first) and before anything leaves the gateway, on the text that would leave. Returns null to proceed, or an
 * already-audited 409 `processing_not_permitted`. It never answers allow on a failure: an error propagates to the
 * caller, which refuses the call.
 */
export async function governedProcessingLimit(db: Db, input: ProcessingLimitInput): Promise<PrivacyGateResult> {
  return processingLimitGate(db, input);
}

/** the MCP paths answer a processing refusal as a policy denial, so every caller of those paths reports it as one */
export function processingRefusalDecision(refusal: NonNullable<PrivacyGateResult>): Decision {
  return { effect: "deny", ruleId: PRIVACY_RULE_IDS.dispatchRefused, ruleChain: [], reason: refusal.detail };
}
