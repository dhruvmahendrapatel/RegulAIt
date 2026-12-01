/**
 * ADR-0346 slice 3 — THE FAIRNESS EVALUATION APIS: saved definitions, their schedules, on-demand runs and the
 * promotion gate's settings.
 *
 *   POST   /v1/mrm/fairness/evaluations            save a definition (and optionally its schedule)
 *   GET    /v1/mrm/fairness/evaluations            list (`cardId`, `status` narrow it)
 *   GET    /v1/mrm/fairness/evaluations/:id        one definition, its schedule and its latest run
 *   PATCH  /v1/mrm/fairness/evaluations/:id        archive it, or start, stop or re-time its schedule
 *   POST   /v1/mrm/fairness/evaluations/:id/runs   run it now (an ADR-0187 engine run of `fairlearn`)
 *   GET    /v1/mrm/fairness/gate-settings          the promotion gate's org settings
 *   PUT    /v1/mrm/fairness/gate-settings          change them (relaxing is a `settings_relax` step-up)
 *
 * THE PROPERTIES THIS FILE EXISTS TO GUARANTEE
 *
 *  1. ADMIN-ONLY. None of these routes is in NON_ADMIN_ROUTES, so app.ts's default-deny gate admits admins only.
 *  2. A DEFINITION LOOSER THAN THE STRICT DEFAULTS IS A RELAXATION (decision 1): its thresholds, minimum group size or
 *     unparseable cap need a `settings_relax` step-up bound to exactly those values, and the row records them.
 *  3. A DEFINITION NEVER CHANGES ONCE SAVED. Its runs are signed evidence of exactly that definition; a different one
 *     is a new evaluation. Only its lifecycle (the ADR-0348 machine: `active` → `archived`) and its schedule change.
 *  4. NO RUN BYPASSES THE ENGINE'S CHECKS. A run, on demand or scheduled, is built here and handed to the engine's own
 *     `createEngineRun` / `validateEngineRunRequest`: the engine on, the target's entitlement, project attribution, the
 *     budget ceiling and the approver apply exactly as on POST /v1/engine-runs, and the run executes as the person who
 *     started it (a schedule, as the person who created it). Archiving stops the schedule, and a task start refuses an
 *     archived evaluation anyway.
 *  5. THE GATE ONLY RELAXES WITH A STEP-UP (decision 9 as amended): turning the org gate off, accepting older runs or
 *     turning a risk tier off is a `settings_relax` step-up, written compare-and-set on the values it was decided on,
 *     with an audit row of the transitions. Tightening needs none.
 *  6. EVERY WRITE IS AUDITED IN ITS OWN TRANSACTION, on the model card (or the org settings), with the schedule's own
 *     engine audit rows beside it.
 */
import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  and,
  asc,
  auditLog,
  desc,
  engineSchedules,
  eq,
  fairnessDatasetInputColumns,
  fairnessDatasets,
  fairnessEvaluationAttributes,
  fairnessEvaluations,
  fairnessEvaluationThresholds,
  fairnessRuns,
  inArray,
  isNull,
  modelCards,
  orgSettings,
  ORG_SETTINGS_ID,
  sql,
  type Db,
} from "@regulait/db";
import {
  createEngineRunSchema,
  createFairnessEvaluationSchema,
  effectiveEvaluationThresholds,
  evaluationDefinitionProblems,
  FAIRLEARN_SET,
  FAIRNESS_EVALUATION_LIMITS,
  FAIRNESS_EVALUATION_MACHINE,
  FAIRNESS_EVALUATION_STATUSES,
  fairnessEvaluationRelaxed,
  fairnessEvaluationRunOptionsSchema,
  fairnessGateSettingsRelaxed,
  fairnessGateTiersOf,
  updateFairnessEvaluationSchema,
  updateFairnessGateSettingsSchema,
  type CreateEngineRunInput,
  type FairnessEvaluationRunOptions,
  type FairnessMetric,
  type FairnessThreshold,
} from "@regulait/shared";
import { createEngineRun, engineRunConfigHash, validateEngineRunRequest } from "./engine-runs.js";
import { auditEngine } from "./engines.js";
import { fairnessDatasetExpired, fairnessRateCheck } from "./fairness.js";
import { loadOrgSettings } from "./org-settings.js";
import { isUniqueViolation } from "./pg-errors.js";
import { refuseRunStartWithoutLiteracy } from "./ai-literacy.js";
import { SharedRateLimitStore } from "./rate-limit-store.js";
import { settingTransitions } from "./setting-transitions.js";
import { CHANGED_CONCURRENTLY, requireRelaxStepUp } from "./step-up.js";

/** the audit actor when the caller is the identity-less bootstrap token */
const NO_IDENTITY = "00000000-0000-0000-0000-000000000000";
const LIST_LIMIT = 100;

export const FAIRNESS_EVALUATION_ROUTE_RULE_IDS = {
  created: "fairness-evaluation-created",
  archived: "fairness-evaluation-archived",
  scheduleChanged: "fairness-evaluation-schedule-changed",
  runStarted: "fairness-evaluation-run-started",
  gateSettings: "fairness-gate-settings-changed",
} as const;

const idParam = z.object({ id: z.string().uuid() }).strict();
const listQuery = z
  .object({ cardId: z.string().uuid().optional(), status: z.enum(FAIRNESS_EVALUATION_STATUSES).optional() })
  .strict();

type EvaluationRow = typeof fairnessEvaluations.$inferSelect;
type ScheduleRow = typeof engineSchedules.$inferSelect;

/** the engine-run request a model run of this evaluation is (on demand, or stored on its schedule) */
export function fairnessRunRequest(evaluationId: string, agentId: string, run: FairnessEvaluationRunOptions): CreateEngineRunInput {
  return createEngineRunSchema.parse({
    engineId: "fairlearn",
    target: { agentId },
    config: { sets: [FAIRLEARN_SET], params: { evaluationId } },
    projectId: run.projectId,
    ...(run.budgetUsd !== undefined ? { budgetUsd: run.budgetUsd } : {}),
    ...(run.approverUserId !== undefined ? { approverUserId: run.approverUserId } : {}),
    // one pass over the dataset: each row is one model call, and the metrics are computed over all of them
    trials: 1,
  });
}

function scheduleView(s: ScheduleRow | undefined) {
  if (!s || s.deletedAt !== null) return null;
  return {
    id: s.id,
    intervalHours: s.intervalHours,
    enabled: s.enabled,
    nextRunAt: s.enabled ? s.nextRunAt : null,
    runAsUserId: s.runAsUserId,
    lastRunId: s.lastRunId,
    lastSkip: s.lastSkip,
  };
}

/** the definitions with their attributes, thresholds, live schedule and latest run, read in four batched queries */
async function evaluationViews(db: Db, rows: readonly EvaluationRow[]) {
  if (rows.length === 0) return [];
  const ids = rows.map((r) => r.id);
  const scheduleIds = rows.flatMap((r) => (r.engineScheduleId ? [r.engineScheduleId] : []));
  const [attrs, thresholds, schedules, latest] = await Promise.all([
    db.select().from(fairnessEvaluationAttributes).where(inArray(fairnessEvaluationAttributes.evaluationId, ids)).orderBy(asc(fairnessEvaluationAttributes.attribute)),
    db.select().from(fairnessEvaluationThresholds).where(inArray(fairnessEvaluationThresholds.evaluationId, ids)).orderBy(asc(fairnessEvaluationThresholds.metric)),
    scheduleIds.length > 0 ? db.select().from(engineSchedules).where(inArray(engineSchedules.id, scheduleIds)) : Promise.resolve([] as ScheduleRow[]),
    db
      .selectDistinctOn([fairnessRuns.evaluationId], {
        evaluationId: fairnessRuns.evaluationId,
        id: fairnessRuns.id,
        outcome: fairnessRuns.outcome,
        createdAt: fairnessRuns.createdAt,
        cardModelVersion: fairnessRuns.cardModelVersion,
      })
      .from(fairnessRuns)
      .where(inArray(fairnessRuns.evaluationId, ids))
      .orderBy(fairnessRuns.evaluationId, desc(fairnessRuns.createdAt), desc(fairnessRuns.id)),
  ]);
  return rows.map((r) => ({
    ...r,
    attributes: attrs.filter((a) => a.evaluationId === r.id).map((a) => a.attribute),
    thresholds: thresholds
      .filter((t) => t.evaluationId === r.id)
      .map((t): FairnessThreshold => ({ metric: t.metric as FairnessMetric, limit: t.limit, action: t.action as FairnessThreshold["action"] })),
    schedule: scheduleView(schedules.find((s) => s.id === r.engineScheduleId)),
    latestRun: latest.find((l) => l.evaluationId === r.id) ?? null,
    lifecycle: FAIRNESS_EVALUATION_MACHINE.describe(r.status),
  }));
}

function gateSettingsView(o: Awaited<ReturnType<typeof loadOrgSettings>>) {
  return {
    promotionGate: o.fairnessPromotionGate,
    runMaxAgeDays: o.fairnessRunMaxAgeDays,
    tiers: fairnessGateTiersOf(o),
    limits: { runMaxAgeDays: FAIRNESS_EVALUATION_LIMITS.runMaxAgeDays },
  };
}

export function registerFairnessEvaluationRoutes(app: FastifyInstance, db: Db): void {
  const limiter = new SharedRateLimitStore(db);
  const actor = (req: FastifyRequest) => req.authCtx.userId ?? NO_IDENTITY;

  const rateLimited = async (req: FastifyRequest, reply: FastifyReply, action: "evaluation" | "run"): Promise<boolean> => {
    const out = await fairnessRateCheck(limiter, `fairness-${action}:${actor(req)}`, action);
    if (out.ok) return false;
    await reply.status(out.status).header("retry-after", String(out.retryAfterSeconds)).send(out.body);
    return true;
  };

  const featureOff = (reply: FastifyReply) =>
    reply.status(409).send({
      error: "fairness_testing_off",
      detail: "fairness testing is turned off for this organisation; an admin turns it on in the fairness settings",
    });

  const invalid = (reply: FastifyReply, issues: z.ZodIssue[]) =>
    reply.status(400).send({ error: "invalid_request", issues: issues.slice(0, 10).map((i) => ({ path: i.path.join("."), message: i.message })) });

  /** the card's agent (a model run's target), or the refusal */
  async function cardAgent(cardId: string): Promise<{ ok: true; agentId: string } | { ok: false; status: number; error: string; detail?: string }> {
    const [card] = await db.select({ id: modelCards.id, agentId: modelCards.agentId }).from(modelCards).where(eq(modelCards.id, cardId));
    if (!card) return { ok: false, status: 404, error: "unknown_model_card" };
    if (!card.agentId) {
      return { ok: false, status: 422, error: "model_card_has_no_agent", detail: "a model run calls the card's agent through the gateway; this card names a custom provider, not an agent" };
    }
    return { ok: true, agentId: card.agentId };
  }

  async function insertSchedule(tx: Db, userId: string, request: CreateEngineRunInput, intervalHours: number, evaluationId: string, cardId: string) {
    const [s] = await tx
      .insert(engineSchedules)
      .values({
        engineId: request.engineId,
        request: request as unknown as Record<string, unknown>,
        configHash: engineRunConfigHash(request),
        runAsUserId: userId,
        intervalHours,
        nextRunAt: sql`now() + make_interval(hours => ${intervalHours}::int)` as unknown as Date,
      })
      .returning();
    await auditEngine(tx, {
      userId,
      objectType: "engine_schedule",
      objectId: s!.id,
      ruleId: "engine-schedule-created",
      detail: { engineId: request.engineId, intervalHours, configHash: s!.configHash, fairnessEvaluationId: evaluationId, cardId },
      reason: `scheduled ${request.engineId} run every ${intervalHours}h for a fairness evaluation, executing as its creator`,
    });
    return s!;
  }

  async function stopSchedule(tx: Db, userId: string | null, s: ScheduleRow, evaluationId: string) {
    await tx
      .update(engineSchedules)
      .set({ deletedAt: sql`now()`, deletedByUserId: userId, enabled: false, updatedAt: sql`now()` })
      .where(eq(engineSchedules.id, s.id));
    await auditEngine(tx, {
      userId: userId ?? NO_IDENTITY,
      objectType: "engine_schedule",
      objectId: s.id,
      ruleId: "engine-schedule-deleted",
      detail: { engineId: s.engineId, intervalHours: s.intervalHours, runAsUserId: s.runAsUserId, wasEnabled: s.enabled, lastRunId: s.lastRunId, fairnessEvaluationId: evaluationId },
      reason: `scheduled ${s.engineId} run (every ${s.intervalHours}h) of a fairness evaluation stopped; no further runs start from it`,
    });
  }

  // ---- definitions -----------------------------------------------------------------------------------------------
  app.post("/v1/mrm/fairness/evaluations", async (req, reply) => {
    const parsed = createFairnessEvaluationSchema.safeParse(req.body);
    if (!parsed.success) return invalid(reply, parsed.error.issues);
    const body = parsed.data;
    if (await rateLimited(req, reply, "evaluation")) return reply;
    const org = await loadOrgSettings(db);
    if (!org.fairnessTestingEnabled) return featureOff(reply);
    const card = await cardAgent(body.cardId);
    if (!card.ok) return reply.status(card.status).send({ error: card.error, ...(card.detail ? { detail: card.detail } : {}) });
    const [ds] = await db
      .select({
        kind: fairnessDatasets.kind,
        protectedAttributes: fairnessDatasets.protectedAttributes,
        // the database clock and the retention now in force decide (as the sweep and the task start do)
        purged: sql<boolean>`(${fairnessDatasets.rowsCiphertext} IS NULL OR ${fairnessDatasetExpired(org.fairnessDatasetRetentionDays)})`,
      })
      .from(fairnessDatasets)
      .where(eq(fairnessDatasets.id, body.datasetId));
    if (!ds) return reply.status(404).send({ error: "unknown_fairness_dataset" });
    const inputColumns = (
      await db
        .select({ c: fairnessDatasetInputColumns.columnName })
        .from(fairnessDatasetInputColumns)
        .where(eq(fairnessDatasetInputColumns.datasetId, body.datasetId))
        .orderBy(asc(fairnessDatasetInputColumns.position))
    ).map((r) => r.c);
    const problems = evaluationDefinitionProblems(body, { kind: ds.kind, protectedAttributes: ds.protectedAttributes, inputColumns, purged: ds.purged === true });
    if (problems.length > 0) {
      return reply.status(422).send({ error: "fairness_evaluation_invalid", problems, detail: "the definition cannot run on this dataset" });
    }
    // decision 1: looser than the strict defaults is a relaxation, stepped up and bound to the values
    const relaxed = fairnessEvaluationRelaxed(body);
    if (!(await requireRelaxStepUp(db, req, reply, relaxed))) return reply;

    const id = randomUUID();
    const userId = req.authCtx.userId;
    let request: CreateEngineRunInput | null = null;
    if (body.intervalHours != null) {
      if (!userId) return reply.status(403).send({ error: "bootstrap_cannot_schedule_engine" });
      request = fairnessRunRequest(id, card.agentId, body.run!);
      // validated now, as the person it will run as, by the engine's own checks (every run is checked again)
      const checked = await validateEngineRunRequest(db, request, { runAsUserId: userId, isAdmin: req.authCtx.isAdmin });
      if (!checked.ok) return reply.status(checked.status).send({ error: checked.error, ...(checked.detail ? { detail: checked.detail } : {}) });
    }
    const thresholds = effectiveEvaluationThresholds(body.thresholds);
    try {
      const row = await db.transaction(async (rawTx) => {
        const tx = rawTx as unknown as Db;
        const [e] = await tx
          .insert(fairnessEvaluations)
          .values({
            id,
            cardId: body.cardId,
            datasetId: body.datasetId,
            name: body.name,
            promptTemplate: body.promptTemplate,
            favourableOutput: body.favourableOutput,
            unfavourableOutput: body.unfavourableOutput,
            ...(body.minGroupSize !== undefined ? { minGroupSize: body.minGroupSize } : {}),
            ...(body.maxUnparseableRate !== undefined ? { maxUnparseableRate: body.maxUnparseableRate } : {}),
            relaxed,
            createdByUserId: userId ?? null,
          })
          .returning();
        await tx.insert(fairnessEvaluationAttributes).values(body.attributes.map((attribute) => ({ evaluationId: id, attribute })));
        await tx.insert(fairnessEvaluationThresholds).values(thresholds.map((t) => ({ evaluationId: id, metric: t.metric, limit: t.limit, action: t.action })));
        let out = e!;
        if (request && userId) {
          const s = await insertSchedule(tx, userId, request, body.intervalHours!, id, body.cardId);
          [out] = (await tx.update(fairnessEvaluations).set({ engineScheduleId: s.id }).where(eq(fairnessEvaluations.id, id)).returning()) as [EvaluationRow];
        }
        await tx.insert(auditLog).values({
          userId: actor(req),
          objectType: "model_card",
          objectId: body.cardId,
          detail: {
            phase: "fairness",
            action: "evaluation_created",
            fairnessEvaluationId: id,
            datasetId: body.datasetId,
            attributes: body.attributes,
            thresholds,
            minGroupSize: out.minGroupSize,
            maxUnparseableRate: out.maxUnparseableRate,
            intervalHours: body.intervalHours ?? null,
            engineScheduleId: out.engineScheduleId,
            // what was looser than the strict defaults ({} = strict); a non-empty value means a step-up was given
            relaxed,
          },
          effect: "allow",
          ruleId: FAIRNESS_EVALUATION_ROUTE_RULE_IDS.created,
          ruleChain: [],
          reason:
            `fairness evaluation '${body.name}' saved on the model card` +
            (body.intervalHours != null ? `, run every ${body.intervalHours}h` : ", run on demand") +
            (Object.keys(relaxed).length > 0 ? " (looser than the strict defaults, stepped up)" : ""),
        });
        return out;
      });
      const [view] = await evaluationViews(db, [row]);
      return reply.status(201).send({ evaluation: view });
    } catch (e) {
      if (isUniqueViolation(e, "fairness_evaluations_card_name_uq")) {
        return reply.status(409).send({ error: "fairness_evaluation_name_taken", detail: "this model card already has an evaluation with that name" });
      }
      throw e;
    }
  });

  app.get("/v1/mrm/fairness/evaluations", async (req, reply) => {
    const q = listQuery.safeParse(req.query ?? {});
    if (!q.success) return invalid(reply, q.error.issues);
    const conds = [q.data.cardId ? eq(fairnessEvaluations.cardId, q.data.cardId) : undefined, q.data.status ? eq(fairnessEvaluations.status, q.data.status) : undefined].filter(
      (c) => c !== undefined,
    );
    const rows = await db
      .select()
      .from(fairnessEvaluations)
      .where(conds.length > 0 ? and(...conds) : undefined)
      .orderBy(desc(fairnessEvaluations.createdAt), desc(fairnessEvaluations.id))
      .limit(LIST_LIMIT);
    return { evaluations: await evaluationViews(db, rows) };
  });

  app.get("/v1/mrm/fairness/evaluations/:id", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return reply.status(404).send({ error: "unknown_fairness_evaluation" });
    const [row] = await db.select().from(fairnessEvaluations).where(eq(fairnessEvaluations.id, p.data.id));
    if (!row) return reply.status(404).send({ error: "unknown_fairness_evaluation" });
    const [view] = await evaluationViews(db, [row]);
    return { evaluation: view };
  });

  app.patch("/v1/mrm/fairness/evaluations/:id", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return reply.status(404).send({ error: "unknown_fairness_evaluation" });
    const parsed = updateFairnessEvaluationSchema.safeParse(req.body);
    if (!parsed.success) return invalid(reply, parsed.error.issues);
    const body = parsed.data;
    if (body.status === "archived" && typeof body.intervalHours === "number") {
      return reply.status(400).send({ error: "invalid_request", detail: "an archived evaluation has no schedule: archive it, or change its schedule, not both" });
    }
    if (await rateLimited(req, reply, "evaluation")) return reply;
    const userId = req.authCtx.userId;
    const [pre] = await db.select().from(fairnessEvaluations).where(eq(fairnessEvaluations.id, p.data.id));
    if (!pre) return reply.status(404).send({ error: "unknown_fairness_evaluation" });
    if (!FAIRNESS_EVALUATION_MACHINE.can(pre.status, "archive")) {
      return reply.status(409).send({ error: "fairness_evaluation_archived", detail: "this evaluation is archived; its past runs stay as evidence, and a new definition is a new evaluation" });
    }
    const [preSchedule] = pre.engineScheduleId
      ? await db.select().from(engineSchedules).where(and(eq(engineSchedules.id, pre.engineScheduleId), isNull(engineSchedules.deletedAt)))
      : [];

    // a new schedule is validated before the write, as the person it will run as, by the engine's own checks
    let request: CreateEngineRunInput | null = null;
    if (typeof body.intervalHours === "number" && !preSchedule) {
      if (!body.run) {
        return reply.status(422).send({ error: "run_required", detail: "starting a schedule names how its runs start: run.projectId (and optionally run.budgetUsd)" });
      }
      if (!userId) return reply.status(403).send({ error: "bootstrap_cannot_schedule_engine" });
      const org = await loadOrgSettings(db);
      if (!org.fairnessTestingEnabled) return featureOff(reply);
      const card = await cardAgent(pre.cardId);
      if (!card.ok) return reply.status(card.status).send({ error: card.error, ...(card.detail ? { detail: card.detail } : {}) });
      request = fairnessRunRequest(pre.id, card.agentId, body.run);
      const checked = await validateEngineRunRequest(db, request, { runAsUserId: userId, isAdmin: req.authCtx.isAdmin });
      if (!checked.ok) return reply.status(checked.status).send({ error: checked.error, ...(checked.detail ? { detail: checked.detail } : {}) });
    }
    if (typeof body.intervalHours === "number" && preSchedule) {
      if (body.run) {
        return reply.status(409).send({ error: "fairness_schedule_exists", detail: "this evaluation already has a schedule: stop it (intervalHours null) and start a new one to change how its runs start" });
      }
      // changing how often a schedule spends is the call of the person it runs as (as on PATCH /v1/engine-schedules)
      if (preSchedule.runAsUserId !== userId) {
        return reply.status(403).send({ error: "schedule_owner_only", detail: "only the person a schedule runs as can change how often it runs" });
      }
    }

    const out = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      const [row] = await tx.select().from(fairnessEvaluations).where(eq(fairnessEvaluations.id, pre.id)).for("update");
      // decided on `pre`: anything that moved since is a concurrent change
      if (!row || row.status !== pre.status || row.engineScheduleId !== pre.engineScheduleId) return { kind: "changed" as const };
      const [schedule] = row.engineScheduleId
        ? await tx.select().from(engineSchedules).where(and(eq(engineSchedules.id, row.engineScheduleId), isNull(engineSchedules.deletedAt))).for("update")
        : [];
      if ((schedule?.id ?? null) !== (preSchedule?.id ?? null)) return { kind: "changed" as const };
      const transitions: Record<string, { from: unknown; to: unknown }> = {};
      let scheduleId = row.engineScheduleId;
      if (body.status === "archived") {
        if (schedule) await stopSchedule(tx, userId, schedule, row.id);
        await tx.update(fairnessEvaluations).set({ status: "archived", updatedAt: sql`now()` }).where(eq(fairnessEvaluations.id, row.id));
        transitions.status = { from: row.status, to: "archived" };
        if (schedule) transitions.intervalHours = { from: schedule.intervalHours, to: null };
      } else if (body.intervalHours === null) {
        if (schedule) {
          await stopSchedule(tx, userId, schedule, row.id);
          transitions.intervalHours = { from: schedule.intervalHours, to: null };
        }
        scheduleId = null;
      } else if (typeof body.intervalHours === "number") {
        if (schedule) {
          if (schedule.intervalHours !== body.intervalHours) {
            const [after] = await tx
              .update(engineSchedules)
              .set({
                intervalHours: body.intervalHours,
                nextRunAt: sql`greatest(now(), ${engineSchedules.nextRunAt} - make_interval(hours => ${schedule.intervalHours}::int) + make_interval(hours => ${body.intervalHours}::int))`,
                updatedAt: sql`now()`,
              })
              .where(eq(engineSchedules.id, schedule.id))
              .returning();
            await auditEngine(tx, {
              userId: userId ?? NO_IDENTITY,
              objectType: "engine_schedule",
              objectId: schedule.id,
              ruleId: "engine-schedule-updated",
              detail: {
                engineId: schedule.engineId,
                fairnessEvaluationId: row.id,
                transitions: {
                  intervalHours: { from: schedule.intervalHours, to: body.intervalHours },
                  nextRunAt: { from: schedule.nextRunAt.toISOString(), to: after!.nextRunAt.toISOString() },
                },
              },
              reason: `scheduled ${schedule.engineId} run of a fairness evaluation now every ${body.intervalHours}h (was ${schedule.intervalHours}h)`,
            });
            transitions.intervalHours = { from: schedule.intervalHours, to: body.intervalHours };
          }
        } else if (request && userId) {
          const s = await insertSchedule(tx, userId, request, body.intervalHours, row.id, row.cardId);
          scheduleId = s.id;
          transitions.intervalHours = { from: null, to: body.intervalHours };
        }
      }
      if (scheduleId !== row.engineScheduleId) {
        await tx.update(fairnessEvaluations).set({ engineScheduleId: scheduleId, updatedAt: sql`now()` }).where(eq(fairnessEvaluations.id, row.id));
      }
      if (Object.keys(transitions).length > 0) {
        await tx.insert(auditLog).values({
          userId: actor(req),
          objectType: "model_card",
          objectId: row.cardId,
          detail: { phase: "fairness", action: body.status === "archived" ? "evaluation_archived" : "evaluation_schedule_changed", fairnessEvaluationId: row.id, transitions },
          effect: "allow",
          ruleId: body.status === "archived" ? FAIRNESS_EVALUATION_ROUTE_RULE_IDS.archived : FAIRNESS_EVALUATION_ROUTE_RULE_IDS.scheduleChanged,
          ruleChain: [],
          reason:
            body.status === "archived"
              ? `fairness evaluation '${row.name}' archived; its schedule stopped and its past runs stay as evidence`
              : `fairness evaluation '${row.name}' ${scheduleId ? `now runs every ${body.intervalHours}h` : "now runs on demand only"}`,
        });
      }
      const [after] = await tx.select().from(fairnessEvaluations).where(eq(fairnessEvaluations.id, row.id));
      return { kind: "ok" as const, row: after! };
    });
    if (out.kind === "changed") return reply.status(CHANGED_CONCURRENTLY.status).send(CHANGED_CONCURRENTLY.body);
    const [view] = await evaluationViews(db, [out.row]);
    return { evaluation: view };
  });

  // ---- an on-demand run ---------------------------------------------------------------------------------------------
  app.post("/v1/mrm/fairness/evaluations/:id/runs", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return reply.status(404).send({ error: "unknown_fairness_evaluation" });
    const parsed = fairnessEvaluationRunOptionsSchema.safeParse(req.body);
    if (!parsed.success) return invalid(reply, parsed.error.issues);
    const userId = req.authCtx.userId;
    if (!userId) return reply.status(403).send({ error: "bootstrap_cannot_run_engine" });
    if (await rateLimited(req, reply, "run")) return reply;
    const org = await loadOrgSettings(db);
    if (!org.fairnessTestingEnabled) return featureOff(reply);
    const [ev] = await db.select().from(fairnessEvaluations).where(eq(fairnessEvaluations.id, p.data.id));
    if (!ev) return reply.status(404).send({ error: "unknown_fairness_evaluation" });
    if (ev.status !== "active") return reply.status(409).send({ error: "fairness_evaluation_archived", detail: "an archived evaluation does not run" });
    const card = await cardAgent(ev.cardId);
    if (!card.ok) return reply.status(card.status).send({ error: card.error, ...(card.detail ? { detail: card.detail } : {}) });
    // the same literacy gate POST /v1/engine-runs applies to a run against an agent
    const literacy = await refuseRunStartWithoutLiteracy(db, req, { kind: "evaluation", subjectId: card.agentId });
    if (literacy) return reply.status(literacy.status).send(literacy.body);
    const out = await createEngineRun(db, fairnessRunRequest(ev.id, card.agentId, parsed.data), { runAsUserId: userId, isAdmin: req.authCtx.isAdmin, trigger: "manual" });
    if (!out.ok) return reply.status(out.status).send({ error: out.error, ...(out.detail ? { detail: out.detail } : {}) });
    await db.insert(auditLog).values({
      userId,
      objectType: "model_card",
      objectId: ev.cardId,
      detail: { phase: "fairness", action: "evaluation_run_started", fairnessEvaluationId: ev.id, engineRunId: out.run.id, projectId: parsed.data.projectId, approvalId: out.approvalId },
      effect: "allow",
      ruleId: FAIRNESS_EVALUATION_ROUTE_RULE_IDS.runStarted,
      ruleChain: [],
      reason: `fairness evaluation '${ev.name}' started as an engine run against the card's agent`,
    });
    return reply.status(202).send({
      run: { id: out.run.id, engineId: out.run.engineId, status: out.run.status, targetAgentId: out.run.targetAgentId, budgetUsd: out.run.budgetUsd, createdAt: out.run.createdAt },
      approvalId: out.approvalId,
    });
  });

  // ---- the promotion gate's settings --------------------------------------------------------------------------------
  app.get("/v1/mrm/fairness/gate-settings", async () => gateSettingsView(await loadOrgSettings(db)));

  app.put("/v1/mrm/fairness/gate-settings", async (req, reply) => {
    const parsed = updateFairnessGateSettingsSchema.safeParse(req.body ?? {});
    if (!parsed.success) return invalid(reply, parsed.error.issues);
    const body = parsed.data;
    const org = await loadOrgSettings(db);
    const relaxed = fairnessGateSettingsRelaxed(body, org);
    if (!(await requireRelaxStepUp(db, req, reply, relaxed))) return reply;
    const patch = {
      ...(body.promotionGate !== undefined ? { fairnessPromotionGate: body.promotionGate } : {}),
      ...(body.runMaxAgeDays !== undefined ? { fairnessRunMaxAgeDays: body.runMaxAgeDays } : {}),
      ...(body.tiers?.prohibited !== undefined ? { fairnessGateTierProhibited: body.tiers.prohibited } : {}),
      ...(body.tiers?.high !== undefined ? { fairnessGateTierHigh: body.tiers.high } : {}),
      ...(body.tiers?.limited !== undefined ? { fairnessGateTierLimited: body.tiers.limited } : {}),
      ...(body.tiers?.minimal !== undefined ? { fairnessGateTierMinimal: body.tiers.minimal } : {}),
    };
    if (Object.keys(patch).length === 0) return gateSettingsView(org);
    const updated = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      // compare-and-set on the values the step-up was decided on
      const [row] = await tx
        .update(orgSettings)
        .set({ ...patch, updatedBy: req.authCtx.userId ?? null, updatedAt: new Date() })
        .where(
          and(
            eq(orgSettings.id, ORG_SETTINGS_ID),
            eq(orgSettings.fairnessPromotionGate, org.fairnessPromotionGate),
            eq(orgSettings.fairnessRunMaxAgeDays, org.fairnessRunMaxAgeDays),
            eq(orgSettings.fairnessGateTierProhibited, org.fairnessGateTierProhibited),
            eq(orgSettings.fairnessGateTierHigh, org.fairnessGateTierHigh),
            eq(orgSettings.fairnessGateTierLimited, org.fairnessGateTierLimited),
            eq(orgSettings.fairnessGateTierMinimal, org.fairnessGateTierMinimal),
          ),
        )
        .returning();
      if (!row) return null;
      await tx.insert(auditLog).values({
        userId: actor(req),
        objectType: "org_settings",
        objectId: null,
        detail: { phase: "fairness", action: "gate_settings", transitions: settingTransitions(org, patch), relaxed: Object.keys(relaxed) },
        effect: "allow",
        ruleId: FAIRNESS_EVALUATION_ROUTE_RULE_IDS.gateSettings,
        ruleChain: [],
        reason:
          `fairness promotion gate ${row.fairnessPromotionGate ? "on" : "off"} org-wide; runs accepted up to ${row.fairnessRunMaxAgeDays} days old; ` +
          `forced for tiers: ${(["prohibited", "high", "limited", "minimal"] as const).filter((t) => fairnessGateTiersOf(row)[t]).join(", ") || "none"}` +
          (Object.keys(relaxed).length > 0 ? " (relaxed, stepped up)" : ""),
      });
      return row;
    });
    if (!updated) return reply.status(CHANGED_CONCURRENTLY.status).send(CHANGED_CONCURRENTLY.body);
    return gateSettingsView(updated);
  });
}
