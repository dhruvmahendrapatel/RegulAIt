/**
 * ADR-0328 slice 3a — the eval gate for a repetitive-ask cluster. Admin-only (default gate). Nothing here changes
 * routing: the switch (slice 4) will refuse a request whose cluster's gate is not `passed`.
 *
 *  - `POST /v1/repetitive-asks/clusters/:id/eval` builds an eval dataset from the cluster's sampled member spans
 *    (`addTracesToDataset`: postured previews only, withheld spans skipped, admin-only and audited there). Each case's
 *    input is the captured ask, its reference answer the answer the agent that served it gave. The suggested cheaper
 *    agent then runs the dataset through `runEvalSuite` as the requesting admin, so the ordinary entitlement, literacy,
 *    budget and metering paths apply, and a user who may not invoke the candidate may not measure it either.
 *  - The gate is absolute, never "the first run is the baseline": a pass rate floor (strict default
 *    `STRICT_EVAL_MIN_PASS_RATE`) is always set. A lower floor is a relaxation (`settings_relax` step-up bound to the
 *    value), never below `EVAL_MIN_PASS_RATE_FLOOR`. A sample with fewer than `EVAL_MIN_CASES` usable spans is refused.
 *  - One dataset name per cluster (`repetitive-ask-<cluster id>`), a new version per attempt, so each run measured
 *    exactly the sample it was built from.
 *  - The run is linked to the cluster (`repetitive_ask_cluster_evals`, a join table) with its audit row in the same
 *    transaction. The gate reads the latest linked run: `passed` only while the run passed, measured the cluster's
 *    current candidate at that agent's current configuration, and finished inside the scan window; else `stale`.
 *  - Nothing here is an authorisation decision.
 */
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import {
  agents,
  and,
  auditLog,
  desc,
  eq,
  evalDatasets,
  evalRuns,
  repetitiveAskClusterEvals,
  repetitiveAskClusterSpans,
  repetitiveAskClusters,
  sql,
  traceSpans,
  type Db,
  type EvalRunRow,
} from "@regulait/db";
import { REPETITIVE_ASK_FLOORS } from "@regulait/optimizer-kernel";
import { evalScorerConfigSchema, evalScorerKindSchema, judgePanelSchema, REPETITIVE_ASK_CLUSTER_MACHINE } from "@regulait/shared";
import { refuseRunStartWithoutLiteracy } from "./ai-literacy.js";
import { addTracesToDataset } from "./eval-dataset-sources.js";
import { agentConfigHash, evalDatasetRetiredRefusal, evalDatasetRetirement, runConfigHash, runEvalSuite } from "./evals.js";
import { loadRepetitiveAskSettings } from "./repetitive-asks.js";
import { SCAN_WINDOW_DAYS } from "./rule-step-retention.js";
import { requireStepUp } from "./step-up.js";

/** the strict pass-rate floor against the served agent's own answers */
export const STRICT_EVAL_MIN_PASS_RATE = 0.95;
/** the lowest floor a stepped-up admin may set */
export const EVAL_MIN_PASS_RATE_FLOOR = 0.8;
/** fewer usable cases than the detector's own size floor certify nothing */
export const EVAL_MIN_CASES = REPETITIVE_ASK_FLOORS.minClusterSize;
const HISTORY = 20;
const DAY_MS = 86_400_000;

export const REPETITIVE_ASK_EVAL_RULE_ID = "repetitive_ask_eval_gate";
export const repetitiveAskEvalDatasetName = (clusterId: string) => `repetitive-ask-${clusterId}`;

const idParam = z.object({ id: z.string().uuid() }).strict();
const evalBody = z
  .object({
    scorerKind: evalScorerKindSchema,
    scorerConfig: evalScorerConfigSchema.default({}),
    judgeAgentId: z.string().uuid().optional(),
    judgePanel: judgePanelSchema.optional(),
    minPassRate: z.number().min(EVAL_MIN_PASS_RATE_FLOOR).max(1).default(STRICT_EVAL_MIN_PASS_RATE),
    minScore: z.number().min(0).max(1).optional(),
    note: z.string().max(2000).optional(),
  })
  .strict()
  .refine((b) => !(b.judgeAgentId && b.judgePanel), { message: "send judgeAgentId or judgePanel, not both" });

export type RepetitiveAskEvalGate =
  | { state: "none" }
  | { state: "running"; runId: string }
  | { state: "failed"; runId: string; reason: string }
  | { state: "stale"; runId: string; reason: "candidate_changed" | "candidate_config_changed" | "expired" }
  | { state: "passed"; runId: string };

type GateRun = Pick<EvalRunRow, "id" | "status" | "agentId" | "gatePassed" | "gateReason" | "error" | "finishedAt"> & { configHash: string };

/**
 * The gate over a cluster's latest linked run. Pure. `candidateConfigHash` is the candidate's configuration hash now
 * (`agentConfigHash`), or null when the cluster has no candidate.
 */
export function repetitiveAskEvalGate(
  run: GateRun | null,
  candidate: { agentId: string | null; configHash: string | null },
  now: Date,
): RepetitiveAskEvalGate {
  if (!run) return { state: "none" };
  if (run.status === "running") return { state: "running", runId: run.id };
  if (run.status !== "completed" || run.gatePassed !== true) {
    return { state: "failed", runId: run.id, reason: run.error ?? run.gateReason ?? `run ${run.status}` };
  }
  if (!candidate.agentId || run.agentId !== candidate.agentId) return { state: "stale", runId: run.id, reason: "candidate_changed" };
  if (candidate.configHash !== run.configHash) return { state: "stale", runId: run.id, reason: "candidate_config_changed" };
  if (!run.finishedAt || now.getTime() - run.finishedAt.getTime() > SCAN_WINDOW_DAYS * DAY_MS) {
    return { state: "stale", runId: run.id, reason: "expired" };
  }
  return { state: "passed", runId: run.id };
}

/** a cluster's gate and its recent linked runs, newest first; null for an unknown cluster. Slice 4 reads the gate. */
export async function loadRepetitiveAskEvalGate(db: Db, clusterId: string) {
  const [cluster] = await db
    .select({ id: repetitiveAskClusters.id, candidateAgentId: repetitiveAskClusters.candidateAgentId })
    .from(repetitiveAskClusters)
    .where(eq(repetitiveAskClusters.id, clusterId));
  if (!cluster) return null;
  const runs = await db
    .select({ run: evalRuns, requestedBy: repetitiveAskClusterEvals.requestedBy, requestedAt: repetitiveAskClusterEvals.requestedAt })
    .from(repetitiveAskClusterEvals)
    .innerJoin(evalRuns, eq(evalRuns.id, repetitiveAskClusterEvals.evalRunId))
    .where(eq(repetitiveAskClusterEvals.clusterId, clusterId))
    .orderBy(desc(repetitiveAskClusterEvals.requestedAt), desc(evalRuns.id))
    .limit(HISTORY);
  let configHash: string | null = null;
  if (cluster.candidateAgentId) {
    const [agent] = await db.select().from(agents).where(eq(agents.id, cluster.candidateAgentId));
    configHash = agent ? await agentConfigHash(db, agent) : null;
  }
  const latest = runs[0]?.run;
  const gate = repetitiveAskEvalGate(
    latest ? { ...latest, configHash: runConfigHash(latest) } : null,
    { agentId: cluster.candidateAgentId, configHash },
    new Date(),
  );
  return {
    clusterId,
    candidateAgentId: cluster.candidateAgentId,
    gate,
    runs: runs.map(({ run, requestedBy, requestedAt }) => ({
      runId: run.id,
      agentId: run.agentId,
      status: run.status,
      cases: run.cases,
      passRate: run.passRate,
      meanScore: run.meanScore,
      minPassRate: run.minPassRate,
      minScore: run.minScore,
      gatePassed: run.gatePassed,
      gateReason: run.gateReason,
      costUsd: run.costUsd,
      requestedBy,
      requestedAt,
      finishedAt: run.finishedAt,
    })),
  };
}

const isUniqueViolation = (e: unknown) => {
  const err = e as { code?: string; cause?: { code?: string } };
  return (err?.code ?? err?.cause?.code) === "23505";
};

export function registerRepetitiveAskEvalRoutes(app: FastifyInstance, db: Db, opts: { dataKey?: string | undefined } = {}): void {
  app.get("/v1/repetitive-asks/clusters/:id/eval", async (req, reply) => {
    const { id } = idParam.parse(req.params);
    const out = await loadRepetitiveAskEvalGate(db, id);
    return out ?? reply.status(404).send({ error: "unknown_cluster" });
  });

  app.post("/v1/repetitive-asks/clusters/:id/eval", async (req, reply) => {
    const { id } = idParam.parse(req.params);
    const parsed = evalBody.safeParse(req.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: "invalid_body", issues: parsed.error.issues.slice(0, 20) });
    const body = parsed.data;
    const userId = req.authCtx.userId;
    if (!userId) return reply.status(403).send({ error: "bootstrap_cannot_run_evals" });

    if (!(await loadRepetitiveAskSettings(db)).enabled) {
      return reply.status(409).send({ error: "repetitive_asks_disabled", detail: "repetitive-ask detection is off" });
    }
    const [cluster] = await db.select().from(repetitiveAskClusters).where(eq(repetitiveAskClusters.id, id));
    if (!cluster) return reply.status(404).send({ error: "unknown_cluster" });
    if (cluster.status !== "suggested") {
      return reply.status(409).send({
        error: "not_suggested",
        detail: "only a suggested cluster can be evaluated",
        lifecycle: REPETITIVE_ASK_CLUSTER_MACHINE.describe(cluster.status),
      });
    }
    const candidateId = cluster.candidateAgentId;
    if (!candidateId) return reply.status(409).send({ error: "no_candidate", detail: "routing suggests no cheaper agent for this cluster" });
    const current = await loadRepetitiveAskEvalGate(db, id);
    if (current?.gate.state === "running") {
      return reply.status(409).send({ error: "eval_in_progress", detail: "this cluster's eval run is still running", runId: current.gate.runId });
    }

    // a floor below the strict one is a relaxation, bound to the exact value
    if (
      body.minPassRate < STRICT_EVAL_MIN_PASS_RATE &&
      !(await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { repetitiveAsks: "eval_gate", clusterId: id, minPassRate: body.minPassRate } })).ok
    ) {
      return reply;
    }
    const literacyRefusal = await refuseRunStartWithoutLiteracy(db, req, { kind: "evaluation", subjectId: candidateId });
    if (literacyRefusal) return reply.status(literacyRefusal.status).send(literacyRefusal.body);

    // the usable sample: captured, unwithheld previews of the cluster's sampled members that retention has not pruned
    const sample = await db
      .select({ spanId: repetitiveAskClusterSpans.spanId })
      .from(repetitiveAskClusterSpans)
      .innerJoin(traceSpans, eq(traceSpans.id, repetitiveAskClusterSpans.spanId))
      .where(
        and(
          eq(repetitiveAskClusterSpans.clusterId, id),
          eq(traceSpans.contentWithheld, false),
          sql`length(btrim(coalesce(${traceSpans.inputPreview}, ''))) > 0`,
        ),
      )
      .orderBy(repetitiveAskClusterSpans.spanId);
    if (sample.length < EVAL_MIN_CASES) {
      return reply.status(409).send({
        error: "too_few_cases",
        detail: `the cluster's sample holds ${sample.length} usable asks; an eval needs at least ${EVAL_MIN_CASES} (rescan to refresh it)`,
      });
    }

    const name = repetitiveAskEvalDatasetName(id);
    if (await evalDatasetRetirement(db, name)) return reply.status(409).send(evalDatasetRetiredRefusal(name));
    let datasetId: string;
    try {
      const [maxRow] = await db
        .select({ max: sql<number>`coalesce(max(${evalDatasets.version}), 0)::int` })
        .from(evalDatasets)
        .where(eq(evalDatasets.name, name));
      const [dataset] = await db
        .insert(evalDatasets)
        .values({
          name,
          version: (maxRow?.max ?? 0) + 1,
          note: `ADR-0328 eval gate: the sampled asks of repetitive-ask cluster ${id}, answered by its served agent`,
          scorerKind: body.scorerKind,
          scorerConfig: body.scorerConfig,
          createdByUserId: userId,
        })
        .returning({ id: evalDatasets.id });
      datasetId = dataset!.id;
    } catch (e) {
      if (isUniqueViolation(e)) return reply.status(409).send({ error: "eval_in_progress", detail: "another eval of this cluster is being prepared" });
      throw e;
    }
    const added = await addTracesToDataset(db, { datasetId, spanIds: sample.map((s) => s.spanId), actorUserId: userId, dataKey: opts.dataKey, log: req.log });
    if (!added.ok) return reply.status(added.status).send({ error: added.error, ...(added.detail ? { detail: added.detail } : {}) });
    if (added.added < EVAL_MIN_CASES) {
      return reply.status(409).send({
        error: "too_few_cases",
        detail: `${added.added} of the sample's asks could be scored by ${body.scorerKind}; an eval needs at least ${EVAL_MIN_CASES}`,
        skipped: added.skipped,
      });
    }

    const outcome = await runEvalSuite(db, opts.dataKey, {
      datasetId,
      agentId: candidateId,
      userId,
      trigger: "manual",
      judgeAgentId: body.judgeAgentId ?? null,
      judgePanel: body.judgePanel ?? null,
      minPassRate: body.minPassRate,
      minScore: body.minScore ?? null,
      note: body.note ?? `ADR-0328 eval gate for repetitive-ask cluster ${id}`,
      originDetail: { repetitiveAskClusterId: id },
    });
    if (!outcome.ok) {
      return reply.status(outcome.status).send({
        error: outcome.error,
        ...(outcome.detail ? { detail: outcome.detail } : {}),
        ...(outcome.decision ? { decision: outcome.decision } : {}),
        ...(outcome.metrics ? { metrics: outcome.metrics } : {}),
      });
    }
    const run = outcome.run;
    await db.transaction(async (tx) => {
      await tx.insert(repetitiveAskClusterEvals).values({ clusterId: id, evalRunId: run.id, requestedBy: userId });
      await tx.insert(auditLog).values({
        userId,
        objectType: "org_settings",
        objectId: null,
        detail: {
          scope: "repetitive_asks",
          clusterId: id,
          agentId: cluster.agentId,
          fingerprint: cluster.fingerprint,
          candidateAgentId: candidateId,
          evalRunId: run.id,
          datasetId,
          cases: run.cases,
          passRate: run.passRate,
          minPassRate: body.minPassRate,
          minScore: body.minScore ?? null,
          gatePassed: outcome.gate.passed,
        },
        effect: outcome.gate.passed ? "allow" : "deny",
        ruleId: REPETITIVE_ASK_EVAL_RULE_ID,
        ruleChain: [],
        reason: `repetitive-ask eval gate ${outcome.gate.passed ? "passed" : "failed"}: ${outcome.gate.reason}`,
      });
    });
    const after = await loadRepetitiveAskEvalGate(db, id);
    return reply.status(201).send({ gate: after!.gate, run: after!.runs[0], aggregate: outcome.aggregate });
  });
}
