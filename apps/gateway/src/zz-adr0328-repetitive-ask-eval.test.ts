import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  agents,
  and,
  auditLog,
  createDb,
  desc,
  eq,
  evalCases,
  evalDatasets,
  evalRuns,
  inArray,
  notInArray,
  repetitiveAskClusterEvals,
  repetitiveAskClusters,
  repetitiveAskSettings,
  runMigrations,
  traceSpans,
  traces,
  type Db,
} from "@regulait/db";
import { buildApp } from "./app.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";
import { grantStepUpForTest, stepUpRequest } from "./testing/step-up-grant.js";
import type { StepUpCheckArgs } from "./step-up.js";
import {
  EVAL_MIN_CASES,
  REPETITIVE_ASK_EVAL_RULE_ID,
  STRICT_EVAL_MIN_PASS_RATE,
  repetitiveAskEvalDatasetName,
  repetitiveAskEvalGate,
} from "./repetitive-ask-eval.js";

/**
 * ADR-0328 slice 3a — the eval gate: a cluster's sampled asks become an eval dataset, the suggested cheaper agent runs
 * it under an absolute pass-rate floor, and the gate reads the latest linked run (passed, failed or stale). Nothing
 * here changes routing.
 */

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const BOOT = "adr0328-eval-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const RUN = Math.random().toString(36).slice(2, 8);
const TEMPLATE = (n: number) => `Summarise support ticket ${1000 + n} for the weekly report: customer cannot reset password, include priority and owner`;

let db: Db;
let app: ReturnType<typeof buildApp>;
let adminId: string;
let KEY: { authorization: string };
let USER_KEY: { authorization: string };
let bigId: string;
let smallId: string;
let traceId: string;
let clusterId: string;
const restores: Array<() => Promise<void>> = [];
const evalOf = (payload: Record<string, unknown>, headers = KEY) =>
  app.inject({ method: "POST", url: `/v1/repetitive-asks/clusters/${clusterId}/eval`, headers, payload });
const PASSING = { scorerKind: "contains", scorerConfig: { needles: ["support ticket"] } };

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  restores.push(await relaxIdentityForTest(db, { mfaRequired: "off" }));
  restores.push(await relaxGovernanceGatesForTest(db, { mrmEnforced: false, dispatchAttributionRequired: false }));
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "c".repeat(64) });
  await db.delete(repetitiveAskSettings);
  const created = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email: `adr0328e-admin-${RUN}@example.com`, displayName: "eval admin", isAdmin: true } });
  expect(created.statusCode, created.body).toBe(201);
  adminId = created.json().id;
  KEY = { authorization: `Bearer ${(await app.inject({ method: "POST", url: `/v1/users/${adminId}/keys`, headers: AUTH, payload: { name: "adr0328e" } })).json().token}` };
  const user = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email: `adr0328e-user-${RUN}@example.com`, displayName: "eval user" } });
  USER_KEY = { authorization: `Bearer ${(await app.inject({ method: "POST", url: `/v1/users/${user.json().id}/keys`, headers: AUTH, payload: { name: "u" } })).json().token}` };
  const [big] = await db
    .insert(agents)
    .values({ name: `adr0328e-big-${RUN}`, provider: "mock", tier: 3, costPerMTokIn: 15, costPerMTokOut: 75, model: "mock-large" })
    .returning({ id: agents.id });
  const [small] = await db
    .insert(agents)
    .values({ name: `adr0328e-small-${RUN}`, provider: "mock", tier: 1, costPerMTokIn: 0.25, costPerMTokOut: 1.25, model: "mock-small" })
    .returning({ id: agents.id });
  bigId = big!.id;
  smallId = small!.id;
  // the scan's pool is every enabled agent: only this file's two are enabled while it runs
  const others = await db
    .update(agents)
    .set({ enabled: false })
    .where(and(eq(agents.enabled, true), notInArray(agents.id, [bigId, smallId])))
    .returning({ id: agents.id });
  if (others.length > 0) restores.push(async () => void (await db.update(agents).set({ enabled: true }).where(inArray(agents.id, others.map((o) => o.id)))));
  // the admin may invoke the candidate (the eval runs as them); the ordinary user may not reach the route at all
  const grant = await app.inject({ method: "POST", url: "/v1/grants/agents", headers: AUTH, payload: { userId: adminId, agentId: smallId } });
  expect(grant.statusCode, grant.body).toBeLessThan(300);

  const [t] = await db.insert(traces).values({ kind: "dispatch", name: "adr0328e", userId: adminId, status: "ok" }).returning();
  traceId = t!.id;
  const base = { traceId, kind: "llm" as const, status: "ok" as const, startedAt: new Date(), agentId: bigId, name: "adr0328e", costUsd: 0.02 };
  await db.insert(traceSpans).values(
    Array.from({ length: 30 }, (_, i) => ({ ...base, seq: i, inputPreview: TEMPLATE(i), outputPreview: `Ticket ${1000 + i}: password reset, priority high` })),
  );
  // detection on (stepped up), then one scan to find the cluster
  const on = await app.inject({
    method: "PUT",
    url: "/v1/repetitive-asks/settings",
    ...stepUpRequest(await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts: { repetitiveAsks: "settings", values: { enabled: true } } } as StepUpCheckArgs)),
    payload: { enabled: true },
  });
  expect(on.statusCode, on.body).toBe(200);
  const scanned = await app.inject({ method: "POST", url: "/v1/repetitive-asks/scan", headers: KEY });
  expect(scanned.statusCode, scanned.body).toBe(200);
  const [cluster] = await db.select().from(repetitiveAskClusters).where(eq(repetitiveAskClusters.agentId, bigId));
  expect(cluster?.candidateAgentId).toBe(smallId);
  clusterId = cluster!.id;
});

afterAll(async () => {
  if (clusterId) {
    const names = [repetitiveAskEvalDatasetName(clusterId)];
    const sets = await db.select({ id: evalDatasets.id }).from(evalDatasets).where(inArray(evalDatasets.name, names));
    const ids = sets.map((s) => s.id);
    if (ids.length > 0) {
      await db.delete(evalRuns).where(inArray(evalRuns.datasetId, ids));
      await db.delete(evalCases).where(inArray(evalCases.datasetId, ids));
      await db.delete(evalDatasets).where(inArray(evalDatasets.id, ids));
    }
  }
  for (const id of [bigId, smallId]) if (id) await db.delete(agents).where(eq(agents.id, id));
  if (traceId) await db.delete(traces).where(eq(traces.id, traceId));
  await db.delete(repetitiveAskSettings);
  for (const r of restores.reverse()) await r();
  await app.close();
});

describe("ADR-0328 slice 3a: the repetitive-ask eval gate", () => {
  it("the gate is a pure function: passed only for a passing, current, in-window run of the current candidate", () => {
    const now = new Date("2026-12-01T00:00:00Z");
    const run = { id: "r", status: "completed" as const, agentId: "c", gatePassed: true, gateReason: "ok", error: null, finishedAt: new Date("2026-11-30T00:00:00Z"), configHash: "h" };
    const cand = { agentId: "c", configHash: "h" };
    expect(repetitiveAskEvalGate(null, cand, now)).toEqual({ state: "none" });
    expect(repetitiveAskEvalGate({ ...run, status: "running" }, cand, now).state).toBe("running");
    expect(repetitiveAskEvalGate({ ...run, gatePassed: false, gateReason: "too low" }, cand, now)).toMatchObject({ state: "failed", reason: "too low" });
    expect(repetitiveAskEvalGate({ ...run, status: "error", gatePassed: null, error: "boom" }, cand, now)).toMatchObject({ state: "failed", reason: "boom" });
    expect(repetitiveAskEvalGate(run, { agentId: "other", configHash: "h" }, now)).toMatchObject({ state: "stale", reason: "candidate_changed" });
    expect(repetitiveAskEvalGate(run, { agentId: null, configHash: null }, now)).toMatchObject({ state: "stale", reason: "candidate_changed" });
    expect(repetitiveAskEvalGate(run, { agentId: "c", configHash: "h2" }, now)).toMatchObject({ state: "stale", reason: "candidate_config_changed" });
    expect(repetitiveAskEvalGate({ ...run, finishedAt: new Date("2026-10-01T00:00:00Z") }, cand, now)).toMatchObject({ state: "stale", reason: "expired" });
    expect(repetitiveAskEvalGate(run, cand, now)).toEqual({ state: "passed", runId: "r" });
  });

  it("starts with no gate, and is admin-only", async () => {
    const res = await app.inject({ method: "GET", url: `/v1/repetitive-asks/clusters/${clusterId}/eval`, headers: KEY });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json().gate).toEqual({ state: "none" });
    expect((await app.inject({ method: "GET", url: `/v1/repetitive-asks/clusters/${clusterId}/eval`, headers: USER_KEY })).statusCode).toBe(403);
    expect((await evalOf(PASSING, USER_KEY)).statusCode).toBe(403);
    expect((await app.inject({ method: "GET", url: `/v1/repetitive-asks/clusters/00000000-0000-4000-8000-000000000000/eval`, headers: KEY })).statusCode).toBe(404);
  });

  it("refuses a floor below the strict one without a step-up, and any floor under the hard minimum", async () => {
    const relaxed = await evalOf({ ...PASSING, minPassRate: 0.85 });
    expect(relaxed.statusCode, relaxed.body).toBe(403);
    expect((await evalOf({ ...PASSING, minPassRate: 0.5 })).statusCode).toBe(400);
    expect((await evalOf({ scorerKind: "contains", unknown: 1 })).statusCode).toBe(400);
  });

  it("a passing run of the candidate opens the gate, linked and audited, and builds its dataset from the sample", async () => {
    const res = await evalOf(PASSING);
    expect(res.statusCode, res.body).toBe(201);
    const body = res.json();
    expect(body.gate.state).toBe("passed");
    expect(body.run).toMatchObject({ agentId: smallId, gatePassed: true, minPassRate: STRICT_EVAL_MIN_PASS_RATE });
    expect(body.run.cases).toBeGreaterThanOrEqual(EVAL_MIN_CASES);
    const [link] = await db.select().from(repetitiveAskClusterEvals).where(eq(repetitiveAskClusterEvals.clusterId, clusterId));
    expect(link).toMatchObject({ evalRunId: body.gate.runId, requestedBy: adminId });
    const [audit] = await db.select().from(auditLog).where(eq(auditLog.ruleId, REPETITIVE_ASK_EVAL_RULE_ID)).orderBy(desc(auditLog.at)).limit(1);
    expect(audit).toMatchObject({ effect: "allow", userId: adminId });
    expect(audit!.detail).toMatchObject({ clusterId, candidateAgentId: smallId, evalRunId: body.gate.runId, gatePassed: true });
    // the cases are the cluster's captured asks, with the served agent's answers as the reference
    const [ds] = await db.select().from(evalDatasets).where(eq(evalDatasets.name, repetitiveAskEvalDatasetName(clusterId)));
    const cases = await db.select().from(evalCases).where(eq(evalCases.datasetId, ds!.id));
    expect(cases.length).toBe(body.run.cases);
    expect(cases.every((c) => c.sourceSpanId !== null && c.input.startsWith("Summarise support ticket"))).toBe(true);
  });

  it("a candidate whose configuration changed after the run makes the gate stale", async () => {
    await db.update(agents).set({ model: "mock-small-v2" }).where(eq(agents.id, smallId));
    const res = await app.inject({ method: "GET", url: `/v1/repetitive-asks/clusters/${clusterId}/eval`, headers: KEY });
    expect(res.json().gate).toMatchObject({ state: "stale", reason: "candidate_config_changed" });
    await db.update(agents).set({ model: "mock-small" }).where(eq(agents.id, smallId));
    expect((await app.inject({ method: "GET", url: `/v1/repetitive-asks/clusters/${clusterId}/eval`, headers: KEY })).json().gate.state).toBe("passed");
  });

  it("a failing run closes the gate again, on a new dataset version; a stepped-up admin may lower the floor", async () => {
    const failing = await evalOf({ scorerKind: "contains", scorerConfig: { needles: ["not-in-any-answer-zq"] } });
    expect(failing.statusCode, failing.body).toBe(201);
    expect(failing.json().gate.state).toBe("failed");
    const [audit] = await db.select().from(auditLog).where(eq(auditLog.ruleId, REPETITIVE_ASK_EVAL_RULE_ID)).orderBy(desc(auditLog.at)).limit(1);
    expect(audit).toMatchObject({ effect: "deny" });
    const versions = await db.select({ v: evalDatasets.version }).from(evalDatasets).where(eq(evalDatasets.name, repetitiveAskEvalDatasetName(clusterId)));
    expect(versions.map((v) => v.v).sort()).toEqual([1, 2]);

    const facts = { repetitiveAsks: "eval_gate", clusterId, minPassRate: 0.85 };
    const relaxed = await app.inject({
      method: "POST",
      url: `/v1/repetitive-asks/clusters/${clusterId}/eval`,
      ...stepUpRequest(await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts } as StepUpCheckArgs)),
      payload: { ...PASSING, minPassRate: 0.85 },
    });
    expect(relaxed.statusCode, relaxed.body).toBe(201);
    expect(relaxed.json().gate.state).toBe("passed");
    expect(relaxed.json().run.minPassRate).toBe(0.85);
    const history = await app.inject({ method: "GET", url: `/v1/repetitive-asks/clusters/${clusterId}/eval`, headers: KEY });
    expect(history.json().runs).toHaveLength(3);
  });

  it("refuses a cluster without a candidate, a dismissed cluster, too small a sample, and detection switched off", async () => {
    await db.update(repetitiveAskClusters).set({ candidateAgentId: null }).where(eq(repetitiveAskClusters.id, clusterId));
    expect((await evalOf(PASSING)).json().error).toBe("no_candidate");
    // with the candidate gone the last pass no longer counts
    expect((await app.inject({ method: "GET", url: `/v1/repetitive-asks/clusters/${clusterId}/eval`, headers: KEY })).json().gate).toMatchObject({
      state: "stale",
      reason: "candidate_changed",
    });
    await db.update(repetitiveAskClusters).set({ candidateAgentId: smallId }).where(eq(repetitiveAskClusters.id, clusterId));

    await db.update(traceSpans).set({ contentWithheld: true }).where(and(eq(traceSpans.traceId, traceId), inArray(traceSpans.seq, Array.from({ length: 25 }, (_, i) => i))));
    const small = await evalOf(PASSING);
    expect(small.statusCode).toBe(409);
    expect(small.json().error).toBe("too_few_cases");
    await db.update(traceSpans).set({ contentWithheld: false }).where(eq(traceSpans.traceId, traceId));

    await db.update(repetitiveAskSettings).set({ enabled: false });
    expect((await evalOf(PASSING)).json().error).toBe("repetitive_asks_disabled");
    await db.update(repetitiveAskSettings).set({ enabled: true });

    const dismissed = await app.inject({ method: "POST", url: `/v1/repetitive-asks/clusters/${clusterId}/dismiss`, headers: KEY });
    expect(dismissed.statusCode, dismissed.body).toBe(200);
    const refused = await evalOf(PASSING);
    expect(refused.statusCode).toBe(409);
    expect(refused.json().error).toBe("not_suggested");
  });
});
