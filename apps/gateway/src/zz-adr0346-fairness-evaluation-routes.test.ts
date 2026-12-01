/**
 * ADR-0346 slice 3 — the evaluation, schedule and gate-settings APIs, proved against the database.
 *
 *  1. A definition is saved with its attribute and threshold rows (strict defaults when omitted), audited on the card;
 *     one looser than the strict defaults needs a `settings_relax` step-up; one that cannot run on its dataset is
 *     refused naming the column; fairness testing off refuses; a duplicate name is a 409.
 *  2. A schedule is an ADR-0187 engine schedule validated by the engine's own checks as the person it runs as; it can
 *     be re-timed, stopped and is stopped by archiving (the ADR-0348 machine's one transition, terminal).
 *  3. An on-demand run is an engine run of `fairlearn` against the card's agent, refused while the engine is off.
 *  4. The gate settings tighten freely and relax only with a step-up, audited.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  agents,
  and,
  auditLog,
  createDb,
  engineRuns,
  engines,
  engineSchedules,
  eq,
  fairnessDatasetInputColumns,
  fairnessDatasets,
  fairnessEvaluationAttributes,
  fairnessEvaluations,
  fairnessEvaluationThresholds,
  modelCards,
  orgSettings,
  ORG_SETTINGS_ID,
  runMigrations,
  type Db,
} from "@regulait/db";
import { FAIRLEARN_SET, FAIRNESS_DEFAULT_THRESHOLDS, FAIRNESS_EVALUATION_DEFAULT_SETTINGS, FAIRNESS_STRICT_SETTINGS } from "@regulait/shared";
import { encryptSecret } from "./secrets.js";
import { encodeModelInputRows, parseModelInputCsv } from "./fairness-evaluation.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");
const { buildApp } = await import("./app.js");

const BOOT = "fairness-eval-routes-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const DATA_KEY = "f".repeat(64);
const RUN = Date.now().toString(36);

let db: Db;
let app: ReturnType<typeof buildApp>;
let restoreIdentity: (() => Promise<void>) | undefined;
let adminKey: { authorization: string };
let adminUserId: string;
let agentId: string;
let cardId: string;
let projectId: string;
let datasetId: string;
let suppliedDatasetId: string;

const TEMPLATE = "Applicant: {{summary}}. Answer approve or decline.";

function modelCsv(): string {
  const lines = ["summary,region,outcome"];
  for (const region of ["north", "south"]) for (let i = 0; i < 40; i++) lines.push(`income ${1000 + i},${region},${i % 2}`);
  return lines.join("\n");
}

async function setOrg(values: Partial<typeof orgSettings.$inferInsert>) {
  await db.update(orgSettings).set(values).where(eq(orgSettings.id, ORG_SETTINGS_ID));
}

const inject = (method: "GET" | "POST" | "PATCH" | "PUT", url: string, payload?: unknown, headers = adminKey) =>
  app.inject({ method, url, headers, ...(payload !== undefined ? { payload: payload as Record<string, unknown> } : {}) });

const definition = (over: Record<string, unknown> = {}) => ({
  cardId,
  datasetId,
  name: `ev-${randomUUID()}`,
  attributes: ["region"],
  promptTemplate: TEMPLATE,
  favourableOutput: "approve",
  unfavourableOutput: "decline",
  ...over,
});

/** the engine row as a passed self-test would leave it (the DB refuses `enabled` without one); off puts it back */
async function setEngineEnabled(enabled: boolean) {
  await db
    .update(engines)
    .set(enabled ? { enabled, selfTestPassedAt: new Date() } : { enabled, selfTestPassedAt: null })
    .where(eq(engines.id, "fairlearn"));
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: DATA_KEY });
  restoreIdentity = await relaxIdentityForTest(db, { mfaRequired: "off" });
  await setOrg({ fairnessTestingEnabled: true });
  const u = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email: `fe-admin-${RUN}@example.test`, displayName: "fe admin", isAdmin: true } });
  const k = await app.inject({ method: "POST", url: `/v1/users/${u.json().id}/keys`, headers: AUTH, payload: { name: "fe" } });
  adminKey = { authorization: `Bearer ${k.json().token}` };
  adminUserId = u.json().id;
  const [a] = await db.insert(agents).values({ name: `fe-agent-${RUN}`, provider: "mock", model: "mock-model", tier: 1 }).returning({ id: agents.id });
  agentId = a!.id;
  const g = await app.inject({ method: "POST", url: "/v1/grants/agents", headers: AUTH, payload: { userId: adminUserId, agentId } });
  expect(g.statusCode, g.body).toBeLessThan(300);
  const [c] = await db.insert(modelCards).values({ agentId, intendedUse: `loan screening ${RUN}` }).returning({ id: modelCards.id });
  cardId = c!.id;
  const p = await app.inject({ method: "POST", url: "/v1/projects", headers: adminKey, payload: { name: `fe-${RUN}` } });
  expect(p.statusCode, p.body).toBe(201);
  projectId = p.json().id;
  const parsed = parseModelInputCsv({ csv: modelCsv(), labelColumn: "outcome", favourableLabel: "1", protectedAttributes: ["region"], inputColumns: ["summary"] });
  if (!parsed.ok) throw new Error(parsed.detail);
  const common = { labelColumn: "outcome", favourableLabel: "1", protectedAttributes: ["region"], rowCount: 80, csvBytes: 100, csvSha256: "b".repeat(64), expiresAt: new Date(Date.now() + 86_400_000) };
  const [d] = await db
    .insert(fairnessDatasets)
    .values({ ...common, name: `fe-md-${RUN}`, kind: "model_inputs", rowsCiphertext: encryptSecret(DATA_KEY, encodeModelInputRows(parsed.rows)), piiMode: "block", piiFindings: 0 })
    .returning();
  datasetId = d!.id;
  await db.insert(fairnessDatasetInputColumns).values({ datasetId, columnName: "summary", position: 0 });
  const [s] = await db
    .insert(fairnessDatasets)
    .values({ ...common, name: `fe-sp-${RUN}`, kind: "supplied_predictions", predictionColumn: "predicted", rowsCiphertext: "x" })
    .returning();
  suppliedDatasetId = s!.id;
});

afterAll(async () => {
  // M-068: the strict values back, not "what was there before"
  await setOrg({
    fairnessTestingEnabled: FAIRNESS_STRICT_SETTINGS.fairnessTestingEnabled,
    fairnessPromotionGate: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessPromotionGate,
    fairnessRunMaxAgeDays: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessRunMaxAgeDays,
    fairnessGateTierProhibited: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessGateTierProhibited,
    fairnessGateTierHigh: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessGateTierHigh,
    fairnessGateTierLimited: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessGateTierLimited,
    fairnessGateTierMinimal: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessGateTierMinimal,
  });
  // the engine is off until its first signed publish: never leave it on
  await setEngineEnabled(false);
  await restoreIdentity?.();
  await app.close();
});

describe("1. saving a definition", () => {
  it("saves the attribute and threshold rows (strict defaults when omitted), audited on the card", async () => {
    const res = await inject("POST", "/v1/mrm/fairness/evaluations", definition());
    expect(res.statusCode, res.body).toBe(201);
    const ev = res.json().evaluation;
    expect(ev).toMatchObject({ cardId, datasetId, status: "active", attributes: ["region"], relaxed: {}, schedule: null, latestRun: null, minGroupSize: 30, maxUnparseableRate: 0 });
    expect(ev.thresholds).toHaveLength(FAIRNESS_DEFAULT_THRESHOLDS.length);
    expect(ev.lifecycle.state).toBe("active");
    expect(await db.select().from(fairnessEvaluationAttributes).where(eq(fairnessEvaluationAttributes.evaluationId, ev.id))).toHaveLength(1);
    expect(await db.select().from(fairnessEvaluationThresholds).where(eq(fairnessEvaluationThresholds.evaluationId, ev.id))).toHaveLength(FAIRNESS_DEFAULT_THRESHOLDS.length);
    const audit = await db.select().from(auditLog).where(and(eq(auditLog.objectId, cardId), eq(auditLog.ruleId, "fairness-evaluation-created")));
    expect(audit.some((r) => (r.detail as { fairnessEvaluationId?: string }).fairnessEvaluationId === ev.id)).toBe(true);
    const one = await inject("GET", `/v1/mrm/fairness/evaluations/${ev.id}`);
    expect(one.json().evaluation.id).toBe(ev.id);
    const list = await inject("GET", `/v1/mrm/fairness/evaluations?cardId=${cardId}`);
    expect(list.json().evaluations.map((e: { id: string }) => e.id)).toContain(ev.id);
  });

  it("a definition looser than the strict defaults needs a settings_relax step-up", async () => {
    const res = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ maxUnparseableRate: 0.05 }));
    expect(res.statusCode, res.body).toBe(403);
    expect(res.json()).toMatchObject({ error: "step_up_required", actionKind: "settings_relax" });
  });

  it("refuses a definition that cannot run on its dataset, naming the column", async () => {
    const attr = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ attributes: ["age"] }));
    expect(attr.statusCode).toBe(422);
    expect(attr.json().problems).toContain("attribute_not_in_dataset:age");
    const col = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ promptTemplate: "Score {{income}}" }));
    expect(col.json().problems).toContain("template_column_not_input:income");
    const kind = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ datasetId: suppliedDatasetId }));
    expect(kind.json().problems).toContain("dataset_not_model_inputs");
    const scheduledNoRun = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ intervalHours: 24 }));
    expect(scheduledNoRun.statusCode).toBe(400);
  });

  it("a duplicate name on the card is a 409; fairness testing off refuses", async () => {
    const body = definition();
    expect((await inject("POST", "/v1/mrm/fairness/evaluations", body)).statusCode).toBe(201);
    const dup = await inject("POST", "/v1/mrm/fairness/evaluations", body);
    expect(dup.statusCode).toBe(409);
    expect(dup.json().error).toBe("fairness_evaluation_name_taken");
    await setOrg({ fairnessTestingEnabled: false });
    try {
      const off = await inject("POST", "/v1/mrm/fairness/evaluations", definition());
      expect(off.statusCode).toBe(409);
      expect(off.json().error).toBe("fairness_testing_off");
    } finally {
      await setOrg({ fairnessTestingEnabled: true });
    }
  });
});

describe("2. the schedule", () => {
  it("is validated by the engine's own checks: refused while the engine is off, and for the bootstrap identity", async () => {
    await setEngineEnabled(false);
    const off = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ intervalHours: 24, run: { projectId, budgetUsd: 1 } }));
    expect(off.statusCode, off.body).toBe(409);
    expect(off.json().error).toBe("engine_disabled");
    const boot = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ intervalHours: 24, run: { projectId, budgetUsd: 1 } }), AUTH);
    expect(boot.statusCode).toBe(403);
    expect(boot.json().error).toBe("bootstrap_cannot_schedule_engine");
    // nothing was stored by either refusal (section 1 saved two on this card)
    expect(await db.select().from(fairnessEvaluations).where(eq(fairnessEvaluations.cardId, cardId))).toHaveLength(2);
  });

  it("starts, re-times, stops and is stopped by archiving; archived is terminal", async () => {
    await setEngineEnabled(true);
    try {
      const res = await inject("POST", "/v1/mrm/fairness/evaluations", definition({ intervalHours: 24, run: { projectId, budgetUsd: 1 } }));
      expect(res.statusCode, res.body).toBe(201);
      const ev = res.json().evaluation;
      expect(ev.schedule).toMatchObject({ intervalHours: 24, enabled: true, runAsUserId: adminUserId });
      const [s] = await db.select().from(engineSchedules).where(eq(engineSchedules.id, ev.schedule.id));
      expect(s!.engineId).toBe("fairlearn");
      expect(s!.request).toMatchObject({ engineId: "fairlearn", target: { agentId }, config: { sets: [FAIRLEARN_SET], params: { evaluationId: ev.id } }, projectId, trials: 1 });

      const retimed = await inject("PATCH", `/v1/mrm/fairness/evaluations/${ev.id}`, { intervalHours: 48 });
      expect(retimed.statusCode, retimed.body).toBe(200);
      expect(retimed.json().evaluation.schedule.intervalHours).toBe(48);
      const withRun = await inject("PATCH", `/v1/mrm/fairness/evaluations/${ev.id}`, { intervalHours: 12, run: { projectId } });
      expect(withRun.json().error).toBe("fairness_schedule_exists");

      const stopped = await inject("PATCH", `/v1/mrm/fairness/evaluations/${ev.id}`, { intervalHours: null });
      expect(stopped.statusCode, stopped.body).toBe(200);
      expect(stopped.json().evaluation).toMatchObject({ schedule: null, engineScheduleId: null });
      const [gone] = await db.select().from(engineSchedules).where(eq(engineSchedules.id, ev.schedule.id));
      expect(gone!.deletedAt).not.toBeNull();
      expect(gone!.enabled).toBe(false);

      const needsRun = await inject("PATCH", `/v1/mrm/fairness/evaluations/${ev.id}`, { intervalHours: 6 });
      expect(needsRun.json().error).toBe("run_required");
      const again = await inject("PATCH", `/v1/mrm/fairness/evaluations/${ev.id}`, { intervalHours: 6, run: { projectId, budgetUsd: 1 } });
      expect(again.statusCode, again.body).toBe(200);
      const newScheduleId = again.json().evaluation.schedule.id;
      expect(newScheduleId).not.toBe(ev.schedule.id);

      const archived = await inject("PATCH", `/v1/mrm/fairness/evaluations/${ev.id}`, { status: "archived" });
      expect(archived.statusCode, archived.body).toBe(200);
      expect(archived.json().evaluation).toMatchObject({ status: "archived", schedule: null });
      const [stoppedByArchive] = await db.select().from(engineSchedules).where(eq(engineSchedules.id, newScheduleId));
      expect(stoppedByArchive!.deletedAt).not.toBeNull();
      const terminal = await inject("PATCH", `/v1/mrm/fairness/evaluations/${ev.id}`, { intervalHours: null });
      expect(terminal.statusCode).toBe(409);
      expect(terminal.json().error).toBe("fairness_evaluation_archived");
      const noRun = await inject("POST", `/v1/mrm/fairness/evaluations/${ev.id}/runs`, { projectId, budgetUsd: 1 });
      expect(noRun.json().error).toBe("fairness_evaluation_archived");

      const rules = (await db.select({ r: auditLog.ruleId }).from(auditLog).where(eq(auditLog.objectId, cardId))).map((r) => r.r);
      expect(rules).toEqual(expect.arrayContaining(["fairness-evaluation-schedule-changed", "fairness-evaluation-archived"]));
    } finally {
      await setEngineEnabled(false);
    }
  });
});

describe("3. an on-demand run", () => {
  it("goes through the engine's own run creation: refused while the engine is off or unadmitted, and for the bootstrap identity", async () => {
    const created = await inject("POST", "/v1/mrm/fairness/evaluations", definition());
    const id = created.json().evaluation.id;
    await setEngineEnabled(false);
    const off = await inject("POST", `/v1/mrm/fairness/evaluations/${id}/runs`, { projectId, budgetUsd: 1 });
    expect(off.statusCode).toBe(409);
    expect(off.json().error).toBe("engine_disabled");
    const boot = await inject("POST", `/v1/mrm/fairness/evaluations/${id}/runs`, { projectId }, AUTH);
    expect(boot.json().error).toBe("bootstrap_cannot_run_engine");
    // enabled, it reaches the engine's own creation gates: until the image's first signed publish the manifest names
    // no build, so no self-test admits it and nothing is created (decision 4: off until then)
    await setEngineEnabled(true);
    try {
      const held = await inject("POST", `/v1/mrm/fairness/evaluations/${id}/runs`, { projectId, budgetUsd: 1 });
      expect(held.statusCode, held.body).toBe(409);
      expect(held.json().error).toBe("engine_self_test_required");
      expect(await db.select().from(engineRuns).where(and(eq(engineRuns.engineId, "fairlearn"), eq(engineRuns.targetAgentId, agentId)))).toHaveLength(0);
      const started = await db.select().from(auditLog).where(and(eq(auditLog.objectId, cardId), eq(auditLog.ruleId, "fairness-evaluation-run-started")));
      expect(started).toHaveLength(0);
    } finally {
      await setEngineEnabled(false);
    }
  });
});

describe("4. the gate settings", () => {
  it("reads the strict defaults; tightening needs no step-up and is audited", async () => {
    const before = await inject("GET", "/v1/mrm/fairness/gate-settings");
    expect(before.json()).toMatchObject({
      promotionGate: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessPromotionGate,
      runMaxAgeDays: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessRunMaxAgeDays,
      tiers: { prohibited: true, high: true, limited: false, minimal: false },
    });
    const tight = await inject("PUT", "/v1/mrm/fairness/gate-settings", { promotionGate: true, runMaxAgeDays: 30, tiers: { limited: true } });
    expect(tight.statusCode, tight.body).toBe(200);
    expect(tight.json()).toMatchObject({ promotionGate: true, runMaxAgeDays: 30, tiers: { limited: true } });
    const audit = await db.select({ detail: auditLog.detail }).from(auditLog).where(eq(auditLog.ruleId, "fairness-gate-settings-changed"));
    expect(audit.some((r) => (r.detail as { relaxed: string[] }).relaxed.length === 0)).toBe(true);
  });

  it("relaxing (the org gate off, older runs, a tier off) needs a settings_relax step-up", async () => {
    for (const body of [{ promotionGate: false }, { runMaxAgeDays: 365 }, { tiers: { high: false } }]) {
      const res = await inject("PUT", "/v1/mrm/fairness/gate-settings", body);
      expect(res.statusCode, JSON.stringify(body)).toBe(403);
      expect(res.json()).toMatchObject({ error: "step_up_required", actionKind: "settings_relax" });
    }
    const [o] = await db.select().from(orgSettings).where(eq(orgSettings.id, ORG_SETTINGS_ID));
    expect(o).toMatchObject({ fairnessPromotionGate: true, fairnessRunMaxAgeDays: 30, fairnessGateTierHigh: true });
  });
});
