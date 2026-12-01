/**
 * ADR-0346 slice 3b — breach approvals and the promotion gate, proved against the database.
 *
 *  1. A signed failing run opens one `fairness_breach` item in the one Approvals Queue and a pending review.
 *  2. The decide path accepts it only with a written reason; the acceptance is time-boxed on the database clock, and
 *     while it is in force the run no longer holds the card's sign-off. Denying keeps the hold.
 *  3. A later run supersedes the earlier item: it can no longer be decided.
 *  4. The promotion gate: off by default for an unscreened card; the org setting turns it on, and then a card with no
 *     run, or with a breach not accepted, cannot be signed off (409 `fairness_gate_not_met`, audited); a high-risk use
 *     case intending the card's agent forces it (the tier default).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  agents,
  aiUseCases,
  and,
  approvals,
  auditLog,
  createDb,
  eq,
  fairnessBreachReviews,
  modelCards,
  orgSettings,
  ORG_SETTINGS_ID,
  runMigrations,
  type Db,
} from "@regulait/db";
import { FAIRNESS_EVALUATION_DEFAULT_SETTINGS, FAIRNESS_STRICT_SETTINGS } from "@regulait/shared";
import { relaxIdentityForTest } from "./testing/identity-posture.js";
import { FAIRNESS_BREACH_RULE_IDS, fairnessPromotionGate } from "./fairness-breach.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");
const { buildApp } = await import("./app.js");

const BOOT = "fairness-breach-gate-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const RUN = Date.now().toString(36);

let db: Db;
let app: ReturnType<typeof buildApp>;
let restoreIdentity: (() => Promise<void>) | undefined;
let requester: { id: string; auth: { authorization: string } };
let decider: { id: string; auth: { authorization: string } };
let keyDir: string;
const savedKeyEnv = { file: process.env.REGULAIT_RECEIPT_SIGNING_KEY, id: process.env.REGULAIT_RECEIPT_SIGNING_KEY_ID };

/** two groups of 80; `biased` predicts favourably for one group only (every parity metric fails) */
function csv(biased: boolean): string {
  const lines = ["group,y,p"];
  for (const g of ["north", "south"]) {
    for (let i = 0; i < 40; i++) lines.push(`${g},1,${biased ? (g === "north" ? 1 : 0) : 1}`);
    for (let i = 0; i < 40; i++) lines.push(`${g},0,${biased ? (g === "north" ? 1 : 0) : 0}`);
  }
  return lines.join("\n");
}

async function makeUser(email: string) {
  const u = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email, displayName: email.split("@")[0]!.replace(/-/g, " "), isAdmin: true } });
  expect(u.statusCode, u.body).toBe(201);
  const k = await app.inject({ method: "POST", url: `/v1/users/${u.json().id}/keys`, headers: AUTH, payload: { name: "fb" } });
  return { id: u.json().id as string, auth: { authorization: `Bearer ${k.json().token}` } };
}

async function newCard() {
  const [a] = await db.insert(agents).values({ name: `fb-agent-${randomUUID()}`, provider: "mock", tier: 1 }).returning({ id: agents.id });
  const [c] = await db.insert(modelCards).values({ agentId: a!.id, intendedUse: `credit screening ${RUN}` }).returning({ id: modelCards.id });
  return { cardId: c!.id, agentId: a!.id };
}

async function runOn(cardId: string, biased: boolean) {
  const up = await app.inject({
    method: "POST",
    url: "/v1/mrm/fairness/datasets",
    headers: requester.auth,
    payload: { name: `fb-${randomUUID()}`, csv: csv(biased), labelColumn: "y", predictionColumn: "p", favourableLabel: "1", protectedAttributes: ["group"] },
  });
  expect(up.statusCode, up.body).toBe(201);
  const r = await app.inject({ method: "POST", url: "/v1/mrm/fairness/runs", headers: requester.auth, payload: { datasetId: up.json().dataset.id, cardId } });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().run as { id: string; outcome: string };
}

const signOff = (cardId: string) =>
  app.inject({ method: "POST", url: `/v1/mrm/cards/${cardId}/sign-off`, headers: requester.auth, payload: { approverUserId: decider.id, validUntil: new Date(Date.now() + 30 * 86_400_000).toISOString() } });

async function reviewOf(runId: string) {
  const [r] = await db.select().from(fairnessBreachReviews).where(eq(fairnessBreachReviews.runId, runId));
  return r;
}

/** decided by `decider` (an admin; an override reason where they are not the named approver) */
const decide = (approvalId: string, decision: "approved" | "denied", reason?: string) =>
  app.inject({ method: "POST", url: `/v1/approvals/${approvalId}/decide`, headers: decider.auth, payload: { decision, ...(reason ? { reason } : {}) } });

async function setOrg(values: Partial<typeof orgSettings.$inferInsert>) {
  await db.update(orgSettings).set(values).where(eq(orgSettings.id, ORG_SETTINGS_ID));
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "d".repeat(64) });
  restoreIdentity = await relaxIdentityForTest(db, { mfaRequired: "off" });
  await setOrg({ fairnessTestingEnabled: true, fairnessBlockOnFail: true });
  requester = await makeUser(`fb-req-${RUN}@example.test`);
  decider = await makeUser(`fb-dec-${RUN}@example.test`);
  keyDir = mkdtempSync(path.join(tmpdir(), "fb-key-"));
  const file = path.join(keyDir, "receipt.pem");
  writeFileSync(file, generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
  process.env.REGULAIT_RECEIPT_SIGNING_KEY = file;
  process.env.REGULAIT_RECEIPT_SIGNING_KEY_ID = `fb-${RUN}`;
});

afterAll(async () => {
  // M-068: the strict values back
  await setOrg({
    fairnessTestingEnabled: FAIRNESS_STRICT_SETTINGS.fairnessTestingEnabled,
    fairnessBlockOnFail: FAIRNESS_STRICT_SETTINGS.fairnessBlockOnFail,
    fairnessPromotionGate: FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessPromotionGate,
  });
  await restoreIdentity?.();
  if (savedKeyEnv.file === undefined) delete process.env.REGULAIT_RECEIPT_SIGNING_KEY;
  else process.env.REGULAIT_RECEIPT_SIGNING_KEY = savedKeyEnv.file;
  if (savedKeyEnv.id === undefined) delete process.env.REGULAIT_RECEIPT_SIGNING_KEY_ID;
  else process.env.REGULAIT_RECEIPT_SIGNING_KEY_ID = savedKeyEnv.id;
  rmSync(keyDir, { recursive: true, force: true });
  await app.close();
});

describe("1–2. a breach item, its acceptance and the hold", () => {
  it("a signed failing run opens one item; accepting needs a reason, is time-boxed, and lifts the hold", async () => {
    const { cardId } = await newCard();
    const run = await runOn(cardId, true);
    expect(run.outcome).toBe("fail");
    const review = await reviewOf(run.id);
    expect(review).toMatchObject({ status: "pending", acceptedUntil: null });
    const [item] = await db.select().from(approvals).where(eq(approvals.id, review!.approvalId));
    expect(item).toMatchObject({ objectType: "fairness_breach", status: "pending", stageId: `__fairness_breach__:${run.id}` });
    const opened = await db.select().from(auditLog).where(and(eq(auditLog.objectId, cardId), eq(auditLog.ruleId, FAIRNESS_BREACH_RULE_IDS.opened)));
    expect((opened[0]!.detail as { evidenceSha256: string }).evidenceSha256).toMatch(/^[0-9a-f]{64}$/);

    // held while pending
    expect((await signOff(cardId)).json().error).toBe("fairness_test_failed");

    const noReason = await decide(item!.id, "approved");
    expect([403, 422]).toContain(noReason.statusCode);
    const short = await decide(item!.id, "approved", "ok fine");
    expect(short.statusCode, short.body).toBe(422);
    expect(short.json().error).toBe("fairness_breach_reason_required");

    const ok = await decide(item!.id, "approved", "accepted for the pilot cohort while the retrained model is validated");
    expect(ok.statusCode, ok.body).toBe(200);
    const accepted = await reviewOf(run.id);
    expect(accepted!.status).toBe("accepted");
    const days = (accepted!.acceptedUntil!.getTime() - accepted!.decidedAt!.getTime()) / 86_400_000;
    expect(days).toBeGreaterThan(89.9);
    expect(days).toBeLessThanOrEqual(90);

    // the acceptance lifts the hold: the sign-off request goes to the queue
    const s = await signOff(cardId);
    expect(s.statusCode, s.body).toBe(201);
  });

  it("denying keeps the hold; an inconclusive or passing run opens nothing", async () => {
    const { cardId } = await newCard();
    const run = await runOn(cardId, true);
    const review = await reviewOf(run.id);
    const denied = await decide(review!.approvalId, "denied", "the disparity is too large to accept for any period");
    expect(denied.statusCode, denied.body).toBe(200);
    expect((await reviewOf(run.id))!.status).toBe("rejected");
    expect((await signOff(cardId)).json().error).toBe("fairness_test_failed");

    const pass = await runOn(cardId, false);
    expect(pass.outcome).toBe("pass");
    expect(await reviewOf(pass.id)).toBeUndefined();
  });
});

describe("3. a later run supersedes the earlier item", () => {
  it("marks the review and its queue item superseded; deciding it is refused", async () => {
    const { cardId } = await newCard();
    const first = await runOn(cardId, true);
    const firstReview = await reviewOf(first.id);
    await runOn(cardId, false);
    expect((await reviewOf(first.id))!.status).toBe("superseded");
    const [item] = await db.select().from(approvals).where(eq(approvals.id, firstReview!.approvalId));
    expect(item!.status).toBe("superseded");
    const late = await decide(firstReview!.approvalId, "approved", "accepting a breach that is no longer the latest run");
    expect(late.statusCode).toBe(409);
  });
});

describe("4. the promotion gate", () => {
  it("does not apply to an unscreened card by default; the org setting turns it on (no run → refused, audited)", async () => {
    const { cardId } = await newCard();
    const off = await fairnessPromotionGate(db, cardId);
    expect(off).toMatchObject({ required: false, tier: "unscreened", verdict: { allowed: true, reason: "gate_not_applied" } });
    await setOrg({ fairnessPromotionGate: true });
    try {
      const res = await signOff(cardId);
      expect(res.statusCode, res.body).toBe(409);
      expect(res.json()).toMatchObject({ error: "fairness_gate_not_met", reason: "no_run", gate: { reasons: ["org_setting"] } });
      const held = await db.select().from(auditLog).where(and(eq(auditLog.objectId, cardId), eq(auditLog.ruleId, FAIRNESS_BREACH_RULE_IDS.gateHeld)));
      expect(held).toHaveLength(1);
      // a passing run on the current version meets it
      await runOn(cardId, false);
      expect((await signOff(cardId)).statusCode).toBe(201);
    } finally {
      await setOrg({ fairnessPromotionGate: false });
    }
  });

  it("a high-risk use case intending the card's agent forces it (the tier default)", async () => {
    const { cardId, agentId } = await newCard();
    await db.insert(aiUseCases).values({ name: `fb-uc-${RUN}-${randomUUID()}`, description: "screens credit applications", businessContext: "lending", dataSensitivity: "confidential", ownerUserId: requester.id, intendedAgentIds: [agentId], euAiActTier: "high", euAiActRulesetVersion: 1, euAiActReasons: ["annex_iii"] } as never);
    const gate = await fairnessPromotionGate(db, cardId);
    expect(gate).toMatchObject({ required: true, tier: "high", reasons: ["risk_tier"], verdict: { allowed: false, reason: "no_run" } });
    const res = await signOff(cardId);
    expect(res.json()).toMatchObject({ error: "fairness_gate_not_met", gate: { tier: "high", reasons: ["risk_tier"] } });
  });
});
