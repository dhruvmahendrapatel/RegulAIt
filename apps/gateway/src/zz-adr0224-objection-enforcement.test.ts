/**
 * ADR-0224 addendum 2026-12-01 — an upheld objection is enforced per subject at call time. With the processing limit on:
 *  - a call naming a person whose objection request was closed `completed` is refused before the provider, even though
 *    a record of processing permits the category, and the audit row names no one;
 *  - the match is on the identifier as normalised (email case, phone formatting and the North American country code);
 *  - an open or rejected objection, another person, or the limit switched off, refuses nothing;
 *  - an objector named after hundreds of other addresses is still refused (no cap to pad past, R9 [1]);
 *  - the shared candidate extractor finds what the detector finds, with no cap.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { and, auditLog, createDb, eq, processingRecords, runMigrations, usageEvents, type Db, AUDIT_EFFECT } from "@regulait/db";
import { subjectIdentifierCandidates } from "@regulait/shared";
import { buildApp } from "./app.js";
import { OBJECTION_REFUSAL_DETAIL, PRIVACY_RULE_IDS } from "./privacy-ops.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { setOrgSettingsForTest } from "./testing/strict-data-posture.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const BOOT = "objection-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const DATA_KEY = "c".repeat(64);
const RUN = Math.random().toString(36).slice(2, 8);
// reserved example values only: the documentation domain and the 555-01xx fictional range
const OBJECTOR = `Objector.${RUN}@example.com`;
const OTHER = `bystander.${RUN}@example.com`;
const PHONE_RECORDED = "+1 555 010 0199";

let db: Db;
let app: ReturnType<typeof buildApp>;
let userId: string;
let userAuth: { authorization: string };
let agentId: string;
let proj: string;
let recordId: string;
let restoreGates: () => Promise<void> = async () => {};
let restoreOrg: () => Promise<void> = async () => {};

const invoke = (input: string) =>
  app.inject({ method: "POST", url: `/v1/agents/${agentId}/invoke`, headers: userAuth, payload: { mode: "execute", input, dispatch: true, projectId: proj } });
const usageCount = async () => (await db.select().from(usageEvents).where(eq(usageEvents.projectId, proj))).length;

async function objection(identifierKind: "email" | "phone", identifier: string, outcome: "completed" | "rejected" | null): Promise<string> {
  const r = await app.inject({ method: "POST", url: "/v1/privacy/requests", headers: AUTH, payload: { kind: "objection", identifierKind, identifier } });
  expect(r.statusCode, r.body).toBe(201);
  const id = r.json().request.id as string;
  if (outcome) {
    const c = await app.inject({ method: "POST", url: `/v1/privacy/requests/${id}/close`, headers: AUTH, payload: { outcome, note: "decided" } });
    expect(c.statusCode, c.body).toBe(200);
  }
  return id;
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: DATA_KEY });
  restoreGates = await relaxGovernanceGatesForTest(db, { mrmEnforced: false, dispatchAttributionRequired: false, useCaseGateMode: "off" });
  restoreOrg = await setOrgSettingsForTest(db, { defaultPiiMode: "log", privacyOpsEnabled: true, dsrSlaDays: 30 });
  const u = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email: `objection-user-${RUN}@example.com`, displayName: "Objection user", isAdmin: false } });
  userId = u.json().id;
  const k = await app.inject({ method: "POST", url: `/v1/users/${userId}/keys`, headers: AUTH, payload: { name: "objection" } });
  userAuth = { authorization: `Bearer ${k.json().token}` };
  const agent = await app.inject({
    method: "POST",
    url: "/v1/agents",
    headers: AUTH,
    payload: { name: `objection-mock-${RUN}`, provider: "mock", tier: 1, costPerMTokIn: 3, costPerMTokOut: 15, model: "mock-balanced" },
  });
  agentId = agent.json().id;
  await app.inject({ method: "POST", url: "/v1/grants/agents", headers: AUTH, payload: { userId, agentId } });
  const p = await app.inject({ method: "POST", url: "/v1/projects", headers: AUTH, payload: { name: `objection-proj-${RUN}` } });
  expect(p.statusCode).toBe(201);
  proj = p.json().id;
  // a record of processing that permits emails and phone numbers for this project, so only the objection can refuse
  const [rec] = await db
    .insert(processingRecords)
    .values({ name: `objection-${RUN}`, purpose: "support replies", lawfulBasis: "legitimate_interests", dataCategories: ["email", "phone"], retentionDays: 30, projectId: proj })
    .returning({ id: processingRecords.id });
  recordId = rec!.id;
}, 60_000);

afterAll(async () => {
  if (recordId) await db.update(processingRecords).set({ status: "retired" }).where(eq(processingRecords.id, recordId));
  await restoreOrg();
  await restoreGates();
});

describe("an upheld objection refuses calls that name the person", () => {
  it("before the objection is upheld, the call goes through (the record permits email)", async () => {
    await objection("email", OBJECTOR, null);
    const r = await invoke(`Reply to ${OBJECTOR} about the invoice.`);
    expect(r.statusCode, r.body).toBe(200);
  });

  it("once upheld: refused before the provider, case-insensitively, and the audit row names no one", async () => {
    await objection("email", OBJECTOR, "completed");
    const before = await usageCount();
    const r = await invoke(`Reply to ${OBJECTOR.toUpperCase()} about the invoice.`);
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json()).toMatchObject({ error: "processing_not_permitted", detail: OBJECTION_REFUSAL_DETAIL });
    expect(JSON.stringify(r.json()).toLowerCase()).not.toContain(OBJECTOR.toLowerCase());
    expect(await usageCount()).toBe(before);
    const rows = await db
      .select()
      .from(auditLog)
      .where(and(eq(auditLog.userId, userId), eq(auditLog.ruleId, PRIVACY_RULE_IDS.dispatchRefused)));
    const row = rows.find((x) => (x.detail as { objectedSubjects?: number }).objectedSubjects === 1);
    expect(row).toBeDefined();
    expect(row!.effect).toBe(AUDIT_EFFECT.deny);
    expect((JSON.stringify(row!.detail) + row!.reason).toLowerCase()).not.toContain(OBJECTOR.toLowerCase().split("@")[0]);
  });

  it("an objector named after 1,200 other addresses is still refused: padding is no way past the check (R9 [1])", async () => {
    const padding = Array.from({ length: 1200 }, (_, i) => `pad${i}.${RUN}@example.com`).join(", ");
    const r = await invoke(`Send the newsletter to ${padding}, and to ${OBJECTOR}.`);
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json().detail).toBe(OBJECTION_REFUSAL_DETAIL);
  });

  it("another person is not refused", async () => {
    const r = await invoke(`Reply to ${OTHER} about the invoice.`);
    expect(r.statusCode, r.body).toBe(200);
  });

  it("a phone number matches however it is formatted, with or without the country code", async () => {
    await objection("phone", PHONE_RECORDED, "completed");
    const r1 = await invoke("Call (555) 010-0199 tomorrow.");
    expect(r1.statusCode, r1.body).toBe(409);
    expect(r1.json().detail).toBe(OBJECTION_REFUSAL_DETAIL);
    const r2 = await invoke("Call +1 555.010.0199 tomorrow.");
    expect(r2.statusCode, r2.body).toBe(409);
    const r3 = await invoke("Call (555) 010-0198 tomorrow.");
    expect(r3.statusCode, r3.body).toBe(200);
  });

  it("a rejected objection refuses nothing", async () => {
    const rejected = `rejected.${RUN}@example.com`;
    await objection("email", rejected, "rejected");
    const r = await invoke(`Reply to ${rejected} about the invoice.`);
    expect(r.statusCode, r.body).toBe(200);
  });

  it("with the processing limit off, nothing is refused", async () => {
    await setOrgSettingsForTest(db, { privacyOpsEnabled: false });
    try {
      const r = await invoke(`Reply to ${OBJECTOR} about the invoice.`);
      expect(r.statusCode, r.body).toBe(200);
    } finally {
      await setOrgSettingsForTest(db, { privacyOpsEnabled: true });
    }
  });
});

describe("subjectIdentifierCandidates", () => {
  it("normalises emails and offers phone numbers with and without the country code", () => {
    const c = subjectIdentifierCandidates("Mail A.B@Example.COM or call (555) 010-0199, or a.b@example.com again");
    expect(c).toContainEqual({ kind: "email", value: "a.b@example.com" });
    expect(c.filter((x) => x.kind === "email")).toHaveLength(1);
    expect(c).toEqual(
      expect.arrayContaining([
        { kind: "phone", value: "5550100199" },
        { kind: "phone", value: "15550100199" },
        { kind: "phone", value: "+15550100199" },
      ]),
    );
  });

  it("is not capped: an identifier after hundreds of others is still a candidate (R9 [1])", () => {
    const padding = Array.from({ length: 1200 }, (_, i) => `u${i}@example.com`).join(" ");
    const c = subjectIdentifierCandidates(`${padding} victim@example.com`);
    expect(c).toHaveLength(1201);
    expect(c).toContainEqual({ kind: "email", value: "victim@example.com" });
  });
});
