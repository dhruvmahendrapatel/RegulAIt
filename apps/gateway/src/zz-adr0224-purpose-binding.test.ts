/**
 * ADR-0224 addendum 2026-12-01 (owner decision D-2026-12-01-03, option C) — a call's purpose comes from its binding.
 * With the processing limit on and the strict `use_case` binding (the default):
 *  - a record linked to a use case permits a call only while that use case is approved;
 *  - for a model call, only when the use case names the call's agent among its intended agents, or names none;
 *  - a record linked to the project itself permits every call in the project;
 *  - a refusal under the strict binding says why the use-case record did not count.
 * The relaxed `project` binding lets any use case's record on the project count, and switching to it is audited.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { aiUseCases, auditLog, createDb, eq, processingRecords, runMigrations, sql, type Db } from "@regulait/db";
import { buildApp } from "./app.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { setOrgSettingsForTest } from "./testing/strict-data-posture.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const BOOT = "purpose-binding-bootstrap";
const AUTH = { authorization: `Bearer ${BOOT}` };
const RUN = Math.random().toString(36).slice(2, 8);
// reserved example value only (the documentation domain)
const CUSTOMER = `customer.${RUN}@example.com`;

let db: Db;
let app: ReturnType<typeof buildApp>;
let userId: string;
let userAuth: { authorization: string };
let agentId: string;
let otherAgentId: string;
const recordIds: string[] = [];
let restoreGates: () => Promise<void> = async () => {};
let restoreOrg: () => Promise<void> = async () => {};

async function project(label: string): Promise<string> {
  const p = await app.inject({ method: "POST", url: "/v1/projects", headers: AUTH, payload: { name: `pb-${label}-${RUN}` } });
  expect(p.statusCode, p.body).toBe(201);
  return p.json().id as string;
}

async function useCase(projectId: string, status: "proposed" | "approved", intendedAgentIds: string[]): Promise<string> {
  const [uc] = await db
    .insert(aiUseCases)
    .values({
      name: `pb-uc-${RUN}-${Math.random().toString(36).slice(2, 6)}`,
      description: "support replies",
      ownerUserId: userId,
      businessContext: "answer customer emails",
      intendedAgentIds,
      dataSensitivity: "confidential",
      projectId,
      status,
    })
    .returning({ id: aiUseCases.id });
  return uc!.id;
}

async function record(link: { projectId?: string; useCaseId?: string }): Promise<void> {
  const [r] = await db
    .insert(processingRecords)
    .values({ name: `pb-${RUN}`, purpose: "support replies", lawfulBasis: "contract", dataCategories: ["email"], retentionDays: 30, ...link })
    .returning({ id: processingRecords.id });
  recordIds.push(r!.id);
}

const invoke = (projectId: string) =>
  app.inject({
    method: "POST",
    url: `/v1/agents/${agentId}/invoke`,
    headers: userAuth,
    payload: { mode: "execute", input: `Reply to ${CUSTOMER} about the invoice.`, dispatch: true, projectId },
  });

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "b".repeat(64) });
  restoreGates = await relaxGovernanceGatesForTest(db, { mrmEnforced: false, dispatchAttributionRequired: false, useCaseGateMode: "off" });
  restoreOrg = await setOrgSettingsForTest(db, { defaultPiiMode: "log", privacyOpsEnabled: true, privacyPurposeBinding: "use_case" });
  const u = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email: `pb-user-${RUN}@example.com`, displayName: "PB user", isAdmin: false } });
  userId = u.json().id;
  const k = await app.inject({ method: "POST", url: `/v1/users/${userId}/keys`, headers: AUTH, payload: { name: "pb" } });
  userAuth = { authorization: `Bearer ${k.json().token}` };
  for (const which of ["main", "other"] as const) {
    const a = await app.inject({
      method: "POST",
      url: "/v1/agents",
      headers: AUTH,
      payload: { name: `pb-${which}-${RUN}`, provider: "mock", tier: 1, costPerMTokIn: 3, costPerMTokOut: 15, model: "mock-balanced" },
    });
    expect(a.statusCode, a.body).toBe(201);
    if (which === "main") agentId = a.json().id;
    else otherAgentId = a.json().id;
  }
  await app.inject({ method: "POST", url: "/v1/grants/agents", headers: AUTH, payload: { userId, agentId } });
}, 60_000);

afterAll(async () => {
  for (const id of recordIds) await db.update(processingRecords).set({ status: "retired" }).where(eq(processingRecords.id, id));
  await restoreOrg();
  await restoreGates();
});

describe("the strict use_case binding is the shipped default", () => {
  it("is the live column default", async () => {
    const rows = await db.execute<{ d: string }>(
      sql`SELECT column_default AS d FROM information_schema.columns WHERE table_name = 'org_settings' AND column_name = 'privacy_purpose_binding'`,
    );
    expect(String(rows.rows[0]!.d)).toContain("use_case");
  });
});

describe("under the use_case binding, a use-case record counts only for an approved use case that names the agent", () => {
  it("a record on a use case that is not approved does not permit the call, and the refusal says why", async () => {
    const p = await project("unapproved");
    await record({ useCaseId: await useCase(p, "proposed", []) });
    const r = await invoke(p);
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json().error).toBe("processing_not_permitted");
    expect(r.json().detail).toContain("counts only while the use case is approved");
    const rows = await db.select().from(auditLog).where(eq(auditLog.userId, userId)).orderBy(auditLog.at, auditLog.seq);
    const last = rows.filter((x) => x.ruleId === "processing-not-permitted").at(-1);
    expect((last!.detail as { purposeBinding?: string }).purposeBinding).toBe("use_case");
    expect(JSON.stringify(last!.detail)).not.toContain(CUSTOMER);
  });

  it("an approved use case that names no agents permits the call", async () => {
    const p = await project("approved-any");
    await record({ useCaseId: await useCase(p, "approved", []) });
    const r = await invoke(p);
    expect(r.statusCode, r.body).toBe(200);
  });

  it("an approved use case that names other agents only does not permit this agent's call", async () => {
    const p = await project("other-agent");
    await record({ useCaseId: await useCase(p, "approved", [otherAgentId]) });
    const r = await invoke(p);
    expect(r.statusCode, r.body).toBe(409);
  });

  it("an approved use case that names this agent permits the call", async () => {
    const p = await project("this-agent");
    await record({ useCaseId: await useCase(p, "approved", [otherAgentId, agentId]) });
    const r = await invoke(p);
    expect(r.statusCode, r.body).toBe(200);
  });

  it("a record linked to the project itself permits the call whatever the use cases say", async () => {
    const p = await project("project-record");
    await useCase(p, "proposed", [otherAgentId]);
    await record({ projectId: p });
    const r = await invoke(p);
    expect(r.statusCode, r.body).toBe(200);
  });
});

describe("the project binding is an audited relaxation", () => {
  it("relaxed, a record on an unapproved use case counts again; the change is audited", async () => {
    const p = await project("relaxed");
    await record({ useCaseId: await useCase(p, "proposed", [otherAgentId]) });
    expect((await invoke(p)).statusCode).toBe(409);
    const put = await app.inject({ method: "PUT", url: "/v1/org/settings", headers: AUTH, payload: { privacyPurposeBinding: "project" } });
    expect(put.statusCode, put.body).toBe(200);
    expect(put.json().settings.privacyPurposeBinding).toBe("project");
    const rows = await db.select().from(auditLog).where(eq(auditLog.objectType, "org_settings")).orderBy(auditLog.at, auditLog.seq);
    expect(rows.filter((r) => JSON.stringify(r.detail ?? {}).includes("privacyPurposeBinding")).length).toBeGreaterThan(0);
    try {
      expect((await invoke(p)).statusCode).toBe(200);
    } finally {
      await setOrgSettingsForTest(db, { privacyPurposeBinding: "use_case" });
    }
  });

  it("an unknown binding value is refused", async () => {
    const bad = await app.inject({ method: "PUT", url: "/v1/org/settings", headers: AUTH, payload: { privacyPurposeBinding: "anything" } });
    expect(bad.statusCode).toBe(400);
  });
});
