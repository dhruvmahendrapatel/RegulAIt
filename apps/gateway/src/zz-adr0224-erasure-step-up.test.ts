/**
 * ADR-0224 addendum 2026-12-01 — completing a data-subject erasure needs its own step-up kind, `data_erasure`, bound to
 * the request id. Under the strict step-up policy:
 *  - an erasure close with no grant is a prompt naming `data_erasure`, and nothing is erased;
 *  - a grant of another kind, or for another request, is refused and nothing is erased;
 *  - a mistyped identifier is refused before the grant is looked at, so the grant is not spent;
 *  - the right grant erases, is spent, and the close's audit row says nothing of the subject;
 *  - rejecting an erasure request erases nothing and needs no step-up;
 *  - an API key cannot step up, so it cannot complete an erasure;
 *  - the shipped defaults (the shared constant and the live column default) require the new kind.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  and,
  auditLog,
  conversationMessages,
  conversations,
  createDb,
  dataSubjectRequests,
  eq,
  ORG_SETTINGS_ID,
  orgSettings,
  runMigrations,
  sql,
  users,
  type Db,
} from "@regulait/db";
import { BATCH4_STRICT_DEFAULTS, STEP_UP_ACTION_KINDS } from "@regulait/shared";
import { buildApp } from "./app.js";
import { dataErasureStepUp, PRIVACY_RULE_IDS } from "./privacy-ops.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";
import { grantSpent, grantStepUpForTest, sessionRequest, stepUpRequest, type TestStepUpGrant } from "./testing/step-up-grant.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const BOOT = "erasure-step-up-bootstrap";
const AUTH = { authorization: `Bearer ${BOOT}` };
const DATA_KEY = "d".repeat(64);
const RUN = Math.random().toString(36).slice(2, 8);
// reserved example values only (the documentation domain)
const SUBJECT = `erase.me.${RUN}@example.com`;

let db: Db;
let app: ReturnType<typeof buildApp>;
let adminId: string;
let adminKey: { authorization: string };
let agentId: string;
let messageId: string;
const restores: Array<() => Promise<void>> = [];

const readMessage = async () => (await db.select().from(conversationMessages).where(eq(conversationMessages.id, messageId)))[0]!.content;

async function newErasureRequest(): Promise<string> {
  const r = await app.inject({ method: "POST", url: "/v1/privacy/requests", headers: AUTH, payload: { kind: "erasure", identifierKind: "email", identifier: SUBJECT } });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().request.id as string;
}

function close(id: string, req: { headers: Record<string, string>; cookies?: Record<string, string> }, payload: Record<string, unknown>) {
  return app.inject({ method: "POST", url: `/v1/privacy/requests/${id}/close`, headers: req.headers, ...(req.cookies ? { cookies: req.cookies } : {}), payload });
}

const ERASE = { outcome: "completed", note: "erased", identifier: SUBJECT };

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: DATA_KEY });
  await app.ready();
  // the strict step-up policy, every kind; put back what was there afterwards
  const [o0] = await db.select({ mode: orgSettings.stepUpMode, actions: orgSettings.stepUpActions }).from(orgSettings).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  restores.push(async () => {
    if (o0) await db.update(orgSettings).set({ stepUpMode: o0.mode, stepUpActions: o0.actions }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  });
  // the admin's API key must reach the route for the step-up check to refuse it (this suite is not about MFA)
  restores.push(await relaxIdentityForTest(db, { mfaRequired: "off" }));
  const a = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email: `e224-admin-${RUN}@example.com`, displayName: "e224 admin" } });
  expect(a.statusCode, a.body).toBe(201);
  adminId = a.json().id as string;
  await db.update(users).set({ isAdmin: true }).where(eq(users.id, adminId));
  adminKey = { authorization: `Bearer ${(await app.inject({ method: "POST", url: `/v1/users/${adminId}/keys`, headers: AUTH, payload: { name: "k" } })).json().token}` };
  const agent = await app.inject({
    method: "POST",
    url: "/v1/agents",
    headers: AUTH,
    payload: { name: `e224-mock-${RUN}`, provider: "mock", tier: 1, costPerMTokIn: 3, costPerMTokOut: 15, model: "mock-balanced" },
  });
  expect(agent.statusCode, agent.body).toBe(201);
  agentId = agent.json().id as string;
  // personal data about the subject in a conversation
  const [c] = await db.insert(conversations).values({ userId: adminId, agentId, title: "erasure step-up" }).returning();
  const [m] = await db.insert(conversationMessages).values({ conversationId: c!.id, role: "user", content: `Please email ${SUBJECT} today.` }).returning();
  messageId = m!.id;
  // only now: an admin who can step up, so the bootstrap credential no longer passes a step-up
  await db.update(users).set({ totpEnabled: true }).where(eq(users.id, adminId));
  await db.update(orgSettings).set({ stepUpMode: "required", stepUpActions: [...BATCH4_STRICT_DEFAULTS.stepUpActions] }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
}, 60_000);

afterAll(async () => {
  if (!db) return;
  if (adminId) await db.update(users).set({ totpEnabled: false }).where(eq(users.id, adminId));
  for (const r of restores.reverse()) await r();
});

describe("the shipped defaults require the data_erasure step-up", () => {
  it("is a kind, in the strict defaults and in the live column default", async () => {
    expect(STEP_UP_ACTION_KINDS).toContain("data_erasure");
    expect(BATCH4_STRICT_DEFAULTS.stepUpActions).toContain("data_erasure");
    const rows = await db.execute<{ d: string }>(sql`
      SELECT column_default AS d FROM information_schema.columns
      WHERE table_name = 'org_settings' AND column_name = 'step_up_actions'`);
    expect(String(rows.rows[0]!.d)).toContain("data_erasure");
  });
});

describe("completing an erasure needs a data_erasure step-up", () => {
  let id: string;
  let grant: TestStepUpGrant;

  beforeAll(async () => {
    id = await newErasureRequest();
    grant = await grantStepUpForTest(db, adminId, dataErasureStepUp(id));
  });

  it("without a grant: a prompt naming data_erasure, and nothing is erased", async () => {
    const r = await close(id, sessionRequest(grant), ERASE);
    expect(r.statusCode, r.body).toBe(403);
    expect(r.json()).toMatchObject({ error: "step_up_required", actionKind: "data_erasure", action: { kind: "data_erasure", body: { op: "data_subject_erasure", requestId: id } } });
    expect(JSON.stringify(r.json())).not.toContain(SUBJECT.toLowerCase());
    expect(await readMessage()).toContain(SUBJECT);
    const [row] = await db.select().from(dataSubjectRequests).where(eq(dataSubjectRequests.id, id));
    expect(row!.status).toBe("received");
  });

  it("a grant of another kind, or for another request, is refused and nothing is erased", async () => {
    const relax = await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts: dataErasureStepUp(id).facts });
    const r1 = await close(id, stepUpRequest(relax), ERASE);
    expect(r1.statusCode, r1.body).toBe(403);
    expect(r1.json().actionKind).toBe("data_erasure");
    expect(await grantSpent(db, relax.grantId)).toBe(false);

    const other = await grantStepUpForTest(db, adminId, dataErasureStepUp("00000000-0000-4000-8000-000000000224"));
    const r2 = await close(id, stepUpRequest(other), ERASE);
    expect(r2.statusCode, r2.body).toBe(403);
    expect(r2.json().presentedGrant).toBe("not_valid_for_this_action");
    expect(await grantSpent(db, other.grantId)).toBe(false);
    expect(await readMessage()).toContain(SUBJECT);
  });

  it("a mistyped identifier is refused before the grant is looked at, so the grant survives", async () => {
    const r = await close(id, stepUpRequest(grant), { ...ERASE, identifier: `someone.else.${RUN}@example.com` });
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json().error).toBe("identifier_mismatch");
    expect(await grantSpent(db, grant.grantId)).toBe(false);
  });

  it("the right grant erases, is spent, and the audit row holds no subject", async () => {
    const r = await close(id, stepUpRequest(grant), ERASE);
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json().request.status).toBe("completed");
    expect(await grantSpent(db, grant.grantId)).toBe(true);
    expect(await readMessage()).not.toContain(SUBJECT);
    const rows = await db
      .select()
      .from(auditLog)
      .where(and(eq(auditLog.objectId, id), eq(auditLog.ruleId, PRIVACY_RULE_IDS.requestErased)));
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows[0])).not.toContain(SUBJECT.toLowerCase());
  });
});

describe("what does not need, or cannot give, the step-up", () => {
  it("rejecting an erasure request erases nothing and needs no step-up", async () => {
    const [c] = await db.insert(conversations).values({ userId: adminId, agentId, title: "kept" }).returning();
    const [m] = await db.insert(conversationMessages).values({ conversationId: c!.id, role: "user", content: `Kept: ${SUBJECT}` }).returning();
    const id = await newErasureRequest();
    const g = await grantStepUpForTest(db, adminId, dataErasureStepUp(id));
    const r = await close(id, sessionRequest(g), { outcome: "rejected", note: "identity not verified" });
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json().request.status).toBe("rejected");
    const [kept] = await db.select().from(conversationMessages).where(eq(conversationMessages.id, m!.id));
    expect(kept!.content).toContain(SUBJECT);
  });

  it("an API key cannot confirm who is acting, so it cannot complete an erasure", async () => {
    const id = await newErasureRequest();
    const r = await close(id, { headers: adminKey }, ERASE);
    expect(r.statusCode, r.body).toBe(403);
    expect(r.json()).toMatchObject({ error: "step_up_required", actionKind: "data_erasure", credential: "api_key" });
    const [row] = await db.select().from(dataSubjectRequests).where(eq(dataSubjectRequests.id, id));
    expect(row!.status).toBe("received");
  });
});
