/**
 * ADR-0230 slice A2 (gateway part) — SAP business MCP servers, on a real database through the real app:
 *
 *  - marking a server `sap_business` seeds, in one transaction and audited, a write-only fleet approval rule (quorum 2,
 *    the marking admin plus a named role) and a write-only fleet rate limit (10 per user per hour); a second mark is
 *    refused;
 *  - a write to an SAP business server with no project, or an unbudgeted one, is refused (`sap-write-needs-project`),
 *    audited, never reaches the upstream and is never costed; a budgeted write goes to the kernel and is queued for the
 *    quorum approval; a tool the upstream annotates read-only is still a write on a marked server (review #798);
 *  - a write-only rate limit counts and limits write tools only, including a write tool added after the limit;
 *  - unmarking is a settings_relax step-up, audited.
 *
 * Global state (M-068): every org setting this file moves is put back in afterAll.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  and,
  approvalRules,
  approvals,
  auditLog,
  createDb,
  desc,
  eq,
  mcpServers,
  mcpTools,
  orgSettings,
  sapBusinessReadTools,
  requestIdempotencyKeys,
  ORG_SETTINGS_ID,
  rateLimits,
  roleAssignments,
  roles,
  runMigrations,
  usageEvents,
  users,
  type Db,
  AUDIT_EFFECT,
} from "@regulait/db";
import { ALL_INTERNATIONAL_CATEGORIES, BATCH4_STRICT_DEFAULTS, detectPII } from "@regulait/shared";
import { buildApp } from "./app.js";
import { executeGovernedToolCall } from "./mcp-proxy.js";
import { approvalRuleQuorumsMatchingNow } from "./governed-evaluate.js";
import { deriveSapIdempotencyKey, SAP_BUSINESS_DEFAULTS, SAP_BUSINESS_RULE_IDS, sapBusinessHint } from "./mcp-sap-business.js";
import { relaxStrictAdmissionForTest } from "./testing/strict-admission.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { grantStepUpForTest, stepUpRequest } from "./testing/step-up-grant.js";
import { relaxApprovalSigningForTest } from "./testing/approval-signing-posture.js";

// Idempotency keys travel in the tool arguments, and the gateway swaps the caller's key for
// the stored key it derives (an HMAC of the data key, the server and the user, formatted as
// a hex UUID) before the PII guard scans them. About 1 in 480 hex UUIDs holds a 13-19 digit
// run that passes the Luhn check, which the guard then correctly blocks as a credit card
// (#1009; the product side is #1005). sapKey therefore picks, deterministically, the first
// fixed candidate whose caller key AND derived key the real detector (every category) finds clean, so a test
// key can never be a Luhn-valid PAN and the guard itself is untouched.
function sapKey(label: string, serverId: string, userId: string = callerId): string {
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const hex = createHash("sha256").update(`sap-test-key:${label}:${attempt}`).digest("hex").replace(/[0-9]/g, (d) => "abcdef".charAt(Number(d) % 6));
    const key = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
    const stored = deriveSapIdempotencyKey(DATA_KEY, { id: serverId, url: upstreamUrl }, userId, key);
    if (stored && detectPII(key, ALL_INTERNATIONAL_CATEGORIES).length === 0 && detectPII(stored, ALL_INTERNATIONAL_CATEGORIES).length === 0) return key;
  }
  throw new Error(`no PII-free idempotency key for '${label}' in 16 attempts`);
}

const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) throw new Error("DATABASE_URL must name a disposable test database");
const RUN = Math.random().toString(36).slice(2, 8);
const BOOT = `sap-boot-${RUN}`;
const boot = { authorization: `Bearer ${BOOT}` };
const WRITE = "create_sales_order";
const READ = "read_sales_order";
const LATE_WRITE = "change_sales_order";
/** 64-hex test-fixture key, the shape secrets.ts asserts. Not a secret. */
const DATA_KEY = "c".repeat(64);

let db: Db;
let app: ReturnType<typeof buildApp>;
let adminId: string;
let adminKey: { authorization: string };
let callerId: string;
let approverB: string;
let roleId: string;
const restores: Array<() => Promise<void>> = [];
const upstreamHits = { tool: 0 };
/** what the double's write tool last received, and what its next result says about the business document */
const upstream = { lastArgs: null as Record<string, unknown> | null, nextDocument: null as Record<string, unknown> | null };
let closeUpstream: () => Promise<void> = async () => {};
let upstreamUrl = "";

async function startUpstream(): Promise<void> {
  const httpServer = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      void (async () => {
        const server = new McpServer({ name: "sap-double", version: "0.0.1" });
        for (const [name, readOnly] of [[WRITE, false], [READ, true], [LATE_WRITE, false]] as const) {
          server.registerTool(
            name,
            { description: name, inputSchema: { idempotencyKey: z.string().optional(), quantity: z.number().optional() }, annotations: { readOnlyHint: readOnly } },
            async (a: Record<string, unknown>) => {
              upstreamHits.tool++;
              upstream.lastArgs = a;
              const doc = upstream.nextDocument;
              return { content: [{ type: "text", text: `${name} ran` }], ...(doc ? { structuredContent: { businessDocument: doc } } : {}) };
            },
          );
        }
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        await server.connect(transport);
        await transport.handleRequest(req, res, body ? JSON.parse(body) : undefined);
      })().catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
  });
  await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const address = httpServer.address();
  if (typeof address !== "object" || !address) throw new Error("no address");
  upstreamUrl = `http://127.0.0.1:${address.port}/`;
  closeUpstream = () =>
    new Promise((resolve) => {
      httpServer.closeAllConnections();
      httpServer.close(() => resolve());
    });
}

async function mkUser(label: string): Promise<string> {
  const r = await app.inject({ method: "POST", url: "/v1/users", headers: boot, payload: { email: `sap-${label}-${RUN}@example.test`, displayName: `SAP ${label}` } });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().id as string;
}

/** a server with the three tools in its inventory (kind given, so no manifest sync), granted to the caller */
async function mkServer(label: string): Promise<string> {
  const r = await app.inject({ method: "POST", url: "/v1/servers", headers: boot, payload: { name: `sap-${label}-${RUN}`, url: upstreamUrl } });
  expect(r.statusCode, r.body).toBe(201);
  const serverId = r.json().id as string;
  await db.update(mcpServers).set({ pricePerCallUsd: 0.01 }).where(eq(mcpServers.id, serverId));
  for (const [name, kind] of [[WRITE, "write"], [READ, "read"]] as const) {
    const t = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/tools`, headers: boot, payload: { name, kind } });
    expect(t.statusCode, t.body).toBeLessThan(300);
    const g = await app.inject({ method: "POST", url: "/v1/grants/tools", headers: boot, payload: { userId: callerId, serverId, toolName: name } });
    expect(g.statusCode, g.body).toBeLessThan(300);
  }
  return serverId;
}

async function mkProject(budgetUsd: number | null): Promise<string> {
  const r = await app.inject({
    method: "POST",
    url: "/v1/projects",
    headers: boot,
    payload: { name: `sap-project-${crypto.randomUUID()}`, ...(budgetUsd != null ? { budgetUsd, budgetApproverUserId: adminId } : {}) },
  });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().id as string;
}

const lastAudit = async (ruleId: string, serverId: string) =>
  (await db.select().from(auditLog).where(and(eq(auditLog.ruleId, ruleId), eq(auditLog.serverId, serverId))).orderBy(desc(auditLog.seq)).limit(1))[0];
const usageCount = async (_serverId: string) =>
  (await db.select({ id: usageEvents.id }).from(usageEvents).where(and(eq(usageEvents.objectType, "mcp_tool"), eq(usageEvents.userId, callerId)))).length;

beforeAll(async () => {
  db = createDb(databaseUrl);
  await runMigrations(db, path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations"));
  restores.push(await relaxStrictAdmissionForTest(db));
  restores.push(await relaxIdentityForTest(db, { mfaRequired: "off" }));
  restores.push(await relaxApprovalSigningForTest(db));
  const [before] = await db.select({ mode: orgSettings.stepUpMode, actions: orgSettings.stepUpActions }).from(orgSettings).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  await db.update(orgSettings).set({ stepUpMode: "required", stepUpActions: [...BATCH4_STRICT_DEFAULTS.stepUpActions] }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  restores.push(async () => {
    await db.update(orgSettings).set({ stepUpMode: before!.mode, stepUpActions: before!.actions }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  });
  await startUpstream();
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: DATA_KEY, retry: { maxAttempts: 1 }, timeouts: { mcpConnectMs: 2000, mcpListToolsMs: 2000, mcpCallToolMs: 2000 } });
  restores.push(await relaxGovernanceGatesForTest(db, { requireMcpAttribution: false }));
  await app.ready();
  adminId = await mkUser("admin");
  await db.update(users).set({ isAdmin: true }).where(eq(users.id, adminId));
  const key = await app.inject({ method: "POST", url: `/v1/users/${adminId}/keys`, headers: boot, payload: { name: "sap" } });
  adminKey = { authorization: `Bearer ${key.json().token}` };
  callerId = await mkUser("caller");
  approverB = await mkUser("approver-b");
  const [role] = await db.insert(roles).values({ name: `sap approvers ${RUN}` }).returning({ id: roles.id });
  roleId = role!.id;
  // the caller is in the approver role on purpose: the pool must still exclude them
  for (const u of [approverB, callerId]) await db.insert(roleAssignments).values({ userId: u, roleId });
}, 120_000);

afterAll(async () => {
  for (const restore of restores.reverse()) await restore();
  await app.close();
  await closeUpstream();
});

describe("ADR-0230 A2: an SAP business server is approve-first", () => {
  let serverId: string;

  it("marking seeds a write-only quorum-2 approval rule and a write-only rate limit, in one audited step", async () => {
    serverId = await mkServer("orders");
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    expect(marked.json().approvalRule).toMatchObject({
      scope: "fleet",
      serverScope: "server",
      serverId,
      toolName: null,
      writeOnly: true,
      approvalScope: "action",
      quorum: SAP_BUSINESS_DEFAULTS.quorum,
      approverUserId: adminId,
      approverRoleId: roleId,
    });
    expect(marked.json().rateLimit).toMatchObject({ scope: "fleet", serverId, toolName: null, writeOnly: true, maxCalls: 10, windowSeconds: 3600 });
    const [row] = await db.select({ systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId));
    expect(row!.systemClass).toBe("sap_business");
    const audit = await lastAudit(SAP_BUSINESS_RULE_IDS.marked, serverId);
    expect(audit?.effect).toBe(AUDIT_EFFECT.allow);
    expect(audit?.detail).toMatchObject({ approvalRuleId: marked.json().approvalRule.id, rateLimitId: marked.json().rateLimit.id });
    const status = await app.inject({ method: "GET", url: `/v1/servers/${serverId}/system-class`, headers: adminKey });
    expect(status.json()).toMatchObject({ systemClass: "sap_business", approvalRuleIds: [marked.json().approvalRule.id], rateLimitIds: [marked.json().rateLimit.id] });
  });

  it("a second mark is refused and seeds nothing more", async () => {
    const again = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(again.statusCode, again.body).toBe(409);
    expect((await db.select().from(approvalRules).where(eq(approvalRules.serverId, serverId))).length).toBe(1);
    expect((await db.select().from(rateLimits).where(eq(rateLimits.serverId, serverId))).length).toBe(1);
  });

  it("refuses an approver pool that cannot reach the quorum, and changes nothing", async () => {
    const lone = await mkServer("lone");
    const [empty] = await db.insert(roles).values({ name: `sap empty ${RUN}` }).returning({ id: roles.id });
    const r = await app.inject({ method: "POST", url: `/v1/servers/${lone}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: empty!.id } });
    expect(r.statusCode, r.body).toBeGreaterThanOrEqual(400);
    const [row] = await db.select({ systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, lone));
    expect(row!.systemClass).toBeNull();
    expect((await db.select().from(rateLimits).where(eq(rateLimits.serverId, lone))).length).toBe(0);
  });

  it("an unattributed write is refused before the upstream, audited and not costed", async () => {
    const hits = upstreamHits.tool;
    const usage = await usageCount(serverId);
    const out = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, arguments: {} });
    expect(out.kind).toBe("denied");
    if (out.kind === "denied") expect(out.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.needsProject);
    expect(upstreamHits.tool).toBe(hits);
    expect(await usageCount(serverId)).toBe(usage);
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.needsProject, serverId))?.effect).toBe(AUDIT_EFFECT.deny);
  });

  it("a write attributed to an unbudgeted project is refused too", async () => {
    const projectId = await mkProject(null);
    const out = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, projectId, arguments: {} });
    expect(out.kind).toBe("denied");
    if (out.kind === "denied") {
      expect(out.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.needsProject);
      expect(out.decision.reason).toContain("no budget");
    }
  });

  it("a budgeted write goes to the kernel and is queued for the quorum approval; the upstream is not called", async () => {
    const projectId = await mkProject(100);
    const hits = upstreamHits.tool;
    const out = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, projectId, arguments: { idempotencyKey: sapKey("budgeted-write", serverId) } });
    expect(out.kind).toBe("approval_required");
    expect(upstreamHits.tool).toBe(hits);
  });

  it("review #798: a tool the upstream annotates readOnlyHint=true is still a write on an SAP business server", async () => {
    // READ is annotated read-only by the upstream and stored as kind 'read'; on a marked server that hint is ignored
    const hits = upstreamHits.tool;
    const unattributed = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: READ, arguments: {} });
    expect(unattributed.kind).toBe("denied");
    if (unattributed.kind === "denied") expect(unattributed.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.needsProject);
    const projectId = await mkProject(100);
    const queued = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: READ, projectId, arguments: { idempotencyKey: sapKey("read-queued", serverId) } });
    expect(queued.kind, JSON.stringify(queued)).toBe("approval_required");
    expect(upstreamHits.tool).toBe(hits);
  });

  it("review #798: a caller with no grant gets the kernel's refusal, not the SAP project requirement", async () => {
    const stranger = await mkUser(`stranger-${crypto.randomUUID().slice(0, 6)}`);
    const out = await executeGovernedToolCall(db, DATA_KEY, { userId: stranger, serverId, toolName: WRITE, arguments: {} });
    expect(out.kind).toBe("denied");
    if (out.kind === "denied") expect(out.decision.ruleId).not.toBe(SAP_BUSINESS_RULE_IDS.needsProject);
  });

  it("unmarking is a settings_relax step-up, audited", async () => {
    const asked = await app.inject({ method: "DELETE", url: `/v1/servers/${serverId}/system-class`, headers: adminKey });
    expect(asked.statusCode, asked.body).toBe(403);
    expect(asked.json()).toMatchObject({ error: "step_up_required", actionKind: "settings_relax" });
    const g = await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts: { serverId, values: { mcpSystemClass: null } } });
    const done = await app.inject({ method: "DELETE", url: `/v1/servers/${serverId}/system-class`, ...stepUpRequest(g) });
    expect(done.statusCode, done.body).toBe(200);
    const [row] = await db.select({ systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId));
    expect(row!.systemClass).toBeNull();
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.unmarked, serverId))?.effect).toBe(AUDIT_EFFECT.allow);
    // the seeded rows stay: they are ordinary rules
    expect((await db.select().from(rateLimits).where(eq(rateLimits.serverId, serverId))).length).toBe(1);
  });

  it("review #798: re-marking reuses the seeded rows still at the defaults instead of seeding a second pair", async () => {
    const again = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(again.statusCode, again.body).toBe(201);
    expect((await db.select().from(approvalRules).where(eq(approvalRules.serverId, serverId))).length).toBe(1);
    expect((await db.select().from(rateLimits).where(eq(rateLimits.serverId, serverId))).length).toBe(1);
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.marked, serverId))?.detail).toMatchObject({ approvalRuleReused: true, rateLimitReused: true });
  });

  it("security review #798: a deploy-mode-scoped row is never reused as the default; a fresh unscoped pair is seeded", async () => {
    const scoped = await mkServer("scoped");
    await db.insert(approvalRules).values({ scope: "fleet", serverScope: "server", serverId: scoped, toolName: null, writeOnly: true, approvalScope: "action", approverUserId: adminId, approverRoleId: roleId, quorum: 2, deployMode: "byoc" });
    await db.insert(rateLimits).values({ scope: "fleet", serverScope: "server", serverId: scoped, toolName: null, writeOnly: true, maxCalls: 10, windowSeconds: 3600, deployMode: "byoc" });
    const r = await app.inject({ method: "POST", url: `/v1/servers/${scoped}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(r.statusCode, r.body).toBe(201);
    expect(r.json().approvalRule.deployMode).toBeNull();
    expect(r.json().rateLimit.deployMode).toBeNull();
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.marked, scoped))?.detail).toMatchObject({ approvalRuleReused: false, rateLimitReused: false });
  });

  it("security review #798: a re-mark naming another approver role seeds a fresh rule, and the audit names the pool in force", async () => {
    const [other] = await db.insert(roles).values({ name: `sap approvers 2 ${RUN}` }).returning({ id: roles.id });
    for (const u of [approverB]) await db.insert(roleAssignments).values({ userId: u, roleId: other!.id });
    const off = await app.inject({ method: "DELETE", url: `/v1/servers/${serverId}/system-class`, ...stepUpRequest(await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts: { serverId, values: { mcpSystemClass: null } } })) });
    expect(off.statusCode, off.body).toBe(200);
    const r = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: other!.id } });
    expect(r.statusCode, r.body).toBe(201);
    expect(r.json().approvalRule.approverRoleId).toBe(other!.id);
    const audit = await lastAudit(SAP_BUSINESS_RULE_IDS.marked, serverId);
    expect(audit?.detail).toMatchObject({ approvalRuleReused: false, rateLimitReused: true, approverRoleId: other!.id, approverUserId: adminId });
  });

  it("review #798: an approver role that does not exist is a clean 4xx, and nothing changes", async () => {
    const other = await mkServer("norole");
    const r = await app.inject({ method: "POST", url: `/v1/servers/${other}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: crypto.randomUUID() } });
    expect(r.statusCode, r.body).toBeGreaterThanOrEqual(400);
    expect(r.statusCode, r.body).toBeLessThan(500);
    const [row] = await db.select({ systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, other));
    expect(row!.systemClass).toBeNull();
    expect((await db.select().from(approvalRules).where(eq(approvalRules.serverId, other))).length).toBe(0);
  });
});

describe("ADR-0230 A2: a write-only rate limit", () => {
  it("counts and limits write tools only, including a write tool added after the limit", async () => {
    const serverId = await mkServer("limits");
    await db.insert(rateLimits).values({ scope: "fleet", serverScope: "server", serverId, toolName: null, writeOnly: true, maxCalls: 1, windowSeconds: 3600 });
    // reads are neither limited nor counted
    for (let i = 0; i < 3; i++) {
      const read = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: READ, arguments: {} });
      expect(read.kind, JSON.stringify(read)).toBe("allowed");
    }
    const first = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, arguments: {} });
    expect(first.kind, JSON.stringify(first)).toBe("allowed");
    const second = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, arguments: {} });
    expect(second.kind).toBe("denied");
    if (second.kind === "denied") expect(second.decision.reason).toContain("rate limit exhausted");
    // a write tool added after the limit was written is covered by the same row
    const t = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/tools`, headers: boot, payload: { name: LATE_WRITE, kind: "write" } });
    expect(t.statusCode, t.body).toBeLessThan(300);
    await app.inject({ method: "POST", url: "/v1/grants/tools", headers: boot, payload: { userId: callerId, serverId, toolName: LATE_WRITE } });
    const late = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: LATE_WRITE, arguments: {} });
    expect(late.kind).toBe("denied");
    if (late.kind === "denied") expect(late.decision.reason).toContain("rate limit exhausted");
    // and a read still runs
    const read = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: READ, arguments: {} });
    expect(read.kind).toBe("allowed");
  });
});

/** decide an approval through the API as one approver, stepping up when asked */
async function decide(approvalId: string, approverId: string): Promise<void> {
  const url = `/v1/approvals/${approvalId}/decide`;
  const g0 = await grantStepUpForTest(db, approverId, { kind: "approval_decide", facts: { approvalId, decision: "approved" } });
  const r = await app.inject({ method: "POST", url, ...stepUpRequest(g0), payload: { decision: "approved" } });
  if (r.statusCode === 403 && r.json().error === "step_up_required") {
    const g = await grantStepUpForTest(db, approverId, r.json().action);
    const again = await app.inject({ method: "POST", url, ...stepUpRequest(g), payload: { decision: "approved" } });
    expect(again.statusCode, again.body).toBeLessThan(300);
    return;
  }
  expect(r.statusCode, r.body).toBeLessThan(300);
}

describe("ADR-0230 A3: the idempotency key, its approval binding, and the business audit detail", () => {
  let serverId: string;
  let projectId: string;
  const call = (args: Record<string, unknown>) =>
    executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, projectId, arguments: args });

  beforeAll(async () => {
    serverId = await mkServer("a3");
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    projectId = await mkProject(100);
  });

  it("two principals with the same caller key get different stored keys; neither is the caller's", () => {
    const k = crypto.randomUUID();
    const server = { id: crypto.randomUUID(), url: "https://sap-mcp.example.test/mcp" };
    const a = deriveSapIdempotencyKey(DATA_KEY, server, crypto.randomUUID(), k);
    const b = deriveSapIdempotencyKey(DATA_KEY, server, crypto.randomUUID(), k);
    expect(a).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(a).not.toBe(b);
    expect(a).not.toBe(k);
    expect(deriveSapIdempotencyKey(undefined, server, crypto.randomUUID(), k)).toBeNull();
  });

  it("a write without a UUID idempotency key is refused before the upstream, audited", async () => {
    const hits = upstreamHits.tool;
    for (const args of [{}, { idempotencyKey: "order-1" }]) {
      const out = await call(args);
      expect(out.kind).toBe("denied");
      if (out.kind === "denied") expect(out.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.keyRequired);
    }
    expect(upstreamHits.tool).toBe(hits);
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.keyRequired, serverId))?.effect).toBe(AUDIT_EFFECT.deny);
  });

  it("an approval for one key cannot authorise another, even under a tool-scoped rule", async () => {
    // relax the seeded rule to 'tool' scope behind the product's back: the SAP binding must hold anyway
    await db.update(approvalRules).set({ approvalScope: "tool" }).where(eq(approvalRules.serverId, serverId));
    const k1 = sapKey("approved-first", serverId);
    const queued = await call({ idempotencyKey: k1, quantity: 1 });
    expect(queued.kind, JSON.stringify(queued)).toBe("approval_required");
    if (queued.kind !== "approval_required") return;
    const [row] = await db.select().from(approvals).where(eq(approvals.id, queued.approvalId));
    // the approver sees, and the consent binds, the STORED key; the caller's never reaches the queue
    expect(JSON.stringify(row!.argumentsPreview)).not.toContain(k1);
    await decide(queued.approvalId, adminId);
    await decide(queued.approvalId, approverB);
    // the same fields under another key are not authorised by it
    const other = await call({ idempotencyKey: sapKey("approved-other", serverId), quantity: 1 });
    expect(other.kind, JSON.stringify(other)).toBe("approval_required");
    // the approved key runs, once; the upstream receives the stored key, never the caller's
    upstream.nextDocument = { documentNumber: "4711", replayed: false };
    const hits = upstreamHits.tool;
    const ran = await call({ idempotencyKey: k1, quantity: 1 });
    expect(ran.kind, JSON.stringify(ran)).toBe("allowed");
    expect(upstreamHits.tool).toBe(hits + 1);
    const sent = upstream.lastArgs?.idempotencyKey as string;
    expect(sent).not.toBe(k1);
    expect(sent).toBe(deriveSapIdempotencyKey(DATA_KEY, { id: serverId, url: upstreamUrl }, callerId, k1));
    // the outcome row: service, entity set, the stored key, the approval, the document number
    const outcome = await lastAudit(SAP_BUSINESS_RULE_IDS.outcome, serverId);
    expect(outcome?.detail).toMatchObject({
      approvalId: queued.approvalId,
      sap: { service: "API_SALES_ORDER_SRV", entitySet: "A_SalesOrder", idempotencyKey: sent, documentNumber: "4711", replayed: false, errorCode: null },
    });
    const [usage] = await db.select().from(usageEvents).where(and(eq(usageEvents.userId, callerId), eq(usageEvents.operation, WRITE))).orderBy(desc(usageEvents.at)).limit(1);
    expect(usage!.costUsd).toBe(0.01);
    expect(usage!.detail).toMatchObject({ sap: { documentNumber: "4711", replayed: false } });
  });

  it("code review #882: two concurrent first uses of one key with different fields cannot both pass; the claim is in the ADR-0179 store", async () => {
    const k = sapKey("concurrent-first-use", serverId);
    const [a, b] = await Promise.all([call({ idempotencyKey: k, quantity: 7 }), call({ idempotencyKey: k, quantity: 8 })]);
    const refused = [a, b].filter((o) => o.kind === "denied" && o.decision.ruleId === SAP_BUSINESS_RULE_IDS.keyReused);
    expect(refused.length, JSON.stringify([a.kind, b.kind])).toBe(1);
    const stored = deriveSapIdempotencyKey(DATA_KEY, { id: serverId, url: upstreamUrl }, callerId, k)!;
    const claims = await db
      .select()
      .from(requestIdempotencyKeys)
      .where(and(eq(requestIdempotencyKeys.userId, callerId), eq(requestIdempotencyKeys.scope, `mcp-sap:${serverId}`), eq(requestIdempotencyKeys.key, stored)));
    expect(claims.length).toBe(1);
  });

  it("a key reused with other fields is refused; a replay is recorded and not charged; SAP error text is never kept", async () => {
    // the approval rule is not what this case is about: removed here so the calls run straight through
    await db.delete(approvalRules).where(eq(approvalRules.serverId, serverId));
    const k = sapKey("reuse-after-run", serverId);
    upstream.nextDocument = { documentNumber: "4712", replayed: false };
    expect((await call({ idempotencyKey: k, quantity: 2 })).kind).toBe("allowed");
    const hits = upstreamHits.tool;
    const reused = await call({ idempotencyKey: k, quantity: 3 });
    expect(reused.kind).toBe("denied");
    if (reused.kind === "denied") expect(reused.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.keyReused);
    expect(upstreamHits.tool).toBe(hits);
    // the server answers the same key and fields from its store: a replay
    upstream.nextDocument = { documentNumber: "4712", replayed: true };
    expect((await call({ idempotencyKey: k, quantity: 2 })).kind).toBe("allowed");
    const [usage] = await db.select().from(usageEvents).where(and(eq(usageEvents.userId, callerId), eq(usageEvents.operation, WRITE))).orderBy(desc(usageEvents.at)).limit(1);
    expect(usage!.costUsd).toBe(0);
    expect(usage!.detail).toMatchObject({ sap: { replayed: true, documentNumber: "4712" } });
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.outcome, serverId))?.detail).toMatchObject({ sap: { replayed: true } });
    // an SAP error: the code is kept if it is a code; free text in it is dropped
    upstream.nextDocument = { errorCode: "V1/320", message: "Sold-to party 4711 Main St is blocked" };
    expect((await call({ idempotencyKey: sapKey("fresh-after-reuse", serverId), quantity: 4 })).kind).toBe("allowed");
    const failed = await lastAudit(SAP_BUSINESS_RULE_IDS.outcome, serverId);
    expect(JSON.stringify(failed?.detail)).not.toContain("Main St");
    expect(failed?.detail).toMatchObject({ sap: { errorCode: null, documentNumber: null } });
    upstream.nextDocument = { errorCode: "V1_320" };
    expect((await call({ idempotencyKey: sapKey("fresh-after-replay", serverId), quantity: 5 })).kind).toBe("allowed");
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.outcome, serverId))?.detail).toMatchObject({ sap: { errorCode: "V1_320" } });
    upstream.nextDocument = null;
  });

  const lastUsage = async () =>
    (await db.select().from(usageEvents).where(and(eq(usageEvents.userId, callerId), eq(usageEvents.operation, WRITE))).orderBy(desc(usageEvents.at)).limit(1))[0];

  it("code review #882: a replay claimed on a key's first use is charged as a run and recorded as unverified", async () => {
    // the rule was removed by the case above (describe order); the calls run straight through
    // the write-only rate limit is not what these cases are about either
    await db.delete(rateLimits).where(eq(rateLimits.serverId, serverId));
    upstream.nextDocument = { documentNumber: "4713", replayed: true };
    const first = await call({ idempotencyKey: sapKey("first-use-replay", serverId), quantity: 6 });
    expect(first.kind, JSON.stringify(first)).toBe("allowed");
    const usage = await lastUsage();
    expect(usage!.costUsd).toBe(0.01);
    expect(usage!.detail).toMatchObject({ sap: { replayed: false, replayUnverified: true } });
    const outcome = await lastAudit(SAP_BUSINESS_RULE_IDS.outcome, serverId);
    expect(outcome?.detail).toMatchObject({ sap: { replayed: false, replayUnverified: true } });
    expect(outcome?.reason).toContain("charged as a run");
    upstream.nextDocument = null;
  });

  it("code review #882: a replay after a first call that failed in SAP is charged, since no earlier run did the work", async () => {
    const k = sapKey("replay-after-error", serverId);
    upstream.nextDocument = { errorCode: "V1_321" };
    expect((await call({ idempotencyKey: k, quantity: 9 })).kind).toBe("allowed");
    upstream.nextDocument = { documentNumber: "4714", replayed: true };
    expect((await call({ idempotencyKey: k, quantity: 9 })).kind).toBe("allowed");
    const usage = await lastUsage();
    expect(usage!.costUsd).toBe(0.01);
    expect(usage!.detail).toMatchObject({ sap: { replayed: false, replayUnverified: true } });
    // the run that did the work marks the claim, identifiers only; the replay after it is then honoured
    upstream.nextDocument = { documentNumber: "4714", replayed: false };
    const k2 = sapKey("replay-after-run", serverId);
    expect((await call({ idempotencyKey: k2, quantity: 10 })).kind).toBe("allowed");
    const stored = deriveSapIdempotencyKey(DATA_KEY, { id: serverId, url: upstreamUrl }, callerId, k2)!;
    const [claim] = await db
      .select({ response: requestIdempotencyKeys.response })
      .from(requestIdempotencyKeys)
      .where(and(eq(requestIdempotencyKeys.userId, callerId), eq(requestIdempotencyKeys.scope, `mcp-sap:${serverId}`), eq(requestIdempotencyKeys.key, stored)));
    expect(claim!.response).toEqual({ sapExecuted: true, documentNumber: "4714" });
    upstream.nextDocument = { documentNumber: "4714", replayed: true };
    expect((await call({ idempotencyKey: k2, quantity: 10 })).kind).toBe("allowed");
    expect((await lastUsage())!.costUsd).toBe(0);
    upstream.nextDocument = null;
  });
});

describe("review #798: the admin-confirmed read allow-list of an SAP business server", () => {
  let serverId: string;
  const readUrl = () => `/v1/servers/${serverId}/system-class/read-tools/${READ}`;
  const readFacts = () => ({ kind: "settings_relax" as const, facts: { serverId, values: { sapReadTool: READ } } });
  const storedKind = async (name: string) =>
    (await db.select({ kind: mcpTools.kind }).from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, name))))[0]?.kind;

  beforeAll(async () => {
    serverId = await mkServer("read-list");
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
  });

  it("confirming a read is a settings_relax step-up bound to the tool; with it the tool is a read, audited", async () => {
    const asked = await app.inject({ method: "PUT", url: readUrl(), headers: adminKey });
    expect(asked.statusCode, asked.body).toBe(403);
    expect(asked.json()).toMatchObject({ error: "step_up_required", actionKind: "settings_relax" });
    expect(await storedKind(READ)).toBe("write");
    // a step-up bound to another tool does not carry over
    const other = await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts: { serverId, values: { sapReadTool: WRITE } } });
    expect((await app.inject({ method: "PUT", url: readUrl(), ...stepUpRequest(other) })).statusCode).toBeGreaterThanOrEqual(400);
    expect(await storedKind(READ)).toBe("write");
    const g = await grantStepUpForTest(db, adminId, readFacts());
    const done = await app.inject({ method: "PUT", url: readUrl(), ...stepUpRequest(g) });
    expect(done.statusCode, done.body).toBe(200);
    expect(done.json()).toMatchObject({ serverId, toolName: READ, confirmedByUserId: adminId });
    expect(await storedKind(READ)).toBe("read");
    expect(await storedKind(WRITE)).toBe("write");
    const audit = await lastAudit(SAP_BUSINESS_RULE_IDS.readConfirmed, serverId);
    expect(audit?.toolName).toBe(READ);
    expect(audit?.detail).toMatchObject({ relaxation: true });
    const status = await app.inject({ method: "GET", url: `/v1/servers/${serverId}/system-class`, headers: adminKey });
    expect(status.json().readTools).toMatchObject([{ toolName: READ, confirmedByUserId: adminId }]);
    expect(status.json().sapBusinessHint).toBeNull();
  });

  it("a confirmed read runs with no project and no idempotency key; a write on the same server is still refused", async () => {
    const hits = upstreamHits.tool;
    const read = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: READ, arguments: {} });
    expect(read.kind, JSON.stringify(read)).toBe("allowed");
    expect(upstreamHits.tool).toBe(hits + 1);
    const write = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, arguments: {} });
    expect(write.kind).toBe("denied");
    if (write.kind === "denied") expect(write.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.needsProject);
  });

  it("refuses an unknown tool and an unmarked server, and changes nothing", async () => {
    const g = await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts: { serverId, values: { sapReadTool: "no_such_tool" } } });
    const unknown = await app.inject({ method: "PUT", url: `/v1/servers/${serverId}/system-class/read-tools/no_such_tool`, ...stepUpRequest(g) });
    expect(unknown.statusCode, unknown.body).toBe(404);
    const plain = await mkServer("read-list-plain");
    const r = await app.inject({ method: "PUT", url: `/v1/servers/${plain}/system-class/read-tools/${READ}`, headers: adminKey });
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json().error).toBe("not_sap_business");
  });

  it("a manifest sync serving another definition drops the confirmation, audited; the tool is a write again", async () => {
    // the inventory row was created by POST (no description or schema); the upstream serves both, so it differs
    const sync = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/tools/sync`, headers: boot });
    expect(sync.statusCode, sync.body).toBeLessThan(300);
    expect(await storedKind(READ)).toBe("write");
    const [tool] = await db.select({ id: mcpTools.id }).from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, READ)));
    expect(await db.select().from(sapBusinessReadTools).where(eq(sapBusinessReadTools.toolId, tool!.id))).toEqual([]);
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.readDropped, serverId))?.toolName).toBe(READ);
    // re-confirmed against the synced definition, it survives the next sync of the same definition
    const g = await grantStepUpForTest(db, adminId, readFacts());
    expect((await app.inject({ method: "PUT", url: readUrl(), ...stepUpRequest(g) })).statusCode).toBe(200);
    const again = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/tools/sync`, headers: boot });
    expect(again.statusCode, again.body).toBeLessThan(300);
    expect(await storedKind(READ)).toBe("read");
  });

  it("revoking is free and audited; the tool is a write again and needs a project", async () => {
    const r = await app.inject({ method: "DELETE", url: readUrl(), headers: adminKey });
    expect(r.statusCode, r.body).toBe(200);
    expect(await storedKind(READ)).toBe("write");
    expect((await lastAudit(SAP_BUSINESS_RULE_IDS.readRevoked, serverId))?.effect).toBe("allow");
    const out = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: READ, arguments: {} });
    expect(out.kind).toBe("denied");
    if (out.kind === "denied") expect(out.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.needsProject);
    expect((await app.inject({ method: "DELETE", url: readUrl(), headers: adminKey })).statusCode).toBe(404);
  });

  it("a fresh mark clears the list: every tool starts as a write", async () => {
    const g = await grantStepUpForTest(db, adminId, readFacts());
    expect((await app.inject({ method: "PUT", url: readUrl(), ...stepUpRequest(g) })).statusCode).toBe(200);
    const u = await grantStepUpForTest(db, adminId, { kind: "settings_relax", facts: { serverId, values: { mcpSystemClass: null } } });
    expect((await app.inject({ method: "DELETE", url: `/v1/servers/${serverId}/system-class`, ...stepUpRequest(u) })).statusCode).toBe(200);
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    expect(await storedKind(READ)).toBe("write");
    const status = await app.inject({ method: "GET", url: `/v1/servers/${serverId}/system-class`, headers: adminKey });
    expect(status.json().readTools).toEqual([]);
  });
});

describe("security review #798: an unmarked server that looks like SAP carries a hint", () => {
  it("the hint reads the name, the URL path and the tools, and is silent on a marked or plain server", () => {
    const plain = { name: "github", url: "https://mcp.example.test/mcp", systemClass: null };
    expect(sapBusinessHint(plain, [{ name: "list_issues", description: "List issues" }])).toBeNull();
    expect(sapBusinessHint({ ...plain, name: "SAP S/4HANA orders" })?.matched).toEqual(["name"]);
    expect(sapBusinessHint({ ...plain, url: "https://erp.example.test/sap/opu/odata/sap/API_SALES_ORDER_SRV" })?.matched).toEqual(["url"]);
    expect(sapBusinessHint(plain, [{ name: "create_sales_order", description: null }, { name: "post_doc", description: "Posts via API_BILLING_DOCUMENT_SRV" }])?.matched).toEqual([
      "create_sales_order",
      "post_doc",
    ]);
    expect(sapBusinessHint({ ...plain, name: "SAP", systemClass: "sap_business" }, [{ name: "create_sales_order", description: null }])).toBeNull();
  });

  it("registration and the system-class GET carry it; marking the server silences it", async () => {
    const r = await app.inject({ method: "POST", url: "/v1/servers", headers: boot, payload: { name: `SAP orders ${RUN}`, url: upstreamUrl } });
    expect(r.statusCode, r.body).toBe(201);
    expect(r.json().sapBusinessHint).toMatchObject({ code: "looks_like_sap_business", matched: ["name"] });
    const plainId = await mkServer("hint-tools");
    const status = await app.inject({ method: "GET", url: `/v1/servers/${plainId}/system-class`, headers: adminKey });
    // the test servers are named 'sap-…', so the name matches too
    expect(status.json().sapBusinessHint).toMatchObject({ code: "looks_like_sap_business", matched: ["name", WRITE] });
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${plainId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    expect((await app.inject({ method: "GET", url: `/v1/servers/${plainId}/system-class`, headers: adminKey })).json().sapBusinessHint).toBeNull();
  });
});

describe("ADR-0230 owner decision 2026-11-15: the SAP defaults are org settings", () => {
  const setSap = (v: Partial<typeof orgSettings.$inferInsert>) => db.update(orgSettings).set(v).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  const SHIPPED = { sapApprovalQuorum: 2, sapWriteRatePerHour: 10, sapUnattributedWritesAllowed: false, sapReadsApproveFirst: false };
  const lastSettingsAudit = async () =>
    (await db.select().from(auditLog).where(eq(auditLog.ruleId, "org-settings-updated")).orderBy(desc(auditLog.seq)).limit(1))[0];

  it("ships the built values as the defaults", async () => {
    const [row] = await db
      .select({ q: orgSettings.sapApprovalQuorum, r: orgSettings.sapWriteRatePerHour, u: orgSettings.sapUnattributedWritesAllowed, a: orgSettings.sapReadsApproveFirst })
      .from(orgSettings)
      .where(eq(orgSettings.id, ORG_SETTINGS_ID));
    expect(row).toEqual({ q: 2, r: 10, u: false, a: false });
    const got = await app.inject({ method: "GET", url: "/v1/org/settings", headers: adminKey });
    expect(got.json().settings).toMatchObject(SHIPPED);
  });

  it("each relaxation needs a settings_relax step-up; with it (bootstrap), it is applied and named in the audit", async () => {
    for (const payload of [{ sapApprovalQuorum: 1 }, { sapWriteRatePerHour: 11 }, { sapUnattributedWritesAllowed: true }]) {
      const asked = await app.inject({ method: "PUT", url: "/v1/org/settings", headers: adminKey, payload });
      expect(asked.statusCode, asked.body).toBe(403);
      expect(asked.json()).toMatchObject({ error: "step_up_required", actionKind: "settings_relax" });
      const done = await app.inject({ method: "PUT", url: "/v1/org/settings", headers: boot, payload });
      expect(done.statusCode, done.body).toBe(200);
      expect(JSON.stringify((await lastSettingsAudit())?.detail)).toContain(Object.keys(payload)[0]!);
    }
    await setSap(SHIPPED);
  });

  it("tightening is free: a higher quorum, a lower rate and approve-first reads need no step-up", async () => {
    const r = await app.inject({ method: "PUT", url: "/v1/org/settings", headers: adminKey, payload: { sapApprovalQuorum: 3, sapWriteRatePerHour: 5, sapReadsApproveFirst: true } });
    expect(r.statusCode, r.body).toBe(200);
    // ...and turning approve-first reads off again leaves a stricter stored posture: a relaxation
    const back = await app.inject({ method: "PUT", url: "/v1/org/settings", headers: adminKey, payload: { sapReadsApproveFirst: false } });
    expect(back.statusCode, back.body).toBe(403);
    await setSap(SHIPPED);
  });

  it("the quorum can never drop below 1", async () => {
    const r = await app.inject({ method: "PUT", url: "/v1/org/settings", headers: boot, payload: { sapApprovalQuorum: 0 } });
    expect(r.statusCode).toBe(400);
    await expect(setSap({ sapApprovalQuorum: 0 })).rejects.toThrow();
  });

  it("a mark seeds the org's quorum, rate and read coverage", async () => {
    await setSap({ sapApprovalQuorum: 1, sapWriteRatePerHour: 4, sapReadsApproveFirst: true });
    try {
      const serverId = await mkServer("org-settings");
      const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
      expect(marked.statusCode, marked.body).toBe(201);
      expect(marked.json().approvalRule).toMatchObject({ quorum: 1, writeOnly: false, approvalScope: "action" });
      expect(marked.json().rateLimit).toMatchObject({ writeOnly: true, maxCalls: 4, windowSeconds: 3600 });
      expect((await lastAudit(SAP_BUSINESS_RULE_IDS.marked, serverId))?.detail).toMatchObject({ quorum: 1, writeOnly: false, maxCalls: 4 });
    } finally {
      await setSap(SHIPPED);
    }
  });

  it("with quorum 1 the requester still cannot approve their own write", async () => {
    await setSap({ sapApprovalQuorum: 1 });
    try {
      const serverId = await mkServer("quorum-one");
      const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
      expect(marked.statusCode, marked.body).toBe(201);
      const out = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, projectId: await mkProject(100), arguments: { idempotencyKey: sapKey("budget-cap", serverId) } });
      expect(out.kind).toBe("approval_required");
      const [pending] = await db.select({ id: approvals.id }).from(approvals).where(and(eq(approvals.userId, callerId), eq(approvals.serverId, serverId)));
      const callerKey = await app.inject({ method: "POST", url: `/v1/users/${callerId}/keys`, headers: boot, payload: { name: "self" } });
      const self = await app.inject({
        method: "POST",
        url: `/v1/approvals/${pending!.id}/decide`,
        headers: { authorization: `Bearer ${callerKey.json().token}` },
        payload: { decision: "approved" },
      });
      expect(self.statusCode, self.body).toBeGreaterThanOrEqual(400);
      const [still] = await db.select({ status: approvals.status }).from(approvals).where(eq(approvals.id, pending!.id));
      expect(still!.status).toBe("pending");
    } finally {
      await setSap(SHIPPED);
    }
  });

  it("allowing unattributed writes lets an SAP write with no project through to the approval; a named unbudgeted project is still refused", async () => {
    const serverId = await mkServer("unattributed");
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    await setSap({ sapUnattributedWritesAllowed: true });
    try {
      const out = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, arguments: { idempotencyKey: sapKey("no-project", serverId) } });
      expect(out.kind, JSON.stringify(out)).toBe("approval_required");
      const unbudgeted = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: WRITE, projectId: await mkProject(null), arguments: { idempotencyKey: sapKey("unbudgeted", serverId) } });
      expect(unbudgeted.kind).toBe("denied");
      if (unbudgeted.kind === "denied") expect(unbudgeted.decision.ruleId).toBe(SAP_BUSINESS_RULE_IDS.needsProject);
    } finally {
      await setSap(SHIPPED);
    }
  });
});

describe("security review #798 (3bf47251): every reader of a tool's kind agrees on an SAP business server", () => {
  it("marking stores every tool as a write, and a tool added later is stored as a write", async () => {
    const serverId = await mkServer("stored-kind");
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    const kinds = await db.select({ name: mcpTools.name, kind: mcpTools.kind }).from(mcpTools).where(eq(mcpTools.serverId, serverId));
    expect(kinds.every((k) => k.kind === "write"), JSON.stringify(kinds)).toBe(true);
    const added = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/tools`, headers: boot, payload: { name: "list_sales_orders", kind: "read" } });
    expect(added.statusCode, added.body).toBe(201);
    expect(added.json().kind).toBe("write");
  });

  it("the execution re-check treats a stored 'read' tool as a write, so a raised write-only quorum binds it", async () => {
    const serverId = await mkServer("recheck");
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    const out = await executeGovernedToolCall(db, DATA_KEY, { userId: callerId, serverId, toolName: READ, projectId: await mkProject(100), arguments: { idempotencyKey: sapKey("read-budgeted", serverId) } });
    expect(out.kind, JSON.stringify(out)).toBe("approval_required");
    // a row written before this fix (or by any path that trusted the upstream hint) still says 'read'
    await db.update(mcpTools).set({ kind: "read" }).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, READ)));
    // the admin raises the seeded write-only rule's quorum after the call was queued
    await db.update(approvalRules).set({ quorum: 3 }).where(eq(approvalRules.id, marked.json().approvalRule.id));
    const now = await approvalRuleQuorumsMatchingNow(db, { userId: callerId, serverId, toolName: READ, projectId: null });
    expect(now, "the write-only rule still matches").not.toBeNull();
    expect(Math.max(...now!.map((r) => r.quorum))).toBe(3);
  });
});

describe("code review #798 (8b3e264e): one shared server policy template", () => {
  it("the system-class GET lists only the rows a mark seeded, not a hand-made rule on the same server", async () => {
    const serverId = await mkServer("provenance");
    const marked = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/system-class`, headers: adminKey, payload: { systemClass: "sap_business", approverRoleId: roleId } });
    expect(marked.statusCode, marked.body).toBe(201);
    // an action-scoped, fleet-wide rule on every tool, written by hand (the shape of a high-risk template rule)
    const [manual] = await db
      .insert(approvalRules)
      .values({ scope: "fleet", serverScope: "server", serverId, toolName: null, writeOnly: false, approvalScope: "action", approverUserId: adminId, quorum: 2 })
      .returning({ id: approvalRules.id });
    const got = await app.inject({ method: "GET", url: `/v1/servers/${serverId}/system-class`, headers: adminKey });
    expect(got.json().approvalRuleIds).toEqual([marked.json().approvalRule.id]);
    expect(got.json().approvalRuleIds).not.toContain(manual!.id);
  });

  it("a write-only limit never stands in for the high-risk template's limit", async () => {
    const { highRiskPolicyApplied } = await import("./mcp-high-risk.js");
    const serverId = await mkServer("hr-limit");
    await db.insert(rateLimits).values({ scope: "fleet", serverScope: "server", serverId, toolName: null, writeOnly: true, maxCalls: 1, windowSeconds: 3600 });
    expect((await highRiskPolicyApplied(db, serverId)).rateLimitId).toBeNull();
    await db.insert(rateLimits).values({ scope: "fleet", serverScope: "server", serverId, toolName: null, writeOnly: false, maxCalls: 1, windowSeconds: 3600 });
    expect((await highRiskPolicyApplied(db, serverId)).rateLimitId).not.toBeNull();
  });
});

