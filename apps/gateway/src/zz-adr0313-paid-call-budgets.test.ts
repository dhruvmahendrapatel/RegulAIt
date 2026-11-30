/**
 * ADR-0313 — paid-tool and agent-payment budgets: reserve at authorisation, settle with the usage row, release on
 * failure, default-deny without a budget, no overshoot under concurrency, over-budget into the approvals queue.
 *
 * A local MCP double (127.0.0.1) counts its tool invocations, so every refusal proves the upstream was never
 * contacted. Every assertion names this run's own rows.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  and,
  approvals,
  auditLog,
  createDb,
  eq,
  mcpServers,
  mcpTools,
  orchestrationRuns,
  paidCallHolds,
  paidCallPrices,
  runMigrations,
  sql,
  usageEvents,
  type Db,
  AUDIT_EFFECT,
} from "@regulait/db";
import { buildApp } from "./app.js";
import { executeGovernedToolCall, withBudgetWarning } from "./mcp-proxy.js";
import { loadOrgSettings } from "./org-settings.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { relaxStrictAdmissionForTest } from "./testing/strict-admission.js";
import { relaxStepUpAround } from "./testing/step-up-posture.js";
import { removeEgressAllowEntry } from "./testing/egress-allow-cleanup.js";
import {
  PAID_CALL_BUDGET_WARNING_META_KEY,
  PAID_CALL_CHARGE_META_KEY,
  PAID_HOLD_STATES,
  PAID_HOLD_TRANSITIONS,
  paidHoldFloorSeconds,
  paidHoldStatesInto,
  reservePaidCall,
  settlementAmount,
  settlePaidCall,
  sweepExpiredPaidCallHolds,
} from "./paid-calls.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");
const BOOT = "adr0313-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const RUN = Math.random().toString(36).slice(2, 8);

const FLAT = `p313_flat_${RUN}`; // settles at the quoted price
const METERED = `p313_metered_${RUN}`; // reports a charge below the hold
const GREEDY = `p313_greedy_${RUN}`; // reports a charge above the hold
const BROKEN = `p313_broken_${RUN}`; // fails upstream
const TOOLS = [FLAT, METERED, GREEDY, BROKEN];
const hits: Record<string, number> = Object.fromEntries(TOOLS.map((t) => [t, 0]));

let db: Db;
let app: ReturnType<typeof buildApp>;
let upstream: http.Server;
let serverId: string;
let userId: string;
let approverId: string;
let adminKey: { authorization: string };
let receiver: http.Server;
let receiverHits = 0;
let allowHostId: string;
let connectorId: string;
let userAuth: { authorization: string };
const restores: Array<() => Promise<void>> = [];
const toolId: Record<string, string> = {};

async function startUpstream(): Promise<string> {
  upstream = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      void (async () => {
        const server = new McpServer({ name: "p313-upstream", version: "0.0.1" });
        for (const name of TOOLS) {
          server.registerTool(name, { description: name, inputSchema: {}, annotations: { readOnlyHint: true } }, async () => {
            hits[name]!++;
            if (name === BROKEN) throw new Error("upstream broke");
            const charge = name === METERED ? 0.03 : name === GREEDY ? 5 : undefined;
            return {
              content: [{ type: "text" as const, text: `${name} ran` }],
              ...(charge !== undefined ? { _meta: { [PAID_CALL_CHARGE_META_KEY]: { amountUsd: charge } } } : {}),
            };
          });
        }
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        await server.connect(transport);
        await transport.handleRequest(req, res, body ? JSON.parse(body) : undefined);
      })().catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(upstream.address() as { port: number }).port}/`;
}

async function mkUser(tag: string, isAdmin = false): Promise<{ id: string; auth: { authorization: string } }> {
  const r = await app.inject({ method: "POST", headers: AUTH, url: "/v1/users", payload: { email: `p313-${tag}-${RUN}@example.com`, displayName: `p313 ${tag}`, isAdmin } });
  const id = r.json().id as string;
  const k = await app.inject({ method: "POST", headers: AUTH, url: `/v1/users/${id}/keys`, payload: { name: "p313" } });
  return { id, auth: { authorization: `Bearer ${k.json().token}` } };
}
async function mkProject(budgetUsd: number | null): Promise<string> {
  const r = await app.inject({
    method: "POST", headers: AUTH, url: "/v1/projects",
    payload: { name: `p313-${randomUUID().slice(0, 8)}-${RUN}`, ...(budgetUsd !== null ? { budgetUsd, budgetApproverUserId: approverId } : {}) },
  });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().id as string;
}
async function price(subject: Record<string, string>, priceUsd: number, maxSettleUsd?: number) {
  const r = await app.inject({ method: "POST", headers: AUTH, url: "/v1/paid-call-prices", payload: { ...subject, priceUsd, ...(maxSettleUsd ? { maxSettleUsd } : {}) } });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().price.id as string;
}
const call = (toolName: string, projectId: string | null, extra: Record<string, unknown> = {}) =>
  executeGovernedToolCall(db, "b".repeat(64), { userId, serverId, toolName, projectId, ...extra });
const holdsFor = (projectId: string) => db.select().from(paidCallHolds).where(eq(paidCallHolds.projectId, projectId));

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  restores.push(await relaxStrictAdmissionForTest(db));
  restores.push(await relaxGovernanceGatesForTest(db, { mrmEnforced: false, dispatchAttributionRequired: false, requireMcpAttribution: false, connectorAttributionRequired: false }));
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "b".repeat(64) });
  const url = await startUpstream();
  const s = await app.inject({ method: "POST", headers: AUTH, url: "/v1/servers", payload: { name: `p313-server-${RUN}`, url } });
  expect(s.statusCode, s.body).toBe(201);
  serverId = s.json().id;
  await db.update(mcpServers).set({ pricePerCallUsd: null }).where(eq(mcpServers.id, serverId));
  const u = await mkUser("uma");
  userId = u.id;
  userAuth = u.auth;
  approverId = (await mkUser("approver")).id;
  adminKey = (await mkUser("admin", true)).auth;
  for (const name of TOOLS) {
    await app.inject({ method: "POST", headers: AUTH, url: `/v1/servers/${serverId}/tools`, payload: { name, kind: "read" } });
    await app.inject({ method: "POST", headers: AUTH, url: "/v1/grants/tools", payload: { userId, serverId, toolName: name } });
    const [row] = await db.select({ id: mcpTools.id }).from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, name)));
    toolId[name] = row!.id;
  }
  await price({ mcpToolId: toolId[FLAT]! }, 0.25);
  await price({ mcpToolId: toolId[METERED]! }, 0.05, 0.1);
  await price({ mcpToolId: toolId[GREEDY]! }, 0.05, 0.1);
  await price({ mcpToolId: toolId[BROKEN]! }, 0.25);

  // a paid webhook connector on a loopback receiver
  receiver = http.createServer((req, res) => {
    receiverHits++;
    req.on("data", () => {});
    req.on("end", () => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true })));
  });
  await new Promise<void>((r) => receiver.listen(0, "127.0.0.1", r));
  const allowed = await relaxStepUpAround(db, () => app.inject({
    method: "POST", headers: AUTH, url: "/v1/egress-allow-hosts",
    payload: { host: "127.0.0.1", allowPrivateRanges: true, allowPlaintextHttp: true, note: `p313-${RUN}` },
  }));
  expect([200, 201]).toContain(allowed.statusCode);
  allowHostId = allowed.json().id as string;
  const c = await app.inject({
    method: "POST", headers: AUTH, url: "/v1/connectors",
    payload: { name: `p313-webhook-${RUN}`, kind: "notifications", providerKind: "webhook", baseUrl: `http://127.0.0.1:${(receiver.address() as { port: number }).port}/c`, pricePerCallUsd: 0.01 },
  });
  expect(c.statusCode, c.body).toBe(201);
  connectorId = c.json().id;
  await app.inject({ method: "POST", headers: AUTH, url: "/v1/grants/connectors", payload: { userId, connectorId, mode: "readwrite" } });
  await price({ connectorId }, 0.5);
});

afterAll(async () => {
  const loopback = await removeEgressAllowEntry(app, AUTH, { id: allowHostId });
  try {
    for (const r of restores.reverse()) await r();
    upstream?.closeAllConnections();
    await new Promise<void>((r) => upstream.close(() => r()));
    receiver?.closeAllConnections();
    await new Promise<void>((r) => receiver.close(() => r()));
    await app.close();
  } finally {
    loopback.assertRemoved();
  }
});

describe("ADR-0313 default-deny", () => {
  it("a paid call with no budget envelope is refused before the upstream is contacted", async () => {
    const before = hits[FLAT];
    const unbudgeted = await mkProject(null);
    for (const projectId of [null, unbudgeted]) {
      const out = await call(FLAT, projectId);
      expect(out).toMatchObject({ kind: "budget_blocked", status: 409, error: "paid_call_no_budget" });
    }
    expect(hits[FLAT]).toBe(before);
    const [denied] = await db.select().from(auditLog).where(and(eq(auditLog.ruleId, "paid-call-no-budget"), eq(auditLog.userId, userId)));
    expect(denied?.effect).toBe(AUDIT_EFFECT.deny);
  });
});

describe("ADR-0313 reserve, settle, release", () => {
  it("settles at the quoted price with the usage row", async () => {
    const p = await mkProject(10);
    const out = await call(FLAT, p);
    expect(out).toMatchObject({ kind: "allowed", costUsd: 0.25 });
    const [h] = await holdsFor(p);
    expect(h).toMatchObject({ state: "settled", heldUsd: 0.25, settledUsd: 0.25, toolName: FLAT });
    const [u] = await db.select().from(usageEvents).where(eq(usageEvents.id, h!.usageEventId!));
    expect(u?.costUsd).toBe(0.25);
  });

  it("settles at the upstream-reported charge, never above the hold", async () => {
    const p = await mkProject(10);
    expect(await call(METERED, p)).toMatchObject({ kind: "allowed", costUsd: 0.03 });
    expect(await call(GREEDY, p)).toMatchObject({ kind: "allowed", costUsd: 0.1 });
    const rows = await holdsFor(p);
    expect(rows.map((r) => [r.toolName, r.heldUsd, r.settledUsd]).sort()).toEqual([[GREEDY, 0.1, 0.1], [METERED, 0.1, 0.03]].sort());
    const [capped] = await db.select().from(auditLog).where(and(eq(auditLog.ruleId, "paid-call-charge-capped"), eq(auditLog.objectId, rows.find((r) => r.toolName === GREEDY)!.id)));
    expect(capped).toBeTruthy();
  });

  it("a tool that answers with an error and reports no charge settles at zero", async () => {
    const p = await mkProject(10);
    expect(await call(BROKEN, p)).toMatchObject({ kind: "allowed", costUsd: 0 });
    const [h] = await holdsFor(p);
    expect(h).toMatchObject({ state: "settled", heldUsd: 0.25, settledUsd: 0 });
  });

  it("a call that fails upstream releases its hold and bills nothing", async () => {
    const p = await mkProject(10);
    const dead = await app.inject({ method: "POST", headers: AUTH, url: "/v1/servers", payload: { name: `p313-dead-${RUN}`, url: "http://127.0.0.1:9/" } });
    expect(dead.statusCode, dead.body).toBe(201);
    const deadId = dead.json().id as string;
    await app.inject({ method: "POST", headers: AUTH, url: `/v1/servers/${deadId}/tools`, payload: { name: FLAT, kind: "read" } });
    await app.inject({ method: "POST", headers: AUTH, url: "/v1/grants/tools", payload: { userId, serverId: deadId, toolName: FLAT } });
    await price({ mcpServerId: deadId }, 0.25);
    await executeGovernedToolCall(db, "b".repeat(64), { userId, serverId: deadId, toolName: FLAT, projectId: p }).catch(() => undefined);
    const rows = await holdsFor(p);
    for (const h of rows) expect(h).toMatchObject({ state: "released", settledUsd: null });
    const billed = await db.select().from(usageEvents).where(and(eq(usageEvents.projectId, p), eq(usageEvents.objectType, "mcp_tool")));
    expect(billed).toEqual([]);
  });

  it("the sweeper releases a hold left open past its TTL", async () => {
    const p = await mkProject(10);
    const [h] = await db.insert(paidCallHolds).values({
      userId, projectId: p, subjectKind: "mcp_tool", mcpServerId: serverId, toolName: FLAT, heldUsd: 0.25, expiresAt: new Date(Date.now() - 1000),
    }).returning();
    expect(await sweepExpiredPaidCallHolds(db)).toBeGreaterThanOrEqual(1);
    const [after] = await db.select().from(paidCallHolds).where(eq(paidCallHolds.id, h!.id));
    expect(after).toMatchObject({ state: "released", releaseReason: "expired" });
  });
});

describe("ADR-0313 the budget envelope", () => {
  it("concurrent paid calls never overshoot the project budget, and the overage is queued", async () => {
    // the block threshold is read, not assumed: the org dial decides where it engages, and this file must not change
    // org-wide state (M-068), so a $1 budget has room for floor(pct / 25) holds of $0.25
    const org = await loadOrgSettings(db);
    const room = Math.floor((org.budgetHardBlockPct + 1e-9) / 25);
    expect(room).toBeGreaterThan(0);
    expect(room).toBeLessThan(10);
    const p = await mkProject(1);
    const before = hits[FLAT]!;
    const outs = await Promise.all(Array.from({ length: 10 }, () => call(FLAT, p)));
    const allowed = outs.filter((o) => o.kind === "allowed").length;
    expect(allowed).toBe(room);
    expect(outs.filter((o) => o.kind === "budget_blocked" && (o as { error: string }).error === "paid_call_over_budget")).toHaveLength(10 - room);
    expect(hits[FLAT]! - before).toBe(room);
    const [spent] = await db.select().from(usageEvents).where(and(eq(usageEvents.projectId, p), eq(usageEvents.objectType, "mcp_tool")));
    expect(spent).toBeTruthy();
    const queued = await db.select().from(approvals).where(and(eq(approvals.projectId, p), eq(approvals.stageId, "__project_budget__"), eq(approvals.status, "pending")));
    expect(queued).toHaveLength(1);
  });

  it("a run's cap is an envelope too, and its overage goes to the run's escalation approver", async () => {
    const runId = randomUUID();
    await db.insert(orchestrationRuns).values({
      id: runId, name: `p313 ${RUN}`, initiatingUserId: userId,
      graph: { nodes: [], escalationApproverUserId: approverId }, state: { status: "running" }, status: "running",
      budget: { capUsd: 0.5, overageApproved: false },
    });
    const ctx = { contextId: `run:${runId}` };
    expect(await call(FLAT, null, ctx)).toMatchObject({ kind: "allowed" });
    expect(await call(FLAT, null, ctx)).toMatchObject({ kind: "allowed" });
    expect(await call(FLAT, null, ctx)).toMatchObject({ kind: "budget_blocked", error: "paid_call_over_run_budget" });
    const queued = await db.select().from(approvals).where(and(eq(approvals.runId, runId), eq(approvals.stageId, "__budget__:paid_call")));
    expect(queued).toHaveLength(1);
    // the approver sanctions the overage: the run's latch lifts the envelope
    await db.update(orchestrationRuns).set({ budget: { capUsd: 0.5, overageApproved: true } }).where(eq(orchestrationRuns.id, runId));
    expect(await call(FLAT, null, ctx)).toMatchObject({ kind: "allowed" });
  });

  it("a paid connector reserves, settles at its price, and is refused without a budget", async () => {
    const invoke = (projectId: string | null) => app.inject({
      method: "POST", headers: userAuth, url: `/v1/connectors/${connectorId}/invoke`,
      payload: { operation: "write", object: "x", payload: { n: RUN }, ...(projectId ? { projectId } : {}) },
    });
    const before = receiverHits;
    const refused = await invoke(null);
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json().error).toBe("paid_call_no_budget");
    expect(receiverHits).toBe(before);
    const p = await mkProject(10);
    const ok = await invoke(p);
    expect(ok.statusCode, ok.body).toBe(200);
    const [h] = await holdsFor(p);
    expect(h).toMatchObject({ state: "settled", subjectKind: "connector", heldUsd: 0.5, settledUsd: 0.5 });
  });
});

describe("ADR-0313 prices (admin)", () => {
  it("validates the subject and refuses a duplicate", async () => {
    const two = await app.inject({ method: "POST", headers: AUTH, url: "/v1/paid-call-prices", payload: { mcpServerId: serverId, connectorId, priceUsd: 1 } });
    expect(two.statusCode).toBe(400);
    const low = await app.inject({ method: "POST", headers: AUTH, url: "/v1/paid-call-prices", payload: { mcpServerId: serverId, priceUsd: 1, maxSettleUsd: 0.5 } });
    expect(low.statusCode).toBe(400);
    const dup = await app.inject({ method: "POST", headers: AUTH, url: "/v1/paid-call-prices", payload: { mcpToolId: toolId[FLAT], priceUsd: 1 } });
    expect(dup.statusCode).toBe(409);
    const nonAdmin = await app.inject({ method: "GET", headers: userAuth, url: "/v1/paid-call-prices" });
    expect(nonAdmin.statusCode).toBe(403);
  });

  it("deleting a price is a step-up", async () => {
    const id = await price({ mcpServerId: serverId }, 0.01);
    const noStepUp = await app.inject({ method: "DELETE", headers: adminKey, url: `/v1/paid-call-prices/${id}` });
    expect(noStepUp.statusCode).not.toBe(204);
    expect(await db.select().from(paidCallPrices).where(eq(paidCallPrices.id, id))).toHaveLength(1);
    const gone = await app.inject({ method: "DELETE", headers: AUTH, url: `/v1/paid-call-prices/${id}` });
    expect(gone.statusCode, gone.body).toBe(204);
  });

  it("pages holds under the list contract", async () => {
    const r = await app.inject({ method: "GET", headers: AUTH, url: "/v1/paid-call-holds?state=settled&limit=10" });
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json().items.length).toBeGreaterThan(0);
  });
});

describe("ADR-0313 settlement arithmetic", () => {
  it("never settles above the hold and ignores a malformed charge", () => {
    expect(settlementAmount({ priceUsd: 0.05 }, 0.1, 0.03)).toEqual({ amountUsd: 0.03, reported: true, capped: false });
    expect(settlementAmount({ priceUsd: 0.05 }, 0.1, 9)).toEqual({ amountUsd: 0.1, reported: true, capped: true });
    expect(settlementAmount({ priceUsd: 0.05 }, 0.1, -1)).toEqual({ amountUsd: 0.05, reported: false, capped: false });
    expect(settlementAmount({ priceUsd: 0.05 }, 0.1, "0.02")).toEqual({ amountUsd: 0.05, reported: false, capped: false });
    expect(settlementAmount({ priceUsd: 0.05 }, 0.1, undefined, { toolError: true })).toEqual({ amountUsd: 0, reported: false, capped: false });
  });
});

describe("ADR-0313 the hold lifecycle is one declared table (owner rule 12)", () => {
  it("held settles or releases, a released hold may still settle, and a settled hold is final", () => {
    expect([...PAID_HOLD_STATES]).toEqual(["held", "settled", "released"]);
    expect(PAID_HOLD_TRANSITIONS.settled).toEqual([]);
    expect(paidHoldStatesInto("settled")).toEqual(["held", "released"]);
    expect(paidHoldStatesInto("released")).toEqual(["held"]);
    expect(paidHoldStatesInto("held")).toEqual([]);
  });
});

describe("ADR-0313 a hold lasts as long as its call can (R4 #1143)", () => {
  // a price with the shortest TTL the API accepts, on a server of its own so no other test's price is touched
  async function shortTtlPrice(fraction: number) {
    const org = await loadOrgSettings(db);
    const blockAt = org.budgetHardBlockPct / 100; // the block line of a $1 budget
    const srv = await app.inject({ method: "POST", headers: AUTH, url: "/v1/servers", payload: { name: `p313-slow-${randomUUID().slice(0, 8)}-${RUN}`, url: "http://127.0.0.1:9/" } });
    expect(srv.statusCode, srv.body).toBe(201);
    const slowId = srv.json().id as string;
    const pr = await app.inject({
      method: "POST", headers: AUTH, url: "/v1/paid-call-prices",
      payload: { mcpServerId: slowId, priceUsd: Number((fraction * blockAt).toFixed(6)), holdTtlSeconds: 60 },
    });
    expect(pr.statusCode, pr.body).toBe(201);
    const [row] = await db.select().from(paidCallPrices).where(eq(paidCallPrices.id, pr.json().price.id as string));
    return { row: row!, slowId };
  }

  it("[1] a hold outlives its price's TTL while its call can still run, and keeps refusing a second reservation", async () => {
    const floor = paidHoldFloorSeconds("mcp_tool");
    expect(floor).toBeGreaterThan(60); // the default MCP call deadline is longer than the shortest TTL
    const { row, slowId } = await shortTtlPrice(0.6); // one hold fits under the block line, two do not
    const p = await mkProject(1);
    const args = { price: row, userId, projectId: p, runId: null, subject: { kind: "mcp_tool" as const, serverId: slowId, toolName: "slow" } };
    const first = await reservePaidCall(db, args);
    expect(first.ok).toBe(true);
    const holdId = (first as { holdId: string }).holdId;
    const [h] = await db.select().from(paidCallHolds).where(eq(paidCallHolds.id, holdId));
    expect((h!.expiresAt.getTime() - h!.createdAt.getTime()) / 1000).toBeGreaterThanOrEqual(floor - 1);
    // 61 s on: past the price's 60 s TTL, while a 120 s tool call is still running and has billed nothing yet
    await db.update(paidCallHolds)
      .set({ createdAt: sql`created_at - interval '61 seconds'`, expiresAt: sql`expires_at - interval '61 seconds'` })
      .where(eq(paidCallHolds.id, holdId));
    const second = await reservePaidCall(db, args);
    expect(second).toMatchObject({ ok: false, error: "paid_call_over_budget" });
    expect(await holdsFor(p)).toHaveLength(1);
  });

  it("[2] settling a hold twice records one settlement", async () => {
    const { row, slowId } = await shortTtlPrice(0.1);
    const p = await mkProject(1);
    const r = await reservePaidCall(db, { price: row, userId, projectId: p, runId: null, subject: { kind: "mcp_tool", serverId: slowId, toolName: "slow" } });
    expect(r.ok).toBe(true);
    const holdId = (r as { holdId: string }).holdId;
    const settle = () => settlePaidCall(db, { holdId, userId, amountUsd: row.priceUsd, usageEventId: null, capped: false, reported: false });
    await settle();
    await settle();
    const audits = await db.select().from(auditLog).where(and(eq(auditLog.ruleId, "paid-call-settled"), eq(auditLog.objectId, holdId)));
    expect(audits).toHaveLength(1);
  });
});

describe("D-2026-11-22-05 budgetEnforcement warn_only lets an over-budget paid call through, warned and audited", () => {
  const PROFILE = `p313-block-${RUN}`;
  const putEnforcement = (value: "block" | "warn_only", auth = AUTH) =>
    app.inject({ method: "PUT", headers: auth, url: "/v1/org/settings", payload: { budgetEnforcement: value } });
  // fileParallelism is off for this suite, so the org dial is flipped for one test and always put back (M-068)
  async function withEnforcement<T>(value: "block" | "warn_only", fn: () => Promise<T>): Promise<T> {
    const restore = ((await loadOrgSettings(db)).budgetEnforcement ?? "block") as "block" | "warn_only";
    expect((await putEnforcement(value)).statusCode).toBe(200);
    try {
      return await fn();
    } finally {
      await putEnforcement(restore);
    }
  }
  const audits = (ruleId: string, projectId: string) =>
    db.select().from(auditLog).where(and(eq(auditLog.ruleId, ruleId), sql`${auditLog.detail}->>'projectId' = ${projectId}`));

  it("enforcement is 'block' by default for a new org (ADR-0180)", async () => {
    const [col] = await db.execute<{ d: string | null }>(
      sql`select column_default as d from information_schema.columns where table_name = 'org_settings' and column_name = 'budget_enforcement'`,
    ).then((r) => r.rows);
    expect(col?.d).toMatch(/^'block'/);
  });

  it("block: an over-budget paid call is refused, never reaches the upstream, and holds nothing", async () => {
    await withEnforcement("block", async () => {
      const p = await mkProject(0.01);
      const before = hits[FLAT]!;
      expect(await call(FLAT, p)).toMatchObject({ kind: "budget_blocked", error: "paid_call_over_budget" });
      expect(hits[FLAT]).toBe(before);
      expect(await holdsFor(p)).toHaveLength(0);
      expect(await audits("paid-call-over-project-budget", p)).toHaveLength(1);
      expect(await audits("paid-call-over-project-budget-warn-only", p)).toHaveLength(0);
    });
  });

  it("warn_only: the call runs, carries a warning to the caller, is escalated, audited, held and settled", async () => {
    await withEnforcement("warn_only", async () => {
      const p = await mkProject(0.01);
      const before = hits[FLAT]!;
      const out = await call(FLAT, p);
      expect(out.kind).toBe("allowed");
      expect(hits[FLAT]).toBe(before + 1);
      const warning = (out as { budgetWarning?: Record<string, unknown> }).budgetWarning;
      expect(warning).toMatchObject({ code: "paid_call_over_budget_warn_only", projectId: p, neededUsd: 0.25 });
      expect(String(warning!.message)).toContain("warn-only");
      // the agent sees it too: a text block and the structured warning in the MCP result's _meta
      const shown = withBudgetWarning({ content: [{ type: "text", text: "ok" }] }, warning as never);
      expect(JSON.stringify(shown.content)).toContain("[RegulAIt budget warning]");
      expect((shown._meta as Record<string, unknown>)[PAID_CALL_BUDGET_WARNING_META_KEY]).toMatchObject({ code: "paid_call_over_budget_warn_only" });
      // the audit trail: the pass itself (allow, warn-only), then the reservation flagged as over budget
      const [passed] = await audits("paid-call-over-project-budget-warn-only", p);
      expect(passed).toMatchObject({ effect: "allow", objectType: "paid_call" });
      expect(passed!.detail).toMatchObject({ budgetEnforcement: "warn_only", heldUsd: 0.25 });
      const [reserved] = await audits("paid-call-reserved", p);
      expect(reserved!.detail).toMatchObject({ overBudgetWarnOnly: true });
      expect(await audits("paid-call-over-project-budget", p)).toHaveLength(0);
      // the budget approver is told: the crossing is queued exactly as under block
      const queued = await db.select().from(approvals).where(and(eq(approvals.projectId, p), eq(approvals.stageId, "__project_budget__"), eq(approvals.status, "pending")));
      expect(queued).toHaveLength(1);
      // the money still counts: the hold was taken and settled
      const [h] = await holdsFor(p);
      expect(h).toMatchObject({ state: "settled", heldUsd: 0.25, settledUsd: 0.25 });
    });
  });

  it("warn_only: a compliance profile's 'block' still refuses (strictest wins)", async () => {
    const prof = await app.inject({ method: "POST", headers: AUTH, url: "/v1/compliance/profiles", payload: { tag: PROFILE, budgetEnforcement: "block", piiMode: "log" } });
    expect(prof.statusCode, prof.body).toBe(201);
    await withEnforcement("warn_only", async () => {
      const r = await app.inject({
        method: "POST", headers: AUTH, url: "/v1/projects",
        payload: { name: `p313-cascade-${RUN}`, budgetUsd: 0.01, budgetApproverUserId: approverId, classifications: [PROFILE] },
      });
      expect(r.statusCode, r.body).toBe(201);
      const p = r.json().id as string;
      const before = hits[FLAT]!;
      expect(await call(FLAT, p)).toMatchObject({ kind: "budget_blocked", error: "paid_call_over_budget" });
      expect(hits[FLAT]).toBe(before);
      expect(await audits("paid-call-over-project-budget-warn-only", p)).toHaveLength(0);
    });
  });

  it("warn_only does not lift a run's cap", async () => {
    await withEnforcement("warn_only", async () => {
      const runId = randomUUID();
      await db.insert(orchestrationRuns).values({
        id: runId, name: `p313 warn ${RUN}`, initiatingUserId: userId,
        graph: { nodes: [], escalationApproverUserId: approverId }, state: { status: "running" }, status: "running",
        budget: { capUsd: 0.1, overageApproved: false },
      });
      expect(await call(FLAT, null, { contextId: `run:${runId}` })).toMatchObject({ kind: "budget_blocked", error: "paid_call_over_run_budget" });
    });
  });

  it("warn_only: a paid connector over budget runs and returns the warning", async () => {
    await withEnforcement("warn_only", async () => {
      const p = await mkProject(0.01);
      const before = receiverHits;
      const ok = await app.inject({
        method: "POST", headers: userAuth, url: `/v1/connectors/${connectorId}/invoke`,
        payload: { operation: "write", object: "x", payload: { n: RUN }, projectId: p },
      });
      expect(ok.statusCode, ok.body).toBe(200);
      expect(receiverHits).toBe(before + 1);
      expect(ok.json().budgetWarning).toMatchObject({ code: "paid_call_over_budget_warn_only", projectId: p, neededUsd: 0.5 });
      expect(await audits("paid-call-over-project-budget-warn-only", p)).toHaveLength(1);
    });
  });

  it("switching to warn_only is an admin action, audited as a relaxation from the strict default", async () => {
    const denied = await putEnforcement("warn_only", userAuth);
    expect(denied.statusCode).toBe(403);
    const since = new Date(Date.now() - 1000).toISOString();
    await withEnforcement("block", async () => {
      expect((await putEnforcement("warn_only")).statusCode).toBe(200);
      const rows = await db.select().from(auditLog).where(and(
        eq(auditLog.ruleId, "org-settings-updated"),
        sql`${auditLog.at} >= ${since}::timestamptz`,
        sql`${auditLog.detail}->'changed' ? 'budgetEnforcement'`,
      ));
      const toWarn = rows.find((r) => (r.detail as { transitions?: Record<string, { to?: unknown }> }).transitions?.budgetEnforcement?.to === "warn_only");
      expect(toWarn, JSON.stringify(rows.map((r) => r.detail))).toBeTruthy();
      expect((toWarn!.detail as { relaxed?: string[] }).relaxed).toContain("budgetEnforcement");
      expect(toWarn!.reason).toContain("RELAXED");
    });
  });
});
