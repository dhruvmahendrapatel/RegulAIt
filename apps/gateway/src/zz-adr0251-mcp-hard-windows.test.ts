/**
 * ADR-0251 P-01b — HARD windows for the MCP tool path's `rate_limits`.
 *
 * The window is counted when the call is decided (`governedEvaluate`), and the allowed decision row, which is what
 * the window counts, is written later in its own transaction. Without a lock, calls decided at the same moment each
 * saw the same count and every one of them ran. The decision-row transaction now takes the per-user rate lock and
 * counts again (`rateRecheck`) before it writes the row, so:
 *  - twelve concurrent calls against a limit of three run exactly three tools and write exactly three allowed rows;
 *  - the refused calls are rate-limit denials (the limit's id), audited, and never reach the upstream;
 *  - a write-only all-servers limit stays hard for writes and leaves reads alone;
 *  - a call no limit binds takes no lock and behaves as before;
 *  - an all-servers limit counts one per MCP call: the user's other allowed rows (the content-provenance row each tool
 *    result writes, a model dispatch, a connector call) carry no server and are not counted (they were, before).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { and, auditLog, createDb, eq, isNotNull, rateLimits, runMigrations, type Db } from "@regulait/db";
import { buildApp } from "./app.js";
import { executeGovernedToolCall } from "./mcp-proxy.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { relaxStrictAdmissionForTest } from "./testing/strict-admission.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const RUN = `${Date.now()}`;
const BOOT = "adr0251-mcp-hard-bootstrap";
const AUTH = { authorization: `Bearer ${BOOT}` };
const READ_TOOL = "hard_read";
const WRITE_TOOL = "hard_write";

let db: Db;
let app: ReturnType<typeof buildApp>;
let userId = "";
let serverId = "";
let toolRuns: Record<string, number> = {};
let upstreamClose: (() => Promise<void>) | undefined;
let restoreIdentity: (() => Promise<void>) | undefined;
let restoreAdmission: (() => Promise<void>) | undefined;
let restoreGates: () => Promise<void> = async () => {};

const post = (url: string, payload?: unknown) =>
  app.inject({ method: "POST", url, headers: AUTH, ...(payload ? { payload: payload as object } : {}) });

async function startUpstream(): Promise<{ url: string; close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      void (async () => {
        const mcp = new McpServer({ name: `adr0251-hard-${RUN}`, version: "0.0.1" });
        for (const [name, readOnly] of [[READ_TOOL, true], [WRITE_TOOL, false]] as const) {
          mcp.registerTool(name, { description: name, inputSchema: {}, ...(readOnly ? { annotations: { readOnlyHint: true } } : {}) }, async () => {
            toolRuns[name] = (toolRuns[name] ?? 0) + 1;
            return { content: [{ type: "text", text: `${name}-ok` }] };
          });
        }
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        await mcp.connect(transport);
        await transport.handleRequest(req, res, body ? JSON.parse(body) : undefined);
      })().catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  if (typeof addr !== "object" || !addr) throw new Error("no address");
  return {
    url: `http://127.0.0.1:${addr.port}/`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

const call = (toolName: string) => executeGovernedToolCall(db, undefined, { userId, serverId, toolName, projectId: null, arguments: {} });
const allowedRows = async (toolName: string) =>
  (
    await db
      .select({ id: auditLog.id })
      .from(auditLog)
      .where(and(eq(auditLog.userId, userId), eq(auditLog.serverId, serverId), eq(auditLog.toolName, toolName), eq(auditLog.effect, "allow")))
  ).length;

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  restoreIdentity = await relaxIdentityForTest(db, { mfaRequired: "off" });
  restoreAdmission = await relaxStrictAdmissionForTest(db);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "a".repeat(64) });
  restoreGates = await relaxGovernanceGatesForTest(db, { mrmEnforced: false, dispatchAttributionRequired: false, connectorAttributionRequired: false });
  const u = await post("/v1/users", { email: `adr0251-hard-${RUN}@example.com`, displayName: "Hard Windows" });
  userId = u.json().id;
  const up = await startUpstream();
  upstreamClose = up.close;
  const s = await post("/v1/servers", { name: `adr0251-hard-${RUN}`, url: up.url });
  serverId = s.json().id;
  for (const [name, kind] of [[READ_TOOL, "read"], [WRITE_TOOL, "write"]] as const) {
    await post(`/v1/servers/${serverId}/tools`, { name, kind, description: name });
    await post("/v1/grants/tools", { userId, serverId, toolName: name, mode: "readwrite" });
  }
}, 120_000);

afterAll(async () => {
  await db.delete(rateLimits).where(eq(rateLimits.userId, userId));
  await upstreamClose?.();
  app.server.closeAllConnections();
  await restoreGates();
  await restoreAdmission?.();
  await restoreIdentity?.();
  await app.close();
});

describe("ADR-0251 P-01b: hard windows for MCP tool rate limits", () => {
  it("a call no limit binds is allowed and runs, as before", async () => {
    toolRuns = {};
    expect((await call(READ_TOOL)).kind).toBe("allowed");
    expect(toolRuns[READ_TOOL]).toBe(1);
  });

  it("twelve concurrent calls against a limit of three run exactly three tools", async () => {
    const already = await allowedRows(READ_TOOL);
    const [limit] = await db
      .insert(rateLimits)
      .values({ scope: "user", userId, serverId, serverScope: "server", toolName: READ_TOOL, maxCalls: already + 3, windowSeconds: 3600 })
      .returning();
    try {
      toolRuns = {};
      const out = await Promise.all(Array.from({ length: 12 }, () => call(READ_TOOL)));
      expect(out.filter((o) => o.kind === "allowed")).toHaveLength(3);
      const denied = out.filter((o) => o.kind === "denied");
      expect(denied).toHaveLength(9);
      for (const d of denied) expect(d.kind === "denied" && d.decision.ruleId).toBe(limit!.id);
      // the refused calls never reached the tool, and only the allowed ones wrote an allowed row
      expect(toolRuns[READ_TOOL]).toBe(3);
      expect(await allowedRows(READ_TOOL)).toBe(already + 3);
      // each refusal is audited as a rate-limit deny
      const denies = await db
        .select({ id: auditLog.id })
        .from(auditLog)
        .where(and(eq(auditLog.userId, userId), eq(auditLog.toolName, READ_TOOL), eq(auditLog.effect, "deny"), eq(auditLog.ruleId, limit!.id)));
      expect(denies.length).toBeGreaterThanOrEqual(9);
    } finally {
      await db.delete(rateLimits).where(eq(rateLimits.id, limit!.id));
    }
  });

  it("a write-only all-servers limit is hard for writes and leaves reads alone", async () => {
    const already = await allowedRows(WRITE_TOOL);
    const [limit] = await db
      .insert(rateLimits)
      .values({ scope: "user", userId, serverScope: "all", writeOnly: true, maxCalls: already + 2, windowSeconds: 3600 })
      .returning();
    try {
      toolRuns = {};
      const out = await Promise.all(Array.from({ length: 8 }, () => call(WRITE_TOOL)));
      expect(out.filter((o) => o.kind === "allowed")).toHaveLength(2);
      expect(toolRuns[WRITE_TOOL]).toBe(2);
      // a read is not counted by, and not refused by, a write-only limit
      expect((await call(READ_TOOL)).kind).toBe("allowed");
    } finally {
      await db.delete(rateLimits).where(eq(rateLimits.id, limit!.id));
    }
  });

  it("an all-servers limit counts one per MCP call, never the user's rows that carry no server", async () => {
    const mcpCalls = async () =>
      (await db.select({ id: auditLog.id }).from(auditLog).where(and(eq(auditLog.userId, userId), eq(auditLog.effect, "allow"), isNotNull(auditLog.serverId)))).length;
    // every executed call above also wrote an allowed content-provenance row with no server
    const unscoped = (await db.select({ id: auditLog.id }).from(auditLog).where(and(eq(auditLog.userId, userId), eq(auditLog.effect, "allow"), eq(auditLog.objectType, "content_provenance")))).length;
    expect(unscoped).toBeGreaterThan(0);
    const [limit] = await db
      .insert(rateLimits)
      .values({ scope: "user", userId, serverScope: "all", maxCalls: (await mcpCalls()) + 2, windowSeconds: 3600 })
      .returning();
    try {
      expect((await call(READ_TOOL)).kind).toBe("allowed");
      expect((await call(READ_TOOL)).kind).toBe("allowed");
      const third = await call(READ_TOOL);
      expect(third.kind === "denied" && third.decision.ruleId).toBe(limit!.id);
    } finally {
      await db.delete(rateLimits).where(eq(rateLimits.id, limit!.id));
    }
  });
});
