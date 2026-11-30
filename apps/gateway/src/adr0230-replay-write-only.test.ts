import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { and, auditLog, createDb, eq, mcpServers, mcpTools, policySimulationFlips, rateLimits, runMigrations, sapBusinessReadTools, type Db } from "@regulait/db";
import { buildApp } from "./app.js";
import { replayCounterFor, runRuleSimulation } from "./policy-simulation.js";
import { relaxStrictAdmissionForTest } from "./testing/strict-admission.js";
import { backdated } from "./testing/backdated-audit.js";

/**
 * ADR-0230 A2 (lane N-SAP, P19 follow-up) — A SIMULATED WRITE-ONLY LIMIT COUNTS WRITES ONLY.
 *
 * The replay counter had no tool-kind dimension, so a replayed write-only limit counted every allowed call in its
 * window and over-counted. It now applies the live counter's own predicate (`writeOnlyCountsSql`).
 *
 * PASS CRITERIA, WRITTEN BEFORE THE RUN (M-023):
 *  1. A write-only limit proposed at 1 call per hour, replayed over a read R, a write W1 (+10 min) and a write W2
 *     (+20 min): only W2 is newly denied. Before the fix, W1 was denied too, because R was counted.
 *  2. The single-row counter answers the same: before W1 it counts 1 call, but 0 write calls.
 *  3. On an SAP business server the read counts as a write (every tool is a write), unless an admin confirmed it on
 *     the read allow-list.
 *
 * Deterministic, PAN-free names (#1303, #1321): no random digits in a tool argument; the run suffix is letters only.
 */

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const RUN = Array.from({ length: 6 }, () => "abcdefghijklmnopqrstuvwxyz"[Math.floor(Math.random() * 26)]).join("");
const BOOT = `adr0230-wo-boot-${RUN}`;
const AUTH = { authorization: `Bearer ${BOOT}` };
const READ = `wo_read_${RUN}`;
const WRITE = `wo_write_${RUN}`;
const MIN = 60_000;
const HOUR = 60 * MIN;

let db: Db;
let app: ReturnType<typeof buildApp>;
let restoreStrictAdmission: (() => Promise<void>) | undefined;
let userId: string;
let serverId: string;
let limitId: string;
let candidateVersionId: string;
const ids = { R: "", W1: "", W2: "" };

async function recordAllowedCall(toolName: string, when: Date): Promise<string> {
  const [row] = await backdated(db)
    .insert(auditLog)
    .values({
      userId,
      objectType: "mcp_tool",
      objectId: serverId,
      serverId,
      toolName,
      effect: "allow",
      ruleId: "adr0230-wo-recorded-allow",
      ruleChain: [],
      reason: "a recorded governed call, replayed below",
      at: when,
    })
    .returning({ id: auditLog.id });
  return row!.id;
}

async function simulate() {
  const out = await runRuleSimulation(db, {
    ruleVersionId: candidateVersionId,
    windowDays: 1,
    rowCap: 100,
    scope: { allowed: true, ruleId: "test", reason: "test", userIds: [userId] },
    requestedByUserId: null,
  });
  if (!out.ok || out.incomplete) throw new Error(`simulation did not complete: ${JSON.stringify(out)}`);
  const flips = await db.select().from(policySimulationFlips).where(eq(policySimulationFlips.simulationId, out.simulation.id));
  return { sim: out.simulation, flips };
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  restoreStrictAdmission = await relaxStrictAdmissionForTest(db);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "a".repeat(64) });

  const u = await app.inject({ method: "POST", url: "/v1/users", headers: AUTH, payload: { email: `adr0230-wo-${RUN}@example.com`, displayName: `WO ${RUN}` } });
  expect(u.statusCode, u.body).toBe(201);
  userId = u.json().id;
  const s = await app.inject({ method: "POST", url: "/v1/servers", headers: AUTH, payload: { name: `wo-server-${RUN}`, url: "http://127.0.0.1:9/" } });
  expect(s.statusCode, s.body).toBe(201);
  serverId = s.json().id;
  for (const [name, kind] of [[READ, "read"], [WRITE, "write"]] as const) {
    const t = await app.inject({ method: "POST", url: `/v1/servers/${serverId}/tools`, headers: AUTH, payload: { name, kind } });
    expect(t.statusCode, t.body).toBeLessThan(300);
    const g = await app.inject({ method: "POST", url: "/v1/grants/tools", headers: AUTH, payload: { userId, serverId, toolName: name, mode: "readwrite" } });
    expect(g.statusCode, g.body).toBeLessThan(300);
  }
  // the live limit covers the whole server and is generous, so every recorded call was genuinely allowed; it is made
  // write-only the way the SAP mark seeds it (the rule API has no write-only create yet, PENDING P19)
  const lim = await app.inject({ method: "POST", url: "/v1/rules/rate-limits", headers: AUTH, payload: { userId, serverId, maxCalls: 1000, windowSeconds: 3600 } });
  expect(lim.statusCode, lim.body).toBe(201);
  limitId = lim.json().id;
  await db.update(rateLimits).set({ writeOnly: true }).where(eq(rateLimits.id, limitId));
  const v = await app.inject({ method: "POST", url: `/v1/config-versions/rate_limit/${limitId}`, headers: AUTH, payload: { body: { maxCalls: 1, windowSeconds: 3600 } } });
  expect(v.statusCode, v.body).toBe(201);
  candidateVersionId = v.json().version.id;

  const t0 = Date.now() - 5 * HOUR;
  ids.R = await recordAllowedCall(READ, new Date(t0));
  ids.W1 = await recordAllowedCall(WRITE, new Date(t0 + 10 * MIN));
  ids.W2 = await recordAllowedCall(WRITE, new Date(t0 + 20 * MIN));
});

afterAll(async () => {
  await restoreStrictAdmission?.();
  await app.close();
});

const counterBefore = (rowId: string, writeOnly: boolean) =>
  replayCounterFor(db, rowId)({
    limitId,
    userId,
    serverId,
    toolName: null,
    windowSeconds: 3600,
    writeOnly,
    maxCalls: 1,
    from: new Date(0),
    to: new Date(0),
  });

describe("ADR-0230 A2: a replayed write-only limit counts write calls only", () => {
  it("1 write an hour over R, W1 (+10 min), W2 (+20 min): only W2 is newly denied", async () => {
    const { sim, flips } = await simulate();
    expect(sim.considered).toBe(3);
    expect(sim.newlyDenied).toBe(1);
    expect(sim.indeterminate).toBe(0);
    expect(flips.map((f) => f.auditLogId)).toEqual([ids.W2]);
    expect(flips[0]!.decisionRuleId).toBe(limitId);
  });

  it("the single-row counter: before W1 there is 1 call but 0 writes; before W2, 1 write", async () => {
    expect(await counterBefore(ids.W1, false)).toBe(1);
    expect(await counterBefore(ids.W1, true)).toBe(0);
    expect(await counterBefore(ids.W2, true)).toBe(1);
  });

  it("on an SAP business server the read counts as a write, unless it is a confirmed read", async () => {
    await db.update(mcpServers).set({ systemClass: "sap_business" }).where(eq(mcpServers.id, serverId));
    try {
      expect(await counterBefore(ids.W1, true)).toBe(1);
      const [read] = await db.select({ id: mcpTools.id }).from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, READ)));
      await db.insert(sapBusinessReadTools).values({ toolId: read!.id, definitionDigest: "0".repeat(64), confirmedByUserId: null });
      expect(await counterBefore(ids.W1, true)).toBe(0);
    } finally {
      await db.update(mcpServers).set({ systemClass: null }).where(eq(mcpServers.id, serverId));
    }
  });
});
