/**
 * ADR-0251 P-01b — the latency the MCP hard-window recheck adds to an allowed tool call, measured, not assumed.
 *
 * Skipped unless REGULAIT_BENCH=1 (a measurement, not a correctness check; CI runners are noisy). With five binding
 * rate limits on an allowed call, it reports p50 and p95 of `rateRecheck` run in its own transaction (the per-user
 * advisory lock plus the five window counts the decision-row transaction now pays), and asserts its budget.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createDb, eq, mcpServers, mcpTools, rateLimits, runMigrations, toolGrants, users, type Db } from "@regulait/db";
import { governedEvaluate, type GovernedEvaluation } from "./governed-evaluate.js";

const BENCH = process.env.REGULAIT_BENCH === "1";
/** ADR-0251 P-01b (As built): the measured p95 of the recheck with five binding limits, plus headroom */
const RECHECK_P95_BUDGET_MS = 5;
const DATABASE_URL = process.env.DATABASE_URL;
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");
const TOOL = "bench_read";
let db: Db;
let userId = "";
let serverId = "";

const pct = (xs: number[], p: number) => xs.slice().sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor((p / 100) * xs.length))]!;

describe.skipIf(!BENCH)("ADR-0251 P-01b MCP recheck latency (REGULAIT_BENCH=1)", () => {
  beforeAll(async () => {
    db = createDb(DATABASE_URL!);
    await runMigrations(db, migrationsFolder);
    const [u] = await db.insert(users).values({ email: `bench-mcp-${Date.now()}@example.com`, displayName: "Bench" }).returning();
    userId = u!.id;
    const [s] = await db.insert(mcpServers).values({ name: `bench-mcp-${Date.now()}`, url: "http://127.0.0.1:9/" }).returning();
    serverId = s!.id;
    await db.insert(mcpTools).values({ serverId, name: TOOL, kind: "read" });
    await db.insert(toolGrants).values({ userId, serverId, toolName: TOOL });
    for (let i = 0; i < 5; i++) {
      await db.insert(rateLimits).values({ scope: "user", userId, serverId, toolName: TOOL, maxCalls: 1000, windowSeconds: 60 * (i + 1) });
    }
  });
  afterAll(async () => {
    await db.delete(mcpServers).where(eq(mcpServers.id, serverId));
    await db.delete(users).where(eq(users.id, userId));
  });

  it("the recheck with five binding limits stays within its budget", async () => {
    const ev: GovernedEvaluation = await governedEvaluate(
      db, userId, serverId, { serverId, name: TOOL, kind: "read" }, {}, null, null, undefined, undefined, undefined, undefined, { actor: null },
    );
    expect(ev.decision.effect).toBe("allow");
    const recheck = ev.rateRecheck!;
    expect(recheck).toBeTruthy();
    for (let i = 0; i < 200; i++) await db.transaction((tx) => recheck(tx as unknown as Db));
    const xs: number[] = [];
    for (let i = 0; i < 2000; i++) {
      const t = performance.now();
      const d = await db.transaction((tx) => recheck(tx as unknown as Db));
      xs.push(performance.now() - t);
      if (d.effect !== "allow") throw new Error(`bench recheck refused: ${d.ruleId}`);
    }
    const p50 = pct(xs, 50);
    const p95 = pct(xs, 95);
    console.log(`ADR-0251 P-01b MCP recheck latency: five binding limits p50 ${p50.toFixed(2)} ms p95 ${p95.toFixed(2)} ms`);
    expect(p95).toBeLessThan(RECHECK_P95_BUDGET_MS);
  }, 300_000);
});
