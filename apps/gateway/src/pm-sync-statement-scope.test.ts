import { beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createDb, currentRlsScope, runMigrations, type Db, type RlsScope } from "@regulait/db";
import { buildApp } from "./app.js";

/**
 * ADR-0234 PM follow-up (amendment: `pmSyncRoute` scope). The non-admin PM routes run ONLY their PM-table statements
 * (pm_connections, pm_links) under the `pm_sync` principal step. Every other statement of the handler (the run, the
 * decision, users, audit_log) runs as the plain request principal, so row-level security bounds it too and no
 * `pm_connections` row is visible outside the statements that read one.
 *
 * The app gets a recording view of its database: each select, insert and update notes its table and the RLS scope
 * current when the statement was built (inside a `pm(...)` step or not). Shares one DB (fileParallelism off); prefix
 * pmscope-.
 */

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");
const BOOT = "pmscope-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const TABLE_NAME = Symbol.for("drizzle:Name");
const PM_TABLES = new Set(["pm_connections", "pm_links"]);
const TAG = `pmscope-${process.pid}-${Date.now()}`; // unique per run: the suite DB is shared

type Seen = { table: string; scope: RlsScope | undefined };
let seen: Seen[] = [];
const tableName = (t: unknown) => String((t as Record<symbol, unknown>)?.[TABLE_NAME] ?? "?");

/** a view of `db` that records the table and the current RLS scope of each select, insert and update it builds */
function recording(db: Db): Db {
  return new Proxy(db, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (prop === "insert" || prop === "update") {
        return (table: unknown) => {
          seen.push({ table: tableName(table), scope: currentRlsScope() });
          return (value as (t: unknown) => unknown).call(target, table);
        };
      }
      if (prop === "select") {
        return (...args: unknown[]) => {
          const scope = currentRlsScope();
          const builder = (value as (...a: unknown[]) => { from: (t: unknown) => unknown }).apply(target, args);
          const from = builder.from.bind(builder);
          builder.from = (table: unknown) => {
            seen.push({ table: tableName(table), scope });
            return from(table);
          };
          return builder;
        };
      }
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

let app: ReturnType<typeof buildApp>;
let userId: string;
let userAuth: { authorization: string };
let runId: string;

/** the statements the request made as `userId` (the auth hook's own system contexts are not this user's) */
async function statementsOf(request: () => Promise<{ statusCode: number }>, status: number) {
  seen = [];
  const r = await request();
  expect(r.statusCode).toBe(status);
  return seen.filter((s) => s.scope?.kind === "principal" && s.scope.userId === userId);
}

function expectNarrowSteps(statements: Seen[], route: string) {
  const pm = statements.filter((s) => PM_TABLES.has(s.table));
  const other = statements.filter((s) => !PM_TABLES.has(s.table));
  expect(pm.length).toBeGreaterThan(0);
  expect(other.length).toBeGreaterThan(0);
  for (const s of pm) expect(s.scope).toMatchObject({ reason: "pm_sync", path: `pm.route.${route}` });
  for (const s of other) expect({ table: s.table, reason: s.scope?.kind === "principal" ? s.scope.reason : "?" }).toEqual({ table: s.table, reason: undefined });
}

beforeAll(async () => {
  const db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(recording(db), { bootstrapToken: BOOT, dataKey: "e".repeat(64) });
  const u = await app.inject({ method: "POST", headers: AUTH, url: "/v1/users", payload: { email: `${TAG}-user@example.com`, displayName: "pmscope" } });
  userId = u.json().id;
  const k = await app.inject({ method: "POST", headers: AUTH, url: `/v1/users/${userId}/keys`, payload: { name: "pmscope" } });
  userAuth = { authorization: `Bearer ${k.json().token}` };
  const approver = await app.inject({ method: "POST", headers: AUTH, url: "/v1/users", payload: { email: `${TAG}-approver@example.com`, displayName: "pmscope-approver" } });
  const agent = await app.inject({
    method: "POST", headers: AUTH, url: "/v1/agents",
    payload: { name: `${TAG}-worker`, provider: "anthropic", tier: 1, modes: ["execute"] },
  });
  await app.inject({ method: "POST", headers: AUTH, url: "/v1/grants/agents", payload: { userId, agentId: agent.json().id } });
  const conn = await app.inject({
    method: "POST", headers: AUTH, url: "/v1/pm/connections",
    payload: { name: TAG, provider: "mock", project: "PMSCOPE", token: "mock-token" },
  });
  expect(conn.statusCode).toBe(201);
  const run = await app.inject({
    method: "POST", headers: userAuth, url: "/v1/runs",
    payload: { graph: { run: "pmscope-run", escalationApproverUserId: approver.json().id, nodes: [{ id: "n1", title: "pmscope work", ownerAgentId: agent.json().id, mode: "execute" }] } },
  });
  expect(run.statusCode).toBe(201);
  runId = run.json().id;
});

describe("ADR-0234 PM follow-up: pm_sync covers only the PM statements of a non-admin route", () => {
  it("POST /v1/runs/:runId/pm-sync: the run read and the audit rows run as the plain principal", async () => {
    const s = await statementsOf(
      () => app.inject({ method: "POST", headers: userAuth, url: `/v1/runs/${runId}/pm-sync`, payload: { connectionName: TAG } }),
      201,
    );
    expectNarrowSteps(s, "run-sync");
    expect(s.filter((x) => x.table === "pm_links" && x.scope).length).toBeGreaterThanOrEqual(3); // read + run link + node link
  });

  it("GET /v1/pm/links: the run read is unstepped; the link and connection reads are stepped", async () => {
    const s = await statementsOf(() => app.inject({ method: "GET", headers: userAuth, url: `/v1/pm/links?runId=${runId}` }), 200);
    expectNarrowSteps(s, "links");
    expect(s.filter((x) => PM_TABLES.has(x.table)).map((x) => x.table).sort()).toEqual(["pm_connections", "pm_links"]);
  });

  it("POST /v1/decisions: the decision insert runs as the principal; the mirror's link work is stepped", async () => {
    const s = await statementsOf(
      () => app.inject({ method: "POST", headers: userAuth, url: "/v1/decisions", payload: { objectType: "run", objectId: runId, decision: "pmscope: ship it" } }),
      201,
    );
    expectNarrowSteps(s, "decision-create");
    expect(s.find((x) => x.table === "decisions")?.scope).toMatchObject({ kind: "principal", userId });
  });

  it("GET /v1/decisions: the decisions and users reads run as the principal; only the mirror-link read is stepped", async () => {
    const s = await statementsOf(
      () => app.inject({ method: "GET", headers: userAuth, url: `/v1/decisions?objectType=run&objectId=${runId}` }),
      200,
    );
    expectNarrowSteps(s, "decision-list");
    expect(s.filter((x) => PM_TABLES.has(x.table)).map((x) => x.table)).toEqual(["pm_links"]);
  });
});
