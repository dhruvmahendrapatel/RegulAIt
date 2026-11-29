/**
 * ADR-0234 (amendment: the cost import tables), ADR-0322 §7 follow-up, PENDING §0 E39(c): row-level security on
 * `cost_import_batches` and `imported_cost_lines` (migration `rls_cost_import_tables`).
 *
 * The isolation this proves:
 *   - both tables are ENABLED and FORCED;
 *   - a plain app connection and the request-only reasons see and write nothing;
 *   - a non-admin principal reads only its own lines and the batches that hold them, and writes nothing;
 *   - the admin principal, the scheduled sweep (`system_task`) and `migration` reach every row;
 *   - `approval_maintenance` (the governance monitor re-run inside a decision) reads every row and writes none;
 *   - end to end, the self-scoped consolidated read shows the caller's own imported line and own batch's vendor, and
 *     nothing of another person's.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { costImportBatches, createDb, inArray, runMigrations, sql, type Db } from "@regulait/db";
import { buildApp } from "./app.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const BOOT = "rls-cost-imports-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const RUN = Date.now();
const VENDOR_A = `rls-cost-a-${RUN}`;
const VENDOR_B = `rls-cost-b-${RUN}`;
const AMOUNT_A = 4321.5;
const AMOUNT_B = 8765.25;

let db: Db;
let app: ReturnType<typeof buildApp>;
const restores: Array<() => Promise<void>> = [];
let ADMIN_ID = "";
let MEMBER_A = "";
let MEMBER_B = "";
let MEMBER_A_KEY = { authorization: "" };
const batchIds: string[] = [];

interface Scope {
  reason?: string;
  userId?: string;
}
type Counts = { lines: number; batches: number };

/** count the test's own rows as the app role, under `scope` */
const countAs = (scope: Scope): Promise<Counts> =>
  db.transaction(async (tx) => {
    await tx.execute(sql`select set_config('role', 'regulait_app', true)`);
    if (scope.reason) await tx.execute(sql`select set_config('regulait.system_context', ${scope.reason}, true)`);
    if (scope.userId) await tx.execute(sql`select set_config('regulait.user_id', ${scope.userId}, true)`);
    const r = await tx.execute<Counts>(sql`select
      (select count(*)::int from imported_cost_lines where vendor in (${VENDOR_A}, ${VENDOR_B})) as lines,
      (select count(*)::int from cost_import_batches where vendor in (${VENDOR_A}, ${VENDOR_B})) as batches`);
    return r.rows[0]!;
  });

/** try one write as the app role under `scope`; null on success, the error text otherwise */
const writeAs = (scope: Scope, write: "insert_batch" | "update_line" | "delete_line"): Promise<string | null> =>
  db
    .transaction(async (tx) => {
      await tx.execute(sql`select set_config('role', 'regulait_app', true)`);
      if (scope.reason) await tx.execute(sql`select set_config('regulait.system_context', ${scope.reason}, true)`);
      if (scope.userId) await tx.execute(sql`select set_config('regulait.user_id', ${scope.userId}, true)`);
      if (write === "insert_batch") {
        await tx.execute(sql`insert into cost_import_batches
          (adapter, vendor, format, mode, status, payload_sha256, refusals, summary, rule_id, reason)
          values ('generic_csv', ${VENDOR_A}, 'csv', 'dry_run', 'planned', ${`rls-write-${RUN}-${Math.random()}`},
                  '[]'::jsonb, '{}'::jsonb, 'test', 'rls write probe')`);
        return;
      }
      // an UPDATE or DELETE the policy filters out touches zero rows rather than raising: report that as refused
      const r =
        write === "update_line"
          ? await tx.execute(sql`update imported_cost_lines set cost_center = 'probe' where vendor = ${VENDOR_A} returning id`)
          : await tx.execute(sql`delete from imported_cost_lines where vendor = ${VENDOR_A} returning id`);
      if (r.rows.length === 0) throw new Error("no row visible to the write (row-level security)");
      // never keep the probe's effect
      throw new Error("ROLLBACK_PROBE");
    })
    .then(
      () => null,
      (e: unknown) => {
        const err = e as { message?: string; cause?: { message?: string } };
        const msg = String(err?.cause?.message ?? err?.message);
        return msg === "ROLLBACK_PROBE" ? null : msg;
      },
    );

async function seedBatch(vendor: string, userId: string, amount: number): Promise<void> {
  const [b] = await db
    .insert(costImportBatches)
    .values({
      adapter: "generic_csv",
      vendor,
      format: "csv",
      mode: "apply",
      status: "applied",
      payloadSha256: `rls-${vendor}`,
      rowsParsed: 1,
      rowsAccepted: 1,
      refusals: [],
      summary: {},
      ruleId: "test",
      reason: "rls cost import fixture",
      appliedAt: new Date(),
    })
    .returning({ id: costImportBatches.id });
  batchIds.push(b!.id);
  const end = new Date(Date.now() - 3600_000);
  const start = new Date(end.getTime() - 3600_000);
  await db.execute(sql`insert into imported_cost_lines
    (batch_id, vendor, adapter, source_row, account_ref, account_key, resolved_user_id, resolution_method,
     resolution_detail, period_start, period_end, amount, currency, billing_kind)
    values (${b!.id}, ${vendor}, 'generic_csv', 1, ${`${vendor}@example.com`}, ${`${vendor}@example.com`}, ${userId},
            'exact_email', 'fixture', ${start.toISOString()}::timestamptz, ${end.toISOString()}::timestamptz,
            ${amount}, 'USD', 'usage')`);
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT });
  restores.push(await relaxIdentityForTest(db, { mfaRequired: "off" }));
  const mk = async (tag: string, isAdmin: boolean) => {
    const r = await app.inject({
      method: "POST",
      url: "/v1/users",
      headers: AUTH,
      payload: { email: `rls-cost-${tag}-${RUN}@example.com`, displayName: `rls cost ${tag}`, ...(isAdmin ? { isAdmin: true } : {}) },
    });
    expect(r.statusCode, r.body).toBe(201);
    return r.json().id as string;
  };
  ADMIN_ID = await mk("admin", true);
  MEMBER_A = await mk("member-a", false);
  MEMBER_B = await mk("member-b", false);
  const key = await app.inject({ method: "POST", url: `/v1/users/${MEMBER_A}/keys`, headers: AUTH, payload: { name: "rls-cost-a" } });
  expect(key.statusCode, key.body).toBe(201);
  MEMBER_A_KEY = { authorization: `Bearer ${key.json().token}` };
  await seedBatch(VENDOR_A, MEMBER_A, AMOUNT_A);
  await seedBatch(VENDOR_B, MEMBER_B, AMOUNT_B);
});

afterAll(async () => {
  try {
    // the lines cascade with their batch
    if (batchIds.length) await db.delete(costImportBatches).where(inArray(costImportBatches.id, batchIds));
    for (const r of restores.reverse()) await r();
  } finally {
    await app?.close();
    await db?.$client.end();
  }
});

describe("ADR-0234: row-level security on the cost import tables", () => {
  it("both tables have row-level security ENABLED and FORCED", async () => {
    const r = await db.execute(sql`
      select relname, relrowsecurity as on, relforcerowsecurity as forced from pg_class
       where relnamespace = 'public'::regnamespace and relkind = 'r'
         and relname in ('cost_import_batches', 'imported_cost_lines') order by relname`);
    expect(r.rows).toEqual([
      { relname: "cost_import_batches", on: true, forced: true },
      { relname: "imported_cost_lines", on: true, forced: true },
    ]);
  });

  it("NEGATIVE: a plain app connection and the request-only reasons see nothing", async () => {
    const none = { lines: 0, batches: 0 };
    expect(await countAs({})).toEqual(none);
    for (const reason of ["public_ingest", "credential_request", "pm_sync", "authenticate", "audit_verify"]) {
      expect(await countAs({ reason }), reason).toEqual(none);
    }
  });

  it("a non-admin principal reads only its own lines and the batch that holds them", async () => {
    expect(await countAs({ userId: MEMBER_A })).toEqual({ lines: 1, batches: 1 });
    expect(await countAs({ userId: MEMBER_B })).toEqual({ lines: 1, batches: 1 });
    // and which ones: A never sees B's vendor
    const seen = await db.transaction(async (tx) => {
      await tx.execute(sql`select set_config('role', 'regulait_app', true)`);
      await tx.execute(sql`select set_config('regulait.user_id', ${MEMBER_A}, true)`);
      const l = await tx.execute<{ vendor: string }>(sql`select vendor from imported_cost_lines where vendor in (${VENDOR_A}, ${VENDOR_B})`);
      const b = await tx.execute<{ vendor: string }>(sql`select vendor from cost_import_batches where vendor in (${VENDOR_A}, ${VENDOR_B})`);
      return { lines: l.rows.map((x) => x.vendor), batches: b.rows.map((x) => x.vendor) };
    });
    expect(seen).toEqual({ lines: [VENDOR_A], batches: [VENDOR_A] });
  });

  it("the admin principal, the sweep, migration and approval_maintenance reach every row", async () => {
    const all = { lines: 2, batches: 2 };
    expect(await countAs({ reason: "migration" })).toEqual(all);
    expect(await countAs({ userId: ADMIN_ID })).toEqual(all);
    expect(await countAs({ reason: "system_task" })).toEqual(all);
    expect(await countAs({ reason: "approval_maintenance", userId: MEMBER_A })).toEqual(all);
  });

  it("NEGATIVE: only an admin principal, the sweep and migration can write", async () => {
    const refused = [
      {},
      { reason: "public_ingest" },
      { reason: "credential_request" },
      { userId: MEMBER_A },
      { reason: "approval_maintenance", userId: MEMBER_A },
    ];
    for (const scope of refused) {
      expect(await writeAs(scope, "insert_batch"), JSON.stringify(scope)).toMatch(/row-level security/);
      expect(await writeAs(scope, "update_line"), JSON.stringify(scope)).toMatch(/row-level security/);
      expect(await writeAs(scope, "delete_line"), JSON.stringify(scope)).toMatch(/row-level security/);
    }
    for (const scope of [{ userId: ADMIN_ID }, { reason: "system_task" }, { reason: "migration" }]) {
      expect(await writeAs(scope, "update_line"), JSON.stringify(scope)).toBeNull();
      expect(await writeAs(scope, "insert_batch"), JSON.stringify(scope)).toBeNull();
    }
    // the probes rolled back or were throwaway dry runs: the fixture is unchanged
    const after = await db.execute<{ cc: string | null }>(sql`select cost_center as cc from imported_cost_lines where vendor = ${VENDOR_A}`);
    expect(after.rows).toEqual([{ cc: null }]);
    await db.execute(sql`delete from cost_import_batches where vendor = ${VENDOR_A} and mode = 'dry_run'`);
  });

  it("end to end: the self-scoped consolidated read shows the caller's own line and vendor, and nobody else's", async () => {
    const r = await app.inject({ method: "GET", url: `/v1/users/${MEMBER_A}/cost-consolidated`, headers: MEMBER_A_KEY });
    expect(r.statusCode, r.body).toBe(200);
    const body = r.json() as { subjects: unknown[]; staleness: { vendors: Array<{ vendor: string }> } };
    const subjects = JSON.stringify(body.subjects);
    expect(subjects).toContain(String(AMOUNT_A));
    expect(subjects).not.toContain(String(AMOUNT_B));
    const vendors = body.staleness.vendors.map((v) => v.vendor);
    expect(vendors).toContain(VENDOR_A);
    expect(vendors).not.toContain(VENDOR_B);
    // another person's twin is still the gateway's 403
    const other = await app.inject({ method: "GET", url: `/v1/users/${MEMBER_B}/cost-consolidated`, headers: MEMBER_A_KEY });
    expect(other.statusCode).toBe(403);
  });
});
