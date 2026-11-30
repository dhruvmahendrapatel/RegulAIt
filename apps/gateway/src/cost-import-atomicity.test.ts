/**
 * CXR-CST-007 (PR #1184 iteration 13): an applied cost import commits its
 * batch, every accepted line chunk and its success audit together. A test-only
 * trigger refuses rows from a chosen CSV line on; the request fails, and nothing of
 * that batch remains, so an exact retry after the fault is removed succeeds
 * once and a second retry is still refused as a duplicate (the guard stays).
 *
 * The trigger fires only for this file's vendor marker and is dropped in a
 * finally block. This file deletes only the batches, lines and audit rows it
 * created.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { and, auditLog, costImportBatches, createDb, eq, importedCostLines, inArray, runMigrations, sql, type Db } from "@regulait/db";

const { buildApp } = await import("./app.js");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");
const BOOT = "cst7-bootstrap-token";
const ADMIN = { authorization: `Bearer ${BOOT}` };
// unique per run, so the payload hash and vendor never meet an earlier run's rows
const RUN = Math.random().toString(36).slice(2, 8);
const VENDOR = `cst7-vendor-${RUN}`;

let db: Db;
let app: ReturnType<typeof buildApp>;

const roster = (rows: number, salt: string) =>
  "email,plan\n" +
  Array.from({ length: rows }, (_, i) => `cst7-${salt}-${RUN}-${i}@example.invalid,business`).join("\n") +
  "\n";

const apply = (content: string) =>
  app.inject({
    method: "POST",
    url: "/v1/cost-imports",
    headers: ADMIN,
    payload: {
      adapter: "seat_roster",
      format: "csv",
      mode: "apply",
      content,
      source: "cst7.csv",
      config: { seatPriceUsd: 19, vendor: VENDOR, periodStart: "2026-07-01", periodEnd: "2026-08-01", planColumn: "plan" },
    },
  });

async function vendorState() {
  const batches = await db
    .select({ id: costImportBatches.id, status: costImportBatches.status, rowsAccepted: costImportBatches.rowsAccepted })
    .from(costImportBatches)
    .where(eq(costImportBatches.vendor, VENDOR));
  const ids = batches.map((b) => b.id);
  const lines = ids.length
    ? await db.select({ batchId: importedCostLines.batchId }).from(importedCostLines).where(inArray(importedCostLines.batchId, ids))
    : [];
  const applied = ids.length
    ? await db
        .select({ id: auditLog.id })
        .from(auditLog)
        .where(and(inArray(auditLog.objectId, ids), eq(auditLog.effect, "allow")))
    : [];
  return { batches, lines: lines.length, appliedAudits: applied.length };
}

async function withChunkFault<T>(failFromSourceRow: number, fn: () => Promise<T>): Promise<T> {
  await db.execute(sql.raw(`
    CREATE FUNCTION public.cst7_fault() RETURNS trigger LANGUAGE plpgsql
      SET search_path = pg_catalog, public, pg_temp AS $$
    BEGIN
      IF NEW.vendor = '${VENDOR}' AND NEW.source_row >= ${failFromSourceRow} THEN
        RAISE EXCEPTION 'cst7 injected chunk failure';
      END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER cst7_fault BEFORE INSERT ON imported_cost_lines
      FOR EACH ROW EXECUTE FUNCTION public.cst7_fault();`));
  try {
    return await fn();
  } finally {
    await db.execute(sql.raw(`DROP TRIGGER IF EXISTS cst7_fault ON imported_cost_lines; DROP FUNCTION IF EXISTS public.cst7_fault();`));
  }
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT });
});

afterAll(async () => {
  const ids = (await vendorState()).batches.map((b) => b.id);
  if (ids.length) {
    await db.delete(importedCostLines).where(inArray(importedCostLines.batchId, ids));
    await db.delete(auditLog).where(inArray(auditLog.objectId, ids));
    await db.delete(costImportBatches).where(inArray(costImportBatches.id, ids));
  }
});

describe("CXR-CST-007 — an applied import is all or nothing", () => {
  it("a failed second chunk (row 501 of 501) leaves no batch, no lines and no success audit; the exact retry then succeeds once", async () => {
    const content = roster(501, "mid");
    // source_row is the CSV line number (header = line 1), so data row 501 is line 502: the first and only line
    // of the second 500-row chunk. The whole first chunk has already been inserted when it fails.
    const failed = await withChunkFault(502, () => apply(content));
    expect(failed.statusCode).toBe(500);
    expect(await vendorState()).toEqual({ batches: [], lines: 0, appliedAudits: 0 });

    const retry = await apply(content);
    expect(retry.statusCode).toBe(201);
    expect(retry.json().rowsAccepted).toBe(501);
    const after = await vendorState();
    expect(after.batches).toEqual([{ id: retry.json().importId, status: "applied", rowsAccepted: 501 }]);
    expect(after.lines).toBe(501);
    expect(after.appliedAudits).toBe(1);

    // the double-count guard is unchanged: the same bytes again are refused
    const again = await apply(content);
    expect(again.statusCode).toBe(409);
    expect(again.json()).toMatchObject({ error: "duplicate_import", duplicateOf: retry.json().importId });
  });

  it("a failed first chunk leaves nothing either", async () => {
    const content = roster(3, "first");
    const before = (await vendorState()).batches.length;
    const failed = await withChunkFault(2, () => apply(content));
    expect(failed.statusCode).toBe(500);
    expect((await vendorState()).batches.length).toBe(before);
  });
});
