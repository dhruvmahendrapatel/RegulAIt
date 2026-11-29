-- ADR-0234 (amendment: the cost import tables) and ADR-0322 §7 follow-up (#861 review): row-level security on the
-- ADR-0069 import surface, `cost_import_batches` and `imported_cost_lines`. PENDING §0 E39(c).
-- Hand-authored (never drizzle-kit generate). Re-runnable: every statement is idempotent. No new functions, no new
-- system reasons, no data change.
--
-- Who reaches the two tables, and why (every path was inventoried against the gateway's readers and writers):
--   an active admin principal   every import, mapping, reconciliation, adoption and cost-outcome route (all ADMIN):
--                               read and write. `bootstrap_admin` is admitted through regulait_rls_is_admin().
--   system_task                 the scheduled reconciliation, the vendor-usage pull sweep (ADR-0322) and the
--                               governance monitor's spend pass: read and write.
--   migration                   a later migration that touches these rows: read and write.
--   approval_maintenance        READ ONLY. A remediation decision re-runs the governance monitor after commit, inside
--                               the decide step (principal + approval_maintenance). The spend-budget rules sum every
--                               user's imported spend; without this the monitor would see only the decider's own lines
--                               and resolve other people's open imported-spend alerts. Same precedent as
--                               pm_connections (0378).
--   the principal, own lines    READ ONLY. The two self-scoped NON_ADMIN routes (`GET /v1/users/:id/cost-consolidated`
--                               and `GET /v1/users/:id/spend-budget`) read the caller's own lines
--                               (resolved_user_id = the principal) and the batches that hold them (the spend-budget
--                               read joins `status = 'applied'`; the consolidated read reports batch freshness).
-- Everything else, a plain `regulait_app` connection with no setting, `public_ingest`, `credential_request`,
-- `pm_sync`, `authenticate` and the rest, sees and writes nothing. Foreign-key actions (a user's deletion setting
-- resolved_user_id to NULL, a budget alert's batch reference) run as referential-integrity checks, which row-level
-- security does not filter.
--
-- The batch read admits a batch holding one of the principal's own lines through an EXISTS on imported_cost_lines.
-- That subquery is itself filtered by the lines' policy, which never reads cost_import_batches, so there is no policy
-- recursion; it uses imported_cost_lines_batch_idx.

ALTER TABLE "cost_import_batches" ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE "cost_import_batches" FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE "imported_cost_lines" ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE "imported_cost_lines" FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
DROP POLICY IF EXISTS imported_cost_lines_all ON "imported_cost_lines";
--> statement-breakpoint
CREATE POLICY imported_cost_lines_all ON "imported_cost_lines" FOR ALL
  USING (
    (SELECT regulait_rls_is_admin())
    OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration'])
  )
  WITH CHECK (
    (SELECT regulait_rls_is_admin())
    OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration'])
  );
--> statement-breakpoint
DROP POLICY IF EXISTS imported_cost_lines_read ON "imported_cost_lines";
--> statement-breakpoint
CREATE POLICY imported_cost_lines_read ON "imported_cost_lines" FOR SELECT
  USING (
    (SELECT regulait_rls_system_reason()) = 'approval_maintenance'
    OR "resolved_user_id" = (SELECT regulait_rls_user_id())
  );
--> statement-breakpoint
DROP POLICY IF EXISTS cost_import_batches_all ON "cost_import_batches";
--> statement-breakpoint
CREATE POLICY cost_import_batches_all ON "cost_import_batches" FOR ALL
  USING (
    (SELECT regulait_rls_is_admin())
    OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration'])
  )
  WITH CHECK (
    (SELECT regulait_rls_is_admin())
    OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration'])
  );
--> statement-breakpoint
DROP POLICY IF EXISTS cost_import_batches_read ON "cost_import_batches";
--> statement-breakpoint
CREATE POLICY cost_import_batches_read ON "cost_import_batches" FOR SELECT
  USING (
    (SELECT regulait_rls_system_reason()) = 'approval_maintenance'
    OR EXISTS (
      SELECT 1 FROM "imported_cost_lines" l
       WHERE l."batch_id" = "cost_import_batches"."id"
         AND l."resolved_user_id" = (SELECT regulait_rls_user_id())
    )
  );
