-- ADR-0347 slice 2 (lane E28): a memory write the scan flags is quarantined instead of refused. Re-runnable.
-- The row is the finding an admin reviews (AGENT_MEMORY_QUARANTINE_MACHINE in @regulait/shared): release writes the
-- text into its store, purge destroys it, the expiry sweep closes one nobody decided in time. Every final state clears
-- `content`. Nothing in this table is ever supplied to a model. Admin-only under row-level security: a writer may
-- insert its own held row and read nothing back.
CREATE TABLE IF NOT EXISTS "agent_memory_quarantine" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "store" text NOT NULL,
  "project_id" uuid REFERENCES "projects"("id") ON DELETE CASCADE,
  "builder_agent_id" uuid REFERENCES "builder_agents"("id") ON DELETE CASCADE,
  "context_key" text,
  "base_revision" integer,
  "content" text,
  "requested_ttl_hours" integer,
  "written_by_user_id" uuid REFERENCES "users"("id") ON DELETE SET NULL,
  "written_by_team_id" uuid REFERENCES "teams"("id") ON DELETE SET NULL,
  "source_artifact_id" uuid,
  -- point-in-time provenance, FK-free like project_context_items' (ADR-0200 exception: evidence of who wrote what)
  "produced_by_run_id" uuid,
  "produced_by_node_id" text,
  "produced_by_agent_id" uuid,
  -- point-in-time, counts-only scan result (ADR-0200 exception: append-only evidence, never the text)
  "scan_hits" jsonb NOT NULL,
  "scan_version" text NOT NULL,
  "status" text DEFAULT 'held' NOT NULL,
  "held_until" timestamp with time zone DEFAULT now() + interval '72 hours' NOT NULL,
  "decided_by_user_id" uuid REFERENCES "users"("id") ON DELETE SET NULL,
  "decided_at" timestamp with time zone,
  -- the row release wrote, in whichever store (FK-free: two possible tables, and the sweep may delete it)
  "released_item_id" uuid,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "agent_memory_quarantine_store_check" CHECK ("store" IN ('project_context', 'builder_agent_memory')),
  CONSTRAINT "agent_memory_quarantine_status_check" CHECK ("status" IN ('held', 'released', 'purged', 'expired')),
  CONSTRAINT "agent_memory_quarantine_target_check" CHECK (
    ("store" = 'project_context' AND "project_id" IS NOT NULL AND "context_key" IS NOT NULL AND "builder_agent_id" IS NULL)
    OR ("store" = 'builder_agent_memory' AND "builder_agent_id" IS NOT NULL AND "project_id" IS NULL AND "context_key" IS NULL)
  ),
  CONSTRAINT "agent_memory_quarantine_content_check" CHECK (("status" = 'held') = ("content" IS NOT NULL)),
  CONSTRAINT "agent_memory_quarantine_ttl_check" CHECK ("requested_ttl_hours" IS NULL OR "requested_ttl_hours" BETWEEN 1 AND 8760)
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "agent_memory_quarantine_status_idx" ON "agent_memory_quarantine" USING btree ("status", "created_at");
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "agent_memory_quarantine_project_idx" ON "agent_memory_quarantine" USING btree ("project_id");
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "agent_memory_quarantine_agent_idx" ON "agent_memory_quarantine" USING btree ("builder_agent_id");
--> statement-breakpoint
-- the guard: identity and evidence never change; status moves only along the machine (held -> released | purged |
-- expired), and a final row never changes again, except that a deleted user or team is unlinked (ON DELETE SET NULL)
CREATE OR REPLACE FUNCTION "agent_memory_quarantine_guard"() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NEW."id" IS DISTINCT FROM OLD."id"
     OR NEW."store" IS DISTINCT FROM OLD."store"
     OR NEW."project_id" IS DISTINCT FROM OLD."project_id"
     OR NEW."builder_agent_id" IS DISTINCT FROM OLD."builder_agent_id"
     OR NEW."context_key" IS DISTINCT FROM OLD."context_key"
     OR NEW."base_revision" IS DISTINCT FROM OLD."base_revision"
     OR NEW."requested_ttl_hours" IS DISTINCT FROM OLD."requested_ttl_hours"
     OR (NEW."written_by_user_id" IS DISTINCT FROM OLD."written_by_user_id" AND NEW."written_by_user_id" IS NOT NULL)
     OR (NEW."written_by_team_id" IS DISTINCT FROM OLD."written_by_team_id" AND NEW."written_by_team_id" IS NOT NULL)
     OR NEW."source_artifact_id" IS DISTINCT FROM OLD."source_artifact_id"
     OR NEW."produced_by_run_id" IS DISTINCT FROM OLD."produced_by_run_id"
     OR NEW."produced_by_node_id" IS DISTINCT FROM OLD."produced_by_node_id"
     OR NEW."produced_by_agent_id" IS DISTINCT FROM OLD."produced_by_agent_id"
     OR NEW."scan_hits" IS DISTINCT FROM OLD."scan_hits"
     OR NEW."scan_version" IS DISTINCT FROM OLD."scan_version"
     OR NEW."held_until" IS DISTINCT FROM OLD."held_until"
     OR NEW."created_at" IS DISTINCT FROM OLD."created_at"
     OR (OLD."status" <> 'held' AND (
       NEW."status" IS DISTINCT FROM OLD."status"
       OR NEW."content" IS DISTINCT FROM OLD."content"
       OR NEW."decided_at" IS DISTINCT FROM OLD."decided_at"
       OR NEW."released_item_id" IS DISTINCT FROM OLD."released_item_id"
       OR (NEW."decided_by_user_id" IS DISTINCT FROM OLD."decided_by_user_id" AND NEW."decided_by_user_id" IS NOT NULL)))
     OR (OLD."status" = 'held' AND NEW."status" = 'held' AND (
       NEW."content" IS DISTINCT FROM OLD."content"
       OR NEW."decided_at" IS NOT NULL
       OR NEW."decided_by_user_id" IS NOT NULL
       OR NEW."released_item_id" IS NOT NULL))
     -- only the machine's own moves (AGENT_MEMORY_QUARANTINE_MACHINE); a decision records its time
     OR (OLD."status" = 'held' AND NEW."status" <> 'held' AND (
       NEW."status" NOT IN ('released', 'purged', 'expired')
       OR NEW."decided_at" IS NULL
       OR (NEW."status" <> 'released' AND NEW."released_item_id" IS NOT NULL))) THEN
    RAISE EXCEPTION 'an agent_memory_quarantine row moves only along its machine, keeps its evidence, and never changes once final (ADR-0347)' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS "agent_memory_quarantine_guard" ON "agent_memory_quarantine";
--> statement-breakpoint
CREATE TRIGGER "agent_memory_quarantine_guard" BEFORE UPDATE ON "agent_memory_quarantine"
  FOR EACH ROW EXECUTE FUNCTION "agent_memory_quarantine_guard"();
--> statement-breakpoint
DROP TRIGGER IF EXISTS "agent_memory_quarantine_no_truncate" ON public."agent_memory_quarantine";
--> statement-breakpoint
CREATE TRIGGER "agent_memory_quarantine_no_truncate" BEFORE TRUNCATE ON public."agent_memory_quarantine"
  FOR EACH STATEMENT EXECUTE FUNCTION public.regulait_refuse_truncate();
--> statement-breakpoint
ALTER TABLE "agent_memory_quarantine" ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE "agent_memory_quarantine" FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
DROP POLICY IF EXISTS "agent_memory_quarantine_select" ON "agent_memory_quarantine";
--> statement-breakpoint
CREATE POLICY "agent_memory_quarantine_select" ON "agent_memory_quarantine" FOR SELECT
  USING ((SELECT regulait_rls_is_admin()) OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration']));
--> statement-breakpoint
DROP POLICY IF EXISTS "agent_memory_quarantine_insert" ON "agent_memory_quarantine";
--> statement-breakpoint
CREATE POLICY "agent_memory_quarantine_insert" ON "agent_memory_quarantine" FOR INSERT
  WITH CHECK (
    (SELECT regulait_rls_is_admin())
    OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration'])
    OR ("status" = 'held' AND "written_by_user_id" = (SELECT regulait_rls_user_id()))
  );
--> statement-breakpoint
DROP POLICY IF EXISTS "agent_memory_quarantine_update" ON "agent_memory_quarantine";
--> statement-breakpoint
CREATE POLICY "agent_memory_quarantine_update" ON "agent_memory_quarantine" FOR UPDATE
  USING ((SELECT regulait_rls_is_admin()) OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration']))
  WITH CHECK ((SELECT regulait_rls_is_admin()) OR (SELECT regulait_rls_system_reason()) = ANY (ARRAY['system_task', 'migration']));
--> statement-breakpoint
DROP POLICY IF EXISTS "agent_memory_quarantine_delete" ON "agent_memory_quarantine";
--> statement-breakpoint
CREATE POLICY "agent_memory_quarantine_delete" ON "agent_memory_quarantine" FOR DELETE
  USING ((SELECT regulait_rls_system_reason()) = 'migration');
