-- ADR-0328 slice 3a (lane E12): the eval gate for a repetitive-ask cluster. Hand-authored (never drizzle-kit generate).
-- Re-runnable: every statement is idempotent. No function and no trigger.
--   repetitive_ask_cluster_evals   the eval runs measured for a cluster (a join table). The gate reads the newest; the run
--                                  (eval_runs) holds the candidate, its configuration hash, the floors and the result, so
--                                  nothing is copied here. A run belongs to at most one cluster.
-- RLS: deployment-wide configuration behind admin-only routes (ADR-0234 appendix), like the other repetitive-ask tables.

CREATE TABLE IF NOT EXISTS "repetitive_ask_cluster_evals" (
  "cluster_id" uuid NOT NULL REFERENCES "repetitive_ask_clusters"("id") ON DELETE CASCADE,
  "eval_run_id" uuid NOT NULL REFERENCES "eval_runs"("id") ON DELETE CASCADE,
  "requested_by" uuid REFERENCES "users"("id") ON DELETE SET NULL,
  "requested_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "repetitive_ask_cluster_evals_pk" PRIMARY KEY ("cluster_id", "eval_run_id")
);
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "repetitive_ask_cluster_evals_run_uq" ON "repetitive_ask_cluster_evals" ("eval_run_id");
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "repetitive_ask_cluster_evals_cluster_at_idx" ON "repetitive_ask_cluster_evals" ("cluster_id", "requested_at");
