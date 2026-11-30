-- E21 (3), ADR-0356 amendment (lane N-PM): a PM-triggered workflow's work item is told when the workflow is
-- compensating (ADR-0340: a cancel or a denial undoing the steps already taken), once, as its own write-back kind.
-- Hand-authored (never drizzle-kit generate). Re-runnable: the constraint is dropped if present and added again. The
-- file name sorts right after `pm_write_backs.sql` (byte order: '.' < '_'), which creates the table and the CHECK it
-- widens. It reads and writes no rows, so no migration context is entered, and it changes no policy.

ALTER TABLE "pm_write_backs" DROP CONSTRAINT IF EXISTS "pm_write_backs_kind_ck";
--> statement-breakpoint
ALTER TABLE "pm_write_backs" ADD CONSTRAINT "pm_write_backs_kind_ck"
  CHECK ("kind" IN ('started', 'signoff_request', 'approval', 'pr_link', 'compensating', 'outcome'));
