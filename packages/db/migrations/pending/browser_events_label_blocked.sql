-- Pending migration browser_events_label_blocked (numbered at merge, ADR-0252). ADR-0363 amendment (E44): the managed
-- browser extension refuses a file a person attaches on a governed site when its sensitivity label (or encrypted or
-- unreadable content) is not allowed, and records it as a `label_blocked` breach event (code `sensitivity_label`; the
-- code CHECK already admits it). Only the kind CHECK widens; no column, table or row changes. Hand-authored (never
-- drizzle-kit generate). Re-runnable: both statements are idempotent.

ALTER TABLE "browser_events" DROP CONSTRAINT IF EXISTS "browser_events_kind_check";
--> statement-breakpoint
ALTER TABLE "browser_events" ADD CONSTRAINT "browser_events_kind_check" CHECK ("kind" IN ('site_blocked', 'account_blocked', 'dlp_blocked', 'label_blocked'));
