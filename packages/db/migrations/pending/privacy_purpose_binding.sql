-- Pending migration privacy_purpose_binding (numbered at merge, ADR-0252). ADR-0224 addendum 2026-12-01, owner decision
-- D-2026-12-01-03 (option C, purpose by binding): `org_settings.privacy_purpose_binding` says where a governed call's
-- purpose comes from while the processing limit is on.
--   use_case (the strict default): a record of processing linked to a use case permits a call only while that use case
--            is approved and, for a model call, names the call's agent among its intended agents (or names none).
--   project  (an audited relaxation, settings_relax step-up): any record on the project, or on any use case linked to
--            it, permits, as before this migration.
-- The existing row takes the strict value too (ADR-0180 first load, no grandfathering). Hand-authored. Re-runnable.
ALTER TABLE "org_settings" ADD COLUMN IF NOT EXISTS "privacy_purpose_binding" text DEFAULT 'use_case' NOT NULL;
--> statement-breakpoint
ALTER TABLE "org_settings" DROP CONSTRAINT IF EXISTS "org_settings_privacy_purpose_binding_check";
--> statement-breakpoint
ALTER TABLE "org_settings" ADD CONSTRAINT "org_settings_privacy_purpose_binding_check" CHECK ("privacy_purpose_binding" IN ('use_case', 'project'));
