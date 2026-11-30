-- ADR-0037 amendment (PILOT_READINESS G0-2, PENDING E11-6): store the profile attributes Entra ID's default SCIM
-- mapping sends, so a PATCH of `name.givenName`, `name.familyName` or `title` is applied rather than refused.
--
-- `given_name`, `family_name` and `job_title` are IdP-asserted profile text, nullable (NULL = the IdP never sent
-- one, and every pre-existing row keeps NULL; nothing is invented). `name.formatted` is still `display_name`, so no
-- column duplicates it. They describe the person but grant nothing, so like `display_name` they are not in the
-- 0313 users guard (regulait_rls_users_guarded_digest); the gateway writes them only from SCIM.
--
-- The CHECKs repeat the gateway's validation (1-256 characters after trimming, no control characters) so a write
-- that bypasses the gateway cannot store what SCIM would refuse.
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "given_name" text;
--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "family_name" text;
--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "job_title" text;
--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_given_name_check"
  CHECK ("given_name" IS NULL OR (char_length("given_name") BETWEEN 1 AND 256 AND "given_name" = btrim("given_name") AND "given_name" !~ '[[:cntrl:]]'));
--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_family_name_check"
  CHECK ("family_name" IS NULL OR (char_length("family_name") BETWEEN 1 AND 256 AND "family_name" = btrim("family_name") AND "family_name" !~ '[[:cntrl:]]'));
--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_job_title_check"
  CHECK ("job_title" IS NULL OR (char_length("job_title") BETWEEN 1 AND 256 AND "job_title" = btrim("job_title") AND "job_title" !~ '[[:cntrl:]]'));
