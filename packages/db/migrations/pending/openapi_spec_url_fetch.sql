-- ADR-0353 follow-up (b), lane E43/E34: an OpenAPI tool source may name its document by URL, which the gateway then
-- fetches through the egress guard. Off by default (ADR-0180): while false, an import or re-import that names a
-- `specUrl` is refused and audited, and the document must be sent in the request body as before. An admin turns it on
-- through PUT /v1/org/settings (a settings_relax step-up, audited old -> new). Re-runnable.
ALTER TABLE "org_settings" ADD COLUMN IF NOT EXISTS "openapi_spec_url_fetch_enabled" boolean DEFAULT false NOT NULL;
