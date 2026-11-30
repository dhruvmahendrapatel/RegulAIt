-- ADR-0230 (review #798): the admin-confirmed read allow-list of an SAP business server.
--
-- sap_business_read_tools  one row per tool an admin confirmed as a read (behind a settings_relax step-up). On a server
--                          marked sap_business every other tool is a write. The server is the tool's (joined, never
--                          copied). definition_digest is a point-in-time snapshot (sha256 of the canonical description
--                          and input schema confirmed); a manifest sync serving another definition deletes the row.
--
-- No row-level security, like mcp_tools and approval_rules: fleet configuration that every governed call reads, with no
-- per-user boundary (ADR-0234 inventory). Writes go through the admin routes in mcp-sap-business.ts only.
--
-- Hand-authored, additive and idempotent. No functions or triggers.
CREATE TABLE IF NOT EXISTS "sap_business_read_tools" (
  "tool_id" uuid PRIMARY KEY NOT NULL REFERENCES "mcp_tools"("id") ON DELETE CASCADE,
  "definition_digest" text NOT NULL,
  "confirmed_by_user_id" uuid REFERENCES "users"("id") ON DELETE SET NULL,
  "confirmed_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "sap_business_read_tools_digest_check" CHECK ("definition_digest" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "sap_business_read_tools_confirmed_by_idx" ON "sap_business_read_tools" ("confirmed_by_user_id");
