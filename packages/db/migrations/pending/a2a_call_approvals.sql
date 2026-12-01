-- Lane P20-B4 (ADR-0231 §5 and B4): an approval per call and a per-agent rate bucket for SAP Agent Gateway agents.
-- 1. `a2a_agents.requires_approval`: every call to the agent waits in the one approvals queue for its named approver
--    (`a2a_agents.approver_user_id`), bound to the message text (ADR-0104). Off for an agent registered by URL; turned
--    on when an agent is imported from an SAP Agent Gateway, because such an agent can write in SAP. Turning it off is a
--    relaxation (settings_relax step-up, audited).
-- 2. `approvals.a2a_agent_id`: an 'a2a_call' approval names the remote agent its consent may be spent against.
--    `approvals.object_type` has no DB CHECK (migration 0001), so the new kind needs no DDL.
-- 3. The per-agent rate bucket: a fleet-wide `resource_rate_limits` row (counted per person) of 30 calls an hour for
--    every SAP Agent Gateway agent. Raising or removing it is a relaxation through the existing rate-limit routes.
-- Existing SAP Agent Gateway agents get both (ADR-0180: no grandfathering): the approval per call, named to the admin
-- who imported the agent, and the bucket. Additive and idempotent.
ALTER TABLE "a2a_agents" ADD COLUMN IF NOT EXISTS "requires_approval" boolean DEFAULT false NOT NULL;
--> statement-breakpoint
ALTER TABLE "a2a_agents" ADD COLUMN IF NOT EXISTS "approver_user_id" uuid REFERENCES "users"("id") ON DELETE SET NULL;
--> statement-breakpoint
ALTER TABLE "approvals" ADD COLUMN IF NOT EXISTS "a2a_agent_id" uuid REFERENCES "a2a_agents"("id") ON DELETE CASCADE;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "approvals_a2a_agent_binding_idx"
  ON "approvals" ("user_id", "a2a_agent_id", "status", "arguments_digest")
  WHERE "a2a_agent_id" IS NOT NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "a2a_agents_approver_user_idx" ON "a2a_agents" ("approver_user_id");
--> statement-breakpoint
UPDATE "a2a_agents" a
SET "requires_approval" = true,
    "approver_user_id" = coalesce(a."approver_user_id", a."created_by")
FROM "a2a_gateway_connections" c
WHERE a."gateway_connection_id" = c."id" AND c."provider" = 'sap_agent_gateway';
--> statement-breakpoint
INSERT INTO "resource_rate_limits" ("resource_type", "a2a_agent_id", "scope", "max_calls", "window_seconds")
SELECT 'a2a', a."id", 'fleet', 30, 3600
FROM "a2a_agents" a
JOIN "a2a_gateway_connections" c ON c."id" = a."gateway_connection_id"
WHERE c."provider" = 'sap_agent_gateway'
  AND NOT EXISTS (
    SELECT 1 FROM "resource_rate_limits" r WHERE r."resource_type" = 'a2a' AND r."a2a_agent_id" = a."id" AND r."scope" = 'fleet'
  );
