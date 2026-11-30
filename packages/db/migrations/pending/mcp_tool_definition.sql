-- ADR-0311 (lane N-MCP): keep the whole tool definition on the manifest inventory row, so a stdio server's stored
-- manifest serves outputSchema, title and every annotation instead of only readOnlyHint.
--
-- mcp_tools.definition  the tool as the server served it at the latest manifest sync (a verbatim external payload,
--                       ADR-0200 exception); NULL until the next sync, when the stored manifest falls back to the
--                       columns it was built from before.
--
-- Hand-authored, additive and idempotent. No functions or triggers. mcp_tools keeps its existing policies.
ALTER TABLE "mcp_tools" ADD COLUMN IF NOT EXISTS "definition" jsonb;
