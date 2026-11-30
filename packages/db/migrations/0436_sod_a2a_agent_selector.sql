-- ADR-0219 amendment (2026-11-29, lane N-SOD): an SoD rule side may name a remote (A2A) agent.
--
-- Expand-only: each kind CHECK is widened to accept 'a2a_agent'; every existing row already satisfies the wider
-- constraint, nothing is backfilled and no value is removed. An 'a2a_agent' side is concrete only: the existing
-- concrete check already forbids a tool name and a mode on it, and the pattern check names no dimension for it, so
-- no pattern side can carry the kind. The object id is an `a2a_agents.id`, resolved by the gateway like every other
-- side (no foreign key, as for the other kinds: a side outlives nothing it names).

ALTER TABLE "sod_rules" DROP CONSTRAINT IF EXISTS "sod_rules_a_kind_check";
ALTER TABLE "sod_rules" ADD CONSTRAINT "sod_rules_a_kind_check"
  CHECK ("a_kind" IN ('agent', 'connector', 'mcp_tool', 'mcp_server', 'a2a_agent'));

ALTER TABLE "sod_rules" DROP CONSTRAINT IF EXISTS "sod_rules_b_kind_check";
ALTER TABLE "sod_rules" ADD CONSTRAINT "sod_rules_b_kind_check"
  CHECK ("b_kind" IN ('agent', 'connector', 'mcp_tool', 'mcp_server', 'a2a_agent'));

ALTER TABLE "sod_rule_sides" DROP CONSTRAINT IF EXISTS "sod_rule_sides_kind_check";
ALTER TABLE "sod_rule_sides" ADD CONSTRAINT "sod_rule_sides_kind_check"
  CHECK ("kind" IN ('agent', 'connector', 'mcp_tool', 'mcp_server', 'a2a_agent'));
