-- ADR-0357 §4 (lane E38 follow-up): the effective policy enforced at call time. Hand-authored, additive, idempotent.
--
-- The governed call paths (ADR-0251) run as the CALLER: a non-admin principal, a non-user credential or a system task.
-- governance_policy_layers is admin-only under FORCED row-level security (0360), so a plain read from a call path would
-- return no rows, and an empty read is a LOOSER policy than the stored one. This helper is the one read the call path
-- uses instead. Like the 0272 helpers, its own SET clause enters `rls_membership` around the call (so it works whatever
-- context the caller is in) and restores the caller's context afterwards; no caller can enter that reason itself
-- (RLS_NON_CALLER_REASONS). It returns only the layers on the chain of the project named, never a row it was not
-- asked for, and the layers table admits `rls_membership` for SELECT only. Nothing is written under it.
--
-- The chain: the org layer, the layer of the project's business unit (projects.business_unit_id), the project's layer.
-- projects is not an RLS table, so the unit is read without widening anything.

CREATE OR REPLACE FUNCTION regulait_governance_policy_chain(p_project_id uuid)
  RETURNS TABLE (level text, subject_id uuid, policy jsonb)
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, public, pg_temp
  SET regulait.system_context = 'rls_membership'
AS $$
  SELECT l.level, coalesce(l.business_unit_id, l.project_id, l.use_case_id), l.policy
    FROM public.governance_policy_layers l
   WHERE l.level = 'org'
      OR (p_project_id IS NOT NULL AND l.level = 'project' AND l.project_id = p_project_id)
      OR (p_project_id IS NOT NULL AND l.level = 'business_unit'
          AND l.business_unit_id = (SELECT p.business_unit_id FROM public.projects p WHERE p.id = p_project_id))
$$;
--> statement-breakpoint
DROP POLICY IF EXISTS governance_policy_layers_membership_read ON "governance_policy_layers";
--> statement-breakpoint
CREATE POLICY governance_policy_layers_membership_read ON "governance_policy_layers" FOR SELECT
  USING ((SELECT regulait_rls_system_reason()) = 'rls_membership');
