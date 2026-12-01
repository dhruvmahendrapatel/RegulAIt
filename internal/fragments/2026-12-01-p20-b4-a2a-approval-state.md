<!-- fold: state-recap -->
**2026-12-01 - Lane P20-B4: an approval per call and a per-agent rate bucket for SAP Agent Gateway agents ([ADR-0231 addendum](../decisions/0231-sap-joule-agents-over-a2a.md), migration `pending/a2a_call_approvals`, numbered at merge).**
Every call to an agent with `a2a_agents.requires_approval` on waits in the one approvals queue as an `a2a_call`
approval for the agent's named approver (`approver_user_id`), bound to the message text; the identical re-submitted
call runs once. SAP Agent Gateway agents get it on at import (approver: the importing admin) and by the migration, plus
a per-person bucket of 30 calls an hour. Turning the approval off or naming another approver is a step-up; A2A
approval rules and ABAC holds now queue instead of refusing.
