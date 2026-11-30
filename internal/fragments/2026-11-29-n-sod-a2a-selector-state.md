<!-- fold: state-recap -->

**2026-11-29 - N-SOD: SoD rules can name a remote (A2A) agent ([ADR-0219](../decisions/0219-a2a-governance.md),
amendment of 2026-11-29).** A new concrete selector kind, `a2a_agent`, added to the three kind checks by the
expand-only migration `pending/sod_a2a_agent_selector`. Holdings use the kernel's composition: direct grants plus role
grants, minus revocations, which remove the role path only. The direct A2A grant, the role A2A grant and a role
assignment whose bundle carries the agent are all checked. A refused A2A grant answers `escalate: null`, because the
override path does not cover A2A grants yet (PENDING.md). The admin rule form offers the new side kind.
