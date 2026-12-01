<!-- fold: state-recap -->
**2026-12-01 - lane E38 follow-up: the effective policy enforced at call time ([ADR-0357](../decisions/0357-governance-config-as-code-and-policy-inheritance.md) §4 amendment; branch `builder/e38-policy-enforce`).**
- **Enforced:** the governed decision core (ADR-0251) applies `allowedAgents` (model calls), `allowedConnectors`
  (connector calls), `allowedMcpServers` (MCP tool and protocol calls) and `deniedTools` (MCP tool calls) from the
  effective org → business unit → project policy of the call's attributed project. A refusal is rule id
  `governance-policy`, audited on the call path's own decision row, decided before any other rule.
- **Fail closed:** the layers are read through `regulait_governance_policy_chain` (pending migration
  `governance_policy_call_read`), which works for a non-admin caller and a system task; a missing project, an
  unparsable layer, an unknown target name or a read error refuses the call.
- **Not yet enforced:** the other eight rules; every layer and effective-policy response lists which rules are
  enforced (`enforcement.enforcedRules`). The remainder is a PENDING item.
