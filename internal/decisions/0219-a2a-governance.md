# ADR-0219: Governed agent-to-agent (A2A) calls

- **Status**: Accepted
- **Date**: 2026-10-30

## Context

The owner started the post-demo backlog on 2026-10-30 (#453 c6522850568 and c6527158879). Item P10
(internal/product/PENDING.md §2c) reads: "Pillar-7 workers talk only through our own orchestrator, with no A2A support.
Govern A2A calls at the same interception point as MCP: the per-user entitlement check, cost attribution and audit. Use
the permissively licensed A2A SDK."

The lane brief adds the security rules. Remote agent registration is admin-only. Egress goes through the guarded fetch.
Credentials are encrypted and never returned. The feature sits behind a default-off org setting. The UI goes beside the
existing agent and MCP registry pages.

## Decision

1. **A default-off org setting.** `org_settings.a2a_enabled` (migration 0253) is false by default (ADR-0180). While it is
   false, no remote agent can be registered and no call is made; both refusals are audited. Turning it on is a
   relaxation in the strictness registry (`notEqual(false)`), so `PUT /v1/org/settings` asks for a `settings_relax`
   step-up and names it in the audit row's `relaxed`.
2. **One governed choke point.** `executeGovernedA2aCall` (apps/gateway/src/a2a.ts) is the only code that sends a
   message to a remote agent. It decides in a fixed order, and each refusal is audited (`object_type` `a2a_agent`) with
   nothing sent:
   1. the org setting;
   2. the agent exists, is enabled, and lists the named skill on its card;
   3. the lead ceiling: a worker may call only the agents its lead chain allows, which can only narrow;
   4. the person's grant (`a2a_agent_grants`): default-deny, for the whole agent or for one skill;
   5. the egress decision on the current posture;
   6. the credential, which must open.
3. **A worker never exceeds the person.** A grant belongs to a person, never to an agent. A worker calls as the person
   who started its run (`userId` is the initiating user), with its lead's agent ceiling passed in. The person's grant
   and the ceiling must both allow the call.
4. **Egress is the MCP posture.** A remote agent's url is decided exactly like an MCP server's. The admin egress
   allow-list applies, and `allow_private_ranges` NULL inherits `mcpPrivateRangesDefault`. The decision is made at write
   time and again at call time. Every request goes through `createGuardedFetch`: re-validated, DNS-pinned and
   redirect-refused. Opting a remote agent into a private address is a `settings_relax` step-up.
5. **The card cannot move our calls.** Registration and the card refresh read the agent card through the guarded fetch.
   A card is refused when it offers no JSON-RPC interface, names a JSON-RPC interface on any origin other than the
   registered url's, or is larger than 60 kB. The client is built from the stored card filtered to that origin only.
6. **Credentials as for MCP servers (ADR-0204).** The optional static credential has its own table,
   `a2a_agent_credentials`, so no read of `a2a_agents` carries it. It uses the data-key envelope and is listed in
   `CIPHERTEXT_COLUMNS`. Reads show set or not set, the scheme, the header and the last four characters, never the
   secret. Set, rotate and clear are admin-only, a `settings_relax` step-up each, and audited. The A2A transport's own
   headers (`A2A-Version`, `A2A-Extensions`) are refused as credential headers, as are the MCP reserved ones. The
   credential is sent only on requests to the registered origin.
7. **Cost and audit together (pillar 5).** An allowed call writes one `usage_events` row and its audit row in one
   transaction. The usage row has `object_type` `a2a_agent`, `operation` set to the skill id or `message`, `cost_usd`
   set to the agent's flat price (null means unpriced, never invented), and the caller's project. A call that was
   allowed but failed upstream is audited and charged nothing. The remote party's error text is never repeated.
8. **Open source first (ADR-0176).** The wire protocol is the A2A project's own SDK, `@a2a-js/sdk` 1.3.0 (Apache-2.0,
   exact pin, pure JavaScript, only dependency `jose` already in the tree). Only its client half is used, given our
   guarded fetch. What is ours is who may call and what is recorded.
9. **UI placement** (#453 c6527389773). Integrations > "Remote agents (A2A)" goes directly under Agents. It holds the
   registry, the card and its skills, the credential, and who may call it. The setting is on Organisation settings
   (3b1). The off state is shown inline on the page with a link to that setting.

## As built (2026-10-30, builder/p10-a2a-governance)

- **Routes.**
  - `GET`/`POST /v1/a2a/agents`.
  - `PATCH`/`DELETE /v1/a2a/agents/:agentId`.
  - `POST /v1/a2a/agents/:agentId/card` (refresh).
  - `GET`/`PUT`/`DELETE /v1/a2a/agents/:agentId/credential`.
  - `GET`/`POST /v1/a2a/agents/:agentId/grants` and `DELETE /v1/a2a/agents/:agentId/grants/:grantId`.
  - All of these are admin-only through the default gate.
  - `POST /v1/a2a/agents/:agentId/messages` is non-admin (`NON_ADMIN_ROUTES`), and the caller's own grant decides it.
  - Every route is listed in the OpenAPI registry as `internal`.
- **Tests.** `zz-p10-a2a.test.ts` runs a real A2A agent: the SDK's server half on a loopback port. The data-key custody
  test's table-name pattern now accepts digits, so the new table is covered.
- **Token optimisation (pillar 6).** There is no hook yet. An A2A call carries no model tokens and no tool manifest the
  existing techniques apply to, so the call path has nothing for them to act on. The message is capped at 32,000
  characters and the reply at 64,000.
- **Rate limiting.** These routes ride the gateway-wide per-credential tier. There is no A2A-specific bucket.

## Follow-ups (not in this slice)

- **Orchestration wiring.** An orchestration node does not yet call `executeGovernedA2aCall`. The function already
  takes the initiating user and the lead ceiling. Delegation-grant charging (`settleDelegationCharge`) arrives with that
  wiring.
- **Budgets.** Budget enforcement (block or approval on a project budget) is not applied to A2A spend before the call.
  The spend is attributed, so the dashboard and alerts see it.
- **Protocol features.** Streaming, task polling or cancellation, push notifications, and verification of the card's
  signature.
- **Policy.** Grants through roles, and the policy kernel's rules (ABAC, PII, guardrails) on the message text.
- **Tighter credential writes.** The step-up is spent before the write transaction. ADR-0204 claims it inside the
  transaction, after a compare-and-set on the url. A remote agent's url cannot change, so the compare-and-set has
  nothing to protect, but a claim inside the transaction would match ADR-0204 exactly.

## Addendum 2026-10-31: review on #630 (independent review c6542924936)

The review asked for two fixes before merge. Both are now in `executeGovernedA2aCall`, between the grant check and
egress. Each refusal is audited and nothing is sent.

1. **Project attribution and the pillar-5 budget gate.** A named project must exist, and the caller must be allowed to
   attribute to it: `assertProjectAttribution`, rule `project-attribution`, 400 or 403. The project then goes through
   `preDispatchProjectGate`, rule `project-budget-cap`: 422 for an unknown project, 409 over the hard block, escalated.
   These are the same functions and rule ids the MCP and model paths use. "Budgets" is no longer a follow-up.
2. **The project's PII mode.** `projectPiiMode` gives the project's mode, or the org floor when the call is unattributed
   or the project unclassified.
   - `block` refuses a message with a PII hit (`pii-blocked`).
   - `warn` and `log` send the message and record the hit counts in the audit row, never the matched text.
   - `redact` refuses (`a2a-pii-unsupported`), because A2A has no prepared redaction path. No profile or org setting can
     produce `redact` today; the branch keeps a future one from passing silently.

   PII on the reply, guardrails and the policy kernel's rules on the text remain follow-ups.

Smaller points from the same review:
- **A skill-scoped grant is advisory toward the agent.** The A2A protocol has no skill field on a message, and the agent
  picks its skill from the content. A skill grant therefore decides whether the call is made and labels it. The skill
  is sent as message metadata (`regulait.requestedSkill`). The grant's audit text and the access card now say so.
- **Redirect test.** The suite now proves that a redirect from the agent is refused, and that the credential never
  reaches the other origin.

**Placement change (2026-10-31, after main's merge).** Main's entry bundle reached 138,495 B against the 138.5 kB
ceiling. This lane's own nav entry, icon, route and lazy screen declaration added about 60 B there, which put entry JS
over the ceiling. The registry is therefore now a second tab on the existing Agents page: Integrations > Agents >
"Remote agents (A2A)", linked as `/admin/agents?tab=remote`. It lives in the same lazy chunk, and the entry bundle is
byte-identical to main's apart from chunk hashes. The page-local link style is in its own CSS module rather than in
the entry-bundled `admin.module.css`.


**Addendum (2026-11-10): post-merge security review fixes A2A-SEC-01 and A2A-SEC-02.**
- **A2A-SEC-01, a redirect Location was echoed.** A 3xx from the agent was refused, but the refusal text carried the
  upstream's raw `Location`. An agent that copied its credential into that Location had the credential returned to a
  non-admin caller and written to `audit_log.reason`. `EgressRedirectError` now has a fixed message
  (`EGRESS_REDIRECT_REASON`) and does not keep the Location at all. Every caller of `egressRefusal`, and the discovery
  worker that reads `err.message`, gets that sentence. The A2A call records `outcome: "redirect_refused"`.
- **A2A-SEC-02, remote JSON had no size bound before parsing.** The guarded fetch takes an optional
  `maxResponseBytes`. It refuses a declared Content-Length over the bound, then counts the decoded body as it streams
  (after gzip/deflate/brotli). Past the bound it errors the stream, which cancels the upstream read, with
  `EgressResponseTooLargeError` (fixed message). A2A sets 256 KiB for the card (`card_too_large`, an audited
  registration refusal) and 1 MiB for JSON-RPC replies and error bodies (`outcome: "response_too_large"`, audited,
  nothing charged). Callers that pass no bound behave as before.
- **Open source checked.** `raw-body` (MIT) bounds Node streams, not the Web `Response` the SDK reads, and undici's
  `maxResponseSize` is a dispatcher option our pinned transport does not use. The bound is therefore a small
  `TransformStream` on the platform's Web Streams.

## Amendment 2026-11-14: guardrails on the message, PII and guardrails on the reply (P10 follow-up, lane L2)

- **The message.** After the PII check and before the egress decision, the message runs the ADR-0042 guardrails. The
  policy is the org default, MAX-composed with the attributed project's compliance floor. A remote agent has no
  per-object override scope yet. A block refuses the call, sends nothing, charges nothing, and writes one audit row
  (`guardrail-blocked`, in the `guardrail` detail shape, so the violations view lists it). Warn and log are recorded
  with `recordGuardrailDecision`, whose `objectType` now also accepts `a2a_agent`.
- **The reply.** The remote agent's text is untrusted. It is checked before anyone sees it:
  - first the project's PII mode on the reply, then the output guardrails;
  - a block replaces the reply with the existing counts-only marker (`piiWithheldMarker` or `guardrailWithheldMarker`);
  - the call is still charged, because the remote agent did the work. This is bill-and-withhold, as on the connector and
    model paths.
- **The record.** The usage row and the call's audit row carry `replyPii`, `guardrails` and `withheld`, as counts only
  and never the text. The audit outcome is `replied_withheld`. The reply's guardrail decision row is written in the
  same transaction as the spend.
- **The response.** The route adds `withheld`, plus `pii` and `guardrails` when they found anything.
- Redact mode still refuses before sending, as before: no A2A redaction path exists.
- Tests: `zz-adr0231-a2a-bindings.test.ts`, the "P10 follow-up" block.

## Amendment 2026-11-14: role grants and per-person revocations (lane L2)

- **Two new tables** (migration `pending/a2a_role_grants`, numbered at merge):
  - `a2a_agent_role_grants` gives a role access to a remote agent. It has the same shape as a direct grant (the whole
    agent, or one skill), so a role grant can never reach further than a direct grant could.
  - `a2a_agent_revocations` takes one person's role-derived access to one agent away without unassigning the role
    (ADR-0019).
- **At call time** `a2aGrantsFor` builds the grant list the kernel's `evaluateA2a` reads:
  - direct grants come first;
  - then grants to roles the person currently holds (direct or IdP-group origin, ADR-0038), unless that person has a
    revocation on the agent.
  - A revocation never subtracts a direct grant. The kernel is unchanged.
  - The call's audit row now records `grantSource` (`direct` or `role`).
- **Admin routes**, admin-only and audited with the write:
  - `GET`, `POST` and `DELETE /v1/a2a/agents/:agentId/role-grants[/:grantId]`;
  - `GET`, `POST` and `DELETE /v1/a2a/agents/:agentId/revocations[/:userId]`.
  - Lifting a revocation widens access, so it is a `settings_relax` step-up.
  - The routes are known UI gaps on #453.
- Grants to an agent identity (as opposed to a person or a role) remain out of scope.
- **Review of PR #810 (code and security): the A2A writes reuse the gateway's grant and revocation machinery** instead
  of their own:
  - **Minting a grant.** Both the role-grant `POST` and the direct `POST /v1/a2a/agents/:agentId/grants` (which
    predates this amendment) go through the gates of `POST /v1/roles/:roleId/grants/agents`:
    - `refuseSodMint` (ADR-0091), with the new mint kinds `a2a` and `role_a2a`;
    - the ADR-0250 `grant_mint` step-up (`grantMintStepUp`), so an admin API key can no longer widen access to a remote
      agent;
    - for a role grant, `insertRoleGrantLocked`, which locks the role's row, serialized with the workload-identity
      steward check.
  - **SoD is inert for A2A for now.** An SoD rule side cannot name a remote agent yet: its selector kinds are `agent`,
    `connector`, `mcp_tool` and `mcp_server`. So an A2A mint confers no capability that a rule can match. When a selector
    kind for remote agents is added, only `mintFootprint` changes. Recorded as a follow-up fragment. *(Superseded by
    the amendment of 2026-11-29 below.)*
  - **Assigning a role.** `rolesHoldingGrants` now counts `a2a_agent_role_grants`. Assigning a role that holds only
    remote-agent grants, or mapping a group to it, needs the step-up like any other granting role.
  - **Revocations.**
    - Creating one takes `lockPersonForRevocation` first (ADR-0188 S4+S5, review L5).
    - Lifting one uses `revocationLiftStepUp("a2a", …)`.
    - The table carries a `reason` (1 to 500 characters), as `agent_revocations` does. It is scrubbed operator prose
      (ADR-0102): it is listed in the `prose-scrub` registry and its test.
  - **Lists.** The role-grant and revocation lists answer through the ADR-0226 list contract (`answerListPage`), and
    each has an `export.xlsx` (`answerListExport`). Both are known UI gaps on #453.

## Amendment 2026-11-29: SoD rules can name a remote agent (lane N-SOD)

The follow-up from the PR #810 review is built, so SoD is no longer inert for A2A.

- **A new selector kind, `a2a_agent`.** It is added to `SOD_CAPABILITY_KINDS` and to the three kind checks
  (`sod_rules_a_kind_check`, `sod_rules_b_kind_check`, `sod_rule_sides_kind_check`) in the migration
  `pending/sod_a2a_agent_selector`. The migration only widens the checks: every existing row still passes, and nothing
  is backfilled.
- **The side is concrete only.** It names one `a2a_agents.id`, which must exist when the rule is created. No pattern
  dimension, tool name or mode applies to it, and the existing concrete and pattern checks already refuse those
  columns for this kind.
- **The rule names the agent, not a skill.** A grant on the whole agent and a grant on one skill both hold the side.
  This is the stricter reading: a rule pairing remote agent X with capability Y is met by anyone who can call X at all.
- **Holdings follow the kernel's composition** (`a2aGrantsFor`). `holdersOfSelector` counts:
  - direct `a2a_agent_grants`;
  - role-derived `a2a_agent_role_grants` for roles the person holds, unless an `a2a_agent_revocations` row covers that
    person on the agent.
  - As ADR-0019 requires, a revocation never removes a direct grant.
- **Every path that grants a side is checked.** `mintFootprint` gives the mint kinds `a2a` and `role_a2a` the
  `a2a_agent` capability. A role grant checks every current assignee, as the native role grants do. A role assignment's
  bundle now includes the role's remote-agent grants. Violators, the rules list and the refusal wording all come from
  the same functions, and the refusal names the side as "remote agent '<name>'".
- **Refused A2A grants cannot be overridden yet.** `SOD_MINT_KINDS` and the override executor do not cover A2A grants.
  So a refused A2A grant answers with `escalate: null` and says plainly that no override is available. The admin can
  change or disable the rule, or remove the conflicting holding first. A native grant refused by the same rule still
  escalates as before. Adding A2A grants to the override path is a follow-up (PENDING.md).
- **Access recommendations.** A `sod-violation` finding on a rule with an `a2a_agent` side still names the violator and
  their holdings, but it lists no grant rows that could be revoked for that side. Its revoke actions cover only the
  native grant kinds. This is a follow-up (PENDING.md).
- **Admin UI.** The SoD rule form offers "remote agent (A2A)" as a side kind, with a concrete picker fed by
  `GET /v1/a2a/agents`.
- **Tests.** The suite `sod-a2a-selector.test.ts` covers authoring refusals, each mint path with a control,
  revocation semantics, a skill-scoped holding, the non-overridable refusal and read-time violators.
