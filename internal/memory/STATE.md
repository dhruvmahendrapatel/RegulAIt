---
phase: parallel-build-orchestrated
last_updated: 2026-11-23
active_epics: []
completed_epics: [EPIC-01, EPIC-02, EPIC-03, EPIC-04, EPIC-05, EPIC-06]
open_questions_open: []
last_session: sessions/2026-10-25-session-01.md
roadmap: ../product/ROADMAP.md
---

# RegulAIt — Project State

> **Maintenance note (2026-07-31): this file was allowed to drift and has been caught up.**
> Between PR #57 and PR #75 — roughly eighteen PRs including the entire React SPA rewrite and the
> whole authentication system — updates went into the session log
> (`sessions/2026-07-30-session-03.md`) but NOT into this file, which `CLAUDE.md` names as one of
> only two artifacts guaranteed to persist across sessions. The recap below is now current as of
> PR #75. **Lesson for future sessions: update STATE.md at the same moment as the session log, not
> at the end of a long batch** — a session that ended unexpectedly during that window would have
> handed its successor a file describing a project with "no workload to deploy".

## Snapshot (2026-11-23, 19:30 UTC) - read this first

- **Nothing is in production.** There is no production account, tag or deployment, and the standing guardrail holds.
- **Merged 2026-11-22 evening to 2026-11-23 (every merge audited against its released head):** CX Codex slices
  #1216, #1217, #1219, #1221, #1223, #1227; UI-C E18 screens #1215, #1218, #1220; E38 #965, #974, #981, #984 (policy
  inheritance); E23 #1001; E2 #1224 (budget `warn_only`); E45 #1226 (robot port filter, cross-replica cancel, MPL
  exception); CI and repo hygiene #1230 (e2e fix for #1227), #1234 (assign-at-merge: 84 migrations numbered 0327-0410
  and 226 fragments folded), #1235 (assign-at-merge can open its own PR), #1236 (`spa-journeys` runs on UI and gateway
  PRs), #1237 (migration context in two migrations, flagged by the ADR-0234 RLS guard once numbered), #976 (E42 M365
  Copilot connector), #1238 (endpoint-agent flaky test), #875 (Node digest refresh across all engine Dockerfiles).
- **Main was red on `spa-journeys` from about 10:05 to 15:50 on 2026-11-23.** #1227 changed row semantics and the check
  never ran on its PR (ADR-0262 runs it only in the full suite, and this user-owned repo has no merge queue). #1230
  fixed the specs and #1236 makes the check run on UI and gateway PRs. M-122 records the process mistake.
- **Owner decisions 2026-11-23:** D-2026-11-23-01 to -04 in `internal/process/orchestration/DecisionLog.md` (Codex
  follow-ups, runtime enforcement of inherited policy as the governed-core lane's next slice, a lane for the ChatGPT
  review #1180, and the stale-PR triage).
- **Sessions (10 workers):** builders CX (Codex slices 19-27), L1 (slice 4c, then inherited-policy enforcement), E41
  (#962, #968, #979), E42 (#985, #991), E50 (#1133), GX (#1180 response); reviewers R2, R3 (code), S3, S4 (security).
  The 50 stale PRs are revived through rotation, security first (#956 E34 first).
- **Owner actions open:** add the `ASSIGN_AT_MERGE_TOKEN` repo secret (fine-grained, this repo only, Contents and Pull
  requests write); approve the engine-image republish after #875; E41's push-permission prompt if it recurs; L4's
  engine-images release approval; the Atlassian Guard key as a GitHub secret.
- **Open CI follow-ups:** #1239 (seventh gateway shard, ADR-0234 guard over `pending/`); the assign-at-merge PR for
  `pending/ai_saas_monitoring.sql` (from #976).

## Snapshot (2026-11-21, 19:45 UTC) - superseded by the 2026-11-23 snapshot above

- **Nothing is in production.** There is no production account, tag or deployment, and the standing guardrail holds.
- **Merged on 2026-11-21 (23 PRs, every merge audited against its released head):**
  - Governance and security: #905 governed agent memory writes (ADR-0347), #1144 per-row link visibility and RLS on
    decisions, #1142 browser origin pinning, #1130 plaintext-credential findings, #818 approval-rule and rate-limit
    admin routes, #810 A2A role grants and revocations, #967 sandbox-only content extractor (ADR-0362), #923
    remaining state machines and `GET /v1/state-machines`, #1002 scanner fixtures.
  - Platform: #1145 MCP 2026-07-28 beside v1, #955 native Bedrock/Vertex/Mistral/Cohere/Qwen providers, #891 stage
    deadlines with SLA escalation, #925 workflow replay check, #1122 published decision tables, #1131 repetitive-ask
    detector, #1141 syslog over TLS, #1079 agent-risk register APIs, #963 AI adoption analytics API.
  - Records: #1132, #1138, #1152 (D-2026-11-21-01 to -06), #1139, #1140.
- **Sessions (owner, 2026-11-21):** the 50-session push ran until about 14:00 UTC; the owner then asked to wind down
  and, at 18:50 UTC, to keep at most 10 worker sessions at a time. Running: builders E16 (#1028 disabled-user fix),
  UI-C (first-load JS gate, ADR-0344), L1 (ABAC v5 session facts), E50 (memory trust floor, #1133), E51 (oversight
  enforcement, #1135), E52 (rogue-agent containment, #1134); reviewers R2, R3 (code), S3, S4 (security). Every other
  lane is archived with its PRs left open as drafts (about 78 open PRs); a lane is woken, nearest-to-merge first,
  when a kept builder finishes.
- **Stalls on 2026-11-21:** worker restarts (07:22-11:27 and 14:45-18:15 UTC) stopped the merge loop, and many builders
  hit the account's weekly usage limit in the afternoon.
- **Merge settings (owner, 2026-11-21):** branch ruleset `main-protection` is active on `main`: block force pushes,
  restrict deletions, PR required (0 approvals, merge commits only), five required checks (`build-and-test`,
  `ui enterprise / all`, `Dependency audit (pnpm)`, `Secret scan (gitleaks)`, `Scope and engine images`) from GitHub
  Actions. Squash and rebase merging are off. **GitHub's merge queue is not available** because the repository is
  user-owned, so the master's merge loop stays the merge path. Open consequence: the `assign-at-merge` fragment fold
  (ADR-0252) was waiting on the merge queue and needs another trigger; 170+ fragments are still unfolded.
- **Owner questions open (from parked lanes):** E26 content-trust floor on the shared-context write route (#1054);
  E29 approvals/infra DB-check migration batch next?; E47 `privacyOpsEnabled` default (off per 2026-10-30, or on per
  ADR-0180); E41 configurable halt threshold, self-update per source or per device group; L4 ATR 4.3.0 rule pack and
  the pending engine-images release run; L6 Forge assign app, re-assign after PM workflow ends, Atlassian Guard key;
  L2 close #1174 or keep; E20/E13 bundle ceiling 1,170 to 1,180 kB or wait for UI-C's first-load gate.
- **AWS:** the owner asked to undeploy AWS to zero cost. This session has no valid AWS credentials, so nothing was
  changed; the owner runs `internal/product/DEMO_TEARDOWN.md` T6, T7 (demo-sandbox account closure) and, if applied,
  the demo-host stacks.

## Snapshot (2026-11-20, 15:30 UTC) - superseded by the 2026-11-21 snapshot above

> The recap below stopped at 2026-11-07 because recap entries now arrive as fragments (ADR-0252). 170 fragments are
> waiting in `internal/fragments/` and fold into this file when an `assign-at-merge/<sha>` pull request merges. Those
> PRs are held until the owner turns on the merge queue for `main`. Until then, this snapshot is the current picture.

- **Nothing is in production.** There is no production account, tag or deployment, and the standing guardrail holds.
- **How the build runs:** one master session dispatches about 20 builder lanes and six reviewer pairs
  (`internal/process/orchestration/`). Each PR merges only after a code APPROVE and a SECURITY APPROVE at its head and
  all-green checks. The master's merge loop merges it with a merge commit and audits the merge.
  - 275 PRs have merged since 2026-11-01, 36 of them since 2026-11-19 (GitHub search `is:pr is:merged`, to
    15:30 UTC).
  - The 10-session cap is suspended by the owner (D-2026-11-20-01).
- **Built by pillar** (on `main`, dev and demo only):
  - **Pillar 1:** one governed decision core (ADR-0251) covers model, connector, MCP and A2A calls. Decision-core
    approval rules run as one batched Cedar request (#1093). Also merged: MCP definition pinning, MCP 2026-07-28
    conformance (#1066) and the portable agent credential, slice 1a (#1056).
  - **Pillar 2:** the stage runner, and switching a rule-like step to its rule and serving it (#1062, #1084).
    E49 pipeline runs are in review (#1095).
  - **Pillar 3:** signed device-policy removal directives (#1085), device quarantine (#1087) and configured
    detection responses (#1060).
  - **Pillar 4:** context graph (E46) in review (#1092).
  - **Pillar 5:** GitHub Copilot and Cursor vendor usage pull (#1069).
  - **Pillar 7:** capability-combination exposure in the agent risk score (#1065) and Copilot Studio discovery
    (#1094). E45 Robots (GUI-driving agents, ADR-0364) has S1 and S2 merged; the S3 browser runner is in review
    (#1082). Free-form browsing is limited to 30 minutes and $2 a session (D-2026-11-19-03).
  - **Pillar 8:** the inbound PM webhook has replay protection. Write-back and audit ingest are in open PRs.
  - **UI:** external-portal second factor (#1070) and the red-team gate card (#1090). The known-UI-gap count is
    computed now (#1067): 161 gap entries in `scripts/known-ui-gaps/*.json`, 151 of
    them tracked on #453.
- **Blocked on the owner:** enable the merge queue on `main` (ADR-0252). 55 merged migrations (`.sql` files) stay
  unnumbered in `packages/db/migrations/pending/`, and outside CI they don't apply until it is on.
- **Open queue:** 79 PRs, plus 7 from Dependabot. The current batch and lane roster are in `internal/process/orchestration/Status.md`.

## Where we are (read this paragraph first)
<!-- fold:state-recap newest-first -->

**2026-12-01 - Lane P20-B4: an approval per call and a per-agent rate bucket for SAP Agent Gateway agents ([ADR-0231 addendum](../decisions/0231-sap-joule-agents-over-a2a.md), migration `pending/a2a_call_approvals`, numbered at merge).**
Every call to an agent with `a2a_agents.requires_approval` on waits in the one approvals queue as an `a2a_call`
approval for the agent's named approver (`approver_user_id`), bound to the message text; the identical re-submitted
call runs once. SAP Agent Gateway agents get it on at import (approver: the importing admin) and by the migration, plus
a per-person bucket of 30 calls an hour. Turning the approval off or naming another approver is a step-up; A2A
approval rules and ABAC holds now queue instead of refusing.

**2026-12-01 - Upheld objections enforced per subject ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md)
addendum; lane E47, slice 4).** While the processing limit is on, a governed call whose input names a person whose
objection was upheld is refused with 409 `processing_not_permitted`. Each email and phone in the input is digested and
compared with the stored digests, so nothing about the person is stored or logged. One index migration (`dsr_upheld_objection_digest_idx`), no new route. Still
open in E47: per-call declared purpose.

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

**2026-12-01 - Erasure step-up kind ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md) addendum; lane
E47, slice 3).** Completing a data-subject erasure now needs its own `data_erasure` step-up, bound to the request id and
never to the subject's identifier. Pending migration `data_erasure_step_up` adds the kind to the three kind CHECKs and to
the step-up default, and appends it to the existing org row (ADR-0180). Still open in E47: per-call declared purpose and
per-subject objection enforcement.

**2026-11-30 - MCP stored tool definitions ([ADR-0311](../decisions/0311-mcp-2026-07-28-conformance.md); lane N-MCP).**
A stdio server's stored manifest now keeps `outputSchema`, `title` and every annotation:
- the manifest sync writes the whole served definition to `mcp_tools.definition` (pending migration
  `mcp_tool_definition`), only for tools admission and definition pinning let through;
- the stored manifest serves it whole, while the row's name, description, input schema and stored kind
  (`readOnlyHint`) still win; a row synced before the column serves its columns until its next sync.
- admission now reads every field of a tool definition (`mcp-admission/4`: `title`, `outputSchema`, annotations,
  `_meta` and any unknown key), so a directive hidden outside the description holds the server under `enforce`.

**2026-11-14 - Lane L2, P20 slice B3: agent gateway connections, the ARD import and pending cards ([ADR-0231 amendment](../decisions/0231-sap-joule-agents-over-a2a.md), migration `pending/a2a_gateway_connections`, numbered at merge).**
An admin connects an SAP Agent Gateway. The connection is off by default under `sapAgentGatewayEnabled`, and setting it up is a
step-up. The admin imports its ARD catalogue: the import lists candidates and registers nothing on its own. The admin registers
the agents they pick, and grants still decide who may call. A refresh holds a changed card for review: calls keep the stored
card, narrowed at once to what both cards allow, and accepting a widening card is a step-up. Nine routes are API-only (UI is
slice B5, on #453).

**2026-11-29 - N-SOD: SoD rules can name a remote (A2A) agent ([ADR-0219](../decisions/0219-a2a-governance.md),
amendment of 2026-11-29).** A new concrete selector kind, `a2a_agent`, added to the three kind checks by the
expand-only migration `pending/sod_a2a_agent_selector`. Holdings use the kernel's composition: direct grants plus role
grants, minus revocations, which remove the role path only. The direct A2A grant, the role A2A grant and a role
assignment whose bundle carries the agent are all checked. A refused A2A grant answers `escalate: null`, because the
override path does not cover A2A grants yet (PENDING.md). The admin rule form offers the new side kind.

**2026-11-29 - MCP 2026-07-28, slice 3: `Mcp-Param-*` header validation ([ADR-0311](../decisions/0311-mcp-2026-07-28-conformance.md) decision 4; lane N-MCP).**
The 2026-07-28 path on `POST /mcp/:serverId` now checks `Mcp-Param-*` headers before the SDK sees the request:
- a `tools/call` is held to the named tool's stored `x-mcp-header` declarations (the `mcp_tools` row), following the
  v2 SDK's own scan and comparison, which the SDK runs only for its high-level `McpServer` and does not export;
- stricter than the SDK: invalid declarations, repeated, undeclared or unexpected headers, unmirrorable arguments,
  non-ASCII plain values, and any `Mcp-Param-*` header on another method are refused;
- a refusal is HTTP 400 / `-32020` with `data.cell`, and one `mcp-param-header-refused` deny row naming the header,
  never a value; nothing is dispatched or connected.

**2026-11-21 - P-01c item 1, slice 4c: ABAC holds queued on model and connector calls ([ADR-0251](../decisions/0251-one-governed-decision-core.md) "Slice 4c", lane L1; no migration).** An ABAC v5 `require_approval` on a model dispatch or connector call now holds it in the approvals queue for the policy's approver, instead of refusing. The consent is its own binding, and its context digest carries the policy version, so a new version makes it stale and no rule's approver can release it. A2A still refuses (403 `approval_required`; it has no approval queue).

- **E53 (ADR-0234 batch 7, ADR-0090 amendment): the `certification-deadline-notify-sweep` job is proven under RLS.** It already ran under `system_task` through `runSchedulerJob` (batch 7a), which reads `users` and reads and appends `audit_log`. A new RLS-scoped test runs the registered job twice on the app role and shows the second run sends and records nothing; a control shows an append-only reason reads no marker, the way de-duplication used to fail. A mutation of the scheduler's reason fails the test. Closes the PENDING item from `2026-11-14-l11-campaign-notices-rls-pending.md`.

**2026-11-21 - ADR-0193 addendum: the content-trust floor on memory and shared-context writes (builder lane E50, OWASP
ASI06).** On top of the ADR-0347 write path, the floor now gates the shared-context and agent-memory writes, not only
write tool calls. The causal context is checked as the caller's own run or thread, so a clean foreign context cannot
be borrowed to dodge it. ADR-0347's scan stays the injection check; this adds no second scanner and no memory-only
switch. Refused writes store nothing and are audited. The `memory.untrusted_context_write` proof and its probe cover
all three writes (catalogue version 3). No migration, route or dependency added.

**2026-11-21 - ADR-0239 P8a and P8b: the hand-written approval-rule matchers are removed ([ADR-0239](../decisions/0239-cedar-consolidation-and-relationship-store.md) "As built", lane E48; no migration).** MCP and decision-core (model, connector, A2A) approval rules match only on Cedar. With rules and no engine, the kernel refuses (`approval-rule-engine-error`). `ComposeResourceInput.approvalRuleEvaluator` is required, which closes #1097. The old predicates live on only as the differential tests' oracles.

**2026-11-21 - E47 slice 2: the ADR-0224 processing limit now also covers A2A calls and training-corpus ingest ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md) addendum 2026-11-21, branch `builder/e47-ropa-a2a-ingest`).** Every governed path (model, connector, MCP, A2A, dataset ingest and append) now reaches `governedProcessingLimit`. Still off as shipped (owner question). No migration, no new route.

**2026-11-21 - lane E46, context graph slice 2: scheduled sync and run edges ([ADR-0365](../decisions/0365-live-synced-context-graph.md), amended).**
- **Scheduled sync:** `context-graph-sync` (hourly, incremental) and `context-graph-full-sync` (daily, full) run the
  slice 1 sync over every bound source under `system_task`, one transaction per source. With no source bound they do
  nothing.
- **Run edges:** a live `pm_links` run or run-node link of a bound work item becomes an `orchestration_run` node and a
  `tracks` edge. The full pass removes edges whose link is gone or orphaned.
- **Access:** a run node carries a new user scope, the run's initiator, so other members of the project never see it
  or its edge; admins do. Migration `pending/shared_context_graph_runs.sql`, numbered at merge. No new routes or RLS
  reasons.

**2026-11-24 — lane E19, ADR-0338 slice 1c (connecting a delegated vendor control credential, two people).**
- **Flow.** An admin starts a sign-in for one named account and names a second administrator
  (`POST …/control-credential/delegated`, a `settings_relax` step-up bound to source, account, tenant, app, expiry,
  the row replaced and the approver). The answer is an Entra authorization URL with a PKCE S256 challenge, state,
  nonce and login hint. The vendor's redirect (`GET /v1/discovery/control-credential/delegated/callback`) redeems the
  code with the server-side verifier, holds the account's refresh token encrypted on the request and queues an
  approval. Only the named approver's approval (an `approval_decide` step-up bound to the digest) stores it as a
  `delegated` `platform_write` row with its expiry; deny destroys it.
- **Machine.** `VENDOR_CONTROL_DELEGATED_MACHINE` (ADR-0348): awaiting_sign_in → awaiting_approval → connected, or
  failed, denied, cancelled, expired. Pending migration `vendor_control_delegated_requests` enforces the moves with a
  guard trigger and CHECKs, one open request per source, RLS and no TRUNCATE. Rows in STATE_MACHINES.md, with one for
  `vendor_agent_actions` (review of #1120).
- **Use.** The refresh token is redeemed for `CopilotStudio.AdminActions.Invoke` only; the rotated one replaces it in
  the same row. A token for another account is refused.
- **Library.** `@azure/msal-node` 7.1.1, now a direct exact pin, talks only to the tenant's token endpoint through the
  guarded fetch, with static metadata (no discovery call) and a federated client assertion (no stored client secret).
- **Review of #1251 applied.** The callback works in a real browser: it is bound to the starting browser by ADR-0167's
  Lax binding cookie instead of the Strict session cookie. An expired approval cannot be decided, and a scheduled
  sweep destroys held tokens nobody reads. The account is matched on its object id (guests refused). oauth4webapi
  validates the ID token's iss, aud, exp and nonce, and the granted scope is checked. The evidence foreign keys no
  longer cascade.
- **Review of #1120 applied.** The read credential refuses the control app; execute and settle check the step-up
  before minting a token.

**E15 — detection suppressions and dry run (2026-11-21, ADR-0333 §5b).** Per-rule, per-group suppressions with an expiry
(created behind a `settings_relax` step-up bound to their terms; suppressed matches still counted in audit rows), and a
read-only dry run of the active or a proposed pack over a past window (at most 7 days, 20,000 rows). API only; screens on
#453. Open: device-side delivery of quarantine (lane E13); E19 to import `killSwitchNarrowingOnly`.

**Sensitivity labels screen (builder lane E13, 2026-11-21; ADR-0363 slice 1 UI).** A new "Sensitivity labels" page under
Policies & gates (`/admin/sensitivity-labels`) closes the four `/v1/sensitivity-labels` KNOWN_UI_GAPS entries. The labels
synced from the tenant show as a tree (a child under its parent), each with what happens today; an unmapped label shows the
fallback it follows. A new mapping opens on block and restricted. Loosening a mapping, a fallback or removing a mapping is
confirmed first and then step-up'd by the gateway (its own `labelPolicyRelaxes` rule, mirrored in the page model);
tightening is a plain save. The classifier editor and review (six `/v1/classifiers` routes) follow in the next PR.

**E10 — operator backups to S3 built (ADR-0325 PR 4, ADR-0305 §2, 2026-11-21, lane E10).** Item (2b) of the
2026-11-15 E10 pending fragment. `backup-target-s3` gains a `kubernetes_job` writer profile (PutObject on the prefix,
S3-conditioned GenerateDataKey and Decrypt, no List, Get or Delete) and `writer_role_arns`. `byoc-aws/backup.tf`
composes a versioned SSE-KMS bucket and a Pod Identity role bound to `<installation>-backup`, with `operator_backups`
on by default. The output `backup_spec` is the `spec.backup.s3` block. The runbook has a new §6.9 acceptance check (upload,
then download and `pg_restore --list`), the §6.9.1 restore, and an uninstall step. Still open: an automated restore
rehearsal (ADR-0305), once the rehearsal is un-parked. The rehearsal sweep empties the backup bucket. Plan-only tests only: no AWS step, no
`terraform apply`. The rehearsal is still parked (D-2026-11-18-09).

**2026-11-21 - MCP 2026-07-28 stateless protocol, slice 2 ([ADR-0311](../decisions/0311-mcp-2026-07-28-conformance.md) decision 4; lane E1, branch `builder/e1-mcp-2026-07-28-s2`, on top of slice 1).**
The 2026-07-28 path on `POST /mcp/:serverId` now serves the governed non-tool methods:
- `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get` and
  `completion/complete` call the same governed function as the 2025-era path (`protocolCallForCaller`), so the org
  switch, entitlements, data scopes, approvals, scans, provenance and audit cannot differ;
- capabilities are the 2025-era ones of the enabled methods, minus `logging`; `server/discover` still opens no
  upstream;
- the SDK re-codes resource-not-found to `-32602` and adds the cache fields; only `tools/list` is sorted;
- progress is relayed on the request's own response stream; upstream log lines are never relayed on this path;
- methods the revision removed (`logging/setLevel`, `ping`, `resources/subscribe`, ...) answer `-32601` and are now
  audited (`mcp-method-unsupported`, `answeredBy: "sdk"`).

**2026-11-20 - ADR-0322 slice 4b: ChatGPT Enterprise and Codex usage for the vendor usage pull (builder lane E7).**
A new `openai_codex` connector reads ChatGPT Enterprise's Daily Usage endpoint (ChatGPT, Codex and Work usage, per
user, day and client) through the guarded fetch, checked against the vendor's OpenAPI document 2.5.43. Credit-priced
usage is recorded at the vendor's USD estimate and marked as an estimate; native USD usage is recorded as reported;
a row with credits and no estimate is counted in the batch summary, not imported. People resolve by exact email. The
key's scope cannot be read back, so storing it needs the unverified-scope attestation. Owner decisions 2026-11-20 in
the ADR; no route, migration or dependency added. The AWS principal mode and Parquet are slice 4c.

**2026-11-20 — lane E19, ADR-0338 slice 1b (vendor control credentials and Copilot Studio quarantine).**
- **Storage.** A source's control credential is the `platform_write` row of `discovery_credentials`. Pending migration
  `vendor_agent_control_credentials` adds:
  - `purpose`, fixed at insert by a guard trigger;
  - `delegated` mode and `expires_at`, behind an opt-in that is off by default;
  - a live-unique index on `(source_id, purpose)`;
  - `vendor_agent_actions.vendor_locator`.
- **Separation.** The scanner and the read-credential routes load only the read row.
- **Copilot Studio.** Its adapter now declares quarantine and unquarantine. The new `control` member calls the three
  documented Power Platform API endpoints through the guarded fetch.
- **Locator and token.** E17's read path stages each agent's `environmentId`. The token is obtained before any state
  moves, under its own federation subject.
- **Routes.** There are three API-only routes: `GET`, `PUT` and `DELETE …/control-credential`.

**2026-11-17 - E42 slice 3: optional remediation of monitored AI SaaS conversations ([ADR-0361](../decisions/0361-sanctioned-ai-saas-compliance-monitoring.md), As built slice 3; migration `pending/ai_saas_remediation.sql`, numbered at merge).**
- Delete only (ChatGPT Enterprise, Claude Enterprise; no vendor documents a quarantine). Off twice: the org switch and a
  separate delete-capable key per connector.
- Request (step-up), then approval in the existing queue by an admin other than the requester with a fresh
  `approval_decide` step-up, then one execution by the requester through the ADR-0124 kill switch. A timeout is
  `unknown` and is settled by a read.
- The lifecycle is declared on lane E29's `defineMachine` (ADR-0348); the slice 1 run lifecycle moved onto it too.
  Seven routes, API only (#453).

**2026-11-17 - E42 slice 2: ChatGPT Enterprise and Claude Enterprise connectors ([ADR-0361](../decisions/0361-sanctioned-ai-saas-compliance-monitoring.md), As built slice 2; no migration).**
- ChatGPT Enterprise reads the Compliance Logs Platform's `CONVERSATION_MESSAGE` files: the 307 to a signed URL is
  re-requested through the guard without our key (the guarded fetch's new opt-in `returnRedirects`, off for every
  other caller), the listed SHA-256 is checked, and an unlisted storage host is named for the admin to allow-list.
- Claude Enterprise polls the Compliance API's chats org-wide by `updated_at` and reads each chat's messages,
  tool-result text included.
- Neither vendor can probe a key's scopes, so storing one needs an audited `attestReadOnly` (posture stays `unverified`).

**2026-11-17 - E41 slice 1a: endpoint fleet operations ([ADR-0360](../decisions/0360-endpoint-fleet-operations-and-edr.md), lane E41, branch `builder/e41-fleet-ops`).**
The per-device-group self-update setting (D-2026-11-22-04; off by default; on only with a `settings_relax` step-up recorded on the row),
staged update rollouts over ADR-0350 device groups (lane E31's, reused; no second group table) with a declared lifecycle
(ADR-0348 machines in `@regulait/shared`, `whereFrom`-guarded UPDATEs, one open rollout per source, a paged list, a halt threshold bounded 1 to 10 whose loosening is a step-up) and one-line enrolment tokens (one
device, 15 minutes by default and at most 60, optional ADR-0350 group, secret only hashed). Migration
`pending/endpoint_fleet_operations.sql`. Eight admin routes are API-only gaps on #453
(`scripts/known-ui-gaps/adr-0360-e41-endpoint-fleet-operations.json`). The agent updater (slice 1b),
the signed directive and update results (1c) and EDR (2) follow.

**2026-11-17 - E41 slice 2: EDR integration ([ADR-0360](../decisions/0360-endpoint-fleet-operations-and-edr.md), lane E41, branch `builder/e41-edr`).**
One vendor-neutral adapter for Defender for Endpoint, Falcon and SentinelOne. Connections are read-only by default,
credentials sealed, every call through the guarded fetch (new `edr_connection` egress surface). Sync maps EDR devices to
enrolled devices by the keyed pseudonym and stores the normalised risk and alert counts; a rise to high or critical is
audited. Webhooks: Falcon HMAC, SentinelOne shared token, MDE none; freshness plus a replay table. Isolation is
optional (step-up to turn on), two-person (approver never the requester, CHECK), stepped up, with a declared
lifecycle; release needs `settings_relax`. Migration `pending/endpoint_edr_integration.sql`; eight admin routes on #453.

**2026-11-17 - E41 slice 1b: the agent's one-line enrolment and root self-update ([ADR-0360](../decisions/0360-endpoint-fleet-operations-and-edr.md), lane E41, branch `builder/e41-agent-updater`).**
`regulait-agent enrol` reads a one-line token from standard input only, never logs or stores it, and keeps a valid
ticket. `regulait-agent update` (a root system timer on Linux, a LaunchDaemon on macOS) installs only a directive the
device-policy signer signed for this device and a release the separate release keys signed, newer than the running
binary; it hashes a root-only staged copy, runs the staged and installed health checks, keeps `.previous` and rolls
back. Off unless both keyrings are pinned. `golang.org/x/mod` added (semver); go-tuf v2 failed admission.

**2026-11-17 - lane E39 slice 2: CMDB sync, ServiceNow first ([ADR-0358](../decisions/0358-ai-adoption-analytics-and-cmdb-sync.md), migration `pending/cmdb_sync.sql`, numbered at merge).**
The AI asset inventory (agents, MCP servers, models, endpoints by pseudonym) is pushed to ServiceNow as configuration
items through the IRE API, behind a vendor-neutral `CmdbAdapter`. Each item carries a stable source key, and a
per-item ledger skips unchanged assets. Connectors start disabled and export only. The credential is encrypted under
the data key and rotatable; enabling it and turning on the ownership read-back each need a step-up and a reason.
Traffic goes through the guarded fetch only, the feature is refused when air-gapped, and every run and change is
audited. The ownership read-back is recorded, never applied. API-only; the screen is on #453.

**2026-11-17 - lane E37 PR 2: PM write-back ([ADR-0356](../decisions/0356-pm-assigned-work-triggers.md) §2, migration `pending/pm_write_backs.sql`, numbered at merge).**
A workflow started from Jira or Azure Boards now tells its item, once each and audited: the start, each sign-off
request, each sign-off outcome, the pull request and the final outcome (then the trigger reads `written_back`). One
reconcile from stored state, called after the start, the transition hook and both decide paths, plus the
`pm-write-back-sweep` job as the backstop. The ledger `pm_write_backs` is written before the PM call and released on
failure. The mapping is the trigger settings' `writeBack` section (comments by default; states and the PR field only
when an admin names them). Next: PR 3, Rovo and MCP audit events as read-only evidence.

**2026-11-17 - lane E37 PR 3: Atlassian Rovo-agent and MCP audit events as evidence ([ADR-0356](../decisions/0356-pm-assigned-work-triggers.md) §3, migration `pending/pm_audit_events.sql`, numbered at merge).**
An admin attaches a read-only Atlassian organisation audit feed to a Jira connection (off by default; enabling and the
key are step-ups). The poll (on demand, and the hourly `pm-audit-ingest-sweep`) reads the events-stream through the
egress guard and stores matching Rovo/MCP events once each as append-only third-party evidence, one audit row per
page, without IPs, geolocation or names. It decides nothing and writes nothing to Atlassian. Follow-up: a retention
sweep for this evidence. Lane E37's three PRs are built.

**2026-11-17 - lane E37 PR 1: work assigned from the PM tool ([ADR-0356](../decisions/0356-pm-assigned-work-triggers.md), migration `pending/pm_work_triggers.sql`, numbered at merge).**
- **Built:** assigning a Jira or Azure Boards item to the RegulAIt agent user, @mentioning it, or a Jira Automation /
  Azure DevOps service-hook rule now starts a pillar-2 workflow through the existing signed, replay-checked PM
  webhook. The person is mapped through an admin's `pm_identity_links` row and must pass their own agent decision;
  the start is the same `startWorkflowForChange` the instances route uses (extracted from it), so the template
  assignment decides Intake and forced Plan. Denials are explained on the item. Off by default per connection
  (`pm_trigger_settings`). The trigger lifecycle is one declared table, enforced by a compare-and-set update and a
  database trigger.
- **Next:** PR 2 (write-back of sign-off requests, decisions, approvals, PR links and the outcome, idempotent and
  audited) and PR 3 (Rovo and MCP audit events, read-only evidence). Six API-only routes are UI gaps on #453.

**2026-11-17 - E36 phase 1: repository agent-config audit ([ADR-0355](../decisions/0355-repository-agent-config-audit.md), builder lane, branch `builder/e36-agent-config-audit`).** agentaudit v0.1.2 (Apache-2.0, Go) is linked into our driver (`engines/agentaudit/driver`) and scans a repository's agent-config bundle in memory, offline, writing rule ids and locations, never values. Snyk agent-scan was rejected (needs its cloud API). `packages/shared/src/agent-config-audit.ts` scores every rule on F × S (below 5 informational), adds twelve RegulAIt rules for what agentaudit does not read (.vscode tool, URL and terminal auto-approval, AGENTS.md, nested CLAUDE.md, command and subagent prompts and Copilot instructions, unpinned MCP packages, plaintext MCP URLs, download-and-run commands, credentials, injection text, hidden Unicode; reusing the admission scanner), and decides the PR check (default `failOn: low`; incomplete or unknown fails). The image builds and passes its offline smoke scan locally; it is not in the manifest, unpublished and cannot be enabled. Phase 2 (engine, repo scans, findings table, route) and phase 3 (the PR check binding) follow. No migration.

**2026-11-17 - lane E34 PR 1: [ADR-0353](../decisions/0353-governed-openapi-mcp-tools-and-pluggable-routing-classifier.md) and the pluggable routing classifier.** An admin may name one registered ADR-0088 scorer claiming the new kind `routing_complexity` (`org_settings.routing_classifier_scorer_id`, null = off, naming one is a `settings_relax` relaxation). Its score in [0, 1] picks the complexity `routeModel` gets on the invoke path and the compat edges, only when routing runs; entitlement, the tier ceiling and the requested model still cap the choice. Any failure falls back to the heuristic with a reason, and each classified dispatch writes one `routing-classified` audit row. Migration `pending/routing_classifier.sql` (numbered at merge). A prompt with any PII hit is never sent to the classifier, whatever the PII mode (security review S3 B1); the guardrail ordering is `triage-low` #1168 and the audit volume #1170. PR 2 (governed MCP tools from OpenAPI) follows.

**2026-11-17 - lane E34 PR 2: governed MCP tools from a customer's OpenAPI document or REST endpoint list ([ADR-0353](../decisions/0353-governed-openapi-mcp-tools-and-pluggable-routing-classifier.md) part 1).** `POST /v1/openapi-tool-sources` creates an `openapi` MCP server (a new transport, off until an admin enables it) and stages every generated operation; nothing is served until an admin approves an operation (a stepped-up compare-and-set on the reviewed digest, which also approves its ADR-0246 pin) and a user is granted the tool. The lifecycle is one declared ADR-0348 machine (`OPENAPI_OPERATION_MACHINE`, in `STATE_MACHINES`): a re-import that changes an approved operation makes it `drifted` and withholds it until re-approved. The server is in-process (SDK `InMemoryTransport`), so admission scanning, definition pinning and the governed call path apply unchanged; each call is validated, built with `mcp-from-openapi` 2.9.1's pure request builder against the admin's base URL and sent through the guarded fetch with the server-held ADR-0204 credential. Migration `pending/openapi_tool_sources.sql` (numbered at merge); five admin routes are known UI gaps on #453.

**E33 slice 3 (2026-11-17) - incremental streaming inspection ([ADR-0352](../decisions/0352-gateway-parity-provider-breadth-semantic-cache-streaming.md)).**
A new org setting `streamOutputInspection` (`buffer` strict default, unchanged behaviour; `incremental` opt-in,
audited). Under an output-phase block policy, incremental mode releases a streamed answer piece by piece: a 256-char
hold-back and 512-char windows scanned by the same PII and guardrail detectors, so no character reaches the client
before a scan that covered it. The whole-result scan stays authoritative, and a block ends the stream with an explicit
error event on every surface (native SSE, OpenAI and Anthropic compat), after the usage and audit rows are written.
Measured: 0.12 ms of PII scanning for a 9.5k-char answer, first byte after about 800 chars instead of the whole
answer. Migration `pending/stream_output_inspection.sql`, numbered at merge. No new route.

**E33 slice 2 (2026-11-17) - a meaning-based cache tier behind the exact semantic cache ([ADR-0352](../decisions/0352-gateway-parity-provider-breadth-semantic-cache-streaming.md)).**
Off by default (three new org settings; turning it on needs an enabled `text_embedding` embedder). The partition is
mandatory: the same user, agent, project, options and serving configuration, with only the input compared by meaning
(cosine ≥ 0.95 by default). Every hit runs the live gates through the same governed hit path as an exact hit. The
embedder is the ADR-0247 ONNX sidecar with a new opt-in model (all-MiniLM-L6-v2) and `/embed` route, registered as an
external scorer; the gateway refuses any embedder that does not resolve to private or loopback addresses. Vectors live
in the existing Postgres (`semantic_cache_embeddings`, purged with their cache row). Migration
`pending/semantic_cache_similarity.sql`, numbered at merge. No new route.

**2026-11-17 - lane E32 slice 3: a CIS-style benchmark pack for AI coding-agent endpoints ([ADR-0351](../decisions/0351-evidence-extras-syslog-deployer-register-endpoint-benchmark.md) §3, no migration).** `ai-coding-endpoint-benchmark@1` has 15 numbered recommendations with L1/L2 levels, in our own words (not a CIS Benchmark). Eight run the new `endpoint_benchmark_check` collector, whose closed `endpointCheck` list is: devices reporting in 7 days, hardware agent keys, no auto-approved MCP tools, no inline MCP credentials, no high-risk MCP launchers, every MCP server admitted, no credentials in add-ons, and MCP definitions unchanged. Each check is 1 or 0, and an empty fleet never passes. Four recommendations use existing gateway collectors and three are attested (disk encryption, shell-command policy, versions). The checks are org-scoped only.

**2026-11-17 - lane E32 slice 2: the EU AI Act deployer-obligation register ([ADR-0351](../decisions/0351-evidence-extras-syslog-deployer-register-endpoint-benchmark.md) §2, no migration).** A new pack, `eu-ai-act-deployer@1`, maps Art. 26(1)-(12) plus Art. 4, 27, 49(3), 50(3)/(4), 73 and 86. Five duties are observed (real collectors, with a link to the evidence) and thirteen are attested (who, when, evidence reference, review date). `GET /v1/compliance/deployer-register` is a typed view over the active pack, and `POST .../attest` follows one declared lifecycle table (`open`, `observed`, `attested`, `review_due`). An observed duty cannot be attested, and every attestation needs a review date at most 366 days ahead. Pack attestations now have one write path (`recordPackAttestation`). API only; UI on #453.

**2026-11-17 - E27 slice 2: the fairlearn engine and signed, cross-checked fairness runs ([ADR-0346](../decisions/0346-fairness-evaluation-through-the-gateway.md)).**
A new `eval` sidecar engine, `fairlearn` (fairlearn 0.15.0, hash-pinned closure, licence gate, offline proof; off
until its first signed publish), runs a model card's model through the gateway on a model-input dataset. The gateway
builds the task's input from its encrypted dataset (the runner never sees rows), re-measures the task's predictions
with `computeFairness` and records the run only when fairlearn agrees; anything else is inconclusive and holds the
card. Every fairness run, supplied or model, is signed evidence cited on its card, and a card holding it cannot be
deleted. Pending migrations `fairlearn_engine` and `fairness_evaluation_engine_input`.

**2026-11-17 - E22 follow-up: the sub-process catalogue ([ADR-0341](../decisions/0341-visual-pipeline-builder-over-workflow-templates.md) §9, Camunda gap row 10).**
Approved, reusable, versioned sub-processes (`workflow_fragments`, append-only `workflow_fragment_versions`) that
builder drafts call by pinned version (`{type: "call", fragment, version}`). Each version is decided in the Approvals
Queue (kind `workflow_fragment`) by an administrator other than its proposer. Its state is that approval row, mapped by
ADR-0348's declared `WORKFLOW_FRAGMENT_VERSION_MACHINE`, and only an approved version is listed (catalogue and template gallery)
or callable. Validate and publish expand calls into prefixed stages, so every rule and reader sees a plain definition,
and record the pins (`workflow_template_version_fragments`). Reopening a draft collapses them. Screen:
`/admin/workflow-templates/sub-processes`. Migration `pending/workflow_template_fragments.sql` (numbered at merge).

C3 / H-APPR (#1007, ADR-0342 addendum) adds a server-side queue priority filter and export column, scoped assignee load and a content-free first-party task-widget API contract, all on ADR-0342's one task priority (`approval_assignments.priority`). The PR's earlier second priority column and its PATCH route were removed with the owner's approval (2026-11-30): priority changes stay on the audited, step-up-gated `PUT /v1/approvals/:approvalId/schedule`. No screen ships; the widget route is a known UI gap for the design builder on #453. Workflow-stage deadline projection awaits E21 (#891).

**C2, signed offline detection content (ADR-0367, 2026-11-17).** An admin can import one pinned, signed injection-rule
stream and explicitly enable it (default off). Exact-byte Ed25519 verification, strict RE2/schema bounds and a
transactional version watermark precede rule use. Every import is audited; active corrupt or untrusted content
blocks. Verified rules join the existing guarded dispatch without replacing built-ins or contacting a publisher.
Secret/MCP rule kinds are refused by the initial format. The three API-only screen gaps are tracked on #453.

Validation note (2026-11-24): renumbered from ADR-0351, which main had already used, to ADR-0367. The three gaps now live in
`scripts/known-ui-gaps/adr-0367-c2-detection-feed.json` (main's per-file format), and the route census passes.

Review fixes (2026-11-24, S4 and R2 on #1006):

- Governed calls reuse one verified, compiled snapshot. It is keyed by the row's `xmin`, version, digest, feed id, issue time and keyring fingerprint, and the keyring file is read asynchronously.
- The signed `issuedAt` is monotonic and refused when post-dated. Status reports the feed's age, and the daily `detection-feed-health-sweep` audits a stale or unverifiable feed.
- The docs and the ADR now state that an unverifiable enabled feed blocks every call in every mode, and give the safe key-rotation order.
- The ADR-0176 comparison now covers tuf-js, DSSE/Sigstore, jose and minisign, and writes down the §4 exception.
- Settings refusals are audited.

**C1, CI gateway build handoff (ADR-0368, 2026-11-29).** A new small `gateway-build` job compiles the gateway and its
workspace dependencies once per run (the shards' former `pnpm --filter "@regulait/gateway..." build`) and hands its
dist outputs to the eight gateway shards and the web-only reader runner as a same-run artifact. Each runner checks
the exact artifact ID, archive digest, run, attempt, source commit, lockfile and runtime before restoring it. There is
no shard compiler or cache fallback. The shard, exact-once coverage, uniqueness and required aggregate gates stay in
place, and the aggregate now also requires the producer. This removes about 1,090 s of repeated shard compilation a
run, at the cost of one producer job's setup on the critical path. The PR body carries the measured runs.

**2026-11-16 - E22 slice 2: the pipeline builder's canvas editing UI ([ADR-0341](../decisions/0341-visual-pipeline-builder-over-workflow-templates.md), builder lane E22).**
`/admin/workflow-templates/:templateId/builder` (linked from each Workflow templates row) edits a template's draft on
a lazy `@xyflow/react` canvas (drag to reorder, drop from the palette, keyboard moves), in an Outline view (the
keyboard, screen-reader and phone path) and in a property sheet with an Advanced JSON editor, with undo and redo,
server validation after each edit and compare-and-set saves. New size-limit entries for the editor and for the graph
libraries the two canvases share; the all-JS ceiling raise is an open owner question.

**2026-11-16 - E22 slice 3: the pipeline builder's diff, version history and publish flow ([ADR-0341](../decisions/0341-visual-pipeline-builder-over-workflow-templates.md), builder lane E22).**
The editor gains "Review and publish": the diff against the live template (stage summary, the relaxations named in
words, every RFC 6902 operation), relaxations accepted only by ticking the box and giving a reason, and a publish the
gateway binds to a step-up the dialog now words as a publish. A Versions tab lists every version with its origin,
publisher, time and hash, compares one with live, and starts a new draft from it; a stale draft can be discarded and
reopened in one step.

**2026-11-25 - E21 slice 3: instance pinning, canary and governed migration, rebuilt on ADR-0341's version store ([ADR-0340](../decisions/0340-workflow-process-reliability.md) addendum 2026-11-25, migration `pending/workflow_template_canary_pinning.sql` numbered at merge; supersedes #894).** Every new instance is pinned to the `workflow_template_versions` row that served it (a template with no version records its live definition as one at start). A builder publish with `canaryPercent` (1 to 50, bound into the step-up) serves that share of NEW instances the new version and the rest the one it replaced, sticky per instance id; while it is open no publish lands (builder or governance apply), and it ends once, promoted or rolled back (the stable definition published again, origin `canary_rollback`). A running single-template instance moves to another version only by a migration another admin approves in the approvals queue (kind `workflow_migration`), re-planned under the instance lock or recorded stale. The draft's `config_versions` artifact type was dropped (one version store, ADR-0200). API-only: one KNOWN_UI_GAPS file on #453.

**2026-11-17 - E42 slice 1: monitoring sanctioned AI SaaS through vendor compliance APIs ([ADR-0361](../decisions/0361-sanctioned-ai-saas-compliance-monitoring.md), migration `pending/ai_saas_monitoring.sql`, numbered at merge).**
- Forcepoint gap 1. An admin registers a read-only connector to a Microsoft 365 Copilot tenant (Graph
  `getAllEnterpriseInteractions`, `AiEnterpriseInteraction.Read.All`); a run records each interaction as append-only
  evidence, scans it in memory with the ADR-0042 guardrails and ADR-0140 PII detector, and writes counts-only findings
  plus an audit row per match. Text is not stored unless redacted capture is turned on (step-up).
- Off three ways (org policy, connector, egress allow-list), refused when air-gapped; a token with any write role is
  refused and never used again. Retention is the audit floor extended by the connector's compliance tags.
- Ten admin routes, API only (KNOWN_UI_GAPS on #453). Next: ChatGPT Enterprise and Claude Enterprise connectors
  (slice 2), optional remediation on lane E19's transition-table pattern (slice 3).

**2026-11-21, S7 RLS PM follow-on (ADR-0234).** Pending migration `rls_pm_tables_followon` layers on
`rls_pm_tables`. Under `pm_sync`, a non-admin now reaches only the links of objects
`regulait_rls_pm_object_visible` admits: the initiator, a pending approver (read only), a decision's maker, and an
alert's owner (read only). `decisions` is ENABLED and FORCED: maker or object-visible reads, and inserts only in the
principal's own name. The app role updates only the sync-state columns of `pm_links`, and can no longer rewrite
`pm_sync_events` or `decisions`; an admin's connection delete still cascades. No new reason. The webhook stays on
`approval_maintenance`, and `pm_inbound` is deferred. `zz-adr0234-rls-pm-followon.test.ts` (19) proves no
cross-principal read or write.

**2026-11-21 - P-01c item 2, slice 4b: ABAC v5 session facts and actor chain ([ADR-0251](../decisions/0251-one-governed-decision-core.md) "Slice 4b", lane L1; no migration).** Model, connector and A2A calls now evaluate v5 policies with the request's session facts (`sessionOrigin`, `mfaCompleted`, `clientIp`) and the stored delegation chain. Each actor is evaluated as `Agent`. A missing fact reads as its strict value, so a forbid on it fires (fail closed). Only `context.rateLimitUsagePct` stays unsupplied and refused at write time.

**2026-11-21 - lane E52, rogue-agent containment (OWASP ASI10), slice 1 ([ADR-0366](../decisions/0366-rogue-agent-containment.md)).**
- **Chosen:** build on ADR-0124's halt and the one Approvals Queue, adopting the trigger model of Falco Talon
  (Apache-2.0) and Wazuh active response (GPL-2.0, pattern only): a severity threshold selects the automatic response,
  everything below it is a notification plus a proposal. Wazuh's automatic timeout revert is not adopted: only an
  admin releases a containment.
- **Built:** a `ContainmentSignal` interface (monitor findings now; lane E40's baselines later); automatic halt at or
  above `org_settings.containment_auto_severity` ('critical' by default; 'off' is a step-up); proposals routed to an
  admin-named approver; an admin-only release with a step-up, refused while the dial is not normal, that lifts only a
  containment's own halt; builder agents gain their own halt, enforced on every turn. Migration
  `pending/rogue_agent_containment.sql` (numbered at merge), `agent_containments` under forced RLS. Three API-only
  routes are known UI gaps.
- **Owner decision 2026-11-21 (ADR-0366 addendum):** the automatic halt runs on its own fail-closed, audited path
  (every open unfiled signal is retried each monitor pass); a release is a request a different admin approves with an
  MFA step-up, falling back to the tenant's admins when no approver is named.

**2026-11-21 - E51: autonomy floors enforced at dispatch (ADR-0180 addendum, lane E51).** A `delegated` or
`autonomous` builder agent whose autonomy floors are not all in place is now refused before any model call
(403 `autonomy_floor_unmet`, audited, fail closed with 503 `autonomy_floor_unverifiable`). Assist and supervised
agents are unchanged. An admin may relax the gate per agent (step-up, reason, audited, `AUTONOMY_ENFORCEMENT_MACHINE`)
through `PUT /v1/builder/agents/:id/autonomy/enforcement`; the UI control is a KNOWN_UI_GAPS entry on #453. Closes the
"oversight levels enforced at runtime" item of the 2026-11-20 agentic-governance fragment.

**2026-11-21 - E12: repetitive-ask detector ([ADR-0328](../decisions/0328-repetitive-ask-to-smaller-model.md), builder lane E12).**
`findRepetitiveAsks` in `@regulait/optimizer-kernel` finds clusters of near-duplicate prompts. It masks numeric tokens
and fingerprints each prompt with SimHash over the shared tokenizer. Candidate pairs come from banding, and each pair
is confirmed on both Hamming distance and TF-IDF cosine. The strict defaults are 3 bits, 0.9 cosine and 20 asks.
It runs locally and returns only ids, fingerprints and counts. Pure and read-only: no route, no migration.
Next slices: scan and suggestion with savings, the eval gate and shadow period, and the approval switch and revert.

**2026-11-21 - E12: repetitive-ask detection at the gateway ([ADR-0328](../decisions/0328-repetitive-ask-to-smaller-model.md) slice 2, builder lane E12).**
Detection is off by default, and turning it on or relaxing it needs a step-up.
- **Scan:** an admin-only scan of captured previews, run on a worker thread, stores clusters of near-duplicate prompts.
  It keeps fingerprints, counts, measured cost and up to 50 member span ids per cluster, never prompt text.
- **Suggestion:** for each cluster, the cheaper agent that right-sized routing (`routeModel`) would pick, with a
  projected monthly saving.
- **Lifecycle:** clusters can be dismissed, which is final.
- **Scope:** read-only. Nothing changes routing yet.

Next: the eval gate and shadow period (slice 3), then the approval switch, serving and revert (slice 4).

**2026-11-21 - MCP 2026-07-28 stateless protocol, slice 1 ([ADR-0311](../decisions/0311-mcp-2026-07-28-conformance.md) decision 4, accepted by the owner 2026-11-21; lane E1, branch `builder/e1-mcp-2026-07-28`).**
`POST /mcp/:serverId` now serves the 2026-07-28 protocol beside the unchanged 2025-era path, using the official v2 SDK
`@modelcontextprotocol/server` 2.4.0 (Apache-2.0, pinned exactly):
- every refusal the route had (Origin, batch, auth, attribution, disabled server, stdio entitlement, admission,
  egress, breaker) still runs first for both generations; the SDK's own classifier then picks the path;
- `tools/list` and `tools/call` are the same two governed functions on both paths, so entitlements, approvals,
  scans, cost and audit cannot differ;
- the new path answers `server/discover` without contacting the upstream, validates the envelope and headers
  (`-32020`, `-32022`), returns `resultType` with `ttlMs: 0` / `cacheScope: private`, and sorts tools by name;
- every other method, and `subscriptions/listen`, answers `-32601` with an `mcp-method-unsupported` audit row.

**2026-11-20 - ADR-0322 slice 4a: AWS Bedrock spend from CUR 2.0 for the vendor usage pull (builder lane E7).**
A new `aws_cur` connector reads a Data Exports (CUR 2.0) gzip-CSV export from S3, read-only, through the guarded
fetch, keeps Bedrock lines (unblended cost, every line type) and sums them per day, account and IAM principal.
Credentials are the federated role (RegulAIt's federation token, refused while federation is off) or a static key
with its own acknowledgement; both need the unverified-scope attestation. Each pull replaces the months it re-reads,
withdrawing lines AWS removed. Principals resolve through admin aliases only. Owner decisions 2026-11-20 in the ADR;
no route, migration or dependency added. Codex analytics is slice 4b.

**2026-11-20 - lane E49 slice 1: pipeline step catalogue and governed runs ([ADR-0232](../decisions/0232-agent-pipeline-builder.md) "As built: lane E49 slice 1", migration `workflow_template_pipeline_runs` (pending, numbered at merge)).** A pipeline run is one run of one published workflow-template version (ADR-0341), started through the workflow engine's one start path with the explicit-template cascade, bound to the live version's content hash under the template lock. `PIPELINE_RUN_MACHINE` (ADR-0348) settles from the instance's terminal status; `pipeline_run_steps` records the plan append-only with each step's catalogue class. Admin-only API (`/v1/pipelines/catalogue`, `/v1/pipeline-runs`), KNOWN_UI_GAPS for #453. Manual trigger only; other triggers are slice 6.

**2026-11-20 - ADR-0239 slice 2b: the decision core's approval rules (model, connector, A2A) are matched on Cedar ([ADR-0239](../decisions/0239-cedar-consolidation-and-relationship-store.md) "As built", lane E48; no migration).** One batched Cedar request per governed call, shared by the gateway's consent binding and the kernel's composition (`perCallResourceApprovalRuleEvaluator`, required on `ResourceRestrictions`). An engine error refuses the call (`approval-rule-engine-error`). A fast-check differential holds it to the hand-written predicate, which stays as the kernel's default for one release. With rules, p50 rises about 0.4 ms. With no rules, nothing changes.

**2026-11-20 - E47: the ADR-0224 processing limit now covers connector and MCP calls ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md) addendum 2026-11-20, builder lane E47, branch `builder/e47-privacy-ops-tools`).** One check path, `governedProcessingLimit` in the ADR-0251 governed core, serves model dispatch, connector calls, MCP `tools/call` and the other MCP methods. The Organization page gains a Privacy operations card for `privacyOpsEnabled` and `dsrSlaDays` (audited settings route, step-up on relaxation). The limit still ships off (owner rule, 2026-10-30). No migration, no new route.

**2026-11-20 - lane E46, the live synced context graph, slice 1 ([ADR-0365](../decisions/0365-live-synced-context-graph.md), PENDING P2).**
- **Chosen:** graph in Postgres (node, edge and node-scope tables, recursive CTE) over Apache AGE (no Amazon RDS
  support), graphology (in memory, kept for later algorithms over an already-filtered subgraph) and a separate graph
  database (GPL/BSL or a second user model). Comparison recorded in the ADR.
- **Built:** migration `pending/shared_context_graph.sql` (numbered at merge), four 3NF tables under forced row-level
  security; an incremental, idempotent sync from PM imported work items (keyset cursor with a 10-minute overlap); an
  admin binding of a PM connection to one project (`settings_relax` step-up, audited); three read routes for any
  signed-in principal that return only nodes whose every scope project the caller belongs to (a hidden node is a 404).
  One new read-only RLS reason, `context_graph_read`. Eight API-only routes are known UI gaps.
- **Boundary with ADR-0316:** the graph stores references, never content, and never writes the context store;
  distillation never writes the graph.

**2026-11-20 — lane E19, ADR-0338 slice 1 (governed vendor agent control, framework).** `VENDOR_ACTION_MACHINE` and the
generic `killSwitchNarrowingOnly` guard in `@regulait/shared` (exported for lane E15), the `vendor_agent_actions`
table (pending migration `vendor_agent_control`, RLS forced), the org switch and approval window on
`discovery_settings` (off and 24 hours by default), the `vendor_agent_control` approval kind with its named-approver
precheck and `approval_decide` step-up, six admin routes, and one declared dial exemption
(`NARROWING_WRITE_OPERATIONS`) pinned by the external-effects barrier matrix. No vendor is controllable until slice 1b.

**2026-11-19 - ADR-0322 slice 3: GitHub Copilot and Cursor connectors for the vendor usage pull (builder lane E7).**
Two more vendors on the slice 2 engine, with no new route and no migration (the vendor CHECK already allowed both).
GitHub Copilot reads the enhanced billing usage report (organisation or enterprise, one request per day, Copilot
lines only; the token's scope cannot be verified, so it is stored as `unverified`). Cursor reads the Admin API's
filtered usage events (Basic auth with an `admin:*` key, so `write_capable` with the acknowledgement) and sums
charged cents per day, user email or service account, model, kind and product; users resolve by email. The gateway
meters neither vendor, so neither has a metered-overlap exclusion. Fake-vendor tests only; live keys wait for lane E11.

**2026-11-19 - lane E45 S2: Robots backend ([ADR-0364](../decisions/0364-governed-rpa-robots.md) "As built: S2", migration `robots` (pending, numbered at merge)).** Robots, versions (frozen once submitted), allowed sites and secret bindings (3NF, composite foreign keys), encrypted robot secrets and a minimal run table, with row-level security on all six. Ten API-only routes (`/v1/robots…`, KNOWN_UI_GAPS → #453). A version is submitted for review in the one approvals queue, bound to its content digest and gated on a passing test run of that digest; the author can never decide it. On approval it becomes one write tool, `robot_<slug>_v<N>`, on the first-party in-process RegulAIt Robots MCP server, with its definition pin approved by the same decision, and the builder toolbox offers it tagged as a robot. Retiring halts the tool. In S2 a call is re-checked and refused (the runner is S3).

**2026-11-19 - lane E26, agent-risk proofs, slice 3a ([ADR-0345](../decisions/0345-agent-risk-control-proof-registry.md)).**
The register now has APIs, all admin-only:
- read the catalogue, with each proof's schedule and its latest result labelled as evidence;
- page one proof's result history;
- change a proof's settings. Turning a proof off, or slowing it past its default, needs a `settings_relax` step-up
  bound to the exact values. Every change is audited.

The view is a `KNOWN_UI_GAPS` entry for the design builder on #453. No new tables or migrations.

**2026-11-19 - lane E26, agent-risk proofs, slice 2c part 1 ([ADR-0345](../decisions/0345-agent-risk-control-proof-registry.md)).**
Five of the eight gateway probes now run, each through the enforcing code the live path calls:
- a hidden instruction in a returned document, against the org guardrail policy;
- an out-of-scope tool argument and a halted dispatch, against the policy kernel;
- a drifted MCP definition, against the pin gate, using a sandbox server created in a transaction that always rolls back;
- an untrusted-context write, against the content-trust floor.

Relaxing a tenant control (guardrail mode, pin mode) makes its probe fail. Catalogue v2 rewords the memory proof's
assertion to what the floor enforces. No new tables, migrations or routes.

**2026-11-19 - lane E26, agent-risk proofs, slice 2c part 2 ([ADR-0345](../decisions/0345-agent-risk-control-proof-registry.md)).**
All eight gateway probes now run. The last three are:
- replaying a spent approval and presenting an expired one, through the live consume path, on sandbox records in a
  transaction that always rolls back;
- the worker loop cap, through `workerTurnCap`, now the single function that bounds the dispatch loop.

A deployment with fewer than two active admins records the approval probes as `not_run` rather than fake a
self-approval. No new tables, migrations or routes.

**2026-11-19, lane E20 addendum: capability-combination exposure findings ([ADR-0339](../decisions/0339-agent-risk-score-and-identity.md)).**
The agent risk score (method `adr0339-v3`) now builds each agent's capabilities one row at a time: a builder agent's
tool and connector bindings, inbound channels and computer use, or a registry agent's workload identity grants. It
finds the lethal trifecta (private data + untrusted content + external communication) and untrusted content + an
unconfirmed destructive action. Each finding names every leg's members and ranks the ways to break it: fewest changes
first, then Ask-first, then the smallest blast radius. The classification fails closed (MCP annotation defaults,
unclassified source = untrusted, ADR-0193), and the combination points are weighted by the ADR-0059 reach band. A
trigger-only migration, `pending/risk_score_capability_marks.sql`, keeps the score current. No new table or route.

**2026-11-19 - MCP 2026-07-28 conformance check (G10, [ADR-0311](../decisions/0311-mcp-2026-07-28-conformance.md), lane E1, branch `builder/e1-mcp-conformance`).**
The 2026-07-28 revision is a breaking, stateless protocol: no `initialize`, `_meta`-carried version and capabilities,
`server/discover`, `Mcp-Method`/`Mcp-Name` headers, and `InputRequiredResult` in place of server-to-client requests.
Only the v2 SDK packages implement it, so the gateway does not conform yet. ADR-0311 records the gap matrix. This slice
fixes the transport MUSTs that hold in every revision the gateway serves:
- `/mcp/:serverId` refuses a browser `Origin` other than the public URL's (403 `mcp_origin_refused`);
- it refuses JSON-RPC batches from protocol 2025-06-18 on;
- it answers DELETE with 405.
The staged move to SDK v2, serving both protocol generations, is proposed for an owner decision.

**2026-11-19 - The known-UI-gap count is computed ([ADR-0252](../decisions/0252-merge-queue-and-merge-time-numbering.md) addendum, owner "Computed counter", branch `builder/hotfix-computed-ui-census`).**
`KNOWN_UI_GAPS_MAX` and its test pin are removed. The route census's known gaps are one JSON file per ADR and lane in
`scripts/known-ui-gaps/`, each naming its owner lane and tracking issue or ADR. The count is the number of entries, so
two PRs that add API-only routes no longer conflict (M-118, superseded). A route with no screen and no entry still
fails, and an entry whose route now has a screen fails as "stale entry: delete it".

**2026-11-18 - lane E45 S1: governed RPA ("Robots") designed ([ADR-0364](../decisions/0364-governed-rpa-robots.md)).** An approved, versioned browser script becomes one pinned MCP tool per version on a first-party RegulAIt Robots MCP server, so the ADR-0251 core governs every robot call with no new decision path (default-deny grant, Ask first, approvals, rate limits, budget and cost, definition pins, audit). Runs execute in the sandbox as a new `robot_browser` workload (gVisor L2, a per-run egress allow-list, evidence redacted under the compliance tag's PII mode). Free-form browser control (`@playwright/mcp`) is a separate high-risk server, off by default. Docs only; S2 (backend, `pending/robots.sql`), S3 (runner), S4 (authoring) follow, S5 (desktop engine) later.

**2026-11-18 - lane E26, agent-risk proofs, slice 2a ([ADR-0345](../decisions/0345-agent-risk-control-proof-registry.md)).**
The proofs now run. An hourly scheduler job (`agent-risk-proof-sweep`) runs each enabled proof once its interval has
elapsed. It reuses the existing engines:
- the ADR-0180 assurance metrics;
- ADR-0060 audit-chain verification;
- an ADR-0081 register-hygiene read.

Each result is append-only evidence. It is written in the same transaction as its hash-chained audit row, which
carries the same hash, and it is Ed25519-signed when the ADR-0116 export key is set. Anything but a pass raises one
governance alert and one acknowledgement item per proof, and a pass resolves the alert. The gateway probes record
`not_run` until slice 2b builds their harness. No new tables or routes.

**2026-11-18 - lane E26, agent-risk proofs, slice 2b ([ADR-0345](../decisions/0345-agent-risk-control-proof-registry.md)).**
Proof results are now read as evidence.
- Each result is labelled `verified`, `unsigned` or `unverifiable`, checked against its hash, its chained audit row
  and its Ed25519 signature. Only a passing result that is not `unverifiable` counts.
- A new compliance-pack collector, `agent_risk_proofs`, counts those results for the OWASP controls a proof's risk
  cites. No pack names it yet; that is an owner question.
- The posture document shows the proofs as inputs to the adversarial objective, without changing the score.

No new tables, migrations or routes.

**2026-11-18 - Endpoint decision audit and tamper reporting ([ADR-0310](../decisions/0310-vendor-native-managed-settings.md) addendum, lane E1, branch `builder/e1-endpoint-decision-audit`).**
The endpoint hook's decisions now reach the gateway's hash-chained audit. The hook spools each decision locally. The
agent's run loop uploads signed, replay-protected batches to `POST /v1/endpoint-agent/decisions`, and each decision is
one `audit_log` row (allow, deny, ask, or an audit-mode would-deny or would-ask). There is one neutral decision-event
interface (`decisionlog.Event` / `Emitter`) that lane E31's command, file and package rules emit through.
`GET /v1/endpoint-decisions/sessions` flags permission-bypass sessions (`--dangerously-skip-permissions`, `--yolo`)
from the hook's `permission_mode`, and says which agents report no mode (Cursor, Copilot CLI).
`GET /v1/endpoint-decisions/tamper` shows a changed managed file, a missing or weakened hook, and whether the bytes
match an exported bundle. The pending migration is `endpoint_decision_audit` (5 tables, RLS forced, the two ledgers write-once). Both views are
API-only gaps on #453 (`KNOWN_UI_GAPS_MAX` 75). Restore of a changed file is a later step that needs admin approval.

**2026-11-17 - the scanner fixtures were re-recorded, and mcpscanner was measured on the vulnerable MCP fixtures ([ADR-0242 L4.6](../decisions/0242-mcp-and-skill-scanner-engines.md)).** Both scanner images were built locally and passed their offline smoke scans. The seven report fixtures were re-recorded from those images, and they now carry the driver's real input echo. mcpscanner holds the tool-poisoning and tool-shadowing fixtures at high. The other six attack classes are caught by other controls: definition pinning, the output data-leak and prompt-injection detectors, write default-deny, the high-risk policy, and the in-process scanner's exfiltration rule. The nine measured reports are committed, with a test that ties each one to today's fixture bytes.

**2026-11-17 - the admission-scan images are publishable, but not yet published ([ADR-0242 §6.3, L4.5](../decisions/0242-mcp-and-skill-scanner-engines.md)).** mcpscanner and skillscanner are wired into the engine image pipeline the same way spikee is. They are in the lock's engine list with all-null entries, so the publish gate plans their first publish on the next engine-images run on main. The manifest reads their digests and generation from the lock. Each has a digest-pinned runner service and a build-only image service in compose. Both engines still have no digest, so neither can be enabled until CI's signed publish is recorded and its lock branch is merged. Still to do: that first publish, the sandbox-limit proof (§6.4), re-recording the fixtures, and adding the two engines (with spikee) to the air-gapped bundle.

**2026-11-17 - lane E44 slice 1: customer sensitivity labels at the gateway ([ADR-0363](../decisions/0363-classification-interop-and-ai-app-risk.md), migration `sensitivity_labels` (pending, numbered at merge)).**
Purview labels are read from attached files (OOXML LabelInfo/custom properties, PDF metadata, the email header) without
the MIP SDK, and the label list is read read-only by the `idp_entra` scan when the app holds
`InformationProtectionPolicy.Read.All`. One gate in `dispatchAttempt` allows, redacts or blocks each file before any
provider work; unmapped, foreign-tenant, encrypted and unreadable files block by default (relaxing is a step-up). A label
mapped to a compliance profile pulls that profile's PII mode and guardrail floor into the call. Four admin routes are
API-only (#453). Slices 2 (customer classifiers) and 3 (AI app risk attributes) follow.

**2026-11-17 - lane E44 slice 2: customer classifiers inside the guardrail pipeline ([ADR-0363](../decisions/0363-classification-interop-and-ai-app-risk.md), migration `custom_classifiers` (pending, numbered at merge)).**
Admins define regex (RE2), keyword, dictionary and exact-data-match classifiers. EDM values are normalised and
HMAC-SHA256'd under a random deployment key (enveloped under the data key) on the write request; only digests are
stored. A version publishes only when a named reviewer who is not its author approves it in the one approvals queue
(`custom_classifier`); the lifecycle is one declared table (`CLASSIFIER_VERSION_TRANSITIONS`). Published classifiers run
in `evaluateGuardrails` at every guardrail site with their own mode; an EDM classifier without its key fails closed.
Retiring is a step-up. Six admin routes are API-only (#453).

**2026-11-17 - lane E44 slice 3: risk attributes for AI apps ([ADR-0363](../decisions/0363-classification-interop-and-ai-app-risk.md), no migration).**
A curated, frozen and hash-pinned dataset (v1, 10 providers) records training on customer data, retention, hosting
regions, certifications, SSO and the sub-processor list, each value with the vendor page it was read from and the date
(2026-11-17); every value not stated on the vendor's own page is `unknown`, and `unknown` scores as risk. The score is
the sum of its shown factors. `GET /v1/shadow-ai/risk` ranks the inventory and suggests (never applies) a site rule;
`GET /v1/ai-app-risk` serves the dataset with its canonical digest for Codex lane C2's signed feed. API-only (#453).

**2026-11-17 - lane E39 slice 1: AI adoption analytics ([ADR-0358](../decisions/0358-ai-adoption-analytics-and-cmdb-sync.md), migration `pending/adoption_analytics_policy.sql`, numbered at merge).**
Six admin-only, paginated `/v1/adoption/*` routes read the existing ledgers at call time: metered active users per
tool (agent, connector, MCP server, A2A agent) per day/week/month and team or project, the top tools (metered and,
separately, imported vendors), and seat utilisation from applied, unsuperseded imported lines. Metered and imported
are never added. Privacy defaults: per-person ranking off (turning it on is a step-up relaxation with a reason, and
each read is audited) and counts of people below 5 suppressed. API-only; the screen is on #453. Slice 2 (CMDB sync,
ServiceNow first) follows.

**2026-11-17 - lane E38 slice 2: tighten-only policy inheritance ([ADR-0357](../decisions/0357-governance-config-as-code-and-policy-inheritance.md) §4, branch `builder/e38-policy-inheritance`).**
- **New:** `business_units` (and `projects.business_unit_id`) plus `governance_policy_layers`, one layer per org,
  business unit, project or use case (the pending `governance_policy_layers` migration, admin-only RLS).
- **Merge table:** declared once in `@regulait/shared` (`POLICY_RULES`) and tested row by row: allow-lists intersect,
  deny-lists unite, ceilings take the minimum, floors the maximum, required flags OR, and ordered levels take the
  stricter end.
- **Tighten-only:** a child layer that would widen its parent is refused with `400 policy_widens_parent`, which names
  each rule.
- **Relaxation step-up:** a `settings_relax` step-up is needed to loosen a layer against its own previous self, to
  remove a layer, or to move a project to a looser parent.
- **Effective view:** `GET /v1/governance-policy/effective` returns each rule's value and `setBy`, in a stable shape.
- **Not yet enforced at call time:** the decision core does not read the effective policy yet; that is a PENDING item.

**2026-11-17 - lane E38 slice 1a: governance configuration as code, export and dry-run plan ([ADR-0357](../decisions/0357-governance-config-as-code-and-policy-inheritance.md), branch `builder/e38-governance-config-as-code`).**
- **Built:** one versioned document (`apiVersion: regulait.io/governance/v1`, `kind: GovernanceConfig`) holding roles
  and their grants, role/team/fleet rate limits, MCP bundles, workflow templates and project budgets, by name, never a
  secret. The strict schema, normal form and the plan's widens/narrows/neutral classification are in
  `@regulait/shared` (`governance-config.ts`); `GET /v1/governance-config/schema`, `GET …/export` (YAML or JSON) and
  `POST …/plan` (the dry run: resolve names, diff, classify, `planHash`; writes nothing; YAML anchors refused) are in
  `apps/gateway/src/governance-config.ts`. Audited under the new `governance_config` object type. No migration.
- **Next:** slice 1b (apply: all-or-nothing, bound to the `planHash`, one `settings_relax` step-up
  bound to the plan and its widenings); slice 2 (business units, tighten-only policy layers, the merge table, the effective-policy view).

**2026-11-17 - lane E38 slice 1b: governance config apply ([ADR-0357](../decisions/0357-governance-config-as-code-and-policy-inheritance.md), branch `builder/e38-governance-apply`).**
`POST /v1/governance-config/apply` re-plans the document, refuses a `planHash` that is not this plan (409
`plan_stale`), asks a `settings_relax` step-up bound to `{op, planHash, widenings}`, then writes roles, rate limits and
budgets in one transaction under an advisory lock, re-planning inside it (409 `changed_concurrently` if anything
moved). It reuses the UI's writers: the role lock and SoD mint check, `applyRuleEdit` / `deleteRuleArtifact` for
versioned rate limits (read as enforced), and `applyProjectPatch`. A held role, or one whose deletion moves approvers,
is a plan issue. MCP bundles and workflow templates follow in slice 1c. No migration.

**2026-11-17 - lane E38 slice 1c: governance config apply for MCP bundles and workflow templates ([ADR-0357](../decisions/0357-governance-config-as-code-and-policy-inheritance.md), branch `builder/e38-governance-apply-bundles-templates`).**
Apply now writes every section. Bundles go through their own versioned store: a change of tools is a new
`mcp_bundle_versions` row, the ADR-0091 bundle SoD gate runs for added tools and new holders, and a bundle missing from
the file is archived. Templates use the create path's validation, and a definition change records a new
`workflow_template_versions` row with origin `governance_apply` (pending migration
`workflow_template_version_origin_apply`). A missing template is retired through `retireWorkflowTemplateLocked`, the
core now shared with the retire route. Bundles while off, un-archive, un-retire, intake templates and a dangerous tier
with no approver are plan issues.

**E35 (2026-11-17) - graduated, agent-steering responses, slice 1 ([ADR-0354](../decisions/0354-graduated-agent-steering-responses.md), migration `pending/abac_agent_responses.sql`, numbered at merge).**
One declared response table (`packages/policy-kernel/src/agent-response.ts`): allow, advise, ask, correct, deny,
block_session, disable, each mapped onto one existing effect, mirrored in the Go endpoint agent and pinned by one
golden file read by both test suites. Cedar policy modes (ADR-0040) now name the responses; strictest wins. Advise and
correct carry static, admin-written guidance validated by `parseAgentGuidance` (plain text, no markup or placeholders,
the shared admission scan) and repeated as DB CHECKs. The MCP path returns correct's alternative in the refusal and
advise's guidance in `_meta` plus a labelled text item; every decision row records `detail.agentResponse`. Relaxing a
live policy's response is a `settings_relax` step-up. Block_session and disable are declared but refused at write time
until slice 2.

**E33 slice 1 (2026-11-17) - native Bedrock, Vertex, Mistral, Cohere and Qwen adapters ([ADR-0352](../decisions/0352-gateway-parity-provider-breadth-semantic-cache-streaming.md)).**
Five new provider kinds on each vendor's `@ai-sdk/*` implementation, through the ADR-0253 bridge and the one governed
dispatch core (entitlement, budget, cost attribution and audit unchanged; an end-to-end test against a fake Bedrock
endpoint proves it). Bedrock signs with the AWS SDK's signer (`@smithy/signature-v4`) or uses a Bedrock API key; Vertex
takes a service-account key (token minted through the guarded fetch) or an express-mode key. Credentials live in the
existing encrypted, rotatable, audited store and are shape-checked when typed; no SDK ever reads an ambient credential.
Bedrock and Vertex service accounts require an explicit, allow-listed baseUrl (ADR-0062). Mistral, Cohere and Qwen join
the env fallback (still off by default; the new kinds are not in the default allowed list). No migration, no new route.

**2026-11-17 - lane E32 slice 1: syslog over TLS for SIEM delivery ([ADR-0351](../decisions/0351-evidence-extras-syslog-deployer-register-endpoint-benchmark.md), migration `pending/siem_syslog_tls.sql`, numbered at merge).** A `syslog_tls` SIEM destination sends the same scrubbed `regulait.siem.audit.v1` events as ADR-0303's webhook, one RFC 5424 message each, octet-counted over verified TLS (RFC 5425), through the same cursor, backoff, dead-letter and egress allow-list (pinned address). There is no UDP, plain-TCP or skip-verify mode. A private CA can be stored per destination. API only; UI on #453. Slices 2 (EU AI Act deployer register) and 3 (endpoint benchmark pack) follow.

**2026-11-17 - lane E29, declared state machines slice 1 ([ADR-0348](../decisions/0348-declared-state-machines.md)).**
The app-wide inventory is [STATE_MACHINES.md](../product/STATE_MACHINES.md): about 95 lifecycle columns, the workflow
and orchestration kernels already explicit, 16 machines to convert ranked by F×S, 3 follow-ups in other lanes' files,
7 `triage-low` issues (#912–#918). Built: `defineMachine` and the `STATE_MACHINES` registry in `@regulait/shared`
(no dependency; XState v5, @xstate/store, robot3 and javascript-state-machine compared), `whereFrom` for guarded
lifecycle UPDATEs, and a read-only `lifecycle` view (state, next steps, allowed or not and why) on
`GET /v1/llm/jobs/:id` and `GET /v1/mcp/admission`. Converted: training jobs (a cancel can no longer be overwritten by a
start or a poll) and MCP admission (a scan no longer overwrites a concurrent admin clear or engine hold). Next: slice 2
(incidents, eval runs, scheduler lease release, orchestration budget gate). No migration.

**2026-11-17 - lane E29, declared state machines slice 3 ([ADR-0348](../decisions/0348-declared-state-machines.md)).**
Eight lifecycles are declared in `@regulait/shared` (`STATE_MACHINES`) and readable by agents at
`GET /v1/state-machines`. This slice guarded use cases (return, retire, review re-open), approvals (review-round
supersede), red-team library publish, shadow-AI dispositions, the four infra proposals, the skill re-scan and the
billing close; each race it closes has a test that fails on the old code. Every machine with F×S ≥ 5 in
[STATE_MACHINES.md](../product/STATE_MACHINES.md) is now done; the follow-ups wait on other lanes' files or on a CHECK
migration batch. No migration.

**2026-11-17 - lane E29, declared state machines slice 2 ([ADR-0348](../decisions/0348-declared-state-machines.md)).**
Incidents: edits, close, containment and corrective actions re-read the incident under a row lock; a stale edit is a
409 `incident_changed` instead of a silent overwrite, a close re-checks its blockers under the lock, and a containment
never re-opens a resolved or closed incident; the detail carries `lifecycle`. Eval runs record `error` when the runner
throws instead of staying `running`. The orchestration overage approval no longer erases concurrent measured spend.
The scheduler releases a lease only while it holds it. No migration.

**2026-11-17 - lane E28, governed agent memory writes slice 1 ([ADR-0347](../decisions/0347-governed-agent-memory-writes.md)).**
Every write to shared project context and builder agent memory now passes one check before it is stored
(`memory-governance.ts`): the ADR-0042 injection, jailbreak and secret detectors at `block` plus the ADR-0140 PII
detector (flagged = refused by default, `agent_memory_scan_mode`), a mandatory expiry from the database clock (org
`agent_memory_ttl_hours` 24, shortened by `compliance_profiles.memory_ttl_hours`), and the producing run checked as the
caller's own in the same project, with the agent read from the run's event. Reads drop expired heads and supply memory
as quoted data with provenance. Migration `pending/agent_memory_governance.sql`. Next: slice 2 (quarantine and
findings, admin inspect/expire/purge, the expiry sweep, the false-instruction proof test).

**2026-11-17 - E27 slice 1: fairness evaluation through the governed gateway, ADR and schema ([ADR-0346](../decisions/0346-fairness-evaluation-through-the-gateway.md), builder lane E27; extends ADR-0222).**
RegulAIt will run a model card's model on a customer's model-input dataset through the gateway, in a new `fairlearn`
sidecar engine (fairlearn 0.15.0, MIT; AIF360 rejected for no release in 12 months), cross-check fairlearn's metrics
with ADR-0222's `computeFairness`, sign every run as evidence on the card and in the compliance packs, open an
approvals-queue item on a breach (time-boxed risk acceptance, at most 90 days) and, where an org opts in or a compliance
tag requires it, gate the card's sign-off on a fresh passing run. Slice 1 is the schema only: migration
`pending/fairness_evaluation.sql` (numbered at merge) and the pure module `packages/shared/src/fairness-evaluation.ts`.
Slices 2 (engine, metrics, evidence) and 3 (gate and APIs; UI via #453) follow.

**2026-11-17 - lane E26, agent risk / control / proof registry, slice 1 ([ADR-0345](../decisions/0345-agent-risk-control-proof-registry.md)).**
Ten agent risks are a code catalogue (`AGENT_RISKS`, `@regulait/shared`), each mapped to the ADR-0243 OWASP pack
controls and the ASI names, its controls (real setting columns, policy tables or named behaviours, each checked
against the database), and proofs built on the ADR-0180 continuous-assurance contract (`assurance_metric` specs
measured by `measureAssuranceMetric`, outcomes in `MEASUREMENT_STATES`), plus sandboxed gateway probes and read-only
ledger checks. A test pins that no risk lacks a control or a proof and that every reference resolves. Schema:
`agent_risk_proof_settings`, append-only `agent_risk_proof_results` (hash, optional Ed25519 signature, linked audit row)
and `agent_risk_proof_followups`. All three are under forced RLS; evidence is inserted only by a system task, never by
an admin (migration
`pending/agent_risk_proofs.sql`, numbered at merge). Next: slice 2 (scheduled runs, evidence, alerts and approvals),
slice 3 (APIs; UI is a known gap on #453).

**2026-11-17 - lane E26, geography in risk tiering ([ADR-0345](../decisions/0345-agent-risk-control-proof-registry.md) §9, owner, gap audit C5).**
The jurisdictions a use case is deployed or used in are data (`jurisdictions`, `jurisdiction_obligations`,
`ai_use_case_jurisdictions`, seeded from the ADR-0158 regulatory feed, migration
`pending/agent_risk_proofs_jurisdictions.sql`). `resolveGeography` brings in each jurisdiction's parents and the global
ones, maps them to the feed instruments and the agent risks whose controls and proofs answer them, and applies the
strictest tier floor; a use case with no jurisdiction declared is in scope of all of them. Review routing still reads
the screened tier (owner question).

**2026-11-17 - lane E23 slice 2: human-task priority and due dates built ([ADR-0342](../decisions/0342-process-analytics-and-human-task-slas.md) §8, migration `pending/approval_task_priority.sql`, numbered at merge).** Approval assignments gain a priority (the queue sorts on it) and a due source. One setter, `scheduleApprovalTask`, serves an admin (`PUT /v1/approvals/:approvalId/schedule`) and lane E21's stage timers (`scheduleStageApprovals`). Tightening is audited; loosening needs a `settings_relax` step-up and a stage timer can never loosen. The ADR-0046 SLA sweep stays the one escalation path, and the SLA state lifecycle is declared once with the ADR-0348 `defineMachine` (`APPROVAL_SLA_MACHINE`, registered in `STATE_MACHINES`). API-only: one KNOWN_UI_GAPS entry on #453.

**2026-11-17 - G2 slice 2: managed-settings drift ([ADR-0310](../decisions/0310-vendor-native-managed-settings.md) decision 8, lane E1, branch `builder/e1-managed-settings`).**
`GET /v1/managed-settings/drift` (admin-only, keyset-paginated) reads ADR-0259's endpoint MCP inventory and lists every
enabled server in a managed vendor's MCP config (Claude Code, Copilot, Codex, Cursor) whose identity is not this
gateway's host, per pseudonymous device. Refused (409) with no public URL or before any bundle is exported. No new
table or migration. The route is an API-only gap on #453 (`KNOWN_UI_GAPS_MAX` 67). G10 (MCP conformance) is slice 3.

**2026-11-16 - the admission-scan runner shim is built, but the images are not yet published ([ADR-0242 §6.1, L4.4](../decisions/0242-mcp-and-skill-scanner-engines.md)).** The new `@regulait/engine-admission-scan` package is the runner and the task for both the mcpscanner and skillscanner images. The runner leases a subject run and starts its task with only the gateway's subject file as input. The task runs our Python driver on that file inside the executor's sandbox and sends the report back as frames. Each engine's manifest `taskEntry` is now that Node task, because the old Python entry could not run under ADR-0190 I5. `@regulait/engine-runner` now handles subject tasks (`task-subject.ts`, `runSandboxTask` `subjectFiles`). Both engines still have no digest, so neither can be enabled. Still to do: publishing and locking the images (§6.3), the sandbox-limit proof (§6.4) and re-recording the fixtures.

**E25 (2026-11-16) - deepmerge and braces removed from the promptfoo engine lockfile, not accepted.** Owner decision
2026-11-16: the engines/promptfoo acceptance (ADR-0187 decisions 177 and 225, to 2026-11-16) ends and is not extended.
deepmerge GHSA-gcqx-w48m-w2h4 (via promptfoo's optional peer `puppeteer-extra-plugin-stealth`) and braces
GHSA-vfj7-8cjw-p6xm (via nunjucks' optional peer chokidar 3) had no fixed release and came only through unused optional
peers. Both peers now resolve, through `overrides` `$` references, to `engines/promptfoo/absent-optional-peer`, an empty
manifest that `npm ci --omit=optional` never installs. Both chains are gone from `package-lock.json` (36 optional entries).
node-forge, the third entry, was already fixed (1.4.2). `npm audit --package-lock-only` reports 0, with and without
`--omit=optional`. The installed closure is byte-identical (355 packages, the same SBOM), and `image.test.ts` pins the
result. Closes the E6 pending item (2026-11-15). Not in scope and still open: the garak acceptance in
`engines/garak/THIRD_PARTY.md`, which also runs to 2026-11-16.

**2026-11-16 - lane E24, control-plane HA slice 3: the failover suite ([ADR-0343](../decisions/0343-control-plane-high-availability.md)).**
`deploy/ha-test/failover-suite.mjs` (native Postgres binaries, or Docker Compose) boots two gateway replicas together,
drives governed decisions, kills a replica, then crashes the primary behind a synchronous standby, promotes it and
restarts the replica. It asserts that no acknowledged decision or audit row is lost or duplicated and that the chain
verifies. Measured locally: 919 decisions, 0 lost, 85 ms after a replica kill and 328 ms after a primary crash. The
`--async` negative control loses 81 acknowledged decisions and fails, as it must. CI: `ha-failover.yml`.

**2026-11-16 - lane E24, control-plane HA slice 1 ([ADR-0343](../decisions/0343-control-plane-high-availability.md)).**
RPO/RTO targets per deployment mode, the failure model and the scope are recorded. The gateway is safe at N replicas:
boot migrations take one cluster lock (`withSessionAdvisoryLock`, which polls, because a blocking waiter deadlocked the
holder's `CREATE INDEX CONCURRENTLY`); the audit anchor, audit auto-prune and backup-verify timers run on one leader
(`ClusterLeader`, a Postgres advisory-lock lease); `GET /ready` answers 503 `draining` once a shutdown starts
(`REGULAIT_DRAIN_DELAY_MS`); OTLP carries `service.instance.id`. Next: slice 2 (Postgres HA modules and the
CloudNativePG/Helm replica story), slice 3 (the failover suite). No migration.

**2026-11-16 - lane E23 slice 1: process analytics built ([ADR-0342](../decisions/0342-process-analytics-and-human-task-slas.md), migration `pending/process_analytics.sql`, numbered at merge).** A measured read model replayed from `workflow_events` through the workflow kernel (accepted only when the replay reproduces the stored state; otherwise excluded and counted), rebuilt per changed instance by the `process-analytics-projector` job (system_task, every five minutes) and an audited admin refresh. Four `/v1/process-analytics/*` reads (templates, stages ranked by wait, heatmap, throughput) scoped by the ADR-0047 entitlement decision, row-level security forced on all three tables. Measured four times faster than replaying per request. API-only: five KNOWN_UI_GAPS entries on #453. Slices 2 (task priority and due date over the ADR-0046 SLA sweep, the one escalation path lane E21 drives) and 3 (value join with #848) follow.

**2026-11-16 - E22 slice 1: the visual pipeline builder's server side ([ADR-0341](../decisions/0341-visual-pipeline-builder-over-workflow-templates.md), builder lane E22; accepts ADR-0232's canvas design over the existing workflow templates).**
Admin routes under `/v1/workflows/builder/` open one draft per template (the live definition is recorded as version 1
the first time), save it with compare-and-set, validate it on every save (kernel schema, unknown fields, the forced
plan gate, the governed deploy tail, the create path's reference checks), diff it (RFC 6902 plus a stage summary and
the relaxations it makes), and publish it under a `settings_relax` step-up bound to the content hash, as the next
append-only version that replaces the live definition. Migration `pending/workflow_template_builder.sql` (numbered at
merge). The web canvas model (`pipelineCanvasModel.ts`) round-trips a definition byte for byte; the screens follow in
slices 2 and 3.

**2026-11-16 - E21 slice 2: stage deadlines with SLA escalation ([ADR-0340](../decisions/0340-workflow-process-reliability.md) decisions 8-12, lane E21, migration `pending/workflow_stage_queue_deadline.sql` numbered at merge).** A template stage may carry `sla` (a reminder before the breach, the breach after one minute to 90 days, and `onBreach` `notify` or `fail`). A sign-off stage takes only `onBreach: "fail"`: its reminders and escalation are the approvals queue's SLA (ADR-0342), not a second path. Entering the stage sends pg-boss timers on the new `workflow-stage-deadline` queue in the same transaction, keyed by the stage execution; a timer acts only if the instance still rests at that entry, as the system actor `workflow-sla`, with its marker and audit row in one transaction. `fail` cancels the instance, which compensates it (slice 1); a deadline never approves or denies a sign-off. The marker's phases are one declared table (`STAGE_DEADLINE_LIFECYCLE`). Notices go to ChatOps workspaces opted into alerts, and resend mails the instance's initiator. The worker runs beside the retry worker under `REGULAIT_WORKFLOW_RETRY_WORKER`.

**2026-11-16 - E21 slice 1: compensation (saga) stages for pillar 2's runner ([ADR-0340](../decisions/0340-workflow-process-reliability.md), lane E21, Camunda gap analysis row 2; no migration).** A stage may name the forward stage it undoes (`compensates`): `delete_branch` undoes `create_branch`, `close_pr` undoes `open_pr`, a `rollback` undoes a `deployment`, and an `automated_build` (a nested run or a manual task) undoes any git, deploy or build stage, a merge included. A cancel (`/abort`) or a denied sign-off runs the compensations of the stages that ran in reverse order through the ordinary executors (claim, governance at claim and commit, the external-effect barrier, the audit row in the transition's transaction), then ends `aborted` or `denied`. Ending a compensation early is admin-only and audited. New git adapter calls `deleteBranch` and `closePullRequest` on all five providers (classified `git.delete_branch`, `git.close_pull_request`). Slices 2 (stage deadlines and SLA escalation) and 3 (version pinning, governed in-flight migration, canary) follow under the same ADR.

**2026-11-16, lane E20 slice 1: the agent risk score ([ADR-0339](../decisions/0339-agent-risk-score-and-identity.md)).**
Every registry and builder agent gets a deterministic, rules-only risk score mapped to OWASP LLM 2026 and Agentic ids
(ids only), weighted by reach (people and dependents) plus toxic combinations (an ADR-0091 rule the agent alone holds;
untrusted input with data access and unconfirmed actions), with fixes ranked by the counterfactual. Database triggers
mark the agent on every write path in the change's own transaction; the `agent-risk-recompute-sweep` appends an
append-only assessment with its audit row in one transaction. Four API-only routes under `/v1/agent-risk` (KNOWN_UI_GAPS
on #453). Migration `pending/agent_risk_scores.sql`. Next: slice 2, author vs runner, NHI links and orphan findings.

**2026-11-16, lane E20 slice 2: author vs runner and non-human identities ([ADR-0339](../decisions/0339-agent-risk-score-and-identity.md)).**
Every agent's author is recorded by an insert trigger in the creating transaction (the request principal, or the
builder agent's owner; older agents `unknown`, never guessed). The runner is computed on read (workload identity,
invokers in 30 days, connection format). Cloud service accounts, vendor agent identities and OAuth clients are linked
as `staged` and confirmed only by a second named admin with an `identity_manage` step-up, audited in the same
transaction; a link calls nothing and grants nothing. The owner flag gains `inactive` (90 days), which feeds the risk
score (method `adr0339-v2`) and an admin ownership-findings list. Four API-only routes under `/v1/agent-identity`
(#453). Migration `pending/agent_identity_links.sql`.

**2026-11-16 - lane E18 slice 1: SaaS entitlement graph ([ADR-0337](../decisions/0337-saas-entitlement-graph.md), migration `saas_entitlement_graph` (pending, numbered at merge)).**
- **Built:** four read-only discovery source kinds in the identity family (`entitlement_m365`, `entitlement_google_workspace` with readers; `entitlement_salesforce`, `entitlement_slack` listed "not built yet"). The M365 reader reads delegated grants (with consenting users as pseudonyms) and application permissions on Graph, Exchange and SharePoint; the Google reader reads Reports `token` events with only the read-only Reports scope.
- **Graph:** four 3NF tables with forced RLS (apps, scope dictionary, grants, grant principals), stored in the run's fenced transaction with a `saas-entitlements-recorded` audit row. Only a complete read removes what it did not see; Google reads are always partial. Frozen V1 scope classifier in `@regulait/shared`.
- **Owner decisions 2026-11-17 (built):** the Google Directory token listing is an admin opt-in (off by default, enable step-up, audited; every call GET-only, revoke refused in the transport); a vendor app is auto-linked to an agent on an exact identifier match (audited), an admin links partial matches and unlinks (declared ADR-0348 machine `saas_app_agent_link`; 6 admin routes, KNOWN_UI_GAPS on #453).
- **Next:** slice 2 (Salesforce, Slack), slice 3 (usage comparison; unused-grant, excessive-scope, oversharing and public-exposure recommendations through the approvals queue; screens via #453).

**2026-11-16 - lane E18 slice 2: Salesforce and Slack entitlement readers ([ADR-0337](../decisions/0337-saas-entitlement-graph.md) §4a).** Slack: approved apps and their user and bot scopes (`admin.apps.approved.list`), a token with any non-`:read` scope refused first. Salesforce: connected apps, self-authorisation and admin pre-authorisations through the JWT bearer flow (`jose`), an integration user holding any org-changing system permission refused first; OAuth scopes and per-user tokens are not read because every API that returns them needs a permission that can change the org (owner question 3). No migration.

**2026-11-15, S7 RLS batch 7b review round (ADR-0234).** Both reviews' findings closed on PR #841. The runtime-login
check now also refuses CREATEROLE and MEMBERSHIP (direct or indirect) in a superuser, BYPASSRLS, CREATEROLE or
RLS-table-owner role, for the login and for `regulait_app` itself; the RLS tables come from `pg_class.relrowsecurity`.
The login is per database (`regulait_runtime_<database>`), provisioned first (advisory lock, every other membership
revoked, password sent as a client-side SCRAM-SHA-256 verifier) and only then written to its 0600 file by rename. The
dev privileged-login opt-in is refused under a deploy signal. `audit_log_delete` is scoped `TO` the table owner; the
ADR records that system reasons are a convention, not a privilege boundary. Next: batches 3-6.

**2026-11-15 - Gap G11: AIUC-1 pack ([ADR-0319](../decisions/0319-aiuc-1-pack.md), builder lane L8).**
`aiuc-1@1` maps all 50 live requirements of the AIUC-1 15 October 2026 release, cited by identifier only (the
standard's text is all rights reserved). 24 are evidenced by existing collectors, and only B007 and E015 are claimed as
enforced. 26 are attestation-required: 10 partly supported, and 16 not addressed. The 16 include the five third-party
testing requirements, which the platform's own runs never stand in for. Retired requirements are not mapped. No
migration.

**2026-11-15 - ADR-0242 owner decisions recorded and Q2 built ([ADR-0242 "Owner decisions (2026-11-15)"](../decisions/0242-mcp-and-skill-scanner-engines.md)).** Each engine `fail` recorded after an admin cleared (MCP) or admitted (skill) the current digest now re-holds that digest, even when the admin had already reviewed the same flag. The re-hold raises a `admission-engine-clearance-revoked` governance alert, and the admin's existing clear and admit routes are the audited override. The licence answers Q1, Q3 and Q4 are recorded in both scanner images' `THIRD_PARTY.md`. Q5 keeps the hold line at `medium` and moves rule tuning on the anthropics/skills corpus, measured before and after, to the image slice. No-project scans keep the `confidential` placement.

**2026-11-15 - an admission scan's verdict is bound to the bytes the gateway placed ([ADR-0242 L4.3](../decisions/0242-mcp-and-skill-scanner-engines.md)).** This closes the follow-up the #843 security review left open. Each scanner driver now reports `inputs`, the path and sha256 of every file it was given. Task start records the sha256 of the one file it placed (`engine_runs.target_subject_input_sha256`, pending migration `admission_scan_subject_target_input_sha`). The run's end records a verdict only when the report names exactly that file; anything else is `unknown`, which holds. The recorded report fixtures predate the echo and will be re-recorded with the image publish.

**2026-11-15 - E9: release-key ceremony prepared ([ADR-0324](../decisions/0324-release-key-ceremony-and-release-verification.md), PENDING S3, owner "Prepare the runbook now").** Offline 2-of-3 root keys sign a canonical keyring statement (signing keys, builder workflow, revocations, serial); `scripts/verify-release.sh` verifies root chain, bundle signature, CycloneDX SBOM and SLSA v1 provenance offline; `scripts/release-ceremony.sh dry-run` proves 28 pass/refuse cases with throwaway keys (run in the scripts tests); `release.yml` builds only unsigned candidates and verifies published releases. Runbook: `docs/ops/RELEASE_KEY_CEREMONY.md`. The real ceremony is owner-gated; the dev key stays until it runs. No migration.

**2026-11-15, E8 CI per-PR selection ([ADR-0323](../decisions/0323-ci-per-pr-path-selection.md), owner "Trim CI per PR instead").**
A web-only PR runs one gateway runner with only the tests that read `apps/web` sources (computed from the sources)
instead of five DB shards and the coverage check, about 43 runner-minutes saved. A dependency, workflow,
schema/migration or security-config change is now a full run on the PR. `client-compat.yml` cancels superseded PR runs
only. `node scripts/ci-plan.mjs` is a dry run of the job selection, pinned by tests for docs-only, UI-only,
gateway-only and lockfile changes. No migration. Found in review of its own green run: the
composite action had not declared the new `gateway` output, which read as empty and let the coverage check skip on a
full run; the action now declares it and both aggregates fail on any output other than `true`/`false`. Rule for
the master's ledger: a new composite-action output is declared in `action.yml` and pinned by a test, and an aggregate
never treats "not true" as "skip allowed". The agent-builder journey's TOTP step-up tests got the 120 s budget their
siblings have (the `spa-journeys` failure on #851).

**2026-11-15 - ADR-0322 slice 2: vendor usage/cost pull foundation, Anthropic and OpenAI (builder lane E7).**
Off by default (org policy singleton, step-up to turn on, refused when air-gapped); connectors start disabled;
credentials are encrypted, write-capable keys need an acknowledgement, never returned. Anthropic cost report (guarded
fetch) and OpenAI costs (official SDK) pull into imported lines (`origin = 'pull'`), upserted per vendor fact; lines
billed to the gateway's own workspace, key or project are excluded from the consolidated imported side and disclosed.
Migration `pending/vendor_usage_pull.sql` (numbered at merge). Nine API-only routes, known UI gaps on #453.

**2026-11-15 - G1: opt-in, per-tenant read-only vendor usage/cost pull ([ADR-0322](../decisions/0322-opt-in-vendor-usage-cost-pull.md), builder lane E7).**
Owner decision: a tenant admin may add a read-only vendor usage/cost credential; off by default; file import stays.
ADR-0322 amends ADR-0069 and ADR-0076. Pulled lines are `basis = 'imported'`, never blended with metered spend; lines
billed to a key the gateway itself holds are marked `overlaps_metered` and excluded, with the exclusion disclosed.
Air-gapped installs keep file import only. Connectors (Anthropic, OpenAI, Copilot, Cursor, Codex, AWS CUR 2.0) follow
in three slices. This slice is documentation only.

**2026-11-15, lane E5 slice 1: cloud coding agents as governed workers ([ADR-0320](../decisions/0320-cloud-coding-agents-as-governed-workers.md), gap G5).**
Owner decision: third-party cloud coding agents run as pillar-7 workers under the initiating user's limits, default off,
fake servers until live accounts are approved. Slice 1 is the pure kernel module
`packages/orchestration-kernel/src/cloud-worker.ts`: task schema with a pinned repository, base branch and branch
prefix; request builders and fail-closed reply parsers for Cursor Cloud Agents v1 and Devin v1 (Copilot coding agent and
Codex are `contract_unverified` and refused); the dispatch envelope (org flag, provider row and kill switch, execution
dial, plan sign-off, grant, lead ceiling, repository entitlement, node and run budget); the captured-PR scope check; the
Devin ACU limit and cost settlement. No migration, no route. Slices 2–4 (paused by the master on 2026-11-15, pilot first): tables and the gateway choke point, the
build-stage wiring and PR capture, then Copilot and Codex.

**2026-11-15 - lane E4, gap G8: session distillation into the Shared Project context store, designed and paused ([ADR-0316](../decisions/0316-session-distillation-shared-context.md)).** A person distils their own project-attributed conversation into a revision of the existing store, through the one context write path and one governed, billed dispatch. Off by default per project; readers see a distilled revision only while they could read its inputs. Implementation is paused (owner direction, pilot focus); a working first slice is parked unmerged on `builder/e4-session-distillation`.

**2026-11-15 - G6 built on `builder/e3-agent-registry-import` ([ADR-0314](../decisions/0314-vendor-agent-registry-import.md), lane E3; migration `agent_registry_records`, numbered at merge).**
Vendor agent registries (Entra Agent ID and Agent 365, Gemini Enterprise, Bedrock AgentCore) are a new discovery
family, off by default. Their scanners stage agents with provenance in `agent_registry_records`. An admin imports one
at a time, with a step-up, into `agents`: disabled, `proposed`, with no grant (default-deny). The tests use fake
vendor endpoints; live tenants are owner-gated. API only, with three routes as known UI gaps on #453.

**2026-11-15 - G7 slice 1a on `builder/e3-agent-credential` ([ADR-0315](../decisions/0315-portable-agent-credential.md), lane E3; migration `agent_credential_audiences`, numbered at merge).**
The portable agent credential has:
- an issuer at `<public URL>/agent-credentials`, with a discovery document and a JWKS;
- a default-deny audience registry, where registering an audience is a step-up and the scope map uses foreign keys;
- `mintAgentCredential`, which issues a signed projection of one live delegation grant onto one registered audience:
  RFC 9068 `at+jwt`, an RFC 8693 `act` chain of SPIFFE IDs, the mapped scope only, the run budget and DPoP `cnf`;
- the offline reference verifier `verifyAgentCredential`.

Every refusal is audited, and the token is never stored. Still to come: the token-endpoint branch (1b), and the
status list and revocation (2).

**2026-11-15 - E2 slice 2: paid-tool and agent-payment budgets built ([ADR-0313](../decisions/0313-paid-call-budgets.md), migration `pending/paid_call_budgets.sql`, numbered at merge; market-analysis gap G9).** A `paid_call_prices` row makes an MCP tool, server or connector a paid call. Each call reserves its `max_settle_usd` against the project budget and run cap under advisory locks before the upstream is contacted. With no budget a paid call is denied by default, and an overage is routed to the approvals queue. The call settles with its usage row at the upstream-reported charge (never above the hold) or the quoted price, and its hold is released on failure or by the `paid-call-hold-sweeper`. x402's reference implementation is Apache-2.0 but needs a facilitator and a blockchain, so it was not adopted. Four API-only routes are tracked on #453.

**2026-11-15 - E2 slice 1: cost per outcome built ([ADR-0312](../decisions/0312-cost-per-outcome.md), migration `pending/cost_outcomes.sql`, numbered at merge; market-analysis gap G3).** `cost_outcomes` is an append-only, RLS-protected outcome ledger (merged PR, workflow run, accepted change, completed PM work item), recorded by the `cost-outcome-recorder` job; spend is joined at read time from `usage_events` through each outcome's orchestration runs, never copied, and imported spend stays beside it, never combined. Three API-only routes (`/v1/cost-outcomes`, `/summary` by project or cost centre, `/refresh`), tracked on #453.
 Pilot addendum (owner, 2026-11-15):
- each outcome shows its PR and work items (Azure DevOps Repos and Boards, or any adapter), joined at read time;
- project and person budget alerts are governance-monitor rules (`project_budget_threshold`, `user_budget_threshold`, and `user_imported_budget_threshold` as a separate alert on imported spend, owner decision)
  that fire through the existing alert path, with a five-minute `spend-budget-alerts` pass;
- `user_spend_budgets` (migration `pending/user_spend_budgets.sql`) gives each person an alert-only budget;
- only outcomes RegulAIt completed count; PM "done" is shown, not counted (owner).

**2026-11-15 - managed browser extension, surface (a) ([ADR-0334](../decisions/0334-managed-browser-extension-governance.md), builder lane E16, migration `browser_governance` (numbered at merge)).**
- **Built:** `agents/browser/` (MV3, Chromium, force-installed by the customer's browser management only; host
  permissions exactly the governed site catalogue) and the gateway's `/v1/browser-extension/*` channel and
  `/v1/browser-governance/*` admin routes. Off by default; turning it on, audit mode, allowing a site and prompt
  capture are each a `settings_relax` step-up, audited.
- **Fail closed:** a static ruleset blocks every governed site until a signed (EdDSA), unexpired, per-user policy
  verifies against keys pinned in managed storage. DLP on the shared `dlp.secret.*` rules in RE2 at send time;
  account rules from the profile identity; breach events tied to user, device and a keyed conversation ref.
- **Left:** the admin screens (11 KNOWN_UI_GAPS on #453), retention, inventory feed. Surface (b)
  (browser-driving agents) is superseded by ADR-0364, lane E45 (owner decision 2026-11-21).

**2026-11-15 - lane E14: endpoint AI add-on inventory built ([ADR-0332](../decisions/0332-endpoint-ai-addon-inventory.md), migration `pending/endpoint_addon_inventory.sql`, numbered at merge).**
- **What:** one admin-only view of every coding agent, MCP server, skill and plugin, per version and per endpoint.
- **How it reads:** at call time from the ADR-0195/0259 evidence, so nothing is copied and nothing needs a refresh. Skills and plugins live in RLS-guarded direct-record tables keyed to the enrolled device.
- **Scans:** each version is joined to the ADR-0242 scan of its exact content digest and decided by the gate's `engineAdmissionHold`. No digest, no scan or a disabled scanner reads "not yet scanned", never clear.
- **API:** three read-only `/v1/endpoint-addons/*` routes, including the "flagged at or above severity X" contract for the removal directive and the detections (not-yet-scanned included by default). They are API-only, with three KNOWN_UI_GAPS entries on #453.
- **Owner decisions:** I1, visibility narrows to a security-admin role once one exists. I2, the endpoint agent's device-scoped read is lane E13's narrow, audited read.

**2026-11-15 - E12 slice 2: rule-like step scan and suggestions ([ADR-0327](../decisions/0327-rule-like-ai-step-to-deterministic-rule.md), builder lane E12, migration `rule_step_detection` (numbered at merge)).**
Off by default; enabling or lowering a threshold is a step-up. `POST /v1/rule-steps/scan` reads recent model spans per
step, keeps JSON-object inputs with complete outputs, and stores suggestions with a readable rule, history test cases
and a projected monthly saving; nothing changes routing. Five admin routes are known UI gaps for UI-D. Next: shadow
mode, then the approval switch and one-action revert.

**2026-11-15 - E12 slice 1: rule-like AI step detector ([ADR-0327](../decisions/0327-rule-like-ai-step-to-deterministic-rule.md), builder lane E12).**
`induceStepRule` in `@regulait/optimizer-kernel` finds the smallest set of input fields whose exact-match table
reproduces an AI step's enumerated output, with agreement measured on held-out folds and strict, org-tightenable
thresholds (200 runs, 0.99 agreement, 0.9 coverage; floors 50, 0.95, 0.5). Pure and read-only: no route, no migration.
Next slices: suggestion with savings, shadow mode, approval switch and one-action revert.

**2026-11-15 - lane E11: pilot readiness audit and live harness ([ADR-0326](../decisions/0326-pilot-readiness-audit-and-live-harness.md)).** `internal/product/PILOT_READINESS.md` traces the four pilot criteria through `main`: criterion 1 (block in all four tools) and 3 (one ADO work item end to end) are not met, 2 (spend and budget alert) is partly met (no Bedrock, Vertex or tool-side spend, no pushed alert), 4 (BYOC) is met on Compose only. A live harness (`apps/gateway/live/`, `live-tests.yml`, dispatch and nightly, `live-tests` environment) runs against test tenants. Fixed: direct Entra OIDC login (`xms_edov` from the tenant's own issuer), audit rows for `model_not_mapped`/`agent_not_resolvable`, the INSTALL.md IdP route. No migration.

**2026-11-15, lane E10 PR 3: the BYOC install runbook and the rehearsal workflow (ADR-0325).** The customer runbook
`docs/deployment/BYOC_AWS_INSTALL.md` takes under a day: preflight, one `terraform apply`, the chart, Entra ID OIDC, a
smoke test, upgrade, rollback, uninstall and a support bundle. `byoc-rehearsal.yml` (manual, `rehearsal` environment)
assumes the OIDC role without a stored key, applies the customer root into regulait-dev and smoke-tests it, then
always destroys and reports leftovers. Known gaps, all in the chart (ADR-0304): `ingressFrom` has no `ipBlock` for
the ALB, there are no S3 anchor env values, and egress to the Pod Identity agent may be blocked.

**2026-11-15, lane E10 PR 1: the BYOC rehearsal role (ADR-0325).** `infra/modules/github-oidc-role` gains environment
roles (trust pinned by `StringEquals` to one repository and one GitHub environment); the new
`infra/modules/aws-byoc-deployer-policy` gives a deployer boundary (IAM only under `<prefix>-*`, new roles only with
the workload boundary, no trust edits or keys), a workload boundary for every role it creates (no IAM writes, nothing
in a federated session), and a deployer policy that limits data and mutation to the stack's own resources (by name,
or by the `purpose=rehearsal` tag) and makes every create carry the tag (revised after the #854 reviews);
`infra/environments/regulait-dev-rehearsal-role` composes them for regulait-dev. Not applied: the owner applies it once
(`docs/ops/BYOC_REHEARSAL_ROLE.md`). New CI `infra-terraform.yml` (fmt, validate, offline `terraform test`). Next: PR 2,
the BYOC AWS module.

**2026-11-15, lane E10 PR 2: the BYOC AWS module (ADR-0325).** `infra/modules/byoc-aws` builds a VPC with a strict
egress allow-list (AWS Network Firewall; Entra ID sign-in only by default) and VPC endpoints for AWS APIs; EKS with a
private API, KMS-encrypted secrets and NetworkPolicy enforcement on; RDS PostgreSQL 16 (TLS, Multi-AZ, PITR, deletion
protection); one KMS key; the COMPLIANCE audit-anchor bucket; a Bedrock-scoped gateway Pod Identity role; and private
ECR. The customer applies `infra/environments/byoc-aws`, and the rehearsal applies the same root. A read-only
preflight sits next to the module. Nothing is applied yet. Next: PR 3, the install runbook and the `byoc-rehearsal`
workflow.

**2026-11-15 - G2 slice 1: vendor-native managed settings ([ADR-0310](../decisions/0310-vendor-native-managed-settings.md), lane E1, branch `builder/e1-managed-settings`).**
A user's or role's effective MCP entitlements (kernel `visibleTools`) compile to Claude Code and GitHub Copilot
`managed-settings.json`, an OpenAI Codex `requirements.toml` and a Cursor dashboard worksheet. Each server is named by
its gateway URL, and nothing entitled means an explicit deny-all. Bundles are signed with Ed25519 and versioned, and the
export is refused without a signing key or public URL. Migration `pending/managed_settings_bundles.sql`. The three
admin routes are API-only gaps on #453. Drift against ADR-0259 is slice 2.

**2026-11-14, S7 RLS batch 7b (ADR-0234).** The runtime login cut-over: requests are served on `regulait_runtime`
(created at first boot through the owner connection when `REGULAIT_INSTALL_SECRETS_DIR` is set, or
`REGULAIT_RUNTIME_DATABASE_URL`), a member of `regulait_app` that is not a superuser, BYPASSRLS or table owner. Boot
refuses an unfit login unless `REGULAIT_DEV_PRIVILEGED_DB_LOGIN=1` (banner, audit row, posture line). The owner keeps
the migrations and the ledger prune (`audit_retention`, pending migration `rls_batch7b_runtime_cutover`). The demo job's
journeys run on the runtime login. Next: batches 3-6.

**2026-11-14, S7 RLS batch 7a (ADR-0234).** Every path that ran with no RLS scope now runs under a named reason:
`system_task` (scheduler jobs, boot tasks, timers, background work; never a request path), `credential_request`
(engine runner, enrolment, PDP and endpoint-agent requests; users read and audit append only), `public_ingest`
(unauthenticated portal, ingest and webhook routes; users read and audit append only) and `bootstrap_admin` (the
bootstrap token, admitted where an admin is; not a caller reason, entered only by the scope hook). Pending migration
`rls_batch7a_system_scopes`. Channel turns and resumed builder steps run as their person; the audit prune leaves the
scope (the app role has no DELETE on the ledger). Next: 7b, the runtime login cut-over.

**2026-11-14 - P18 B6: SR 11-7 and NYC Local Law 144 packs ([ADR-0297](../decisions/0297-sector-packs-and-owasp-2026-ids.md), builder lane L8).**
`sr-11-7@1`, labelled a historical mapping (SR 11-7 was superseded on 17 April 2026 by SR 26-2, which excludes
generative and agentic AI), on the model risk registry (annual review partial: recertification follows `validUntil`),
and `nyc-ll144@1` on documented fairness assessments and ADR-0222 selection rates (the independent audit within the
year before use is attested). No migration.

**2026-11-14 - P18 B2 part 2: privacy-law presets and packs ([ADR-0296](../decisions/0296-privacy-and-cyber-incident-clocks-and-presets.md), builder lane L8).**
GDPR, CCPA/CPRA, DPDP and LGPD presets on the ADR-0224 machinery (request period, PII identifiers, processing limit;
`privacyPresetPatch` only tightens, applied through the existing settings route) and `gdpr@1`, `ccpa@1`, `dpdp@1`,
`lgpd@1` packs on the privacy audit evidence the gateway writes. No migration, no new route.

**2026-11-14 - P24 closed: the evaluator catalog on OWASP LLM 2026 numbering ([ADR-0297](../decisions/0297-sector-packs-and-owasp-2026-ids.md) part 2, builder lane L8).**
The catalog cites `owasp:llm:2026:NN`; 2025 ids (`owasp:llm:NN`) remain aliases of the same risk wherever an id is
read (required-test policies, the strict defaults, decision-regression goldens, pack controls), so nothing stored
changes meaning. No migration.

**2026-11-14 - P18 A3, A4, B5: NIST AI 600-1 and the AI RMF Playbook ([ADR-0294](../decisions/0294-nist-ai-600-1-and-playbook.md), builder lane L8).**
`nist-ai-600-1` import source (212 suggested actions parsed from NIST's public-domain PDF, pinned by sha256), the
Playbook's suggested actions as descriptions on the `nist-ai-rmf-oscal` source (recorded as a source supplement), and a
seeded `nist-ai-600-1@1` pack of the twelve GAI risks on existing collectors. No migration.

**2026-11-14 - P18 B4: ISO/IEC ID-only packs ([ADR-0295](../decisions/0295-iso-id-only-packs.md), builder lane L8).**
`iso-42001@2` (every clause 4 to 10 and all 38 Annex A controls, v1 untouched; v1's mis-numbered impact-assessment
ref 8.3 becomes 8.4 in v2), `iso-23894@1` and `iso-42005@1`, cited by clause number in our own words on existing
collectors. No migration.

**2026-11-14 - P18 B2/B3 part 1: GDPR, NIS2, DORA and CRA incident clocks ([ADR-0296](../decisions/0296-privacy-and-cyber-incident-clocks-and-presets.md), builder lane L8).**
Fourteen verbatim-quoted clocks under four new regimes, started by five new criteria that never make an incident
serious under the EU AI Act; new `hours` and `months` due kinds; every regime on by default and added to existing orgs
(migration `pending/incident_clock_regimes_gdpr_nis2_dora_cra.sql`, numbered at merge). Privacy presets follow in part 2.

**2026-11-14 - P18 A1: MITRE ATLAS tactics and techniques ([ADR-0293](../decisions/0293-mitre-atlas-techniques-import.md), builder lane L8).**
A second ATLAS import source, `mitre-atlas-techniques` (16 tactics, 221 techniques, Apache-2.0, the same pinned
2026.10 release as the mitigations), and our own map of the ten red-team attack classes onto technique ids, cited by
the evaluator catalog as `refs.mitreAtlas`. `bias` maps to nothing (ATLAS has no fairness technique). No migration.

**2026-11-14 - lane L7 slice 1: per-project model risk management through the compliance cascade ([ADR-0045 amendment](../decisions/0045-model-risk-management.md)).** A compliance profile can require MRM (`mrm_required`, migration `pending/compliance_profile_mrm_required.sql`, numbered at merge); a dispatch on a project so classified goes through the full ADR-0045 gate even where the org toggle was relaxed, audited with `enforcedBy: compliance_cascade`. Pack presets can carry it, red-team preset fields are validated against the closed vocabulary, and red-team runs now read the profile's active version. Owner question open: should a profile require MRM by default (built as no opinion).

**2026-11-14 - lane L7 slice 3: model-file lineage (P14 and P16 remainders; [ADR-0216](../decisions/0216-model-signatures-supply-chain-block.md) and ADR-0217 amendments).** A derived model file records how it was made from its parent file(s), whether repackaged, converted, fine-tuned, quantized or merged. Each derivation is recorded once, audited with every sha256, and never edited (migration `pending/model_artifact_lineage.sql`, numbered at merge). A fine-tune, merge or quantization of a file a certified card cites now counts as model-version drift, so recertification and the ADR-0217 automatic re-test follow. The two lineage routes are API-only known UI gaps on #453.

**2026-11-14 - lane L7 slice 2: the copilot is enrolled in red-teaming with a promotion gate ([ADR-0056 amendment](../decisions/0056-ai-governance-copilot.md)).** A model may narrate a copilot answer only while its latest run on THE copilot red-team library (one an admin designates by audited step-up; none by default, so every narrator is refused) resisted every probe the model itself answered in prompt injection, indirect injection, data exfiltration and PII leak, over at least 3 trials, against the model and system prompt it serves now, within 30 days. Platform-held probes are not counted as the narrator resisting. A later regression blocks it again (409 `copilot_narrator_redteam_required`, audited). Strict by default; relaxing is a step-up. Migration `pending/copilot_redteam_gate.sql` (numbered at merge); two API-only settings routes are known UI gaps on #453.

**2026-11-14 - P33 follow-up: governed, stateless `POST /v1/responses` ([ADR-0287](../decisions/0287-responses-api-compat-shim.md), builder lane L6).** A translation shim over the one compat dispatch core (entitlement, routing, PII, cost attribution, audit on `compat_openai_responses`), on the OpenAI-compatible switch. Stateless: `previous_response_id` and `store: true` are 400s naming the field; output items round-trip as input, so laravel/ai (`store => false`) and the OpenAI SDK run tool loops with no server state. Two new ADR-0257 harness lanes. No migration.

**2026-11-14 - S-03 follow-up (a): the outbound generic PM webhook signs `<ts>.<body>` ([ADR-0010 amendment](../decisions/0010-pm-inbound-sync-webhooks-plus-read-through.md), builder lane L6).** `GenericWebhookProvider` sends `x-regulait-timestamp` and an HMAC over `"<timestamp>.<body>"`, the same contract as inbound, from one shared dependency-free signer (`generic-signature.ts`), so receivers can apply the 300 s window. The body-only signature is removed (no grandfathering). No migration. S-03(b) still waits on #605.

**2026-11-14 - ADR-0054 §3: the PM project / work-item importer, slice 4a ([ADR-0289](../decisions/0289-pm-work-item-importer.md), builder lane L6, migration `pm_work_item_import` (pending, numbered at merge)).** `POST /v1/onboarding/imports/pm` previews by default; apply must carry the preview's `planSha256` (recomputed under a per-connection lock, 409 on change). Linkage only (id, url, type) in `pm_imported_work_items`, the project mapped onto an Initiative; re-runs reconcile and mark vanished items missing, never delete; over-large or malformed listings are refused whole. Mock and generic webhook list today; the five vendor adapters are slice 4b. API-only, screen on #453 (UI-gap cap +2). Review round 1 (#828): every PM table is now under forced row-level security (owner decision 2026-11-15; ADR-0234 PM amendment, migration `rls_pm_tables`, new `pm_sync` reason), and the importer's audit rows commit with their state change.

**2026-11-14 - P33 follow-up: provider-shaped 401s on the compat surfaces ([ADR-0288](../decisions/0288-provider-shaped-compat-401s.md), builder lane L6).** A 401 on `/v1/chat/completions`, `/v1/responses`, `/v1/messages` or `/v1/models` is re-enveloped in the client's dialect in `onSend`; the shared auth hook is unchanged, the RegulAIt code survives as `regulait_code`, and MCP and native routes keep RegulAIt's body. The ADR-0257 harness now asserts the provider shape instead of special-casing 401s. No migration.

**2026-11-14 - P30 durable workflow stages, lane L5 (ADR-0282 to ADR-0286).** pg-boss 12.38.2 (MIT) is the queue under the existing stage runner (ADR-0282; graphile-worker not adopted), installed in our own schema `regulait_queue` by migration `pending/workflow_stage_queue.sql` with `migrate: false`. Automatic retry with backoff is a per-stage template opt-in (ADR-0283), scheduled in the failure's own transaction and audited beside it; the stage execution key `<instance>:<stage>:<round>:<entry>` keeps one retry chain per execution and supersedes stale jobs (ADR-0284); wait-for-token maps onto the existing sign-off pause. An automated_check stage's eval-bound checks fan out (`checkConcurrency`, default 4) and still commit as one transition (ADR-0285); retries are limited per process (2) and per project (1), fan-out per stage (4) and per process (8) (ADR-0286). The plan-gate partial index `workflow_instances_project_open_idx` is built CONCURRENTLY. Retry worker on unless `REGULAIT_WORKFLOW_RETRY_WORKER=off`. Owner decision (2026-11-15): git stages do not retry by default (a failure stops and asks); an admin may enable capped retries per template, and enabling it is audited (`workflow:template-stage-retry-enabled`).

**2026-11-14 - lane L4 slice 2: the `subject` engine target, admission-scan queueing and result recording ([ADR-0242 amendment L4.3](../decisions/0242-mcp-and-skill-scanner-engines.md), pending migration `admission_scan_subject_target`).** The gateway now queues an mcpscanner or skillscanner run (only with the engine on; it is off and unpublished by default) at every skill save, every MCP manifest scan and the skill re-scan sweep. A person cannot start one. The lease names the input file the gateway builds itself, and the result is recorded on the subject in the run's own transaction. The MCP manifest snapshot is encrypted and cleared at the run's end. Next L4 slices: the runner shim with the sandbox-limit proof, publish and lock, and ATR 4.3.0 with offline OSV.

**2026-11-14 - lane L4 slice 1: SKILL.md frontmatter validation at import, and a later engine fail revokes an earlier clearance ([ADR-0242 amendment](../decisions/0242-mcp-and-skill-scanner-engines.md)).** The SKILL.md import is now strict (YAML frontmatter ≤ 8 KiB, the format's fields only, a 500-line body, references inside the skill). With the secure default for owner question 2, an engine `fail` the admin had not seen re-holds a `cleared` server or `admitted` skill (audited `admission-engine-clearance-revoked`). No migration. Next L4 slices: the runner stage and `subject` target, publish and lock, ATR 4.3.0 and offline OSV.

**2026-11-14 - P19 Lane L3, first PR: SAP business MCP servers are approve-first ([ADR-0230 amendment](../decisions/0230-sap-business-agents-over-mcp.md), migration `sap_business_servers` (pending, numbered at merge)).** `mcp_servers.system_class = 'sap_business'` is set by `POST /v1/servers/:serverId/system-class`, which seeds a write-only quorum-2 fleet approval rule and a write-only fleet rate limit (10 per hour, new `rate_limits.write_only`) in one audited transaction; every SAP write needs a live budgeted project (`sap-write-needs-project`). Unmarking is a settings_relax step-up. API only (three routes, #453). Identity release and subject tokens wait for slice A0; the HMAC idempotency key and A3 audit detail are the lane's second PR. Owner decision 2026-11-15: the quorum (default 2, min 1, requester never counts), the write rate (default 10/h), unattributed writes (default refused) and approve-first reads (default off) are org settings; relaxing one is a settings_relax step-up, audited.

**2026-11-14 - P19 Lane L3, second PR: the SAP idempotency key and business audit detail ([ADR-0230 amendment](../decisions/0230-sap-business-agents-over-mcp.md), no migration).** An SAP business write must carry a UUID `idempotencyKey`; the gateway replaces it with HMAC(per-server secret, deployment, pairwise sub, caller key), forces the approval to bind the exact arguments (one approval, one order), refuses a key reused with other fields, and records service, entity set, stored key, approval, document number and `replayed` on the decision, usage and a new `sap-business-outcome` row. Replays are not charged.

**2026-11-14 - Lane L2, P10 follow-up: A2A role grants and per-person revocations ([ADR-0219 amendment](../decisions/0219-a2a-governance.md), migration `pending/a2a_role_grants`, numbered at merge).**
A role can be granted a remote agent, as a whole or for one skill. Everyone holding the role may then call it. A per-person
revocation removes that role-derived access without touching a direct grant, and lifting a revocation is a step-up. Six admin
routes are API-only; they are known UI gaps on #453. After review, the A2A grant mints (role and direct) pass the shared
SoD gate, the `grant_mint` step-up and the role-row lock. Assigning a role that holds remote-agent grants is stepped up.
Revocations take the person lock, use the shared lift step-up and carry a reason. Both lists are on the ADR-0226 contract
with Excel exports; the two exports raise the known UI gaps by two.

**2026-11-14 - Lane L2, P10 follow-up: A2A guardrails on the message, PII and guardrails on the reply ([ADR-0219 amendment](../decisions/0219-a2a-governance.md)).**
A remote agent's message now passes the ADR-0042 guardrails before it leaves. Its reply passes the project's PII mode and the
guardrails before anyone sees it. A block on the reply withholds it behind a counts-only marker, and the call is still charged
(bill-and-withhold). No migration.

**2026-11-14 - Lane L2, P20 slice B1: the A2A HTTP+JSON binding and legacy 0.3 cards ([ADR-0231 amendment](../decisions/0231-sap-joule-agents-over-a2a.md)).**
The gateway now calls remote agents over JSON-RPC or HTTP+JSON, in A2A 1.x or 0.3.x (SAP Agent Gateway's wire). The pinned
`@a2a-js/sdk` 1.3.0 does the conversion and the transports through its `legacyCompat` option; we wrote no transport. Unsupported
or empty protocol versions are refused. No migration. Next in the lane: reply-side PII and guardrail checks, role grants, then B3
(gateway connections and ARD import).

**2026-11-14 - L11 slice 3: SIEM delivery built ([ADR-0303](../decisions/0303-siem-delivery-of-the-audit-chain.md), migration `pending/siem_delivery.sql`, numbered at merge; P18 C6).** ADR-0135's delivery contract: `siem_destinations` is a cursor over `audit_log.seq` that moves only on a 2xx; batches are Standard Webhooks-signed `regulait.siem.audit.v1` envelopes carrying the allow-listed fields only (no detail, reason or actor), sent through the egress guard by the `siem-delivery-sweep` job with backoff, dead-letter after 12 failures and admin recovery. Off by default; enabling is a step-up. Five admin routes are API-only (KNOWN_UI_GAPS, #453). The outbound secret gate in ADR-0135 stays proposed.

**2026-11-14 - L11 slice 2b: P37 OTLP intake ([ADR-0302](../decisions/0302-p37-evidence-retention-and-otlp-intake.md) decision 2, no migration).** `POST /v1/third-party-ingest/defenseclaw/otlp/v1/logs` takes a DefenseClaw OTLP/HTTP logs export (protobuf via `protobufjs` 8.8.1 over the vendored `opentelemetry-proto` v1.9.0 files, or OTLP/JSON), turns each log record into a JSONL line (the body is never read) and runs the existing ingest pipeline unchanged, answering an `ExportLogsServiceResponse` with partial success. gRPC is not offered; the check against a real captured export stays open.

**2026-11-14 - L11 slice 2a: P37 evidence retention ([ADR-0302](../decisions/0302-p37-evidence-retention-and-otlp-intake.md), migration `pending/third_party_evidence_retention.sql`, numbered at merge).** The daily `third-party-evidence-retention-sweep` deletes DefenseClaw evidence received before the compliance-cascade audit floor (the longest per-mode override extends it; no floor, nothing deleted). The append-only guard now admits a DELETE only under a transaction-local cutoff that is in the past by the database clock; UPDATE and TRUNCATE stay refused. One audit row per deleting batch.

**2026-11-14 - L11 slice 1: OTLP metrics push ([ADR-0301](../decisions/0301-otlp-metrics-push.md), no migration).** The ADR-0185 meter gains a second reader; `REGULAIT_METRICS_OTLP_ENDPOINT` (off by default) pushes the same series as OTLP/JSON (official `@opentelemetry/otlp-transformer` serializer) through the egress-guarded fetch every 10 to 3600 s, counted in `regulait_metrics_otlp_pushes_total{outcome}`. Ambient `OTEL_*` variables are not read.

**2026-11-14 - L11 slice 4: certification-campaign deadline notices ([ADR-0090 amendment](../decisions/0090-grant-certification-campaigns.md), migration `pending/chatops_campaign_deadline_notify.sql`, numbered at merge).** The hourly `certification-deadline-notify-sweep` sends a due-soon reminder (48 h) and an expiry notice, once each per campaign, through ChatOps workspaces opted in with `notify_campaign_deadlines` (off by default, audited). Resend mails each named reviewer their own count; other providers post one channel notice. No campaign name or labels in the message; it decides nothing.

**2026-11-14 - P-01 remainder, slice 2: admin routes for the governed core's resource rules ([ADR-0251](../decisions/0251-one-governed-decision-core.md) "As built", lane L1; no migration).** `GET/POST /v1/rules/resource/approval-rules` and `/v1/rules/resource/rate-limits`, plus PATCH and DELETE on each: admin only, a `settings_relax` step-up for every removal or loosening, audited old and new in the same transaction. API-first: eight known UI gaps on #453 for the design builder.

**2026-11-14 - ADR-0239 decision 4 executed: the hand-written rate-limit evaluator is removed ([ADR-0239](../decisions/0239-cedar-consolidation-and-relationship-store.md) "As built", lane L1; no migration).** Cedar is the only rate-limit engine; with no engine the kernel refuses, and `REGULAIT_RATE_LIMIT_EVALUATOR=legacy` refuses the boot. The differential test keeps the old predicate as its oracle.

**2026-11-14 - P-01 remainder, slice 1: model calls are queued for approval and replayed ([ADR-0251](../decisions/0251-one-governed-decision-core.md) "As built", lane L1, migration `model_call_approvals` (pending, numbered at merge)).** A model call matched by a model approval rule is no longer refused: it is held as a `model_call` approval (202 `approval_pending`; 403 on the OpenAI/Anthropic-shaped surfaces), bound to the exact request and policy context, signed like any tool-call approval, and the identical re-submitted call runs once after every named approver signs. Remaining in the lane: admin routes for `resource_approval_rules`/`resource_rate_limits`, hard rate-limit windows, ABAC v5 actions, approval-rule matching on Cedar and the removal of `legacyRateLimitEvaluator`.

**2026-11-14 - P-01 remainder, slice 3: hard rate-limit windows for connector and A2A calls ([ADR-0251](../decisions/0251-one-governed-decision-core.md) "As built", lane L1, migration `resource_rate_reservations` (pending, numbered at merge)).** A call a limit binds is decided and takes its slot in one transaction under a per-(user, resource type) advisory lock, so concurrent calls cannot overshoot; calls with no limit pay nothing. Also fixed: an executed connector call spent two slots (its egress row was counted).

**2026-11-14 - ADR-0239 slice 2: MCP approval rules are matched on Cedar ([ADR-0239](../decisions/0239-cedar-consolidation-and-relationship-store.md) "As built", lane L1; no migration).** The gateway injects one Cedar evaluator into the kernel and its own matched-rule reads (consent scope, queue quorum); an engine error refuses the call. A fast-check differential holds it to the hand-written predicate, which stays as the kernel's default for one release.

**2026-11-14 - P-01 remainder, slice 4a: ABAC v5 actions ([ADR-0251](../decisions/0251-one-governed-decision-core.md) "As built", lane L1; no migration).** Cedar schema v5 adds `ModelInvoke`, `ConnectorCall` and `A2aMessage` on `Model`, `Connector` and `RemoteAgent`, evaluated by the governed core; v1–v4 policies never apply to those calls. v5 is opt-in until the editor's action picker lands (#453). An ABAC approval hold on these call types refuses for now.

**2026-11-08 - P36 built (builder lane): review workflow patterns ([ADR-0260](../decisions/0260-review-workflow-patterns.md), builder, branch `builder/p36-review-workflow-patterns`).**
- **Our process:** reviewers follow `internal/process/REVIEW_CHECKLISTS.md` (two loops; numbered findings with a
  severity; READY lists each finding with its fixing commit; verdicts start `APPROVE at <sha>` / `SECURITY APPROVE at
  <sha>`; post without asking; delta reviews cover non-merge commits since the last verdict); the `regulait-review`
  skill loads it. Adapted from OneRedOak/claude-code-workflows (MIT, credited in apps/gateway/THIRD_PARTY.md).
- **Product:** a review-bound check (`reviews` on an `automated_check` stage: code, OWASP Top 10 security, design/UI)
  runs as a governed dispatch as the instance initiator and returns numbered structured findings; any finding above a
  nit fails by default; four gallery shapes, off unless assigned. No migration.
- **Open (PENDING §2i P36):** a PR diff read on the git providers, a governed Playwright step for the design review,
  and the UI (posted to #453).

**2026-11-07 - P30 spike: `vercel/workflow` rejected for pillar 2 ([ADR-0254](../decisions/0254-workflow-durable-execution-spike.md)).**
The existing stage runner stays the engine. Retry/backoff and in-stage fan-out are follow-ups over graphile-worker or
pg-boss. The prototype is in `spikes/workflow-p30/` (default off); there is no product or migration change.

**2026-11-07 - backlog P26 built on `builder/p26-spikee-pyrit-engines` ([ADR-0245](../decisions/0245-spikee-pyrit-redteam-engines.md)):** Spikee joins garak and promptfoo as a sidecar red-team engine (off until its first signed image publish), the ADR-0217 automatic re-test now repeats red-team engine runs, and PyRIT is designed but its build is deferred (two builder attempts were stopped by a content-safety filter).

**2026-11-07 - backlog P33: third-party client compatibility tests ([ADR-0257](../decisions/0257-third-party-client-compat-tests.md), builder lane, branch `builder/p33-client-compat-tests`).**
- **Built:** `apps/gateway/client-compat/` (the harness) and `client-compat/` (the client images) run the official
  `openai` 7.43.0 and `@anthropic-ai/sdk` 1.3.0, `laravel/ai` v1.3.0 (its `openai-compatible` and `anthropic` drivers)
  and `dart_mcp` 0.5.2, each in a digest-pinned image with dependencies vendored at build, against a real gateway on an
  `--internal` network. Checks: auth, governed allow, governed deny, streaming, tool calls, cost attribution and audit.
  Own workflow `client-compat.yml` (compat/MCP paths, nightly 03:37 UTC, on demand).
- **Fixed (trivial):** the SSE shims forced `Connection: keep-alive`, which hung laravel/ai's Anthropic stream.
- **Follow-ups (PENDING P33):** a governed `/v1/responses` shim; provider-shaped 401s on compat routes; dart_mcp has
  no HTTP transport of its own. No migration.

**2026-11-07 - backlog P27 built on `builder/p27-mcp-pinning-fixtures` ([ADR-0246](../decisions/0246-mcp-definition-pinning-and-vuln-fixtures.md), the `mcp_definition_pins` migration (numbered at merge)):** MCP rug-pull detection (per-item definition pins at admission, compared on every manifest fetch, a changed item blocked by default until an admin re-approves it against an RFC 6902 diff) and the test-only clean-room `@regulait/mcp-vuln-fixtures` (eight attack classes, kept out of the image). Addendum (owner, same day): offensive tool servers are classified high-risk, and every call needs a policy template (quorum approval, rate limit), an authorised target and a redacted-argument audit. API only; the review UI goes to #453.

**2026-11-08 - P37 built (builder lane, [ADR-0261](../decisions/0261-defenseclaw-telemetry-ingest.md)): a DefenseClaw audit-export ingest adapter.** API and backend only; the six admin routes are known UI gaps tracked on #453 (owner decision 2026-11-07). Migration `pending/third_party_ingest.sql`, numbered at merge. P1 on-device enforcement stays a post-demo clean-room build informed by the DefenseClaw report.

**2026-11-07 - merge queue readiness and merge-time numbering ([ADR-0252](../decisions/0252-merge-queue-and-merge-time-numbering.md), owner decision on #453; review R-03, R-06, R-07, R-08, C-03, C-04).**
- **Migrations:** a PR adds `packages/db/migrations/pending/<slug>.sql` and never edits the journal. After the merge,
  `assign-at-merge.yml` numbers it (`scripts/assign-at-merge.mjs`) and pushes `assign-at-merge/<sha>`; the master
  opens and enqueues that PR. `runMigrations` refuses pending files unless `REGULAIT_MIGRATIONS_UNASSIGNED=apply`
  (CI and the gateway suite only). The guard now also refuses edits to merged migrations, removed entries and
  journal/file mismatches (C-03); the `@regulait/db` `generate` script is gone.
- **Docs:** ADR index rows come from the ADR file's header at merge time; STATE and PENDING appends are fragments under
  `internal/fragments/`. The route-census size pins are dropped (C-04).
- **CI:** `ci`, `security`, `import-cycles` and `ui-enterprise` run on `merge_group`.
- **Owner, to finish:** turn on the merge queue for `main` (merge commit) and make the required checks report on
  `merge_group`. The master enqueues with `gh pr merge --merge --auto` from then on
  (CONTRIBUTING_PARALLEL_SESSIONS §8).

**2026-11-07 - P-01 in progress: one governed decision core (owner "Yes, ADR then build", #453).** [ADR-0251](../decisions/0251-one-governed-decision-core.md) (Proposed) puts model, connector, MCP and A2A calls behind one sequence: posture, entitlement, attribution mandate, data scope, rate limits, ABAC, approval rules, cost attribution, audit; error is deny. ARCHITECTURE.md now describes the four paths as built (only MCP had approval rules, rate limits and ABAC; A2A never called the kernel). Builder lane `builder/gov-core-unify`, migration `governed_core_resource_rules` (pending, numbered at merge time, ADR-0252); slices connector, model, A2A, then ABAC v5 after #707. **Slices 1-3 built on #715** (connector `02ddcff1`, model `99ed2831`, A2A `3563f475`): connector and A2A calls get the attribution mandate (on by default), rate limits and approval rules; model rate limits enforced by default and model approval rules refuse (no queue yet); A2A now meets the kill switch, safe modes and literacy gate. Each slice has a differential test. Latency: +1.3 ms p50 / +2.2-2.7 ms p95 with no rules (budget amended to +3 ms, see ADR As built). Open: ABAC v5 after #707; queue/replay for model and A2A approvals.

**2026-11-07 - S-03 (PM inbound webhook replay) is fixed on `builder/s03-pm-webhook-replay` ([ADR-0010 amendment](../decisions/0010-pm-inbound-sync-webhooks-plus-read-through.md), migration `pm_webhook_deliveries` (pending, numbered at merge)).**
- `pm_webhook_deliveries` records each delivery once per connection (body hash, plus the provider delivery id); a duplicate is 200, audited `pm-webhook-duplicate`, and not processed; 30-day prune on the boot timers.
- Linear's signed `webhookTimestamp` and the generic contract's new `x-regulait-timestamp` (signed as `<ts>.<body>`) must be within 300 s.
- Removed (ADR-0180): the generic static `x-regulait-webhook-secret` header, the body-only signature and the gateway's legacy hash fallback.
- Jira/monday URL-token rotation is #605's G6 rotate route (HOLD; its ADR is not yet on `main`); #605 must drop its own copy of the legacy fallback when it rebases.
- #717 review (21:09): Jira, monday, Azure DevOps and Asana must also carry an in-body creation time no older than 7 days (below the 30-day record retention), so a replay after the prune is refused; concurrent-duplicate test added ([ADR-0010 amendment (b)](../decisions/0010-pm-inbound-sync-webhooks-plus-read-through.md)).

**2026-11-07 - S-02 closed: published dev secrets need loopback or an opt-in; the bootstrap credential retires (PR #728, [ADR-0167 amendment](../decisions/0167-security-review-batch.md)).**
- 2026-11-15 addendum (owner: restructure CodeQL alerts, never dismiss): `hashToken` is now scrypt (N=2^10, r=8)
  over the domain salt `regulait:token-hash:v2`, so every stored token hash (sessions, keys, handles) stops resolving and
  is re-issued; `constantTimeEqual` is a random-keyed HKDF compare; five SAST allow-list entries removed.
- The published `dev-bootstrap` token and 64×`a` data key boot only on a loopback-only listener with no deploy signal, or
  with `REGULAIT_ALLOW_DEV_SECRETS=1` (a boot banner and a `dev-secrets-opt-in` audit row). Every compose bring-up now
  needs the opt-in in `.env` or real values; the README quickstart says so.
- An https non-loopback `REGULAIT_PUBLIC_URL` is a deploy signal; the base compose forwards `REGULAIT_HSTS` (no default).
- The bootstrap token answers 401 `bootstrap_retired` once an enabled admin has signed in with their own credential
  (audited once per process). `REGULAIT_BOOTSTRAP_AFTER_ADMIN=1` relaxes it; the gateway suite, the e2e harness and
  the demo workflow set it, and the in-process `seed`/`demo:*` tools pass it in code.
- Minting an API key for another user is an `identity_manage` step-up; the admin Users page wraps it in `withStepUp`.

**2026-11-07 - drift ingestion credential (builder lane, [ADR-0223 amendment 1](../decisions/0223-classical-model-drift-explainability.md), pending migration `drift_ingest_credentials`).**
- The #628 follow-up: each drift monitor can hold a write-only `rgldi_` credential that opens only
  `POST /v1/model-drift/ingest/:monitorId/reports` for that monitor. Hash-only, always expiring (90 days default, 365
  CHECK-capped), revoked at once; issue, rotate and revoke need an `identity_manage` step-up and are audited in the
  same transaction; replay-safe through an Idempotency-Key. Branch `builder/p13b-ingest-credential`, draft PR held for
  review. The admin panel is posted on #453 for the designer session.

**2026-10-29 - the customer demo moves to one date, Saturday 2026-10-31 (owner, #453 c6508111468).**
- **Date:** the internal run-through on Sun 11-01 and the external demo on Tue 11-03 are dropped; there is one run, on
  10-31. LIVE is never re-prepared, so every beat, state-changing ones included, runs on LIVE once, at the demo; the
  FALLBACK laptop stack stays the failure fallback and the only place to rehearse a state-changing step. T-24h is Fri
  10-30. Recorded as addenda on [ADR-0202](../decisions/0202-live-integrations-hosted-demo.md) and
  [ADR-0203](../decisions/0203-demo-hosting-after-aws-org-loss.md), and in DEMO_SCRIPT_2026-11-01 (the name is history),
  DEMO_RUNBOOK §7 and the presenter notes, talk track and Q&A headers.
- **Two freeze exceptions approved:** (a) Claude through the Anthropic API, as the model and the agent, pointed at our
  MCP endpoint; (b) the ABAP MCP server behind our MCP proxy, so a live SAP change runs through governance. Other PRs
  build them.

**2026-10-29 (04:00 UTC) - the laptop is the live instance, with a second stack as its fallback; UX best practices are now the default ([ADR-0200 addendum](../decisions/0200-engineering-best-practice-guidelines.md)).**
- **Merged and audited:** #588 (backlog P14–P17), #589 (re2js 2.8.8, patching GHSA-gg6h-894w-4m9c), #590 (the runbook for the laptop live host, with DEMO_RUNBOOK §7.8 for the fallback stack) and #592 (the ADR-0186 addendum).
- **Owner decisions on #453:**
  - c6485593621: the laptop database is wiped once and prepared with `demo:prepare --live`; done on 10-29 (c6486350055).
  - c6486079064: the fallback is a second sample-data compose stack on the laptop.
  - c6487111601: release #592.
  - c6487576721: the UX practices in DESIGN_GUIDELINES.md are the default unless the owner asks otherwise.
  - c6487709029: the (i) pattern for long prose is approved; batch I-1 is being built today as one held PR.
- **Admin MFA bug (c6484937215):** could not be reproduced, so it is not a code bug.
- **Laptop (c6487334834):** the AWS sandbox is applied, federation is on, and the first real AWS scan succeeded; `demo:check --live` is 24/0/0.
- **Still open:**
  - the git-pr beat (no way to replace the `live-github` token, c6486886476);
  - the `endpoint_inventory` target validation (c6486986847);
  - the CloudTrail data-events checksum error (c6487334834);
  - whether Azure and GitLab are in scope;
  - Slack and the Jira/ADO webhooks;
  - the fallback stack.

**2026-10-26 (02:00 UTC) - the July AWS Organization is deleted; the demo moves to a laptop behind a Cloudflare
Tunnel ([ADR-0203](../decisions/0203-demo-hosting-after-aws-org-loss.md)).** The management account, `regulait-dev`, the
state backend, the dev host and the discovery sandbox are gone (#453 c6406298827). EPIC-01's "applied, zero drift" and
ADR-0013's "LIVE" entries below are therefore historical. Owner decisions (c6406353285): laptop plus tunnel for 11-03,
and live AWS discovery in a new sandbox account under the company AWS account. Lanes T (tunnel profile) and S
(company-account sandbox Terraform) are building. Main is at `57c5066` (#565, #577 and #578 merged; entry JS ceiling
138.5 kB). Everything is due by 10-29.

**2026-10-25 (14:45 UTC) - every ADR-0202 live-integration lane is on main (`e3d9321`).** Full record:
[sessions/2026-10-25-session-01.md](sessions/2026-10-25-session-01.md). The following merged and were audited: #518,
#567 (ADR-0202), #570 (HTTPS front door), #568 (Resend), #566/#569/#571 (designer E2–E4), #574 (ADR-0202 addendum),
#573 ("Enforce it" live), #575 (all JS 1,043 kB) and #572 (live-demo setup and fallback switch). Last migration on
main: 0213.
- **What remains is owner setup, due 10-29 (#453 c6394022384):** the Terraform apply and DNS, the HTTPS switch, the
  Slack app, `demo:live-setup`, the webhooks, Resend, and `demo:check`. A beat not working live by 10-29 runs on its
  audited fallback.
- **Process:** M-106 (one writer per branch: stop the builder before a fixer) and M-107 (never trust a piped exit code).

**2026-10-25 (02:00 UTC) - the demo goes live ([ADR-0202](../decisions/0202-live-integrations-hosted-demo.md)).** The owner
decided (#453 c6393636981, c6393671561) that the 11-03 demo connects for real to GitHub, Jira Cloud, Azure DevOps, Slack
and Resend (sign-in email over SMTP, plus a new product email channel), on the existing AWS dev host behind a subdomain
and HTTPS. The "Enforce it" beat becomes a live governed call, superseding c6387779914. Every beat keeps an audited,
off-by-default simulated fallback. Everything (code, accounts, DNS, the apply, live checks) is due by the 10-29 freeze
(c6394196962). #518 merged (`c1d5a19`); main and dhruv/active are at
`c1d5a19`. Lanes and owner account setup are next.

**2026-10-24 (21:00 UTC) - the full feedback scan and the designer's demo-path leads are fixed on main; one lane is
in its last recheck.** Full record: [sessions/2026-10-24-session-02.md](sessions/2026-10-24-session-02.md). This paragraph
supersedes the "Open" and "Owner actions" lines of the 02:55 paragraph below; everything else there stands.
- **Merged (UTC):** #549 (03:41, engine lock), #551 (`3b8517d`, lane R), #552 (`56e078e`, lane U5), #553 (`1a812b2`, U3),
  #556 (`9154bc7`, U4), #554 (`0e89cb6`, U2), #550 (`2117706`, lane A, demo docs) and #557 (`88cbcd3`, the master merge
  loop under `scripts/master/` plus the `all JS` ceiling at 1,040 kB). All audited; dhruv/active is at `88cbcd3`.
- **Owner decisions (#453):** c6385378784 (FS-1 LIVE re-script, the FS-8 beat, all designer batches, the remaining scan
  recommendations), c6387779914 (the FS-8 beat is a simulated decision on the Simulation page on both dates),
  c6388659678 (`all JS` 1,040 kB), c6389193296 and c6389271693 (ADR-0200 guidelines and security checklist) and
  c6389334200 (the `internal/` folder, ADR-0201).
- **Last migration on main: 0211** (unchanged). The ADR index has one row per file and is now checked in CI
  (`scripts/adr-index.test.mjs`); ADR-0176, ADR-0196 and ADR-0197 gained addenda.
- **Open:** #555 (lane U1, Shadow AI) is in its last recheck at `e9337bc`. Deferred until after the demo: the
  Dependabot PRs #515–#543 (none released), #541, #518, the lane follow-ups listed in the session record, and
  Postgres row-level security (owner, 2026-10-24, #453 comment 6390166382; [PENDING](../product/PENDING.md) S7).
- **Owner actions:** FS-21 (required checks on main), FS-26 (supply SUITE_RULES.md), rebuild both demo hosts
  (`git pull`, `docker compose pull`, `docker compose up -d --build`, `demo:check`) and set laptop Node 22.23.4, the
  10-29 freeze-SHA dispatches, and no `terraform apply` to the dev host before 11-03.
- **Process:** M-102..M-105 (master state kept only in a scratchpad, an unreviewed merge gate, combined bundle size,
  shell interpolation in a brief). The merge loop now lives in the repo and merges only `<pr> <full sha>` lines the
  master writes after an APPROVE at that sha.

**2026-10-24 (02:55 UTC) - emergency patching (ADR-0199): Node 22.23.4 and three high npm advisories are fixed on
main; the engine closures are in review.** Full record: [sessions/2026-10-24-session-01.md](sessions/2026-10-24-session-01.md).
This paragraph supersedes the "Open" and "Owner actions" lines of the 2026-10-23 (21:30) paragraph below; everything
else there stands.
- **Merged (UTC):** #537 (`33a27694`, 23:23, zod 4.6.6 and body-parser 2.4.0; carries Dependabot #532), #535
  (`161d4f2e`, 00:12, the 10-23 state records), #525 (`984e66e0`, 00:12, runbook review fixes), #542 (`bb466fc9`,
  01:04, msal-node 7.1.1 past `@azure/identity`'s declared range, verified) and #536 (`c4670a7f`, 01:26, Node 22.23.4
  in every image). All audited; dhruv/active is at `c4670a7f`.
- **Last migration on main: 0211** (unchanged). The ADR index ends at **0199** (194 files, 194 rows); ADR-0187 gained
  a 2026-10-24 addendum.
- **Merged after this paragraph was first written:** #545 (`bd35422f`, 02:52), both engine closure fixes: promptfoo's npm
  overrides (body-parser, zod, undici) and garak's re-resolve on litellm 1.103.7 from #548 (owner decision 2026-10-24,
  #453 comment 6378601196; only litellm and filelock move, `pip check` clean, pre-seed 9/9, OSV clean). Combined
  recheck APPROVE at `8d89fbc5` with all three image scans green. #548 closed as merged with it.
- **Open:** lock PR #549 (held, in review) records the engine publish of `bd35422f` (promptfoo 7, modelscan 7, garak 8). A first
  filelock 4.2.4 pin failed garak's `pip check` (M-101); lock PR #544 was closed unmerged (M-097). #541 (spikes
  Dependabot) needs its licence inventories regenerated, after the demo. #516, #517 and #520 wait until after the new
  lock; #543 and #521 are red.
- **Owner actions:** after the new lock merges, rebuild both demo hosts (`git pull`, `docker compose pull`,
  `docker compose up -d --build`, `demo:check`) and set laptop Node to 22.23.4. The stale lock branches were deleted by
  the owner (verified 2026-10-24 02:15). Still open from 10-23: the power schedule off before 10-25, the dev-host
  override file, the freeze branch rule and the 10-29 freeze-SHA dispatches. A full feedback scan of the product and
  the demo plan is running (#547).
- **Process:** mistakes M-097..M-101 (engine closures missed by workspace fixes, shortened digests, a check claimed
  before it ran, a re-run during a live run, an owner option offered on an unverified build premise). Post-demo follow-ups are listed in ADR-0199.

**2026-10-23 (21:30 UTC) - demo prep: the security and dependency batch, three engine lock records, the demo
readiness deep scan (#522, 53 findings) and its fix lanes D1-D4 and D6 are merged. The external demo moves to Tue
2026-11-03.** Full record: [sessions/2026-10-23-session-01.md](sessions/2026-10-23-session-01.md). This paragraph
supersedes the "Open", "Owner actions", "Process" and "Dates" lines of the 2026-10-22 (14:30) paragraph below; its
owner decisions stand.
- **Merged (UTC, 2026-10-22 20:16 to 2026-10-23 20:56):** #492 (`6d6f4de8`, one review drawer at a time, wider copy
  guard), #496 (`159e6210`, Playwright and apt caches, carrying the valid Dependabot config from #497), #495
  (`9ff1c5bf`, nltk 3.10.4 for garak, vitest 4.1.12), #494 (`2248acec`, CodeQL results uploaded to the Security tab),
  #503 (`5b636d57`, upload-artifact action), #512 (`c1f1ee8f`, engine lock record), #511 (`91c507ac`, demo QA lows),
  #504 (`e2395310`, pip entries security-only, Docker base-image updates), #502 (`4ac353e9`, actions group), #508
  (`d1ed4358`, digest-pinned postgres and keycloak images), #509 (`115f8dc9`, copy-guard gaps and doc lows), #519
  (`e932ed14`, engine lock record), #510 (`7be894bd`, CodeQL bundle pin 2.27.3, Playwright cache key), #513
  (`e6cae5a4`, fastify 5.12.6 security patch), #530 (`d1b945c2`, garak lock record), and the deep-scan lanes #524
  (`fb1267bf`, D2 live prep defines `staging`), #527 (`4f553a01`, D4 use case keeps its shadow-AI finding link,
  **0211**), #526 (`b3c47e21`, D1 Docker fallback prep runs the full `demo:prepare` order), #528 (`525e122f`, D3 copy
  and UX fixes) and #529 (`440e067c`, D6 freeze-week CI settings, **ADR-0198**).
- **Last migration on main: 0211** (`use_case_discovery_finding`). The ADR index ends at 0198 (193 files, 193 rows).
- **Deep scan:** [#522](https://github.com/dhruvmahendrapatel/RegulAIt/issues/522), 53 findings (2 demo-blocking, 7
  high). Owner decisions on #453:
  [6365927299](https://github.com/dhruvmahendrapatel/RegulAIt/issues/453#issuecomment-6365927299) (dates, the
  findings table, the lanes) and
  [6371221958](https://github.com/dhruvmahendrapatel/RegulAIt/issues/453#issuecomment-6371221958) (S4 link pairing,
  the `regulAIt` wordmark, every state-changing step of the 11-01 run on FALLBACK with LIVE read-only).
- **Demo check:** the Demo journey on main `525e122f` (run 40021015526) passed every job.
- **Open:** #525 (HOLD, D5 runbook and script updates; fix round at `0b978059` in review). #518 (HOLD, designer
  session: theme swatches follow the mode). Dependabot PRs, all held and reviewed by hand (owner: updates stay on):
  #516, #517, #520 and #521 (held until after the demo), and the newer #515 and #531-#534. #505 and #523 were closed by
  Dependabot as superseded.
- **Owner actions:** the dev instance power schedule off before Sun 10-25 (re-enable after 11-03); the
  `docker-compose.override.yml` on the dev host (export signing key and licence keyring); the branch rule on main
  requiring ci.yml's build-and-test check; the #508 image rollout on the dev host and the laptop before 10-29; deleting
  the four stale `engine-images-lock/*` branches (`9ff1c5bf7fc5`, `5b636d57738f`, `115f8dc954cc`, `7be894bd6708`, all
  merged or superseded); the real-account round trips in
  [internal/product/DEMO_REAL_ACCOUNTS.md](../product/DEMO_REAL_ACCOUNTS.md).
- **Post-demo backlog:** #527 LOW-1 (a non-admin sees an opaque finding id; accepted as intended), LOW-2 (PATCH drops
  `discoveryFindingId` silently; add a by-name 422) and LOW-3 (resuming a draft replaces the finding id silently);
  the `engine-images.yml` paths filter misses `pnpm-lock.yaml` and `apps/*/package.json`; five gateway files missing
  from the demo path filter; widening the vendor-name guard to `.ts` help text; the bumps #505 excluded; React 19 and
  Vite 8 (#506, #507 closed); T1 Phase 2; ADR-0183 batches 3-6; revert the ADR-0198 caps.
- **Process:** the merge loop now requires a head at least 10 minutes old, every check suite completed and at least
  one Actions suite; bot branches are held unless `<PR> <full sha>` is in its release list. Merge a pending engine lock
  PR before any other image-input or engine-workflow change, and update-branch every open PR after a lock merges.
  Mistakes M-089 to M-096.
- **Dates:** code freeze 2026-10-29; internal full run-through Sun 2026-11-01, afternoon ET; external demo Tue
  2026-11-03.

**2026-10-22 (14:30 UTC) - demo prep: the routing library's production build, the final screenshot pack, the F34/F35
copy and drawer fixes and T1 Phase 1 (six colour themes, kept in the browser) are merged.** Full record:
[sessions/2026-10-22-session-01.md](sessions/2026-10-22-session-01.md). This paragraph supersedes the "Open", "Owner
actions" and "Process" lists of the 2026-10-21 (21:00) paragraph below; its owner decisions stand.
- **Merged (UTC, 2026-10-21 21:09 to 2026-10-22 13:06):** #488 (STATE), #484 (routing library production build,
  entry JS 137.3 kB), #486 (final screenshot pack, deck and click paths), #489 (F34 neutral placeholders and a wider
  copy guard, F35 Inbox review drawer, runbook copy exceptions), #491 (neutral `<MODEL_ID>` snippet token, #486 doc
  lows) and #490 (T1 Phase 1 themes, all JS 1038 kB).
- **Last migration on main: 0210.** No migration in this window.
- **Bundle ceilings now:** entry JS 137.3 kB, all JS 1038 kB, entry CSS 10.6 kB (ADR-0196 addenda).
- **T1 themes:** Phase 1 shipped browser-only (six palettes in light and dark, an Account Appearance card, the choice
  kept in this browser). Phase 2 (saved to the account, an org default and lock, one migration) is after the demo.
- **Open, HOLD:** #492 (one review drawer at a time, wider copy guard, palette link cleanup; the #489 and #490 review
  tails), awaiting the builder report and review.
- **Owner actions:** delete the seven stale `engine-images-lock/*` branches (still on the remote on 2026-10-22), and
  the real-account round trips in
  [internal/product/DEMO_REAL_ACCOUNTS.md](../product/DEMO_REAL_ACCOUNTS.md).
- **Owner decisions this window** (on #453; detail in the session record): F34 neutral copy plus a guard rule, F35
  fixed before the freeze, runbook service names kept as functional exceptions; the SSO identity-provider line kept,
  the snippet fallback becomes `<MODEL_ID>`; T1 Phase 1 now, before the freeze; all JS 1036 to 1038 kB; a palette
  that fails to load keeps the stored choice and shows Aurora for that visit; T1 Phase 2 after the demo.
- **Process:** check the engine image run after every merge (none ran this window). Fetch main with the explicit
  refspec `+refs/heads/main:refs/remotes/origin/main`; a plain `git fetch origin main` once left it stale. spa-mock
  shard 3 and spa-journeys timed out on #490 and #492 with no failing test; if it recurs, ask the owner (rebalance or
  cache setup vs raise the caps).
- **Dates:** code freeze 2026-10-29, demo 2026-11-01.

**2026-10-21 (21:00 UTC) - demo prep: wide tables, X6b folded sections, garak 0.17.1, the audit index (0210) and
gated, reproducible engine image publishes are merged.** Full record:
[sessions/2026-10-21-session-02.md](sessions/2026-10-21-session-02.md). This paragraph supersedes the "Last
migration", "Open", "In-flight" and "Owner actions" lists of the 2026-10-21 (03:10) paragraph below; its owner
decisions stand.
- **Merged (UTC, 2026-10-21 04:07 to 19:52):** #472 (STATE), #469 (Discovery section), #465 (use-case audit filter),
  #473 (lows sweep 2), #475 (demo refresh), #471 (garak 0.17.1), #476 (audit index and `objectType` 400, **0210**),
  #479 and #483 (engine lock records), #474 (X6b), #478 (no vendor names in UI copy), #480 (push-only lock job), #481
  (lows sweep 3), #482 (rehearsal record and teardown runbook), #485 (publish gate, reproducible builds) and #477
  (wide tables).
- **Last migration on main: 0210.**
- **Open, HOLD:** #484 (routing library production build; sets entry JS 137.3 kB, fix round in progress) and #486
  (final screenshot pack and deck; review pending). #487 (lock record for the first reproducible publish) is approved
  and released, CI running.
- **Owner actions:** the real-account round trips in
  [internal/product/DEMO_REAL_ACCOUNTS.md](../product/DEMO_REAL_ACCOUNTS.md), and deleting the stale
  `engine-images-lock/*` branches listed in the session record.
- **Owner decisions this window** (on #453 unless noted; detail in the session record): litellm 1.106.1 with its hub
  client at 1.33, httpx2/httpcore2 kept at 2.16.0 (chat); wide tables fixed before the freeze, mockup approved; seed
  model and vendor names kept (F30); the #478 copy exceptions and rewordings; lock PRs are push-only and the master
  opens them; publish gate and reproducible builds now, #485's choices accepted; bundle ceilings at entry JS 137.3 kB
  and all JS 1036 kB (a recorded exception), after the router production build.
- **Process:** check the engine image run after every merge and open a held lock PR from its branch.
- **Dates:** code freeze 2026-10-29, demo 2026-11-01.

**2026-10-21 (03:10 UTC) - demo prep: the ADR-0197 lanes, the designer UI batches (drawer, Inbox, alerts, trust and
audit screens) and the vite and garak advisory fixes are merged.** Full record:
[sessions/2026-10-21-session-01.md](sessions/2026-10-21-session-01.md). This paragraph supersedes the "Last
migration", "Open" and "Next" lists of the 2026-10-18 paragraphs below; their owner decisions stand.
- **Merged (UTC, 2026-10-18 07:33 to 2026-10-21 03:05):** #429 (SD4b, **0207**), #427, #432 (ADR-0197), #433, #434,
  #435, #436, #443 (U3), #444, #437 (keyless image signing, N10), #446, #439 (Q3/Q6/Q13/Q14, **0208**), #440 (pino),
  #438 (demo real-account infra), #441 (seeded fallback), #445 (A5), #442 (SPIFFE bundle and JWT-SVID, **0209**), #450,
  #447, #448, #452, #451 (`demo:prepare --live`), #454 (owner-merged bundle ceiling), #455, #449 (screenshot pack),
  #456, #462, #461 (G9 seed), #457, #459 (shared drawer), #385 (gVisor L2 verified), #464, #463 (promptfoo race), #466
  (vite), #460, #470 (garak certifi and pillow) and #458.
- **Last migration on main: 0209.** 0210 is reserved for the audit index (built `CONCURRENTLY`).
- **Open:** #465 (per-use-case audit filter; approved and released, merges on green) and #469 (HOLD, Discovery
  sidebar section; delta recheck running).
- **In-flight builders, all pre-held:** lows sweep 2, audit index plus `objectType` 400 (migration 0210, after #465),
  garak 0.17.1, and the demo refresh (after #465 and #469). The X6b collapsible sections, approved by the owner, are
  still to be built as a held PR before the freeze.
- **Owner actions:** the real-account round trips in
  [internal/product/DEMO_REAL_ACCOUNTS.md](../product/DEMO_REAL_ACCOUNTS.md).
- **Owner decisions this window** (detail in the session record): the drawer is a modal at 900px and below and a side
  panel above; #458's tab counts stay; the audit index is a separate PR before freeze; an unknown `objectType` is a
  400; Retry stays next to the error; X6b collapsible sections approved as shown (02:35), build before the freeze; #470
  now, #468 closed, garak 0.17.1 before the demo; owner questions are always asked interactively with options
  explained.
- **Process:** `dhruv/active` had drifted 741 commits behind main; it is now fast-forwarded after every merge.
- **Dates:** code freeze 2026-10-29, demo 2026-11-01.

**2026-10-18 (late morning) - demo plan for 2026-11-01 (ADR-0197).** The owner answered questions 1-15 and chose
real-account Shadow AI discovery: GitLab, a new AWS sandbox account and Azure, all through keyless federation, with
the demo on the hosted dev instance. A seeded discovery dataset is the fallback. Code freeze is 2026-10-29, and the
story opens with Shadow AI. All open PRs except #385 are merged, and main is at migration 0207. P0, P1 and P2 lanes
start in parallel; see ADR-0197 for the work plan and the owner actions.

**2026-10-18 (night) - ADR-0195 SD2b, SD4a, A4 and A6, ADR-0193 I4 (content provenance P0 and trust tiers P1),
ADR-0196 U1/U2/U4, the N2/N4/N8/N11/N12/N13 tail and engine image digests are merged.** Full record:
[sessions/2026-10-18-session-01.md](sessions/2026-10-18-session-01.md). This paragraph supersedes the "Last
migration", "Released" and "Open" lists of the 2026-10-17 (evening) paragraph below; its owner decisions stand.
- **Merged (UTC)**, after #414: #411 (SD4a Go endpoint agent), #422 (STATE), #424 (expiring fixtures that had turned
  main red), #425 (first engine image digests), #417 (N2 multi-replica stdio, **0204**), #419 (A6 env-name and CLI
  presence signatures; environment-variable names and values are never stored), #418 (N12/N13), #426 (U2), #416
  (N4/N11), #420 (SD2b federation signer, **0205**), #413 (N8/N1), #423 (U1), #430 (U4), #421 (A4) and #428 (I4,
  **0206**).
- **Last migration on main: 0206.** 0207 (#429) has its journal entry on its branch.
- **Open, HOLD:** #427 (review-tail sweep, fix round 3 in recheck), #429 (SD4b gateway side, migration 0207, fix round
  in recheck), #385 (gVisor CI job; upstream runsc check on 2026-10-20).
- **Incidents:** two HOLD PRs were merged by sessions without a master release. #414 was merged by its fixer, and the
  builder-written session 02 says the owner instructed it; the owner has not confirmed. #421 was merged by its recheck
  reviewer, which then merged main into #428 before the master stopped it (M-087). The approved heads were what merged,
  so no unreviewed code reached main. Prompt rules are tightened; a real control needs an owner decision (question 15).
- **Owner questions open:** 15, listed in the session record. The most urgent is 15 (merge enforcement): required
  human review on `main`, or a separate agent identity without merge rights.
- **Next:** U3 visual consistency (U1 and U2 are merged), A5 federated git credentials (after SD2b), N10 lock-update
  bot, SPIFFE bundle fetch and JWT-SVID, and the follow-ups from tonight's reviews (#413 L1/L2/N1, #420 test gaps and
  wording, #428 R1 key race and R2 wording).

**2026-10-17 (evening) - the first ADR-0195 slices, the server secure-by-default and reliability batches, engine task
images, the enterprise UI harness (ADR-0196) and the N5-N9 ops tail are merged.** Full record:
[sessions/2026-10-17-session-02.md](sessions/2026-10-17-session-02.md). This paragraph supersedes the "Last migration"
and "in review" lists of the 2026-10-17 paragraph below; its owner decisions stand.
- **Merged (UTC 2026-10-17)**, after #409 (the morning STATE PR):
  - 07:26 #406, UI review lows;
  - 07:32 #397, runc L1 backend and a versioned engine-worker profile. **No migration**: it withdrew its 0202 (a revert
    is a new profile version, and retirement stays terminal);
  - 08:14 #403, ADR-0195 SD0 discovery foundation, **migration 0202**;
  - 08:43 #408, server secure-by-default gaps (SEC-DEFAULTS); it used no migration;
  - 08:48 #407, reliability: I5 refusal ordering, the M-075 clock sweep, the TOTP window, e2e races, census CI;
  - 10:21 #404, ADR-0195 SD2 cloud scanners (AWS, GCP, Azure) over guarded transports;
  - 10:23 #415, the `key_management` step-up kind for signing-key operations (N3), **migration 0203**;
  - 10:36 #405, the engine task image pipeline and image lock (ENG-IMG);
  - 11:15 #402, ADR-0195 SD1 repo scanners, read-only repo readers, catalogue v2;
  - 11:47 #401, ADR-0195 SD3 endpoint discovery without an agent;
  - 12:06 #412, ADR-0190 A1: the person-stdio relaxation is recorded in the Decision BOM;
  - 12:55 #410, the enterprise UI harness, **ADR-0196** (four bars as ratchets);
  - 19:54 #414, N5-N9 ops tail (B8 tail, installer lows, isolation test gaps, e2e reduced motion), merged by the owner's
    instruction.
- **Last migration on main: 0203.** The ADR index ends at 0196 (191 files, 191 rows).
- **Released to the merge loop (reviewed; merge on green CI):**
  - #411, ADR-0195 SD4a Go endpoint agent (recheck APPROVE; the no-TPM fallback verified on the real Windows runner);
  - #416, N4 Hugging Face DLP rule + N11 lease DB clock and placements keyset cursor;
  - #424, cloud-discovery fixtures: credential expiries relative to now (they were hard-coded to 2026-10-17T13:00Z and
    turned `build-and-test` red on main and every PR after that time).
- **Open, all HOLD:**
  - #413, N8 request-body log leak + N1 SPIFFE follow-ups (fix round 2: remaining raw error text, a source-scan guard);
  - #417, N2 multi-replica stdio sessions, migration **0204** (journal entry present, after 0203); review APPROVE, fix
    round for the relay lease blast radius, NUL bytes and sealing frames at rest (master decision, ADR-0180);
  - #418, N12 owner-change grant claimed after the compare-and-set + N13(b) builder runtime on the DB clock;
  - #419, ADR-0195 A6 env-name and CLI presence signatures: env-var names are never stored as evidence (master
    decision); its fix round also stops SD1 on main storing `.env.example` names; recheck running;
  - #420, ADR-0195 SD2b federation signer, migration **0205** (journal entry added once 0204 merges);
  - #421, ADR-0195 A4 remediation plan body starts a workflow (first review running);
  - #423, U1 accessibility and keyboard defects (ADR-0196 baselines shrink); U2 responsive is building;
  - #385, the gVisor CI job (waits on an upstream runsc release; check on 2026-10-20).
- **Migration order (master):** 0204 #417, then 0205 #420; #419's catalogue rows take the next free number when it
  needs one. Journal entries are added only in that order, so `idx` stays contiguous.
- **Owner items from #414:**
  - confirm that under reduced motion real users now get no transitions or animations at all (`global.css`);
  - two builders were dispatched on the same #414 review round; both sets of fixes were merged together, but the
    dispatch should be checked on the coordinating side;
  - `zz-secure-default-stepups.test.ts` (around line 578) carries an `afterAll` egress marker on a POST that expects
    403; it probably should say `refused` (left to that file's owner).

**2026-10-17 - shadow-AI active discovery designed and building, the egress step-up, compose engines, and a parallel
cloud-builder wave.** Full record: [sessions/2026-10-17-session-01.md](sessions/2026-10-17-session-01.md). This
paragraph supersedes the 2026-10-16 one below.
- **Merged (UTC 2026-10-17):**
  - #392: engine dependency advisories with no patch the pins allow, risk-accepted by the owner until 2026-11-16;
  - #394: batch 7 hygiene (test timing, IdChip target size, CycloneDX specVersion);
  - #395: adding any egress allow entry now needs a `settings_relax` step-up (ADR-0034 D4);
  - #396: compose engines (engine task images, executor input volume, Caddy digest pin);
  - #398: **ADR-0195 shadow-AI active discovery**, amending ADR-0055, 0071, 0083 and 0122:
    - read-only scanning of code repos, AWS, GCP, Azure and user machines;
    - detection is data;
    - federated credentials are the default, and static keys are an audited relaxation;
    - pseudonymity for people and devices;
  - #400: the R15 endpoint-agent design spike (SD4);
  - #399: ADR-0190 owner decisions C and D (migration 0201), merged at 05:21Z.
- **Last migration on main:** 0201. Queued, in order:
  - 0202: #397, runc L1 backend and a versioned engine-worker profile (reviewed; journal entry added at b52ed33 after
    #399 merged; back on HOLD for a CI failure in the 0183 retirement invariant, fix in progress);
  - 0203: #403, SD0 discovery foundation (approved with conditions; final fixes in).
- **ADR-0195 slices in review, all HOLD:**
  - SD0 #403;
  - SD1 repo scanners #402 (approved, final head e44523f);
  - SD2 cloud scanners #404 (third recheck running at 0f66701);
  - SD3 endpoint discovery without an agent #401 (approved).

  SD1 to SD3 merge after SD0. Federated cloud credentials fail with an explicit reason until the RS256 signer slice lands
  (Entra accepts RS256 only).
- **Owner decisions 2026-10-17:**
  - AI products, competitors included, may appear as detection-catalogue data and in findings, never in prose or UI copy;
  - the SD4 answers are recorded in ADR-0195;
  - extra builders run as separate cloud sessions;
  - the enterprise UI bar is WCAG 2.2 AA plus keyboard, three browsers at five viewports, a visual-consistency audit, and
    performance budgets;
  - engine images go to private GHCR, without public transparency-log signing unless approved;
  - the google-auth-library STS transporter bug (still present in 11.3.1 and on its main branch) is not reported
    upstream; our workaround stays, and it is re-checked on every upgrade.
- **Cloud builder wave (HOLD, held by branch until reviewed):**
  - engine image publishing (#405);
  - the SD4a endpoint agent (#411);
  - UI lows (#406, reviewed and released);
  - server secure-by-default gaps (#408, 0204 reserved);
  - reliability and test hygiene (#407, 0205 reserved);
  - the enterprise UI test harness (#410, with a new ADR);
  - decision-facts relaxation evidence (0208 reserved);
  - the gateway log-leak fix with SPIFFE follow-ups.
- **Still open:**
  - #385, the gVisor CI job, which waits on an upstream runsc release (check on 2026-10-20). L2 stays UNVERIFIED.
- **Dev-host scrub:** concrete developer host names, addresses and instance ids in this file are replaced with
  `<dev-host>`, `<dev-host-ip>`, `<dev-instance>`
  and `<dev-volume>`, and the AWS account ids with `<mgmt-account>` and `<workload-account>`.

**2026-10-16 - SPIFFE trust bundles audited, engines under execution profiles, an internal TLS front for the
executor, and the B8 runbooks.** Full record: [sessions/2026-10-16-session-01.md](sessions/2026-10-16-session-01.md).
Superseded by the 2026-10-17 paragraph above; it supersedes the 2026-10-15 queue below.
- **Merged (UTC 2026-10-16)**, after #384 (the 2026-10-15 docs PR):
  - #386 ADR-0190 owner decision C (docs only). A person's own stdio call (no agent) stays L3 by default. An admin
    may lower it to L2 for interactive sessions only (never an API key), per server or project, audited with
    step-up. Engines are never treated as unknown agents;
  - #387 I4 follow-ups (no migration):
    - the executor gets an internal TLS front, a Caddy `executor-front` on `engines` using a stack-local CA that
      the executor pins;
    - the compose `REGULAIT_TLS_HOST` default is now the neutral `set-regulait-tls-host.invalid`;
    - a new import-cycle CI job: a dependency-cruiser ratchet (baseline 74 edges, which may only shrink) plus a
      contained load-alone smoke check of each module under `unshare -rn`;
  - #388 ADR-0189 B8 runbooks, `docs/ops/BOM_VERIFICATION.md` and `docs/ops/RECEIPT_V2_CUTOVER.md`. The verifier's
    fail-open, where an absent receipt v2 boundary passed verification, is fixed: an absent boundary is refused.
    Steps are marked executed or pending execution (M-041);
  - #389 ADR-0188 S9, **migration 0199**. SPIFFE trust bundles move into audited, never-deleted storage (the
    `REGULAIT_SPIFFE_TRUST_BUNDLES` variable is now ignored). X.509-SVID client authentication works end to end.
    Revocation is final: the issuing transaction locks the domain's bundle rows, and the live-chain rule is the
    backstop;
  - #390 ADR-0190 I5 engines under execution profiles, **migration 0200**. Engine tasks run only through executor
    placement, and a result is refused without a placed task. The sandbox's gateway channel allows only the model
    routes. First-enable works from an executor attestation.
- **Last migration:** 0200.
- **Still open: PR #385, the gVisor CI job (HOLD).** The pinned runsc `release-20261005.0` maps every seccomp
  ERRNO rule to EPERM. Docker's profile answers `clone3` with ENOSYS so that glibc falls back to `clone`; under
  gVisor that becomes EPERM, glibc does not fall back, and Node aborts. The upstream fix (gVisor commit 7be4160, PR
  #14721, merged 2026-10-12) is not yet in a release. The decision is to wait for the release and re-pin, not to
  loosen seccomp. A scheduled check runs on 2026-10-20. **L2 (gVisor) stays UNVERIFIED.**
- **Caveats:**
  - Engines cannot run end to end in a stock install. They need engine task images (every shipped `taskImage` is
    null, so such an engine places nothing), the executor input volume in compose, and the gVisor re-pin.
  - There is no L1 (runc) backend, so relaxing the engine_worker floor is a no-op for placement today: the shipped
    `engine-worker` profile's L2 `minClass` still binds.
  - The executor TLS front has never been run on a real Docker host.
- **Owner decisions 2026-10-16** (recorded in the ADRs):
  - project sensitivity = the strictest use case MAX'd with an admin field that can only raise it (ADR-0190 owner
    decision D);
  - Art. 50: the owner gets counsel, and nothing claims Art. 50 compliance meanwhile (ADR-0193 Open);
  - I7 OpenShell deferred until L2 is verified in CI and a Kata L3 backend exists (ADR-0190 owner decision E);
  - adding any egress allow entry needs a step-up (ADR-0034 owner amendment 2026-10-16).
- **Open owner questions:**
  1. The demo-prep warn line (the owner will paste it).
  2. Confirmation of the Dependabot risk acceptance to 2026-11-16 (PR #392).
- **Next, in order:**
  1. Engine task images and the compose wiring (the executor input volume).
  2. The owner decision C admin relaxation build.
  3. A runc L1 backend plus a versionable engine-worker profile.
  4. The gVisor re-pin (#385), once a release carries the fix.
  5. The admin project-sensitivity field (ADR-0190 owner decision D).
  6. The step-up for plain egress allow entries (ADR-0034 owner amendment 2026-10-16).
  7. Smaller follow-ups, condensed under "Batch 6 follow-ups (2026-10-16)" in Known follow-ups.

**2026-10-15 - bearer workload secrets retired, outbound MCP identity live, stdio servers moved off the gateway onto
gVisor sandboxes, and execution facts in the evidence.** Full record:
[sessions/2026-10-15-session-01.md](sessions/2026-10-15-session-01.md). This paragraph supersedes the 2026-10-12
queue below.
- **Merged (UTC 2026-10-12 to 2026-10-15)**, after #373-#375 (recorded in the 2026-10-12 paragraph):
  - #376 docs(state) for 2026-10-12;
  - #377 evidence and clock: DB-clock audit timestamps, the receipt-key retire action, #353/#339 Lows (10-12 queue
    item 1);
  - #378 secure-by-default server gaps: step-ups for three relaxations, the scrub-marker refusal, the shadow-AI plan
    body, re-sync step-up codes (10-12 queue items 2 and 3);
  - #379 ADR-0188 S8 outbound MCP identity assertion per call (no migration; pairwise `sub` and pairwise agent ids);
  - #380 ADR-0188 S7 retire bearer workload secrets (runner and PDP self tokens), **migration 0195**. Engine runners
    and PDP clients use `private_key_jwt` and DPoP-bound self tokens. Every live runner is revoked and must re-enrol
    once;
  - #381 ADR-0188 S8 follow-up: the per-server `disclose_agent_workload_ids` opt-in, **migration 0196** (default off;
    turning it on is a `settings_relax` step-up, audited, reset by a URL move);
  - #382 ADR-0190 I8 execution facts in the Decision BOM and AI BOM, **migration 0197**. Decision facts and the
    Decision BOM move to v2 (`regulait.decision-facts.v2`, `regulait.decision-bom.v2`; stored v1 rows stay valid and
    nothing is back-filled). The AI BOM stays `regulait.ai-bom.v1` and must stay verifiable;
  - #383 ADR-0190 I4 gVisor (`runsc`) backend, **migration 0198**. stdio MCP servers no longer spawn in the gateway:
    they run in sandboxes on the executor channel. A governed stdio call's placement row is written in its
    decision's transaction and keyed to that decision.
- **I4 caveats:**
  - **L2 (gVisor) is UNVERIFIED** until it has run on a real gVisor host. No session that built or fixed I4 had a
    Docker daemon, and there is no gVisor CI job yet.
  - The stock compose executor needs `REGULAIT_EXECUTOR_GATEWAY_URL` set to a TLS front it can reach on the
    `engines` network. Without one it exits with code 2 at start (fails closed), and nothing is placed.
  - `REGULAIT_RUNSC_HOST_PATH` was renamed to `REGULAIT_GVISOR_HOST_DIR` (release-notes item).
- **CI:** the mocked UI suite runs in 5 shards (was 3), recorded on 2026-10-12.
- **Last migration:** 0198.
- **Open owner questions:**
  1. ~~A person's own stdio call at L2?~~ **Decided 2026-10-15 (ADR-0190 owner decision C):** L3 by default; an
     admin may lower it to L2 for interactive sessions only (never an API key), scoped, audited with step-up. Engines
     keep their L2 floor and are never unknown agents. Build slice queued after I5.
  2. The source of project sensitivity for I2 (today the strictest use case, failing closed with none).
  3. The EU AI Act Art. 50 legal review.
  4. The I7 OpenShell go/no-go.
  5. 5 Dependabot alerts on main. They can't be read from the build environment (the alerts API answers 403), so
     the owner has to check them.
  6. Should plain egress allow entries need a step-up? Today they are audited with no step-up. Only the
     private-range and plaintext-http opt-ins take `settings_relax`.
  7. The demo-prep warn line the owner has not yet shared.
- **Still queued from 2026-10-12:** ADR-0188 S9 (SPIFFE backend and runbooks) and ADR-0189 B8 runbooks. New from I4:
  a TLS front for the executor, a gVisor CI job, I5 (engines under profiles), and the owner decision C relaxation (after I5). Condensed open items are under "Batch 6 follow-ups (2026-10-15)" in Known
  follow-ups.

**2026-10-12 - every built API route has UI or a stated reason; the installer sets the first admin.** Full record:
[sessions/2026-10-12-session-01.md](sessions/2026-10-12-session-01.md).
- **Merged (UTC 2026-10-12):**
  - #365 review follow-ups for BOM verify, isolation and posture cards; #366 the installer asks for the first admin
    (ADR-0194: no default password ships anywhere, and the bootstrap token is retired once the admin exists);
  - #367 governance, policy and audit screens (U2); #369 integrations and identity screens (U1); #371 settings, users
    and misc screens (U3); #370 test hygiene (no hardcoded demo passwords, credential-safe artifacts, per-entry egress
    cleanup); #372 engines expiry tests pinned to one clock;
  - #368 ADR-0188 S6: the identity admin routes go live with the workload identity UI (migration 0193);
  - #373 ADR-0190 I2 placement decision (migration 0194);
  - #374 route census in CI: every gateway route, all verbs, needs a screen or a stated reason;
  - #375 the last 22 screens (U4): `KNOWN_UI_GAPS` is 0. The mocked UI suite moved from 3 to 5 CI shards, because
    3 shards ran 12:30-14:35 against the 15-minute cap and one was cancelled at it.
- **Outcome:** every built API route now has UI or is explicitly classified, and CI blocks a new unexplained route.
- **Owner run:** the owner ran the stack locally on Docker, set the admin password through the installer flow and
  signed in.
- **Last migration:** 0194.
- **Open owner items:**
  - the source of project sensitivity for I2 (today the strictest use case, failing closed with no use case);
  - the EU AI Act Art. 50 legal review;
  - the I7 OpenShell go/no-go;
  - 5 Dependabot alerts on main (4 high, 1 moderate);
  - one demo-prep warn line the owner has not yet shared.
- **Next, in order:**
  1. Evidence and clock Lows: deny-audit rows, the `audit_log.at` database clock, the receipt-key retire action.
  2. Backend secure-by-default step-up gaps: MCP registry enable, private ranges and `expectedServedModel`; plus a
     server-side refusal of `[redacted:` scrub markers on `PATCH /v1/mrm/cards/:id`.
  3. The shadow-AI remediation-plan body fix.
  4. ADR-0188 S7, S8 and S9.
  5. ADR-0189 B8 runbooks.
  6. ADR-0190 I4 (stdio under gVisor).

**2026-10-11 (night) - sign-off lookahead merged; Codex work adopted; branches cleaned up.**
- **Sign-off lookahead (#357):** the executor checks sign-off in its claim transaction before any external effect, and
  check stages that only report results are guarded at commit. Refusals carry `executorRefusal` and a `signoffRefused`
  marker; the engine sweep backs off 10 minutes per refused stage. ADR-0189 items 12–19 record the result.
- **Codex work kept, rebuilt by Claude (ADR-0191):** #359 archives the Codex reviews (all 15 findings were already
  fixed on main); #360 workload identities page (x33); #361 isolation and execution-profile UI (x40, ADR-0190 I9 as an
  honest preview over 501 stubs, recorded in ADR-0190); #362 AI BOM and Decision BOM evidence UI (x39); #363 isolation
  settings card on the enforcement posture page. Each had an independent review and recheck.
- **Cleanup:** the 16 open Codex PRs are closed with a note. `dhruv/active` was fast-forwarded to main. The owner ran
  the first guarded delete script (267 remote branches to 41); a second script for the remaining branches (all
  `codex/*`, `strict-int`, `dhruv/amazing-mayer-f42t40` and the merged work branches) has been sent to the owner. Each
  script records the SHAs for restore.
- **Last migration:** still 0192.
- **Next:** the logged Lows from the #352–#363 rechecks (BOM verify-report mirror completeness, isolation Register
  tests, posture-card query options, engines-fixtures heartbeat), the receipt-key retire action, and the
  `audit_log.at` process clock. Owner items: EU AI Act Art. 50 legal review, Dependabot alerts.

**2026-10-11 (evening) - stranded use cases can be recovered.** PR #355 adds an admin re-sync for a use case whose
workflow instance completed while no receipt key was usable.
- **Route:** `POST /v1/use-cases/:id/resync`, also offered as a Re-sync action on the Posture page. It needs an admin and an
  `approval_decide` step-up.
- **Decider:** the original approver, or the person who completed the instance. A pure system completion is never credited.
- **Refusals:** an edit after completion or a changed EU tier is refused. Every refusal is audited.
- **Posture:** `useCases.instanceCompletedNotApproved`.
- **Workflow routes:** deploy-override, `/recheck` and `/checks` now sync the use case.
- **Next:** stop stranding at its source. Branch `signoff-lookahead` checks before any executor effect.

**2026-10-11 (afternoon) - R25 sign-off snapshots live; receipt keys are generated at install.**
- **PR #352** wires ADR-0189 R25. Approved sign-offs take a signed AI BOM snapshot after commit, and that covers:
  - use-case approval;
  - model-card approval;
  - evidence attached;
  - prompt promotion;
  - config promotion;
  - server admission;
  - skill admission.
- **No key:** the sign-off is refused, either with 409 `bom_signing_unavailable` or, where the key is unusable, 503.
- **Gaps:** snapshots that fail or are skipped become audited rows, and posture reports any snapshot that was owed but is missing.
- **Migration 0192** adds the indexes for these audit rows.
- **PR #353** implements the owner decision that the installer and first boot generate an Ed25519 receipt key. ADR-0189 R25 items 12 and 19 describe it:
  - the key is stored in the `install_secrets` volume;
  - an operator key always wins;
  - each newly registered key writes a `receipt-signing-key-registered` audit row.
- **Open follow-ups:**
  - an admin re-sync route for use cases whose workflow instance completed while no key was usable;
  - an audited receipt-key retire action;
  - the #352 and #353 recheck Lows.

**2026-10-11 (morning) - AI BOM snapshots released on demand; R25 settled.** PR #350 merged. It sets
`AI_BOM_SNAPSHOTS_RELEASED` and keeps the public Rekor publication off (repo variable `RELEASE_AI_BOM_PUBLISH_APPROVED`
unset, by owner decision). ADR-0189's "Amendments settling R25" fixes the sign-off trigger design; the R25 slice is being
built on branch `r25-signoff-triggers`.

**2026-10-11 - owner decisions.** The owner accepted the open recommendations:
- ADR-0190 A: `warn` retired. B: an unresolved policy fact answers `409 execution_profile_unavailable` with reason
  `policy_unresolved`. Both are recorded in the ADR-0190 amendment; the code follow-up is queued.
- R14 is recorded as **ADR-0193 content provenance**: Option B; P0 and P1 first; both byte sets digested, keyed for
  `pii`; anchor timestamp and receipt key reused; C2PA deferred; three admin-set trust tiers, default `untrusted`.
- Still open: the EU AI Act Art. 50 marking duty (needs legal review), and uninstalling the Codex GitHub review app,
  which the owner does in GitHub settings.

**2026-10-11 (early hours) - the batch 6 migration chain is merged through 0190; delegated workload access is live.** This
paragraph supersedes the queue in the 2026-10-10 evening paragraph below. Full record:
[sessions/2026-10-11-session-01.md](sessions/2026-10-11-session-01.md).
- Merged on `main`, in migration order:
  - **0184** S4 (#326);
  - **0185** guard hardening (#285);
  - **0186** B9 SPDX fields (#322);
  - **0187 + 0188** I3 together with S5 (#323). I3 already carried an older S5, so both landed in one PR and #302 then
    showed as merged;
  - **0189** B2 decision fact capture (#341);
  - **0190** the S4+S5 flip (#339): signed delegation depth enforced, delegated routes wired, and roots minted before
    the flip refused.
- Also merged: the S4 follow-up (#336; grants bounded by stewards, PATCH stewards), the B4.10 contract (#335), the
  ADR-0188/0190 test vectors (#334), the spec-gap amendments (#337), the B9 UI (#330), the warn-mode placement fix
  (#340; no call below its class in any mode, executor re-read under lock) and #338.
- Release switches:
  - `SIGNED_ROOT_DEPTH_PERSISTED` and `DELEGATED_ROUTES_WIRED` are now **true**.
  - `RECEIPT_EMITTER_SUPPORTS_V2` stays **false** until the receipt cutover slice (ADR-0189 B2 amendment 2).
  - `AI_BOM_SNAPSHOTS_RELEASED` stays **false**.
- Every security PR had an independent fresh-context review under ADR-0191, and a recheck after its fix round. The
  ADR-0188 and ADR-0189 amendments record the outcomes.
- In progress:
  - B4 (Decision BOM assembler, signer, bundle and verifier; migration **0191** reserved);
  - a follow-up PR for the Low review findings (audit rows on three refusals, `role_not_found`, an SoD lock test).
- Owner decisions open:
  - ADR-0190 A: retire `warn` (recommended);
  - ADR-0190 B: `409 execution_profile_unavailable` with reason `policy_unresolved` (recommended);
  - the R14 provenance questions;
  - whether to uninstall the Codex GitHub review app.

**2026-10-10 (evening) - current merge state and migration queue (documentation drift fix after audit #325).** This
paragraph supersedes the queue and number plan in the dated paragraphs below, which are kept as history.
- Merged on `main`: S3 (#279), I1 (#286, migration 0183), B3 (#287), B5 SPDX renderer (#297), CI docs (#304), the
  board refresh (#306), the B4 contract (#307) and its bundle and signature specification (#327), B7 our own AI BOM
  (#314), the finality fix (#315), ADR-0191 (#328), research R14 on content provenance (#329), and #301.
- Pending, in migration order: **0184** S4 in-process wiring (#326), **0185** guard hardening (#285), **0186** B9
  SPDX fields (#322; 0186 is B9's, not S5's), **0187** ADR-0190 I3 executor core (#323), **0188** S5 token endpoint
  (#302). Each is checked again at its own head and in this order before it merges.
- 2026-10-10: #333 (B4.8-B4.10 spec gaps and vectors) merged; the B4.10 contract change (outcomes `valid`/
  `unverifiable`/`invalid`, `isUnverifiableByDesign`, exact `cannotProve`) is on branch `b4-contract-outcomes`, PR pending.
- Builder: Claude only ([ADR-0191](../decisions/0191-claude-sole-builder.md)); Codex is retired and
  `codexInputs.md` is frozen, appended only as history.

**2026-10-10 (evening) - zod 3.25.76 -> 4.6.5 across the workspace (ADR-0192).** Full record:
[sessions/2026-10-10-session-02-zod4.md](sessions/2026-10-10-session-02-zod4.md).
- Direct move to the zod 4 API in one PR, because the gateway composes shared's schemas. `zod/v3` was rejected (a
  frozen copy). `zod-to-json-schema` was removed in favour of the native `z.toJSONSchema`.
- Rule for new code: zod 4 applies a `.default()` inside `.optional()`/`.partial()`, so build PATCH schemas from
  default-free fields. Enum-keyed records are `z.partialRecord`. `.uuid()` is strict RFC 9562, so test fixtures
  use RFC ids.

**2026-10-10 (helper session) - CI sharding measured on runners; `dhruv/active` repaired; repo review #309.** Full
record: [sessions/2026-10-10-session-02.md](sessions/2026-10-10-session-02.md).
- Merged #291: the sharded gateway suite measured on five runs against six single-job runs. Whole-run wall clock
  26–32 min → 13–16 min; slowest build-and-test job 9m49s under its 20-min cap; cost +14 billed min a push (~19 PR
  pushes a month at 2,000 min, from ~22). `ci.yml`'s arithmetic comment, README and ADR-0110 §7 carry the numbers.
  The ADR-0110 unique-constraint pre-flight stays per shard (owner).
- `dhruv/active` would not fast-forward (9ab8b55, Gemini's G16–G18 note, existed only there); `main` was merged into it
  with no force-push. #301 carries that note to `main` marked superseded, plus `THIRD_PARTY.md` for the 14 packages
  that had none and the gitleaks fixture fix (#309 items 1 and 5). Merge #301 **with a merge commit**, then
  fast-forward `dhruv/active`.
- Issue #309 remaining: `AgentCoordination.md` inbox older than its 12 h rule and at 768/800 lines; migration numbers
  0177–0179 undocumented as retired; ADR-0149 and ADR-0190 unmentioned here.

**2026-10-10 (afternoon) - Batch 6 slices in parallel: S3 in CI, B1 merged, I1 next; CI sharded.** Full record:
[sessions/2026-10-10-session-01.md](sessions/2026-10-10-session-01.md).
- Merged: B1 BOM foundation (#283, migration 0182), spike B0 (#265), ADR-0189 (#253), outbound credential audience
  (#273, 0181), gateway CI sharding (#284), and the Batch 4/5 tail (#264, #270, #272).
- Merge order from here: #279 S3, then #286 I1 (0183), then S4 (0184), then #285 guard hardening (0185); #287 B3
  after its security review. S5 (token endpoint, #302) carries 0188; 0186 is B9 SPDX fields and 0187 is ADR-0190 I3.
- Building: S4 in-process wiring, S5 token endpoint, B5 SPDX renderer. Next unblocked: I2 after S3+S4; B2 after S4;
  B4 after B2+B3; B7/B8 after B4/B5.
- Owner decision 13 (ADR-0189, owner item 1, 2026-10-10): collect the mandatory SPDX properties (amendment R51).
  Slice B9 SPDX fields (branch `b6-bom-b8-spdx-fields`, migration 0186) stores them append-only, admin-written and
  audited; a record still missing one stays `not_producible`.
- Owner decision 12 (ADR-0189): snapshots fail closed without a signing key.
- **2026-10-10 18:10 UTC - owner: "We will stop using codex and absorb all of its work. Claude will be our only
  builder now." ([ADR-0191](../decisions/0191-claude-sole-builder.md)).** Web UI (S6, B6, I9 and the rest) moves
  to Claude; cross-review is done by fresh-context Claude reviewer agents not given the builder's report first;
  specification-only vectors by a Claude agent that does not read the implementation; `codexInputs.md` is frozen.
  Codex's open PRs are adopted, re-done or closed per the 10-10 inventory; no new Codex PR is merged; its open findings
  stay tracked until fixed. Board: Codex's TODO/IN-PROGRESS tasks cancelled (PR #306).
- **Agents:** Claude is the only builder and reviewer (master session plus parallel Claude sessions and subagents,
  builders and independent reviewers). Codex retired 2026-10-10 (ADR-0191).

**2026-10-10 - Parallel wave: Batch 5 engines and their UI merged; ADR-0188 (identity) accepted; garak open questions decided.**
- Merged: #217 (ADR-0188), #227/#228 (modelscan follow-up, garak), #230 (Engines page), #231 (B5-P2 promptfoo split),
  #234 (Batch 4 Codex integration), #237, #241, #243, #245 (board). Dependabot #239 was closed because garak 0.17.0
  caps `datasets<4`, so the fsspec allow-list stays (decision 160).
- In flight: #240 (artifacts UI fixes), #242 (garak coverage and the promptfoo cancel test), #244 (UI affordance census);
  outbound credential-audience check; #234's fix round (`b4-codex-int-2`); B5W-07; modelscan `.npy` (decisions
  180-184); CyberSecEval datasets (decisions 185-192, migration 0177 if needed); ADR-0188 S1 (migration 0180) then S2.
- Owner, 2026-10-10: ADR-0188 accepted (all nine recommendations; the library choice depends on the S0 spike, and the
  suite agent must confirm PF-02 before S5). garak open questions decided (ADR-0187, "Owner decisions (2026-10-10,
  garak)"):
  - all 20 image licences admitted;
  - every excluded probe admitted;
  - our own per-probe OWASP table;
  - Hugging Face assets pre-seeded now;
  - hosted-judge probes run through a gateway judge;
  - the word lists stay deleted.
- Codex queue: X32 (S0 spike), X33 (S6 UI), X36 (real-stack browser sweep), the re-checks, then X34/X35/X37 when
  announced.

**2026-10-09 - B5-P promptfoo merged (PR #205) with its follow-up (PR #210); G19 research merged (PR #208); B5-M started.**
- Owner: "merge #205 once round 15 is green". Fifteen rounds of automated review produced ADR-0187 decisions 39-100.
  The round-15 findings and a flaky test went to the follow-up, #210, which added decisions 101-103. Migration 0174 is
  used (lease request id, manifest generation). Next migration 0175, next ADR 0188.
- Decision 79, a residual risk: the engine process shares its runner's OS user, so it can read the runner credential.
  Enabling an engine whose build has `credentialIsolation: false` (every build today) is therefore refused unless an
  admin accepts the risk through an audited step-up. The fix is follow-up slice B5-P2, which splits each engine into a
  runner container and a worker container (open question 13). Owner confirmation pending.
- G19 (internal/research/R10-engine-admission.md, #208) now covers modelscan 0.8.8 and garak 0.17.0 with CyberSecEval.
  Claude took the research over because Codex had been inactive. Its OWNER DECISION items:
  - what a clean modelscan result means (strict default while pending: pickle-family formats can never pass);
  - numpy's GPL-with-runtime-exception and LGPL libraries, and garak's licences outside our list;
  - the 2023 to 2025 OWASP crosswalk;
  - use-restricted garak assets.
- Next: B5-M modelscan (branch `b5-modelscan`, in progress), then B5-G garak, then B5-P2. Codex X26-X29 and
  #182/#184/#185 still wait on Codex.

**2026-10-08 - Batch 5 foundation merged (PR #203, 0ad1990); review round 2 in its own PR; engine slices next.**
- Owner: "merge #203 once round 1 is green". B5-F + B5-E landed with migration 0173 (engines, runners, runs, items,
  schedules, artifacts, engine virtual keys) and ADR-0187 implementation decisions 1-31; review round 1 fixed 16 findings.
- Follow-up PR (`b5-followup`, decisions 32-38): runner revocation serialised with lease; result delivery retried;
  inconsistent fail items read `unknown`; expired leases never renewed by heartbeat; workflow termination cancels its
  engine runs and supersedes their approvals; abort listener cleanup; audited skip when a scheduled run cannot be created.
- Requirements carried into B5-P/M/G: each engine image sets `REGULAIT_EGRESS_PROBE_ADDRESS` (public literal address);
  runners re-register at least every 24h; no engine can be enabled until the manifest carries image digests.
- Interim detection scrub: engine output goes through `engine-scrub.ts` (default: the scrub on main), failing closed;
  Codex's vendored ruleset (X23, #185) plugs in when it lands.
- Migration 0173 was edited in place during review: dev databases that applied it from `b5-foundation` must be rebuilt.
  Next migration 0174, next ADR 0188.
- Next: B5-P promptfoo (G19 research questions recorded as open), then B5-M modelscan, B5-G garak. Codex X26-X29 and
  #182/#184/#185 wait on Codex (no activity since 2026-10-08 02:40 UTC). Owner decisions from Batch 4 still open.

**2026-10-08 - Batch 4 merged (PR #198, 1628248); review follow-up in its own PR; Batch 5 foundation next.**
- Owner: "merge #198 once round 8 is green". Eight rounds of automated review fixes landed first (ADR-0186 decisions
  21-28); Codex's X25 cross-review no longer gates the merge and now runs against `main`.
- Follow-up PR (`b4-followup`, decision 29): IdP group sync never adds anyone to an approver role (withheld and audited,
  **pending owner confirmation**); linked SSO counts as a step-up method on any transport (plain HTTP refuses rather than
  admitting a first method); passkey grants die with their credential; tool-scoped consent signs a fixed
  any-arguments digest; compliance-profile and onboarding-pack loosening needs a step-up.
- Migrations 0171 and 0172 were edited in place during review: dev databases built from `b4-int` before 2026-10-08
  16:30 UTC must be rebuilt.
- Open owner decisions: group-sync approver confirmation (above), SCIM reactivation (recommend hold for admin), SoD
  override needing an approver-role step-up, a separate step-up rate-limit setting, link-confirm for passkey holders
  going to admin approval.
- Next: Batch 5 foundation (B5-F + B5-E) on migration 0173, after the follow-up merges. Codex PRs #182/#184/#185 await
  Codex's fixes (no Codex activity since 02:40 UTC).

**2026-10-08 - Batch 5 designed (ADR-0187); owner decisions taken 2026-10-08. The foundation is next now that Batch 4 has merged.**
- Owner decisions: one pinned runner container per engine pulling work from the gateway over an internal-only `engines`
  network (no Docker socket); model calls only through the gateway on a run-scoped virtual key (project pinned, revoked
  at end/cancel/timeout); every engine off until an admin enables it after the runner self-test passes (audited,
  step-up); all three triggers (on demand, workflow `automated_check`, scheduled — scheduled runs as the person who
  configured them; agentic/offensive sets and over-threshold budgets go to the approvals queue).
- Defaults taken, owner may revisit: raw engine reports encrypted 90 days (sha256 kept, normalised results follow the
  audit-retention cascade); we build and sign our own engine images and may carry a minimal promptfoo telemetry patch.
- Split: Claude B5-F foundation + B5-E runner core (one PR), then B5-P promptfoo, B5-M modelscan, B5-G garak; Codex X26
  Engines page, X27 run/result views, X28 Model artifacts, X29 cross-review; research G19 (`R10-engine-admission.md`).
- Batch 5 code starts only after `b4-int` lands on `main` (shared hot files, ADR-0183; needs Batch 4 step-up and the
  vendored detection scrub). Next migration 0173 (journal when 1785108000000; 0171 and 0172 = Batch 4 review fixes: approver-role snapshot; persisted named approver + first-passkey flag), next ADR 0188.

**2026-10-08 - Batch 4: Claude's half integrated and security-reviewed on `b4-int` (e315845); Codex's half in review.**
- A (step-up incl. fresh SSO login), A2+B (dual control, passkey-signed approvals) and T (trace residual) are merged
  on `b4-int`. Security review B4S-01..09 plus G1/G2 fixed with red proofs: approver eligibility fixed at queue time and
  rechecked at execution; the sensitive quorum decided by the server; one strictness registry for org settings; rule
  deletes and revocation lifts need a step-up; the bootstrap credential passes step-up only before any admin has a
  method (posture finding `bootstrap_token_configured`); SSO step-up only over https.
- ADR-0186 now records the implementation decisions and residuals (no NeMo rules eligible; no TSA revocation checking;
  drift monitor sees builder-agent calls only; no server/connector-to-project binding; outbound credential-audience
  check not wired yet).
- Round 3 landed (b08f291): admin creation via `POST /v1/users` needs a step-up; non-CI e2e specs step up the real way;
  shared refusal list complete (27 codes). Batch 4 PR (A+B+T) opened for Codex's X25 cross-review.
- Codex slices in review: R (X21 #182, merge after fixes), S (X22 #184, changes requested), V (X23 #185, changes
  requested), M (X24 #187). The Batch 4 PR to `main` is pending these. Next migration 0171, next ADR 0187.

**2026-10-07 - Batch 4 decided (ADR-0186), built as equal halves by Claude and Codex with cross-review.**
- Owner decisions: passkey-signed tool-call approvals re-verified at execution; two approvers for sensitive projects;
  SSO-only orgs step up with a fresh SSO login (OIDC `max_age=0`, SAML `ForceAuthn`); receipts for governed-call and
  approval decisions. The trace-standards item was already done (2b80111); only a residual remains.
- Split: Claude = foundation (migration 0170), dual control/step-up incl. SSO re-auth, passkey approvals, trace
  residual; Codex = receipts + verifier, RFC 3161 timestamps, vendored detection, monitor rules (X21–X24), and Codex
  cross-reviews Claude's slices (X25). Codex edits gateway code for the first time this batch.
- Next migration 0170 (journal when 1785105000000), next ADR 0187.

**2026-10-07 - Batch 3 merged (PR #147, 89e252a). Batch 4 is next.**
- ADR-0185 built: memory retention sweeps (30-day conversations, cache TTL, never under an incident hold, enforced
  at read time too); `/metrics` on OpenTelemetry (off unless a listener and token are set; fixed-vocabulary labels);
  MCP `resources`/`prompts`/`completion`/`logging` as per-user, per-method decisions, deny by default, not covered by
  read-only grants; stdio and SSE upstreams (host directory allow-list plus admin opt-in, fixed argv, safe env,
  pinned digest, same-origin SSE); owners on servers and connectors feeding alert ownership; memory-store
  inventory; Outlook exact-mailbox recipient allow-list. Migration 0169.
- Security review of the batch found 3 Medium and 3 Low, all fixed with red proofs before merge: a grantless caller
  could spawn stdio processes; a mid-connect disconnect leaked the child and its slot; retention deletes skipped the
  evidence-hold lock; base64 blobs skipped the PII scan; log relays ignored the caller's own grant; group-writable
  stdio commands were accepted.
- X15-H01 follow-up (PR #145): the evidence-hold refusal now commits its audit row before replying (the
  intermittent race-test failure on main was a real ordering bug).
- Gemini's G16–G18 research was pushed straight to `dhruv/active`; kept unmerged on `gemini/g16-g18`, changes
  requested (EU AI Act Art. 73 death deadline is 10 days, not 2; unsourced versions; register errors).
- Known test hygiene: `mcp-proxy.test` and one G3 test fail when re-run on a database they already used (pass on a
  fresh one) — pre-existing, to fix.
- Next: batch 4 (I6 dual control and step-up, passkey-signed approvals, signed receipts, RFC 3161 timestamps, trace
  standards fix, vendored detection content, monitor rules). Next migration 0170, next ADR 0186. Codex: X13 rework,
  X18 (batch 3 UI, API now live), X19, X20.

**2026-10-07 - X15 security fixes, and batch 3 decided (ADR-0185).**
- X15 (Codex's adversarial review of D4) found two real gateway bugs, now fixed with red proofs:
  - H01: the agent evidence hold was checked outside the writing transaction at all 23 write sites. One advisory lock
    now orders protected writes (shared) against hold creation (exclusive), and the hold is re-checked inside the
    write. Residual: switching the org's `incident_evidence_hold` setting on does not take the lock.
  - R01: a decision-regression preview now records the digest of the cases it ran, and admission refuses a preview
    whose case set has changed (409 `decision_regression_not_previewed`, `cases_changed`).
- ADR-0185 decides batch 3 (owner, 2026-10-07): conversations kept 30 days; owners default to the registering admin;
  `/metrics` on OpenTelemetry because `prom-client` is unmaintained. Migration 0169. Contracts for Codex in
  AgentCoordination §4.8.
- Codex batch X12/X14/X15/X16/X17 is integrated in PR #143; X13 went back for a fix. Codex's queue: X13, X18 (batch 3
  UI), X19 (adversarial review of batch 2), X20 (keyboard audit part 2).

**2026-10-07 - Batch 1 (PR #131) and batch 2 (PR #133, 38d3d1c) merged. Batch 3 is next.**
- Batch 2 shipped `otpauth`, MRM staleness in SQL, refusal guidance, the Outlook send half (`REGULAIT_PUBLIC_URL`,
  recipient pinned to the registered mailbox), SeaweedFS 4.48 in compose and CI, and the sharded mocked UI suite.
- CI root causes fixed on the way: the Outlook cache's own `timingSafeEqual` (now the shared `constantTimeEqual`); a CI
  step whose `docker compose run objectstore-init` dropped the port override and recreated the store without
  `127.0.0.1:9000`, so the Object Lock suite could not reach it.
- **Open, not a flake:** `phase2.spec.ts:685` (key custody, developer half) failed in CI on 2e2c29d, d7ac80a and f676ca3
  and passed on 5cc9797; 47/47 locally every time. The gateway refused correctly (409 `key_custody_enforced`); the page
  did not show the custody notice. The job and the test now print the developer page on failure. Codex owns it as X16.
- Next: batch 3 (I3 retention, G5 `/metrics`, G3/G4 MCP coverage, I9 ownership, the Outlook recipient allow-list) on
  migration **0169**; next ADR **0185**. Codex: X13 in progress, X12 (#134) waits on a board conflict, X16–X18 assigned.

**2026-10-06 - D4 merged (PR #129, 3db120a). ADR-0183: the post-D4 delivery plan, confirmed by the owner.**
- The owner's ordered list is done (ADR-0173 2a–2c, ADR-0175 D1–D4, ADR-0181). The consolidated plan is
  [internal/product/DELIVERY_PLAN_2026-10-06.md](../product/DELIVERY_PLAN_2026-10-06.md).
- Order: batch 1, trust our own build (SAST, secret, dependency and container scanning, SBOM, signing; the S4 deferral
  is lifted), and batch 2, the debt tail (`otpauth`, staleness in SQL, refusal messages, Playwright sharding, SeaweedFS,
  the Outlook send half), in parallel. Then batch 3 (retention, `/metrics`, MCP coverage), batch 4 (approvals and
  detection content), batch 5 (sidecar engines), batch 6 (structural, one ADR each).
- Owner decisions: SeaweedFS replaces the frozen MinIO image only if the ADR-0060 Object Lock attack suite passes on it
  (Garage was chosen first, then dropped: it has no Object Lock); vendored detection patterns redact on match; Outlook
  gets the send half ADR-0121 designed, and inbound stays refused.
- The next migration is **0169**; batch 1's ADR takes **0184**.
- M-070 added: a deterministic failure was called a flake after re-running it on a different tree.

**2026-10-06 - D4 accountability records (ADR-0182) built by six agents and integrated on `d4-int`.**
- P0 (migration **0162**) built the foundation. A11 (decision records and the decision-regression gate), A12 (the AI
  incident register with EU AI Act and HIPAA clocks and the Art. 73(6) evidence hold), A13 (feedback and appeal;
  public links shipped off), A14 (AI literacy, acceptable-use acknowledgements, the literacy gate on every governed
  path, Cedar v3) and S5 (alert owner/SLA/work item, the suggest-only halt, ISACA/NIST/EU pack versions; migration
  **0167**) were then merged with `--no-ff`. Every new setting is strict, and each relaxation is audited with
  `detail.transitions`.
- Migrations 0163–0166 are retired unused. The security review was fixed in three groups (DFX1 incidents, migration
  **0168**; DFX2 evidence-hold coverage and feedback; DFX3 literacy and decision regression), with every finding fixed
  (see the ADR-0182 "Security review fixes" section). The next migration is **0169**, and the next ADR is **0183**.
- Integrating the fix groups turned up three things: an import-cycle TDZ (agent-evidence-hold now loads incidents.ts
  lazily), an open-incident fixture cleanup, and the "all intake templates retired" re-mint, which now mints under a
  fresh name. Gate: the full gateway suite (319 files, 4521 passed), and `demo:prepare` gives 19 pass.
- The demo seeds the D4 story through the real routes: a feedback report that became a closed incident with every
  clock terminal, plus one acceptable-use document with a completion recorded for Ada, Dana and Avery by the demo tooling
  (`admin_recorded`; the evidence says it was not acknowledged in person). The literacy gate stays
  `enforce`. `demo:check` has a new **3 Accountability** beat; `demo:prepare` gives 19 pass, 0 warn, 0 fail.
- Merged as PR #129 (3db120a); `dhruv/active` fast-forwarded.

**2026-10-06 - ADR-0181 security review fixed and integrated on `strict-int` (PR #127).**
- Three fix agents (`strict-fx1`, `strict-fx3`, `strict-fx2`) merged in that order. Migrations **0160** (SAML JIT
  domains, signed-Response audit, API-key expiry backfill, `migration_audit_outbox`) and **0161** (guardrail window
  `created_by` / `expires_at`). The next migration is **0162**, and the next ADR is **0182**.
- MRM staleness counts drift only (regressions, triaged risk changes, guardrail relaxations, config and card edits);
  judges go through the full gate. A `DATABASE_URL` cannot weaken DB TLS. The guardrail window expires on the server
  and is swept; an expired window is not evidence on the model card or in compliance packs. The demo seed needs
  `--seed-demo` / `REGULAIT_DEMO_LICENSE=1` and refuses a real admin's database; a bare `docker compose up` starts
  empty. Admin API keys answer to MFA; key issue and revoke are audited. See the ADR-0181 "Security review fixes"
  section.
- Next: the PR, then D4.

**2026-10-06 - Strict defaults (ADR-0181) built by four agents and integrated on `strict-int`.**
- Migrations 0156–0159 (identity; guardrails, data and runtime; governance gates; admission and infrastructure). The
  next migration was 0160 (see above).
- Every relaxable setting ships strict, and each relaxation is audited as `detail.transitions` (`{ from, to }` per
  key), one shape on every settings write.
- The demo stays truthful: `demo:check` passes 18/18 with 15 active alerts. The prep scripts revoke their own keys, so
  no admin-owned API key is left behind to be flagged over-scoped.
- Product changes for the security review to verify:
  - the MRM staleness exemption for `evals` dispatches (SB2);
  - the demo's audited guardrail window for red-team probes (SB1);
  - the `x-regulait-accept-buffered` header (SB1).
- Next: the batch security review, then the PR, then D4.

**2026-10-05 - D3 continuous assurance (ADR-0180) built, reviewed and fixed on `d3-int`.**
- Migration 0155; the next migration is **0156**, and the next ADR is **0181** (strict defaults).
- The gate is enforce by default and combines four checks: measurable conditions, required OWASP test classes,
  autonomy floors and residual risk above tolerance.
- Two security reviews were addressed:
  - probes the platform held never count as evidence;
  - the newest run that meets the evidence bar decides;
  - red-team and eval results are judged on the weakest agent;
  - a tolerance scope with no row counts at the strict default;
  - an import-cycle crash was fixed.
- The LICENSE copyright holder is now Dhruv Patel (ADR-0178 amendment).
- CrawlAI (the research fetcher) lives in its own private repository, dhruvmahendrapatel/CrawlAI.
- Next: the strict-defaults batch (ADR-0181), then D4.

**2026-10-05 - PR #125 (ADR-0179) merged as c8bfc6d. ADR-0180: D3 continuous assurance; secure by default is now a standing rule.**
- Owner rule: every setting defaults to strict, and an admin may relax it. Build as for a first load: no grandfathering.
- D3 decisions:
  - `assurance_gate_mode` defaults to enforce;
  - measurable conditions close only on evidence, and a breach alerts;
  - required test classes must be 30 days fresh against the current stack;
  - autonomy floors apply, with builder agents linked by project;
  - risk tolerance is strict, and acceptances last at most 6 or 12 months.
- Next: the D3 build (migration 0155), then a strict-defaults audit, then D4.

**2026-10-05 - ADR-0179 Codex feedback batch built, reviewed and fixed (branch `cdx-int`).**
- Shipped:
  - policy-simulation rate-limit replay, with concurrency and deadline bounds; the deadline also bounds database work
    (migration 0154);
  - the budget overshoot bound, proven by a concurrent test;
  - the Kong and SSO claims narrowed (Kong 0.4.0, a `decidedWithout` deny tag, a busted spec);
  - Outlook ChatOps refused;
  - regulatory-feed corrections;
  - intake recovery (migration 0153): a replay re-runs the mirror, idempotency claims are swept after 30 days, and
    draft writes name their owner.
- Migration 0152 is retired; the next migration is **0155** and the next ADR is **0180**.
- After this batch: ADR-0175 D3, then D4.

**2026-10-05 - Batch 2c merged (PR #124). ADR-0179: the October Codex feedback batch is defined.** The owner chose:
- fix the policy-simulation replay and add bounds;
- narrow the Kong and OIDC/SAML claims;
- refuse Outlook ChatOps until an outbound sender exists;
- keep the documented budget threshold, with a concurrency test.

The batch also covers regulatory-feed accuracy, intake recovery and two agent-page fixes. After it come D3 and then D4.

**2026-10-05 - ADR-0173 batch 2c built and reviewed** (migrations 0146 and 0148–0151; 0147 retired, next is 0152).
- **Traces:** filters, tags, and actions to add to a dataset or send to a queue. The OTel GenAI and OpenInference
  export profiles have a conformance test.
- **Annotation queues:** named reviewers see previews only, there is no self-review, review can need N people, and the
  rubric is versioned.
- **Evaluator catalog:** mapped to controls; packs show "tested by"; datasets can be built from traces; two runs can be
  compared; a config change triggers an automatic re-run.
- **Judge panels and calibration:** observe-only.
- **Monitoring and automation:** KRIs, dashboards, automation rules, and retention holds that an erasure request
  releases.
- **Review:** no critical or high issues; 10 medium and low issues fixed. The full gate caught four free-text columns
  missing from the credential scrub, now fixed.
- Owner decisions are recorded in ADR-0173: named reviewers may read previews; holds are capped at 2× the floor or 3
  years, and erasure always wins.

**2026-10-05 - Open-source security items done (ADR-0176 amendment; migration 0145).**
- **MCP manifest digest** moved from FNV-1a 64 to SHA-256, with a one-time boot re-pin:
  - it applies only where the stored FNV digest is proven;
  - each row is a compare-and-set;
  - a failed re-pin stops the gateway from starting;
  - re-pinned cleared servers are listed for re-review.
- **`__proto__` canonicalization gap** closed in four helpers.
- **Secret rules:** six current provider formats (from gitleaks, MIT, pinned), plus a linear-time JWT rule.
- **Egress IP classification** uses `net.BlockList`, covering the IPv4-compatible, 6to4, translated and other special IPv6
  ranges.
- **Constant-time compare:** one helper.

An independent review found 1 high, 2 medium and 4 low issues; all are fixed with red proofs.

**2026-10-05 - ADR-0173 batch 2b built and reviewed (migrations 0143, 0144).**
- **Shipped:** a governed prompt registry (prod promotion through the approvals queue, with separation of duties over the
  whole commit range), outbound webhooks (Standard Webhooks signing), a playground under its own model-policy feature, a
  read-only run graph, connector-write approvals, Slack "Ask first" buttons, and a Teams Bot Framework endpoint (`jose`).
- **Review:** an adversarial review found 4 medium, 1 low-medium and 6 low findings, all fixed with red-without-fix proofs.
  The fixes include reserved chat controls, a linear-time regex engine for user schemas (`re2js`) and a lease-safe
  webhook sweep.
- **Checks:** the full local suite was green on the combined tree before the fixes (gateway 277 files and 3811 tests;
  web 269 tests), then re-run after the fixes. Batch PR from `main`.

**2026-10-05 - ADR-0178: RegulAIt is proprietary, all rights reserved (owner).** The public repository gains a root
`LICENSE` (viewing only; no copying, use, hosting, distribution or competing use without written permission) and
`"license": "UNLICENSED"` in every package manifest. Third-party code keeps its own licences. Making the repository private
is the only technical barrier; that's the owner's call.

**2026-10-05 - ADR-0176 amended: public-domain dedications (Unlicense, CC0-1.0, 0BSD) are allowed licences** (owner),
prompted by `fast-sha256` (Unlicense) under `standardwebhooks` in batch 2b. CLAUDE.md's universal build rule updated.

**2026-10-05 - ADR-0177 amended: clean-room study of the rejected projects.** Fifteen features learned from what the
rejected or limited projects do (never their code), each mapped to a PathForward item with a permissive library where one
exists; two Phoenix patents flagged for a legal check before any PF-20 error-times-volume segment ranking.

**2026-10-05 - ADR-0177: plan for 22 open-source AI security, evaluation and observability projects (docs only).** The
owner supplied 22 projects and asked to document how they fit, without building yet. Licences were verified from the
repositories. The owner's assumption ("all open source, keep the licence") doesn't hold for every project: Elastic (asqav,
the Phoenix server, pipelock's `enterprise/`, the Guardrails AI server), BSL (trylonai), AGPL (Langtrace), LGPL (fickling),
the Llama licence (Guard models), langfuse's commercial `ee/` directories; whylogs, Langtrace, the Adversarial Robustness
Toolbox and trylonai are unmaintained. ADR-0177 sets five modes of use with licence bars, a UI rule (no new nav group;
one "Engines" page) and an order for what to build next. PathForward gains ADR-0177 extensions and PF-23 (sidecar engine
contract). Owner questions: fickling's LGPL exception, offensive tooling (Strix/PentestGPT), and the false-positive policy
for vendored detection patterns.

**2026-10-05 - PR #117 merged to `main` (6276f93); one PR per batch from now on.** The owner approved merging #117 (360
commits: governance, agent builder 2a, enterprise sign-in, D1/D2, Docker demo) and switching to one short-lived PR per batch
(CLAUDE.md "Branch and PR flow"). ADR-0176 makes open source first a universal rule (CLAUDE.md "Universal build rule").
In flight: ADR-0173 batch 2b (prompt registry with Standard Webhooks and a playground; a run graph using React Flow and dagre;
connector approvals, the Teams bot using jose, Slack buttons) and the open-source security batch (SHA-256 manifest digest
with migration 0145, current secret patterns, IPv6 special ranges, one constant-time compare). Next: 2c, then the Codex
feedback review, then D3/D4. Splitting the gateway suite across CI jobs is a later PR, after a local trial on separate
databases.

**2026-10-05 (early) - Owner's Windows Docker demo is up and prepared (18/18).** Two Docker defects surfaced on the owner's first
Windows run and are fixed and pushed. (1) A CRLF checkout broke `docker-start.sh` (M-069): `.gitattributes` now pins `*.sh` to LF
and the Dockerfile strips CR. (2) Docker ran only the seed, so compliance packs and demo content were missing: with
`REGULAIT_DEMO_LICENSE=1` the start script now runs demo-mcp in the background plus setup, intake, traffic and check once per
fresh database (the marker is the demo-traffic key; a restart skips it), creates the export-signing key in the demo volume and
sets `REGULAIT_OFFLINE_CHECKS=1`. All of this applies in demo mode only. Also seen: a second checkout in a same-named folder
reuses the `regulait` compose project's volumes and trips the data-key mismatch guard. `down -v` (owner's choice) or a distinct
`COMPOSE_PROJECT_NAME` resolves it; worth a README hint. CI green on d0cb405. Next: ADR-0173 batch 2c, then ADR-0175 D3/D4.

**2026-10-04 (night) - ADR-0175 D2 remainder, AER-056, Windows portability and the Docker demo password pushed.** A7: the
Credentials admin page (18 stored credential types, flags, windowed and indexed ledger reads, paging). The `stale_credentials`
alerts are off by default and roll up per type and flag. A15: energy and emissions estimates (admin-entered factors with no
defaults shipped; unknown is never zero; demo factors apply to mock models only). Migration 0142 records when each secret was
last set. Review: 8 findings, all fixed; alert cards are escaped for Slack and Teams. AER-056: an advisory-lock invariant
serialises every writer that could remove the last sign-in path, with barrier race tests. Windows: two case-colliding file
pairs renamed, plus a basename-collision guard in CI, a path-normalised NIST guard and a CRLF-safe coordination script. Docker:
`REGULAIT_DEMO_LICENSE=1` in `.env` lets `demo:set-passwords` run under compose (ephemeral licence, keyring volume; a CRLF
value is accepted). It was tested end to end in real containers: off is refused; on gives three 200 logins; it survives
restart and down/up; no password in logs or audit. Gate: gateway 3720 + 3 test-helper fixes (proven on a crowded DB), demo
18/18, mocked 188, spa 47, review 4/4. Container restarts kept killing long runs today. Next: ADR-0173 batch 2c, then
ADR-0175 D3/D4.

**2026-10-04 (evening) - ADR-0175 batch D2 pushed.** Migrations 0140 and 0141. Builder skills are admission-scanned with the
ADR-0097 rules, in the form the prompt will show them (NFKC, invisible characters removed, look-alikes folded). Skills now
have a digest and version and a pinned name. A held skill is withheld until an admin admits that exact digest, and widening
a skill's visibility is a pending request. A shared agent's private skills run only for their owner and admins. Pre-0140
skills are scanned lazily. The release-age cooldown (`min_release_age_days`, off by default, 7 recommended) holds new MCP
servers, changed manifests, registry imports and skill versions, aged from our own first sighting; an admin can override
one item, tied to its digest. Every call now records the model the provider served, and the new `served_model_drift` rule
watches it: a pinned card version is high severity and holds the deploy gate. A per-binding expected served model avoids
false alerts. `unregistered_ai_traffic` uses only unexpired approvals. Review: 12 findings, all fixed. Gate: gateway 3659
passed, demo:prepare 18/18, mocked 183, spa 47. The demo shows one new alert (hipaa-project, a true finding); beat 3B is
updated. Next: D2 remainder (A7 credential inventory, A15 energy estimate), then ADR-0173 batch 2c.

**2026-10-04 (late afternoon) - ADR-0174 enterprise sign-in pushed; CI green on batch 2a.** Keycloak (optional `sso` compose profile)
brokers Microsoft/Google/GitHub with OTP or passkey MFA. The sign-in page shows provider buttons, enterprise SSO and email.
Break-glass-only local sign-in is available. Account linking needs a verified email plus proof or approval. `demo:set-passwords`
reads REGULAIT_DEMO_USER_PASSWORD(_FILE) and needs the demo licence. A security review found 12 issues; all are fixed (see the
ADR-0174 amendment). Gate: gateway 3611 passed, demo:prepare 18/18, mocked 176, spa 47. CI's builder tool-use failure was
phase2 leaving a fleet-wide rate limit behind (M-068). Not yet proven: a real Entra/Google/GitHub round trip through the
bundled Keycloak. Next: ADR-0175 batch D2, then ADR-0173 batch 2c.

**2026-10-04 (afternoon) - ADR-0173 batch 2a and NIST AI RMF pack v3 pushed.** Batch 2a (migrations 0136-0138) ships a governed
tool loop in builder agents ("Ask first" confirmations, approval-queue pauses that resume on their own, pinned tool
identity, cancel), inbound Slack/Teams, the model allow-list matrix, the Ctrl/K palette, and the owner rule that every
builder agent bills to a project. An adversarial review found 7 issues; all are fixed with tests. Gate: gateway 3562
passed, demo:prepare 18/18, mocked 163, spa 44 (CI also runs phase6-builder-tools now). ADR-0175 D1 is pushed too
(`nist-ai-rmf@3`, a guard test over the 72 IDs; demo beat 3A re-figured: security 20 %, privacy 100 %, compliance 70 %).
ADR-0174 sign-in is built, with fixes for its security review (SAML MFA, relinking by email alone, break-glass leaks) in
progress; migration 0139. Postgres was OOM-killed once today with several agents running: run one heavy suite at a time.

**2026-10-04 (day) - Document study done; ADR-0175 decided; ADR-0173 batch 2a and ADR-0174 sign-in being built.** Owner shared six
documents (NIST AI 100-1 plus vendor/teardown material, never named in the repo). ADR-0175 lists build-now batches D1-D4
and PathForward.md gains PF-15..PF-22 plus extensions to PF-02..PF-14. Urgent finding: the NIST AI RMF pack and the demo
content cite wrong subcategory IDs (GOVERN 1.2 used for GOVERN 2.1, MANAGE 2.2 for MANAGE 2.4, MEASURE 2.7 for MEASURE 2.11).
Batch D1 (pack v3 plus a guard test) is being built now. Batch 2a (builder tool loop, inbound Slack/Teams, model allow-list,
Ctrl/K palette; migrations 0136-0138) is being integrated. Sign-in (Keycloak broker, migration 0139) is in progress. New owner
rule: every builder agent must be billed to a project. Next free migration: 0140.

**2026-10-04 (early) - ADR-0172 phase 1: Agent Builder suite + model portal built.** Owner shared a product teardown (kept out of the repo)
and asked for a separate no-code agent builder and a logo-rich model portal. Built on three parallel branches (backend: 33+ `/v1/builder/*`
routes, migration 0135, 7 templates, apps catalog, owner-run schedules; web: Agent chat/inbox, Your agents + editor, templates, Apps & tools,
Skills, Usage; model portal `/models` + ModelPicker), a wiring pass (toolbox-options route, palette colours, real-gateway phase6 journey in CI)
and an independent review: no governance bypass (chat runs as the caller, schedules as the owner, both via executeGovernedDispatch); 11
findings fixed (limit race via per-agent lease + priced-model rule, export authz, skill-name squatting, pinned skill snapshots + 48 KB
prompt cap, project attribution, admin-only channel binding, owner-must-enable schedules, sub-agent name leak, caps + sweep fairness,
integrations scoping, portal error labels). 72 vendored logos (MIT/CC0). Full gate green: suite 3494, prepare 18/18, real 2/2, mocked
147/147, spa 44/44, review 4/4. Phase 1 limits per ADR-0172 (no autonomous tool calls, no inbound channels, computer use not provisioned).
Gemini research G10-G15 delivered, Codex review requested changes, owner reassigned repairs to Codex; Claude validation pending.

**2026-10-03 (night) - AER-050..055 intake UX built (ADR-0171); CI flakes from the router upgrade fixed.** Server-side drafts
(one per user/scope, never browser storage), leave guard, Idempotency-Key on use-case create (window = 30-day draft life),
kept edits on re-draft, framework rationales saved and shown, "Not sure" answers (count as yes, shown to reviewers), Review shows
the proposal itself, unknown lifecycle detail never read as "no conditions". Migration 0134. Two builders + wiring pass + an
independent review (4 findings fixed before merge, incl. a real-journey break). Also: CI Playwright annotations (logs unreachable
here), phase1 workflow-detail wait under React Router 7, and CardBoundary so one malformed response cannot blank the home page.
Full gate green: suite 3440, prepare 18/18, real 2/2, mocked 109/109, spa 39/39, review 4/4. AER-050..055 marked reported
implemented pending codex-confirm; demo script gained an optional talking point (Not sure / drafts), click path unchanged.

**2026-10-03 (late evening) - Dependabot advisories cleared; stronger light-mode colour.** react-router-dom 7.18.4, vitest 4.1.11
(every package now `vitest run --dir src`: v4 stopped excluding dist/), overrides for uuid (Azure SDK) and esbuild (drizzle-kit);
`pnpm audit` clean. One order-dependent test fixed (rule-write-versioning, red/green with a planted leftover). ADR-0169 amended:
pastel edge glows, muted/link inks one notch deeper (worst point 4.99:1). Full gate green on the combined tree (suite 3426,
prepare 18/18, real 2/2, mocked 88/88, spa 39/39, review 4/4, brand-contract 15/15); pushed dd5a481 (merged the owner's
feedback-file audit e96b654, which opens AER-050..055 — intake UX, all MEDIUM).

**2026-10-03 (evening) - Owner-requested adversarial security review of the governance flow; ADR-0170 decided and built.**
Three reviewers (authz, tenant isolation, lifecycle/gates). Tenant isolation N/A by design (ADR-0041). ADR-0170 records the
separation-of-duties and lifecycle fixes (distinct decider per review, live role membership, maker-checker on before-go-live
conditions, edit lock under review, no silent screening downgrade, migration 0133 lifetime backfill + runtime expiry, steward
tightens-only, plus a routing bypass closed: a request for a suspended agent down-routed to an active one is refused).
Built on three file-disjoint branches, integrated on `wt-sec-int`, full gate green (suite 3426 passed / 9 skipped,
demo:prepare 18/18, real journeys 2/2, mocked 88/88, phase1+2 39/39, approval-review 4/4), pushed 68c47e6.
Remaining limits in ADR-0170 (orchestration re-plan lifecycle check, suspension-reason edits, review-record CAS).

**2026-10-03 (afternoon) - ADR-0168 amendment built (review policy, resubmission, recertification, agent stewardship), AER-049 closed, ADR-0169 shaded theme.**
On the integration branch `wt-g2-int` (from `dhruv/active` d9abbe2; tip f49abb2; full gate green (suite 3401, demo:prepare 18/18, real journeys 2/2, mocked 86/86, phase1+2 39/39); pushed as d005957). The owner moved ADR-0168 items 7-8 before the demo and decided AER-049. Built: a review policy (migration
0131; one or more role reviews per tier, any member decides, the proposer never; risk acceptors; `acceptRisks` on
approve; resubmission with every Classify answer stored; the `use-case-recertification` sweep + admin endpoint);
agent stewardship (migration 0132; steward = the owner column, successor, lifecycle incl. `suspended` → 409
`agent_suspended`, prohibited counts as high for the 6-month cadence; seed leaves grok Orphaned with successor
Dana); AER-049 (effect records per round, archived to `effects:history`; a new round opens a `-r<round>` branch and
a NEW PR and ships again; merge refuses an earlier round's PR; the kernel `reopen` targets only a review at or
before the first PR/merge/deploy stage; two adversarial reviews, should-fixes fixed in a1b679e); ADR-0169 shaded
theme and auto-hiding rail (worst-point muted contrast 4.81:1 light / 5.47:1 dark). Reported: gateway 3401,
kernel 50/50, web 156/156, mocked 86/86, new real-gateway `demo-review-policy.spec.ts` green with the Monday
journey. Docs: ADR-0168/0169 implementation sections, demo script optional beat 2B+, AER-049 CLOSED for Codex
to confirm (OPEN now AER-014/016). Limits in ADR-0168. Pushed to `dhruv/active` after the full gate on the integrated tree (wt-g2-int) green: suite 3401 passed / 9 skipped, demo:prepare 18/18, real journeys 2/2 (Monday demo + review-policy), mocked UI 86/86, phase1+phase2 39/39 after one test-locator fix, approval-review 4/4.

**2026-10-03 (day) - Codex batch closed, calm UI pass, ADR-0168 governance flow shipped for the demo, AER-048 fixed.**
All on `dhruv/active` (local merge tip `7a40d77`; demo Monday 2026-10-05 11:00 UTC). The Codex
batch (AER-003/006/009/010/011/015/018/026/029/030/033/034/035/037, F01, F08, HANDOFF) was
integrated at 5ee205c, Kong rows verified by Integrations run 37110038871 (47/47); AER-044..047
followed (ec68ebc..89061ee, docs bbbeb61), and Codex's 07:02 run confirmed AER-044, 045 and 047
RESOLVED/DONE at dbbb642 (AER-029 and 046 stayed PARTIAL: CI never executed their browser
tests). The calm UI pass (8e1d83f..04a9100: one primary per view, graphite tones, sentence case,
plain KPI strips) is integrated. ADR-0168 (dbbb642) items 1-6 shipped (048f557..c981eab, gateway
merge a1d5937 with migration 0129, tip 40f7f2c): one entry point — the full-page "Register AI
use case" wizard with a similar-use-cases rail, the Propose form and questionnaire drawer
deleted; the "AI registry"; a use-case record with header band, lifecycle tracker and
conditions; a review panel with Approve / Approve with conditions (before-go-live blocks the
deploy gate as `open_blocking_condition`) / Send back (`needs_info`, kernel `approval_returned`) /
Reject; `approvedUntil` (6 months high/unscreened/prohibited, 12 minimal/limited) refused at the
deploy gate as `approval_expired`. Gate: gateway 3356, demo:prepare 18/18, real journey (Avery
approves with a before-go-live condition), mocked 54/54, approval-review 4/4; CI 37125215948 at
40f7f2c green, now including a "Mocked UI suite" step (6da2627) that executes the AER-029/046
browser tests. AER-048 (HIGH) is fixed and merged at 7a40d77 (migration 0130: `round` /
`stage_entry`; locked compare-and-set executor completion; round-bound check reports that fail
closed for CI; `workflow-check-round` 10/10; two adversarial reviews, the second "ship"; full gate
on 7a40d77 green: suite 3367, demo:prepare 18/18, real journey, mocked 54/54, phase1+2 39/39,
approval-review 4/4; ADR-0167 amendment). New owner decision AER-049: effect records survive a re-open, so a re-open past
merge/deploy can complete on v1's merge/deploy (PENDING; recommendation: scope them per round).
ADR-0168 limits: no in-UI resubmission for `needs_info`, no expiry sweep, role/team-routed
reviewers cannot read the use case, items 7-8 deferred. Mistakes M-066, M-067. Still open:
AER-014/016 and the standing owner items, P23 LICENSE/SECURITY.md.

**2026-10-03 (overnight) - Full product review closed out: security, reliability, deps, UI; Codex backlog cut.**
**Merged to `main`:** PR #114 (294 commits) merged at b4348d1 on 2026-10-03 after CI went green on
2d288fd; `dhruv/active` continues from the merge commit under draft PR #117.
The owner's full review (150 findings over 9 areas; 111 confirmed, 33 downgraded, 6 refuted,
`internal/reviews/2026-10-02-full-review.md`) is now actioned. Security 16 fixed (ADR-0167),
reliability 19, dependency HIGHs 32 → 0, and the UI work landed in two adversarially reviewed
batches: A (78dab52..7b8baa0: the react-query cache is cleared at every identity boundary, only a
session-ending 401 routes to /login, a failed list query shows an error with Retry — 43 tables)
and B (1147f5f..004eaa3: eighteen polish items — refusals read as prose, audit-log paging, the
intake opens blank with "Fill in an example", questionnaire rendered as a document, phone-width
layouts, first-run in sentences). Five open Codex findings closed (aa233bd..3dc13d2): the
connector invoke path is budget-gated before any upstream work (F02), discovery samples are
scrubbed before truncation and by credential NAME (AER-020), admission and egress are adjudicated
before the breaker (AER-024), posture awaits the one long-lived anchor sink's observe() (AER-012),
harden is one locked transaction (AER-013). Each reviewer should-fix was fixed before push
(7b8baa0, 004eaa3, 3dc13d2); ten low nits are deferred in the review record §3.4.1. CI itself
broke twice on the first push: MinIO is gone from Docker Hub (and from anonymous Quay since
10-02) and the image build lost Node types once tests were excluded — both fixed (62c0674,
M-063), MinIO pinned to the frozen Bitnami archive with an owner item to pick a maintained
store. M-064: the local gate builds packages before the suite that consumes them. Owner
decisions added: L1 (check stages pass on silence — demo-affecting), L3 (bodies parsed before
the credential check), the MinIO stand-in. Gates on the pushed tree: 3279 gateway tests, demo
prepare 18/18, real/mock/review journeys green, zero deprecation warnings. Codex's remaining
backlog (AER-003/006/009/010/011/015/018/026/030/033/034/035/037, F01, F08 residuals) and the
owner decisions (AER-014/016/028/036, F03/F06/F07, AER-040) are unchanged.

**2026-10-02 (evening) - Feedback audit; beat 3E fixed; drawer; today's findings closed.**
The owner stopped the hourly check-ins. An adversarially verified audit of every Codex finding,
F01–F08 and Gemini item found one DEMO BLOCKER. §0 set no export signing key, so beat 3E's
"Download signed bundle" answered 409, and both signed-export routes wrote a success row first
(AER-008). Fixed in 65581bd: a key preflight, accurate refusal rows, `demo:export-key`
(cross-platform, deployment-held), a `demo:check` "3 Evidence" beat (now 18 checks), and a real
journey that downloads and checks the bundle. CI green. The use-cases list drawer is presentable
(af2535a). Gaps in today's findings are closed with negative controls: AER-039 review shows the
bound target (297d0b9), AER-042 every wizard value persists and `restricted` creates nothing
(062d90e), AER-043 race made deterministic (b186915), AER-040 trigger paths plus a fifth journey.
Codex/Gemini handoff notes are appended to codexInputs.md and geminiInputs.md. Still open as
backlog (not demo-related): AER-006/009/010/011/012/013/015/018/020/024/026/030/033/034/035/037,
F01/F02/F08. Owner decisions: AER-014/016/028/036, F03/F06/F07, and whether Codex/Gemini stay
hourly.

**2026-10-02 (afternoon) - Demo hardening: runbook proven, fallback deck, visual QA.**
DEMO_SCRIPT §0 was executed verbatim on an empty database (17/17, 23 s); a second
`demo:prepare` on the same database is safe (settings unchanged, only traffic accrues) and the
real journey passes twice on one database. `apps/web/e2e/fallback-deck.mjs` builds a
self-contained offline walkthrough (16 slides: real screenshots, the real deploy-gate output, each
beat's Say line) — runbook "Fallback" section. A screenshot QA sweep of every demo page found
internals on screen (stage ids, snake_case, nil-UUID actors, ADR/migration refs, `(s)` plurals,
clipped graph labels, a contradictory "not tagged" badge, an empty Stack tab for the hero); two
batches fixed them (cb55473, ee0a328) with display helpers in `apps/web/src/api/format.ts`. The
trust tiles now partition (`risksUnmitigated`: found = mitigated + accepted + not yet
mitigated). The hero use case now links claude-opus + Anthropic at the intake stack step. A
second QA pass confirmed the blockers fixed; batch 3 (30d5af9) fixed what it found (unnamed
model-card rows, an API path in remediation guidance, UUID rule ids in the audit log, acronym
casing). Left deliberately (not on the script's path): the use-case LIST drawer still renders the
raw questionnaire markdown/JSON and developer copy (navigate via "Open the use-case workspace",
never the list drawer); mixed "RegulAIt"/"regulAIt" brand casing; mock-provider disclaimers in
Avery's "Recently decided".

**2026-10-02 (security review batch) - sixteen confirmed findings closed (ADR-0167, migration 0128).**
The owner's "security and reliability first" review returned 16 findings, two-verifier
confirmed. One rule fixed them: a control is keyed on, checks, or reports the thing the caller
cannot choose. The edge rate limiter now has an IP-keyed pre-auth tier and a stored-id-keyed
credential tier (AUTHZ-01/CFG-01 — rotating a junk bearer used to void the per-IP ceiling and
cost one INSERT per request), plus an `sso:` bucket and a 256 KiB ACS cap (CFG-06/SEC-02, xmldom
pinned to 0.8.15). Credential-derived connector hosts go through the egress guard (SEC-01); the
simulation list is scoped (AUTHZ-02); OIDC/SAML logins are browser-bound (AUTHZ-04); published
dev secrets are named at boot and refuse a deployed box (AUTHZ-05/CFG-03); self-reported check
passes need a reason, a stamp, an audit row and a badge (AUTHZ-06); parser 413/400/415 are no
longer 500s (SEC-03); OTLP headers are enveloped (SEC-06, migration 0128); the gateway logs with
redaction (CFG-02); the pool is bounded and `/health` races a deadline (CFG-08); the image runs
as `node` with a digest pin, healthcheck and restart policies (CFG-07). Every fix has a negative
control. Open: the compose `--profile tls` path still boots on the defaults (loudly), the SAML
binding is TLS-only, the remaining `pnpm audit` HIGHs wait for the upgrade batch (PENDING S4).

**2026-10-02 (Codex review) - MCP consent bound to its target (ADR-0166, AER-039/040).**
Codex's HIGH finding was real: an admin could repoint an MCP server (`url`,
`allowPrivateRanges`) under the same id and an approval signed for upstream A was spent
against B. Approval context v3 now carries the target (server id, url, private-range posture,
admitted manifest digest); the proxy binds the same row snapshot it connects with, so a change
by API or SQL leaves the old consent unspent with zero upstream contact, a mid-connect swap
still lands on A only, and breaker churn keeps the consent
(`zz-aer039-mcp-target-binding.test.ts`, 7 cases; pre-fix code fails the four target-change
cases). AER-040: web unit tests run in `pnpm -r test`, and a path-filtered `approval-review`
CI job runs the ADR-0144 Playwright journeys; a deliberately broken unit assertion and a broken
journey were both shown to exit non-zero locally. AER-042/043 fixed earlier; older partial
residuals (AER-008/010/011/014/018/024/035/037) stay backlog — none demo-blocking.

**2026-10-02 (demo-ready) - The AI-intake demo runs end to end on a real database.**
Under the owner's directive Claude closed the offline agents' items. The real seeded-database
Playwright journey (`apps/web/e2e/demo-intake.spec.ts`) passes on a fresh `demo:prepare`
database: register from shadow AI → Avery approves (ADR-0165 routes use-case sign-offs to a
named approver) → alert → remediation approved by a second person → graph → regulatory → signed
export; a `Demo journey` CI workflow runs it with the mocked UI suite. Fixed on the way: the
intake wizard's invalid `dataSensitivity` (every real submission failed, AER-042), raw stage
sentinels in the Inbox, and concurrent monitor over-reporting (AER-043). `demo:gate` shows the
deploy gate as a CI step. Demo script/talk track v2, Q&A and leave-behind are current; every
beat PASSes `demo:check`. Runbook: DEMO_SCRIPT_2026-10-05.md §0.

**2026-10-02 (latest) - Monitor & Respond completed for the demo (ADR-0160..0164).**
Continuous trace evaluation re-runs the shipped detectors over stored
response previews every 15 minutes and feeds the monitor (`agent_output_leakage`,
migration 0126). `POST /v1/gates/deploy` answers a pipeline's "cleared to
ship?" from existing state (approval, approved stack, halts, MRM decision,
open alerts). Newly raised alerts post to opted-in Slack/Teams workspaces by
severity threshold (migration 0127). `demo:prepare` builds the demo from an
EMPTY database in one command (seed → setup → intake → governed mock traffic
→ demo:check, 17/17 PASS, ~22s). ADR-0164 turns the ADR-0163 routing finding
into a detection: `use_case_served_outside_stack` (high) reads the usage
ledger for approved use-case calls served by an agent outside the approved
stack; routing itself is unchanged (a routing guard is an owner decision).
Demo: Monday 2026-10-05 11:00 UTC; M3 freeze Sun 16:00 UTC; M4 dry run Sun
22:00 UTC.

**2026-10-02 (later) - Regulatory intelligence, remediation, demo:check (ADR-0158, ADR-0159, C11).**
`GET /v1/regulatory/updates` joins a curated, source-dated feed (G4) to active
packs, live control status and in-scope use cases. Remediation (migration
0125): a deterministic planner per monitor alert; control links and agent
owner assignment execute only after a different human approves on the one
decide path; everything else is guidance. `demo:check` walks every storyline
beat (PASS/WARN/FAIL) and runs in CI over the real fixtures; its first run
found the seeder never installed the shadow-AI catalogue (fixed). Regulatory
fact for all demo material: Regulation (EU) 2026/1744 (Digital Omnibus on AI,
in force 2026-07-27) moved EU AI Act high-risk obligations to 2027-12-02
(Annex III) / 2028-08-02 (Annex I); Colorado SB 26-189 replaced SB 24-205,
effective 2027-01-01. Coordination: hourly staggered check-ins (Claude :02
routine, Codex :20, Gemini :40); migrations are Claude-only (Codex
reservation retired to keep the journal monotonic).

**2026-10-02 - Dependency graph + governance monitor (ADR-0156, ADR-0157).**
`GET /v1/inventory/graph`: use case → agent → model → vendor (declared) and
agent → MCP server / connector / agent (observed), every node with its own and
max-propagated declared risk plus the path to the source. Governance monitor:
seven rules over graph + trust coverage + risk register, alerts as condition
episodes (migration 0124), hourly job + on-demand evaluate, acknowledge with
note, delivered via the audit log. Demo data: G2 scenario library verified;
G1 fixtures and G3 script returned for changes; the full seed pipeline runs
clean on a fresh DB (53 objects, 0 failures). New tasks X7/X8 (Codex), G4/G5
(Gemini). Ground rule 8: typecheck before READY (M-054 and the G1/G2 break).

**2026-10-01 - AI-intake demo backend live (ADR-0147-0150); agents coordinated
via AgentCoordination.md.** Demo Monday 2026-10-05 06:00 CDT. Claude (master)
shipped: trust dashboard API (six-dimension evidence coverage, gap not zero),
bias/safety risk categories + residual + control links (migration 0123),
v2 EU AI Act / NIST packs with bias and safety controls, suggestion-only
intake assistant (narrows ADR-0080), use-case 360, agent card, and the
`demo:intake` seeder. Codex owns the web UI (X1-X5), Gemini the fixtures,
scenario library and demo script (G1-G3); see AgentCoordination.md for the
board, ownership, number reservations and contracts.

**2026-10-01 - Native semantic-cache identity (ADR-0146, AER-041).** The
native invoke cache now keys on a SHA-512 commitment to the exact request and
the serving configuration (model, prompt and agent_config versions); routed or
fallback answers are not stored, and the config is re-checked after dispatch.
New suite 6/6 on a fresh database; exact-head CI 36930442969 green. Also fixed
a timing-flaky breaker test (now counts connections). Routing's sideways move
on an exact cost/tier tie makes such calls uncacheable - recorded follow-up.

**2026-09-30 - Internal connector redaction implemented (ADR-0145).** Migration
0122 invalidates connector admissions on configuration, entitlement and egress
changes. Frozen effective payloads reach adapters; routing identity is never
rewritten. Final-send checks refuse stale calls, and mid-call/response-release
changes withhold results without replay. Evidence contains effective content
or fixed refusal messages; completed calls retain honest billing. 287 tests
across 13 files passed, including 23 new connector tests; gateway typecheck/build,
DB build and whitespace checks passed. Public redaction remains disabled:
model integration, MCP mid-call output checks and provider resource bounds
remain open. CI 36794869504 on design commit `96c60b3` failed only two spend
fixtures that seeded future entries before 06:00 UTC on month start. The fixture
is corrected with a deterministic regression test; new remote CI is pending.
Integrations 36794869524 passed. Prior `03aaea7` CI was cancelled by the design
push; its Integrations 36794551926 passed. P1/P3 and broader parity remain open.

**2026-09-30 - Approver action review implemented (ADR-0144).** Migration
0121 records preview provenance and consent scope without inventing legacy
facts. MCP approvals retain project attribution for bulk sensitivity checks.
One review dialog now serves Inbox, Approvals Queue and Workbench; bulk
approvals require a current local review, and malformed/legacy/expired rows
remain deniable but cannot be approved through these screens. 85 focused
tests and five real browser journeys passed, including UI approval -> real
MCP effective-payload delivery, stale-binding refusal, and desktop/mobile
keyboard/layout checks. DB/gateway builds and web typecheck/build passed.
Prior commit `6d8f940` is confirmed CI and integration green. Current batch
CI awaits its push. Public redaction remains disabled; next work is prepared
model/connector integration and final output-policy/resource-bound gates,
then residual P1 verification and P3 delivery. Broad Credo parity is open.

**2026-09-30 - MCP redacted-action integration (ADR-0143).** Migration 0120
stores admitted input schemas and extends policy-generation invalidation.
The real MCP queue/consume/send path now binds original/effective payloads,
transformation policy and schema identity, forces exact-action consent, checks
both data scopes and rechecks the generation after connection. Strict schema
validation rejects incompatible placeholders; traces capture only effective
input, and unsupported output is withheld while completed calls are metered.
297 tests passed across 12 gateway files, including 39 new tests; gateway
typecheck, DB build and pinned frozen/offline lockfile validation passed.
Retry/breaker fixtures now use real HTTP after fake-socket close errors made
an earlier assertion-only pass insufficient. A temporary control-removal
mutation was blocked by the safety reviewer and was not applied. Previous
commit `57aadb7` was confirmed CI and integration green; `6d8f940` is now
confirmed green too (runs 36792230546 and 36792230566). Public redaction settings
remain disabled. ADR-0144 subsequently closed the stored-preview UI gap.
Model/connector wiring,
mid-call policy transitions, provider/schema resource bounds, the residual P1
verification, P3 integrations and full Credo workflow parity remain open.

**2026-09-30 - Structured consent and complete model-output gates
(ADR-0141/0142).** Added a bounded decoded-JSON redactor and frozen action
preparation that binds original/effective payloads, category policy and both
transform versions. Previews contain the effective action, with credentials
scrubbed; deep/prototype-shaped inputs have explicit safety tests. These are
primitives, not enabled in-flight redaction. Actual model block-mode gaps were
also fixed: PII-only and guardrail policies suppress text AND thinking events,
scan thinking/tool calls, withhold every content channel on a block, and flush
only inspected final content on success. 1,085 shared tests and 204 gateway
tests passed; shared build and gateway typecheck passed. A temporary negative
control failed all four targeted output cases, and was restored before final
verification. The previous `40eb442` commit is confirmed CI-green. New batch
CI is pending. Provider collection limits/cancellation, final-policy binding
and actual redaction integration remain open; the full parity goal is active.

**2026-09-30 - PII redaction foundation (ADR-0140).** Shared validators now
support in-process offsets; `redactPII` performs deterministic full-region
replacement across all 14 supported categories. Existing detection counts,
opt-in defaults and conformance scores are unchanged. All 1,019 shared tests
passed, including 103 new tests; shared build and gateway typecheck passed.
No gateway redaction mode is enabled: structured payloads, exact effective
approval binding, final policy checks and bounded complete-output handling
remain required by ADR-0137. The active full-Credo-parity goal is tracked in
[the current checklist](../product/CREDO_PARITY_CHECKLIST_2026-09-30.md),
using primary vendor pages and the owner's Discover -> Assess -> Govern
workflow reference. Historical completion labels do not establish current
feature or workflow parity. No production deployment occurred.

**2026-09-30 - External-write emergency gate (ADR-0139).** Deployment,
rollback, Git branch/PR/merge, infra remediation and PM mutations now check
the live execution mode at the final provider call. Halted/read-only/
require-approval modes refuse writes; halted workflow stages and infra
approvals remain retryable. A halted auto-remediation is marked deferred and
retried on the next scan if the policy still permits it. Six focused files
passed 31 tests and six adjacent files passed 43 tests on disposable databases;
gateway typecheck passed, and `8507fa3` passed exact-head CI. AER-018 is
mitigated on the enumerated paths, but paused-call counting-fake coverage for
every adapter and already-in-flight cancellation remain unverified. Do not claim a complete
deployment-wide halt from these tests alone.

**2026-09-30 - Cache-hit governance (ADR-0138).** Native and compat cache
hits now re-enter the shared dispatch core before serving. Live virtual-key,
MRM, attribution, use-case, project-budget, input PII/guardrail and output
PII/guardrail denials withhold cached text and record neither a saving nor
provider usage. Four adjacent cache/interception suites passed 93/93 on a
disposable database; gateway typecheck passed. AER-010's documented bypass is
repaired, and commit `b33de7c` passed exact-head CI. An explicit
negative-control mutation remains unrun. Native cache identity/version
invalidation remains a separate AER-011
review. AER-018's non-AI provider paths and PII redaction remain open.

**2026-09-30 - P1/P2/P3 continuation.** AER-035's six focused copilot
fault/concurrency tests passed after an app rebuild before retry; OS process
kill/recovery remains unverified. AER-011 compat cache identity now includes
the complete canonical request rather than lower-cased flattened text;
the eight-test compat suite and gateway typecheck passed. AER-010 remains
HIGH because cache hits still return ahead of shared dispatch gates. The
ISO/IEC 27001:2022 partial evidence seed (ADR-0134) passes 18 shared and
15 gateway pack tests;
it is not an SoA or certification and requires customer attestation. P3 now
has a proposed delivery/detection contract and a 10-case synthetic detector
baseline (ADR-0135); no SIEM adapter or outbound secret block is live. PII
redaction is a proposed boundary only (ADR-0137), not enabled: count-only
detectors cannot yet perform validated in-flight replacement, and current
cache governance/streaming gaps must be closed before that mode ships.

**2026-09-30 - Breaker transition audit atomicity (ADR-0133).** AER-023
reproduced in source and fixed: opened/probing/closed state and audit facts
commit together; recovery reads the locked current row. New fault/concurrency
tests passed 4/4, and the existing breaker/retry/health suites passed 40/40
on a fresh database. The health suite also revalidated AER-037 rotation over
the cap. Full CI for this new batch is pending.

**2026-09-30 - Emergency transition atomicity (ADR-0132).** AER-019's six
set/lift paths now lock the control row and commit state plus audit together.
The existing emergency suite passed 15/15; six new tests passed fault injection
for all directions, app restart/readback, 20-way contention on mode/agent/tool,
and conflicting mode-history ordering. AER-018's external provider paths are
still outside this fix; no deployment-wide halt completeness claim follows.

**2026-09-30 - Signed report export isolation (ADR-0131).** AER-007 reproduced:
non-admin report bundles contained unrelated audit payloads. Version-2 bundles
now disclose only subject-row payloads, keeping contiguous signed hash
commitments for other rows. The verifier names the reduced proof and rejects
extra audit payloads (AER-009). Route-level non-admin denial/entitlement,
synthetic sentinel isolation, pinned offline verification and the full 28-test
bundle suite passed on a disposable database. Admin full-payload bundles stay
version 1. Full CI for the preceding approval commit failed only a flaky
relative login-timing assertion (30 ms versus 67 ms under runner load); both
failure paths still exceed the scrypt floor. The ratio check was removed and
its targeted case passed locally; the next CI run is the full gate. Remaining P1 cache and emergency findings, crash verification,
P2 and P3 are not closed by this change.

**2026-09-30 - P1 approval binding is being hardened (ADR-0130).** The P0
follow-up commit f666733 passed full GitHub CI (run 36653593771) and Kong
integration (run 36653593778). AER-004 source revalidation found the legacy
null-context and ABAC identity gaps and the policy activation race. Migration
0119 adds a database policy epoch; consumption holds a shared epoch lock while
it compares the evaluated generation and spends a matching approval. The
context digest is v2 and binds active ABAC policies; null contexts re-queue.
The approval suite passed 14/14 on a fresh disposable database before the
settings posture response was added. P1 export, cache and emergency controls,
P2 and P3 remain in the approved sequence.

**2026-09-29 - Owner-approved delivery order; P0 fixes implemented in dd50ab2.**

The owner approved: P0 breaker/retry fixes, P1 security findings and crash/concurrency
verification, P2 in-flight PII redaction then an ISO 27001 evidence pack, P3 SIEM and
outbound-secret detection scoping, and design-first treatment of the larger extensions.
This supersedes the older next-work ordering below. AER-017 and AER-021 are already
resolved in the latest audit and are not new implementation work.

ADR-0129 records the P0 change: manifest requests elect before connecting; proxy and
delegated tool calls use one shared admission path; successful initialization never
clears a breaker; every tool call receives one attempt regardless of readOnlyHint.
The final focused run passed 45 tests, including both previously failing CI regressions
and mixed proxy/worker/discovery contention. Workspace build, final gateway build and both
CI preflights passed. Local tests used a task-owned temporary PostgreSQL cluster, separate
from the installed service. The full local run was not completed: see the session log for
the inherited-credential failure and PII measurement timeouts. GitHub checks on the published
commit are the full Linux gate; do not infer a full-suite pass from the focused results.
P1 approval/export/cache/emergency-control work follows the P0 CI gate. No production
designation or deployment was performed.

P0 CI follow-up: run 36652212904 passed the breaker/retry suites but exposed two
egress fixtures sending empty MCP bodies. They now send valid tools/list requests
and retain every denial assertion; IMDS allow-list cleanup now runs in finally,
preventing the two downstream OIDC failures that the skipped cleanup caused.
The combined egress/breaker/retry run passed all 65 tests on a fresh task database.
See session-02 for the first CI failure and follow-up evidence; the published
follow-up commit's checks remain the full-suite gate.

**2026-09-28 (latest) — the three unverified claims closed, two external findings fixed, and
ABAC schema v2 adds network location. M-048 and M-049 logged.**

The session's build work: ADR-0128's retry policy (a retry is an idempotence claim, so a write
tool gets exactly one attempt and the budget for a sequence IS the operation's deadline), the
active health probe, then two findings from an external review — AER-037 (the probe's cap over a
constant order starved the tail of the estate; migration 0118 adds a rotation cursor) and AER-036
(the Kong adapter could label API-key traffic as SSO and the PDP believed it; the origin is now
derived from the credential and a contradiction is refused). Then AER-035 item 3: a fault injected
in Postgres at the applier's last write, proving the abort undoes the mutation AND the marker.

**Verification before building, twice over.** `geminiInputs.md` appendix II closed pillars 7/8 and
section 5: the orchestration DAG, Team-Lead ceilings, PM inbound sync and first-class decisions all
already exist — the real gaps are narrower (wall-clock concurrency; whether PM state may drive the
run state machine). Guardrail block mode, SAML+SCIM and the SOC-2/HIPAA packs ship. **Then I got one
wrong in that very appendix** and corrected it: ABAC does evaluate time-of-day. M-049's rule — *a
grep that returns nothing proves the absence of a string, never the absence of a capability* — is
the most reusable thing this session produced.

**ABAC schema v2** closes the one gap that survived: `context.clientIp`, Cedar's own `ipaddr` type,
`required: false` so strict validation forces `context has clientIp` and "we don't know" is decided
at write time. The version boundary is what makes it safe — emitting it to a stored v1 policy group
would fail-closed every governed call, so `contextFor` takes the schema version. No device-posture
attribute, because nothing here can observe posture and an unpopulatable attribute is an assertion
nobody checked.

Next, in order: in-flight PII redaction (the one confirmed section-5 gap — the verbs are
block/warn/log with no mask), an ISO 27001 pack, and the five older OPEN HIGH findings
(AER-017/018/019/021/022). SIEM streaming, SOAR webhooks, tool-result malware scanning and outbound
secret classifiers were NOT FOUND and need a build decision, not just work.

**2026-09-28 — the two genuine gaps in gateway hardening, closed: ACTIVE upstream health probing
and a retry policy we own. ADR-0128 added.**

Verification before building paid for itself: of four planned "gateway-hardening" items, three
already existed, so the work narrowed to two. (1) **Active health probing** —
`mcp-health-probe-sweep`, registered as a scheduler job under ADR-0126, makes the platform the
first caller after an outage instead of a user. It reuses `breakerAdmits` so it enters the
breaker's own one-winner election rather than re-implementing it, probes broken upstreams FIRST
because recovery is the time-critical half, and counts OUR refusals (egress-blocked,
admission-held) separately without ever charging them to the breaker — an air-gapped install
would otherwise report every upstream as circuit-broken on a deployment where nothing is wrong.
Not a control: with the scheduler off (the shipped default) behaviour is byte-identical, because
the breaker still learns passively.

(2) **A retry policy we own** (ADR-0128). The honest gap was narrower than "no retries": the model
SDKs retry twice already, so on the MCP path the gap was total and on the model path it was
*ownership* — vendor backoff, vendor classifier, invisible to our breaker. The design turns on one
sentence: **a retry is an assertion that running an operation twice is indistinguishable from
running it once**, which is true of `connect` and `tools/list` and false of `tools/call`. So
`attemptsForToolKind` reads §3's stored `mcp_tools.kind` and gives a write — and an unknown kind —
exactly one attempt. The budget for a whole sequence *is* the operation's configured deadline, so
retries never extend a bound an operator approved and a timeout is never retried; our own refusals
exit on the first attempt; one exhausted sequence is ONE failure to the breaker, not three. The
recovery test carries a permanent twin with the policy set to one attempt, so removing the wiring
reddens the pair rather than needing a remembered experiment. The file also caught a false green in
itself: two apps in one process cannot hold different retry policies, because the config is a
module singleton and the second `buildApp` silently set it for both.

Open on this thread: the model path still retries with the vendor's policy, and pillars 7/8 plus
the owner's new `geminiInputs.md` section 5 are still unverified.

**2026-09-27 (latest, second entry) — AER-035: one human approval could be spent twice, and did
create ten governance rules under test. ADR-0056 amended for the fifth time, M-046 logged.**

An external review found the copilot's proposal applier **not transactional and not
concurrency-safe**. It read the proposal, checked `applied_at`, ran the mutation, wrote the marker
and appended the audit row as five independent statements with no lock. Two concurrent requests
could both see `applied_at = NULL` and both spend one human's consent; `rule_to_approval` is the
material case, because `createApprovalRuleRow` is an unconditional insert with a fresh id. **With
the lock removed, twenty simultaneous applies produced ten successes and ten live approval rules
from one approval.** With it: one and one.

The fix is one transaction opened with `SELECT … FOR UPDATE` on the proposal row, with every choke
point widened to accept a transaction handle through ADR-0074's existing `DbOrTx`/`DbOrTxDeep`
types (plus a `DbOrTxWrite` for the ones that DELETE) rather than a new mechanism. Refusals are
audited **after** the rollback on purpose: a deny row written inside the transaction would roll back
with it and leave the one case an operator most needs to find unrecorded.

**And the process failure is mine, not the reviewer's find.** B8c filed this under honest limits as
"not transactional across its audit row" — which sounds like a records-keeping nicety when the real
property was that the change could happen twice — and batch B9a, which *added tests to this exact
route* five weeks later, copied that sentence forward without re-deriving it. M-046: *a limit you
wrote down is a claim you have not re-checked; when you touch the code it describes, re-derive it.*
The existing tests "proved" idempotency by applying twice in sequence, which is a different property,
and their passing is what let me believe the ground was covered.

**Also in this pass:** the Kong adapter now sends the decision context it can state truthfully —
`project_id` and `session_origin` as per-route config — and deliberately still sends no `args`,
because a *wrong* body-to-arguments mapping would evaluate a data-scope rule against the wrong
values, which is worse than the fail-closed deny that omitting them produces. There is no
`mfa_completed` field for the same reason: Kong cannot observe a second factor, and a configured
`true` would be an unchecked assertion in the trusted path. The harness now asserts all of this
against the PDP's own `contextApplied` ledger — including that `args` is NOT claimed — so the
README's disclosure is measured rather than promised, and it cleans up after itself (revokes the
scratch PDP key, removes its temp directory, drops its scratch database), which was AER-033's
residual hygiene.

**Closed in the same pass — AER-034 and AER-031.** The Kong README's "What is actually asserted"
listed `approval_required`, a non-200 PDP and an unparseable PDP answer, and the harness asserted
none of the three. They are asserted now rather than removed: `approval_required` needed a third
subject (entitled AND caught by an approval rule, because putting a rule on the entitled consumer
would turn the `allow` control into a different test), and the two answer-shaped failures needed two
more governed routes whose plugin instances point at stub PDPs — a plugin's config being per route is
what makes "the same upstream, a broken decision point" expressible at all. **Green in a real
container on the first run**, and the Kong access log corroborates each branch independently:
`regulait pdp returned 500` → 503, `/pdp-junk` → 503, and a 403 whose body length differs from the
policy-deny 403 because it carries `approval_required`. AER-031's last residue is gone too —
`docs/deployment/README.md`'s index row said "Kong only, no Envoy adapter" and then described "the
Envoy and Kong adapters" in the same cell.

**One process failure worth the ledger (M-047).** The AER-035 concurrency test passed five tests
locally and broke the CI build on two nonexistent column names. `vitest run` does not typecheck, and
drizzle silently drops unknown keys — so the test was green, correct about the thing it asserted, and
uncompilable, all at once. I had run the gateway typecheck after editing `copilot.ts` and then written
the test file and run only vitest: the check I ran was not the check CI runs. Same family as M-041 and
M-045. Mitigation in use from here: after touching a test file, run the owning package's `build`.

**2026-09-27 — the PDP credential stopped being an administrator, the authorization
callout started asking the same question a dispatch asks, and the copilot's propose half got both
a gate and a UI. Migration 0117, ADR-0127 and ADR-0056 amended.**

**AER-027 — the most exposed component held the keys to the control plane.**
`POST /v1/authz/check` is admin-gated, so the only credential a data-plane proxy (Kong, an
`ext_authz` sidecar) could hold to ask it was an **admin API key** — one that reaches every other
admin route in the product, to do a job that is one question wide. Virtual keys gained a `purpose`
(migration 0117, `dispatch` | `pdp`, defaulting to `dispatch` so every existing key keeps exactly
the routes it had). A `pdp` key reaches that one route and nothing else: it cannot dispatch a model,
read a ledger, or mint another key, and it is never an administrator whatever its owner is. Minting
one is itself an admin act, because such a key can ask about **anybody**. The separation is asserted
in both directions — a `pdp` key is refused `GET /v1/me` (which is on the dispatch allow-list, so
the refusal is about purpose rather than about a route that happens to be closed), and a `dispatch`
key cannot ask an authorization question about anyone.

**AER-028 — "fails closed" is not a defence when the closure is indiscriminate.** The callout
passed `args = undefined, projectId = null, principal = undefined` into the kernel. The consequence
was not that rules were skipped: the kernel **fails closed on a data-scope rule whose argument is
absent**, so any deployment with one got `deny` from the PDP for calls that would really have been
allowed. That is wrong in the safe direction, which is the direction that gets a PDP switched off —
an operator whose proxy denies everything removes the proxy, and then nothing is governed at all.
The request now accepts optional `args`, `projectId` and `principal`, all believed exactly as
`userId` already was (in this topology the proxy is the only component that *can* supply them, which
is why the credential above is purpose-scoped), and the response carries `contextApplied`: the
**names** of the dimensions the decision was computed on, never their values, so a proxy that
believes it is sending arguments and is not can tell its own misconfiguration from a policy refusal.
The fail-closed behaviour with no args is asserted **unchanged** — the fix is context, not a
relaxation, and the tests are written to tell those two apart.

**A real product defect fell out of it.** The parity suite caught the fallback-chain virtual-key
allow-list refusal writing its audit row through `auditHop`, which stamps `objectType: "agent"` —
so a credential-scope denial was filed against the wrong object type. It now writes
`objectType: "virtual_key"` against the key's own id.

**And one claim I made repeatedly in this session was false.** I said no license could be installed
in any environment. `demo:setup` had been minting one all along. The ephemeral-license path added for
the e2e suite (`REGULAIT_EPHEMERAL_LICENSE=1`, keypair generated at seed time, private half never
persisted) is still worth having, but it did not close the gap I claimed.

**Batch B9a — consent was being asked for diffs that could not be applied.** The copilot's diff
validation lived in the **applier only**, and `copilotProposalSchema` types `diff` as
`z.record(z.unknown())`. So a malformed diff was recorded, an ordinary Approvals-Queue item was
opened, a named human read a title and a rationale and consented, and only then did the product
answer `proposal_diff_invalid` — leaving a real human approval permanently on the audit record
against a change that could never happen. The existing test proposed `diff: { revoke: […] }`, a
shape no applier branch can read, and asserted **201**; having to change that test is the clearest
statement of what was wrong. There is now one authority, `validateCopilotProposalDiff`, called from
both ends, and the applier lost four inline copies of the same parsing. Its call is kept anyway:
pre-gate rows are still in the table, and defence in depth at a mutation door is not a duplication
worth trading away — two *different* implementations of one check would have been.

**The propose half also had no UI at all.** The copilot page could list proposals and apply approved
ones, so the product's single most governed write was the one an admin could not reach without curl.
The new form covers all four kinds, and its shape follows from the gate: every target is **chosen
from the real object** rather than typed (a retyped uuid is the likeliest cause of a refused
proposal, and there is now no box to retype one into), each patch field carries its own inclusion
toggle beside its current value (absent is not the same as set to what it already is), a
`rule_to_approval` inherits the source rule's scope rather than asking for it again, and the exact
diff is rendered before it is sent — the recorded object is what a named human will be asked to
approve. The e2e compares the previewed JSON byte-for-byte against what the server stored, because a
preview that drifts from the payload is worse than no preview. The affordance census
(`scripts/preflight-ui-affordances.mjs`) drops its add-affordance list from two entries to one — `/v1/redteam/libraries`
remains, and two delete orphans did too (`/v1/approvals/views/:x`,
`/v1/llm/backend-configs/:x`). **I first wrote that it reported "0 add gaps", in three
documents. That was wrong**: I read the census output as though closing the copilot entry
emptied the list, when the remaining entry was printed directly beneath it. All three are
corrected in place.

Verification: gateway suite green after the one remaining failure was identified and fixed — it was
`adr0127-advisory-decisions.test.ts`'s CLOSED-SET contract assertion, which `contextApplied`
legitimately widened; it was widened by exactly one field rather than exempted, and now also asserts
that `contextApplied` holds only names from a fixed vocabulary (an implementation that put argument
values there would have satisfied the old key check and leaked the very thing it exists to prevent).
Playwright **148/148**.

**2026-09-26 — D01 and G1 fixed. ADR-0125, migration 0115. Both write-ups were wrong first.**

**D01, and I had described it wrongly.** I wrote that a malformed `REGULAIT_DATA_KEY` "boots clean".
It does not — `keyBytes` throws and nothing starts. I had read the code instead of running it; the
PENDING entry now carries that correction in its own heading. What was *actually* wrong was two
narrower things. (i) The refusal was right and the **message** was not: `keyBytes` threw a plain
`Error` and `main.ts` only converts `DataKeyBootError` into the operator sentence, so the one place
written to be read mid-restore printed a stack trace. There is now a `malformed_key` code decided
**first** — with a recorded fingerprint present the old ordering would have reported `key_missing`
and sent an operator hunting a lost key rather than fixing a typo. (ii) **The seeder had no gate at
all**, which is where the bare 500 came from: `seed.ts` builds an app directly rather than through
`startGateway`, and it is usually the FIRST thing run on a new deployment. It now checks shape up
front.

**And fixing it exposed a worse bug than the one I was fixing.** The `switch` in
`verifyDataKeyOnBoot` is what stops a boot — `decision.ok === false` stops nothing, the `throw`
does — and it had no exhaustiveness check. Adding a code without a case would have made the gateway
**come up on a key it had just refused**. There is a `never` default now. Root cause of my own
error: `secrets.ts` said hex, `audit-scrub.ts` said base64, and only `Buffer.from` settled it. One
exported authority (`dataKeyFormatError`) which `keyBytes` itself uses, so the validator can never
be more lenient than the parser.

**G1, and that item was too broad too.** Auditing before building found almost every enforcement
counter was ALREADY shared because it was already SQL — `count()` over `audit_log` for the kernel's
rate limits, `sum(usage_events)` for project budgets, an atomic increment for virtual keys, a column
for lockout. **Exactly two were not**, failing in opposite directions:

- **The HTTP edge limiter** on the plugin's per-process `Map`: N replicas enforced N × the ceiling
  while the posture page reported the ceiling. Now Postgres-backed — but **local-first**, because
  the naive one-write-per-request version lets an attacker turn a request flood into a Postgres
  flood and makes the limiter the amplifier it exists to prevent. The local short-circuit is what
  bounds writes to `max` per process per window. It is `>` not `>=`, and that is load-bearing: at
  `hits === max` the request is still allowed, so `>=` would leave the last request of every window
  unrecorded. Written as `>=` first; a test caught it. It fails **open** to the local count, stated
  rather than discovered — no governed request can be answered without Postgres anyway.
- **`orchestration_runs.budget`** was Postgres-backed but read-modify-write, and pillar 7 runs nodes
  in parallel, so two workers each wrote an absolute and the second **erased the first's charges** —
  a run could pass its cap with the ledger showing it under. Now a delta added under a blocking
  `FOR UPDATE` (not `SKIP LOCKED`: the second writer must wait and then add).

**Both new test files were run against the OLD implementations to confirm they go red**, because a
single-process test cannot see either defect. The write-bounding test also asserts the counter
reaches `max` *before* it stops advancing — a store that never wrote at all would satisfy "stops
advancing" trivially, and did, during exactly that check.

**This is NOT HA**, and the roadmap now says so where it used to say only "one replica": no
timeouts, no breaker, no `/metrics`, a fixed host port, and per-process state outside the limiter
unaudited. G2 and G8 come first.

**Verification**: **191 files / 2867 passed / 9 skipped, exit 0 on a fresh database** (+18 tests,
+2 files), all packages built, web typecheck clean, instrument counters at zero.

**2026-09-26 (later) — the demo runbook walked on a docker-less box. Two blockers, and M-041.**

The container this session runs in has no docker daemon, so the runbook's very first command
(`docker compose up -d db minio minio-init`) does not work here at all — a live failure waiting for
Monday if the demo runs from a machine like this. DEMO_RUNBOOK §1.1 is the native-Postgres path.

**I got its first command wrong, and that is M-041.** I wrote `openssl rand -base64 32`;
`keyBytes` (`secrets.ts:32-35`) does `Buffer.from(key, "hex")` and requires 32 bytes, so it must be
64 hex characters. I had looked it up — `audit-scrub.ts` asserted in a comment that the key "is
base64 of 32 random bytes", `app.ts:206` says "hex AES-256 key" eleven hundred lines away, and I
read the wrong one. **Two comments disagreed; only the parser settles it.** The wrong comment is
fixed, because a wrong comment in a security file is a defect.

**What it exposed is worth more than the typo, and is PENDING D01.** Nothing rejected the bad key.
ADR-0063's boot gate checks key CONTINUITY, not FORMAT, and `dataKeyFingerprint` HMACs a buffer that
comes back short rather than throwing. So the gateway boots clean, prints its posture block, seeds
most of the way, and fails at the first credential write as a bare `500 {"error":"internal"}` — six
`seed.test.ts` tests red, none naming the cause. The gate exists to hand an operator a real message
mid-restore; it does not fire for the simplest possible misconfiguration. **Not fixed here** — it
changes start-up behaviour and `boot.test.ts` drives that path, so it is the owner's call.

**Then I walked it, and it found two more, neither native-specific.** (1) `demo:setup` printed a red
*"do not present"* over a state it creates itself: §3b deliberately leaves the use case `proposed`,
and `useCaseGateMode=enforcing` correctly blocks every dispatch attributed to its project, so the
script's own happy-path probe returns 409. An operator would hunt a fault that does not exist. It
now names that one case, says the gate is working, and gives the single action — every other
non-200 keeps the abort. (2) *"With BOTH of those set"* was hardcoded for two unmet controls and
printed when only one was.

**Verified live, not reasoned about** (runbook §6): posture **6 of 7** with `auditAnchorTamperResistant`
unmet and `settable: false`, exactly as §1.1 predicted; `GET /v1/execution` answering without admin;
`tools/list` as Dana over the real MCP protocol returning `list_branches/read_file/write_file` with
**`search_code` absent**, so her per-user revocation is enforced in DISCOVERY and not only at call
time; a per-tool halt refusing `write_file` with a message that distinguishes an emergency stop from
a missing grant while `read_file` on the same server kept working; the lift; both MCP loopback
addresses reachable natively.

**Suite: 189 files / 2849 passed / 9 skipped, exit 0 on a fresh database**, instrument counters at
zero — the same number as before the kill-switch UI, so that work regressed nothing. The 9 failures
reported mid-session were my own malformed key plus contamination from my own smoke run, not code.

**2026-09-26 — gateway parity, measured against Kong. ROADMAP §8. No code; an honest answer.**

Asked to confirm we work as a central gateway for every MCP call, and to say what
`github.com/Kong/kong` has that we do not.

**Confirmed, with three caveats.** We are in-line, not a policy library: six inbound surfaces open
the upstream socket themselves after the decision (`mcp-proxy.ts:1203`, `compat-openai.ts:438`,
`compat-anthropic.ts:454`, `compat-models.ts:153`, `agents-connectors.ts:3303` and `:4662`), and on
the MCP path the connect happens at `mcp-proxy.ts:1278` *before the JSON-RPC body is interpreted*,
so egress and admission refusals arrive as plain HTTP. The caveats: (1) it is a **method-aware
re-implementation, not a transparent proxy** — exactly two handlers exist, `tools/list` and
`tools/call`, and `resources/*`, `prompts/*`, `completion/*`, `logging/*`, sampling and
notifications have no handler anywhere, so they are refused; (2) **streamable HTTP only** — zero
hits for any stdio or SSE transport, so a local stdio MCP server, the commonest shape in the wild,
cannot be fronted at all; (3) being in the path is an **operator posture, not an invariant** — no
mTLS, no network capture, and the surfaces can be disabled into an indistinguishable 404.

**Kong has moved onto our ground.** Its README now says "API · LLM · MCP Gateway" and `ai-mcp-proxy`
(3.12+) fronts third-party MCP servers with per-tool ACLs — but as **AI Gateway Enterprise**, and
its own docs say "AI Guardrails: not supported" for MCP traffic. So the comparison a prospect makes
is against a paid tier, and we are well ahead on the governance half: per-user per-tool entitlement
with argument-bound approvals versus Kong's consumer allow/deny lists, PII and injection handling on
MCP payloads, hash-chained audit, default-deny egress, per-project cost, the kill switch.

**Two of the twelve gaps are defects, not features, and are written as such.** **G1** — rate limits
and budgets live in process memory (`app.ts:532`, no Redis anywhere), so a second replica silently
doubles every limit while the dashboard says the limit is on. **G2** — no request timeout, no body
limit, no upstream breaker (`Fastify({ logger: false, trustProxy })`, `app.ts:484`): a hung upstream
has no bound, and it is also why the runbook has a row for an opaque `{"error":"internal"}`.

**The cheapest strategic item is G9**: ship the existing decision-only PDP (`POST /v1/evaluate`,
`app.ts:2018`) as an Envoy `ext_authz` / Kong callout. It makes "you already run Kong, keep it" a
sale rather than an objection, and the endpoint already exists and already executes nothing. The
honest posture against a platform team is **behind their gateway, not instead of it** — we should
not grow a Lua plugin runtime or an ingress controller.

**§8.4 says what not to claim**: not operational parity (no health checks, no breaker, no
`/metrics`, one replica), and never that the rate limits hold under scale, because until G1 they
hold for one process.

**2026-09-25 (later) — ADR-0124: the kill switch and safe modes. Roadmap item I1, shipped.**
(Migration 0114.)

**One dial, four positions, checked first.** `org_settings.execution_mode` —
`normal` / `read_only` / `require_approval` / `halted` — consulted ahead of every grant, rule, limit
and scope at all three governed entry points (`evaluate`, `evaluateAgent`, `evaluateConnector`).
Every effectful path in the product reaches one of those three, so a new caller inherits the gate
without knowing it exists.

**`execution` is a REQUIRED kernel input, and that is the whole design.** Optional-with-a-safe-
default is the shape that rots: a future call site omits it, the deployment believes it is halted,
and one path keeps running. Required means the COMPILER enumerates the call sites — 148 of them in
this batch, and every one added later. Each needed a judgement (does this EXECUTE, or only
EVALUATE?), and getting it wrong either way is a bug: an executing path marked evaluation-only is a
bypass, a preview marked executing is a preview that reports "halted" during the one period an
operator most needs to reason about policy.

**Three scopes, because "stop everything" is usually the wrong tool.** Deployment, agent and tool,
with a subject halt OUTRANKING the dial. The halt columns are deliberately separate from
`agents.enabled`: "not in service" and "stopped in an incident" are different facts, and collapsing
them would mean lifting a halt silently returns a deliberately-retired agent to service.

**What it does NOT stop is the part to remember.** Reading the ledger, the queue and the posture
page is never gated — a switch that locks the door behind you is a worse outage than the one it was
thrown for, and `GET /v1/execution` is not even admin-only. Discovery ignores the dial, because an
empty tool list mid-incident reads as revoked access. The platform's own governance sweeps keep
running. Policy simulation and the red-team adjudicator use a named `EVALUATION_ONLY_EXECUTION` so
that reaching for it is a checkable claim. Queued approvals are made unspendable, never destroyed.

**`require_approval` is asymmetric and says so.** Only the MCP tool path can queue; `AgentDecision`
and `ConnectorDecision` cannot even express the effect. It refuses on those two with a reason naming
why, rather than silently denying where it claimed to queue.

**Building it surfaced two real defects, both in that mode.** `approvals.rule_id` is a uuid and the
dial's rule id is symbolic — **M-039 a third time**: a column's type is a claim about every producer.
And `approver_user_id` is NOT NULL, so "nothing runs unattended" now has to name who is attending,
enforced by route and DB CHECK.

**Two structural guards earned their keep again**: ADR-0074's rule-write guard caught the halt write
against `agents` (registered with why it is safe), and ADR-0102's prose inventory caught the three
new reason columns (scrubbed — operator prose typed under incident pressure is exactly when someone
pastes the credential they are rotating). And the ADR's claim that `PLAN_SAFE_MODES` "moved" to the
kernel was false when written — it had been copied. Now one definition, re-exported.

**Verification**: **189 files / 2849 passed / 9 MinIO skips, zero failures on a FRESH database**,
instrument counters at zero; all packages green; web typecheck and build clean. The 129 pre-existing
kernel tests pass unchanged with the dial at `normal`, which is the upgrade-safety proof.

**The operator's screen shipped with it** (`/admin/execution`, the same day): current state first,
all four positions with their blast radius in prose, per-agent and per-tool halts under the dial,
one reason box that refuses a terse reason before the round trip, and an explicit statement of what
survives a halt. Four Playwright tests drive it the way an incident happens, and one of them
**reloads the page while the deployment is halted** — a control surface that dies with the thing it
controls is not a control surface. The posture page links to it when the deployment is restricted.

**Still open on I1**: no automatic or scheduled trip (nothing arms itself; every position is a
deliberate act), one approver for the whole deployment, and no per-connector halt.

**2026-09-25 — ADR-0123: criterion (d) tightened, and the ISACA assessment on the roadmap.**

**The framework was a constant, and a refusal was not countable.** PoC criterion (d) was rated
"yes, with a seam to narrate". Two causes. `euAiActScreeningFor` cited packs only on reaching an EU
`high`/`prohibited` tier and filtered on the literal `"eu-ai-act"`, so every other pack we ship was
unreachable from a use case — including the NIST AI RMF pack, which **has shipped since ADR-0058**
and has no tier concept, so it could never have arrived through a screening gate anyway.

**The half that mattered was worse than a missing feature.** A pack's `audit_decisions` collector
reaches a decision only through `detail->>'projectId'`, and the governed DECISION rows on the MCP
tool and connector paths did not carry it — while the PII-block rows on those same paths did. So
`nist-ai-rmf:MANAGE-2.2`, whose own ownerNote reads "evidenced by refusals actually occurring",
counted **zero** while the refusals sat in the ledger, correct, hash-chained and invisible. The
product was telling an auditor that evidence did not exist when it did. `usage_events` already
carried the project for the same call; the two records now agree.

`GET /v1/use-cases/:id/frameworks` is a MAPPING, not a widened screening — inventing a tier for
frameworks that do not have one would be the wrong shape. The remaining seam is named on every
response rather than narrated around: evidence is collected per PROJECT and the payload says so, a
use case with no project returns null statuses (not measured ≠ measured as none), entitlement is
ADR-0047's own `evaluateReportAccess`, and the route persists nothing.

**Criterion (d) now pairs with (b) on one screen**: the refusal demonstrated in (b) is what turns
MANAGE-2.2 green, provided it carried the project header — and an unattributed refusal is still
correctly not counted.

**Three demo blockers found only by trying it.** Compliance packs are tier-gated and an unlicensed
deployment runs default CLOSED, so (d) could not be shown at all; packs seed as draft and evaluate
nothing until activated; and there was no use case to map. `demo:setup` now mints an EPHEMERAL
licence (keypair in memory, public half only, outside the source tree — the committed dev key's
private half was destroyed on purpose and this does not weaken that), activates the two packs, and
creates the use case.

**An unaudited governance write, closed.** `POST /v1/agents/:agentId/enabled` wrote nothing to the
ledger and took no reason — three lines beneath a comment promising "audited acts — never silent
PATCH writes" — despite being kernel-enforced platform-wide and the nearest thing we have to an
emergency stop.

**ISACA — *Cybersecurity Recommendations for Securing AI Agents* (2026), assessed and shelved as
asked.** ROADMAP §7 holds an audit against its 15-item Secure-by-Default checklist done against
ENFORCING CODE rather than ADRs: **4 full, 9 partial, 2 absent**, with both absences in the one
category we have barely touched (Reliability, Resilience, Kill Switches). Ten ranked items, led by
a kill switch and safe mode — we have every primitive and nothing that reads as an emergency
control — and an ISACA compliance pack, which is the cheapest credibility on the list and would put
our own gaps on our own dashboard. Two claims to stop making are recorded there and in the demo
runbook: least privilege is enforced for the HUMANS holding agent grants, not for agents; and the
injection detector runs at runtime but ships in `log` mode with no provenance model, so it is a
detector rather than a defense.

**2026-09-24 (later) — the seeded AND hardened demo environment, and the overstatement it found.**

Two commands beyond the seed: `demo:mcp` stands up a real Streamable HTTP MCP server on loopback,
and `demo:setup` creates what the gates need, verifies the happy path, and only then applies the
ADR-0118 preset. The order is load-bearing — the five gates fire in sequence, so hardening first
means every refusal demoed afterwards names the first unmet gate rather than the intended one.
`demo:setup` measures a real user's dispatch either side of the preset and says plainly not to
present if the hardened one fails.

**The demo landmine is closed.** The seeded servers pointed at the discard port deliberately, and
`POST /mcp/:serverId` connects upstream before reading any JSON-RPC message, so every request died
at connect and the gateway looked broken rather than governed. With a real upstream the whole
precedence chain now runs live over the real protocol: `read_file` allowed, `search_code` denied by
a per-user revocation, `write_file` queued to a named approver — and `tools/list` is already
filtered, so the deny is not a UI decoration.

**Each demo server gets its OWN loopback address.** ADR-0122's registry diff keys on host, so two
servers sharing one collapse onto whichever registry row came last. That limit is disclosed and
real, but on a demo it reads as the product attributing traffic to the wrong server — the first
rehearsal did exactly that.

**The finding worth keeping: the ADR-0118 preset was overstating what it binds.** There are THREE
independent attribution switches — `org_settings.dispatch_attribution_required` for the native
dispatch, and `interception_settings.require_project_attribution` / `require_mcp_attribution` for
the compat edge and the MCP proxy. Hardening sets one. The control's `refuses` text read "any
dispatch that names no project", which an operator would reasonably read as all of them; a fully
hardened deployment still serves an unattributed MCP tool call, which is now verified rather than
assumed. The schema had always said it precisely — the preset's sentence just did not carry it. The
text now names the scope and the other two switches, and a test asserts BOTH the behaviour and the
disclosure, so widening the preset later fails until the sentence is rewritten. That column is the
entire value of the posture page, and it is about to be read aloud to a customer.

**Verification**: gateway **187 files / 2833 passed / 9 MinIO skips, exit 0 on a fresh database**,
instrument counters at zero. The demo environment itself was rehearsed end to end on a hardened
database: criteria (a) and (b) confirmed live, the happy path 200 on both sides of the preset.
Docker is unavailable in this container, so the two environment-backed controls are handed to the
demo box as exact commands rather than claimed — `internal/product/DEMO_RUNBOOK.md`.

**2026-09-24 — ADR-0121 (Outlook, send-only), ADR-0122 (MCP discovery + the registry diff), the
enforcement-posture page, and a correction to ADR-0120 that only a FRESH database could find.**
(Migrations 0112, 0113.)

**ADR-0121 — Outlook approvals is a courier that can only carry.** ADR-0061 and ADR-0113 both rested
on a property neither had to state, because both providers happened to satisfy it: *the platform
authenticates the inbound callback*. Email does not, and every way to invent one is worse than not
having the channel — reply-to-approve trusts an assertion anyone who can put mail in a mailbox can
make, SPF/DKIM/DMARC relocate the trust onto a relay's header parsing, and a secret link is a bearer
token in a medium built to be forwarded and archived. So inbound is refused under its own code,
`inbound_unsupported_by_design`, and the mail carries the content plus a portal link and **no decide
actions** — with `allowFencedDecide` unable to opt out, because it loosens ADR-0061's fence rather
than this channel's own limits.

**The duller half of 0121 is the instructive one, and it is the session's theme.** The adapter had
shipped an `outlook` case **no caller could reach**, and the full suite passed throughout. Two
hand-maintained mirrors had drifted from it: shared's `connectorProviderKindSchema` had never learned
the kind, so the connector could not be created; and drizzle's `text({enum})` widened while migration
0069's CHECK still read `IN ('slack','teams')`, so the type said yes, the storage said no, and the
route surfaced the violation as a 500. Both fixed, and the *class* is guarded by a test asserting the
two kind lists are equal — living in the gateway because that is the only package that can see both,
which is exactly why the drift was invisible.

**ADR-0122 — detection is half a capability; the registry diff is the other half.** ADR-0055's
catalogue was structurally MCP-blind (its signatures ask "is this a known vendor's hostname", and the
interesting MCP servers are self-hosted on hostnames nobody can enumerate), and its corpus is
hash-pinned on purpose, so this is a separate module rather than new entries. Confidence is graded and
never averaged. The load-bearing part is the diff: from one piece of supplied evidence, a registered
host comes back governed and named and an unknown one comes back `UNREGISTERED`, in the same response.

**The enforcement-posture page is now a screen**, at `/admin/enforcement-posture` — deliberately NOT
`/admin/posture`, which is ADR-0082's read-only executive one-pager. A control that starts refusing
live traffic does not belong on a page people print for a meeting.

**ADR-0120 was wrong in a way its own tests could not reach, and a fresh database found it.** The
rule path reused `policy_simulation_flips.policy_id` — a uuid — for the kernel's `Decision.ruleId`,
which is a uuid only when a stored rule row matched and a **symbolic** id (`default-deny`) when the
kernel decided without one. 22P02 on the flip insert, 500 on the whole simulation — **on precisely
the traffic a restrictive-rule preview exists to be run against**. The fixture's every caller was
entitled, so the other half of the value space was never constructed. Migration 0113 adds
`decision_rule_id text` and keeps both facts. Recorded as **M-039**.

**Two shared-state defects were diagnosed rather than re-run as flakes.** This feature replays *every*
`mcp_tool` audit row in the window rather than its own fixtures, so a shared development database
cannot verify it. And `chatops.test.ts` was dropping a CHECK constraint and restoring a **hardcoded,
now-stale** definition — a test mutating shared DDL and restoring what it remembered rather than what
it found, which silently narrowed the constraint for every file that ran after it. It now reads
`pg_get_constraintdef` before the drop and asserts the restore was faithful.

**Verification**: gateway **187 files / 2832 passed / 9 MinIO skips, exit 0 on a FRESH database**,
with `ECONNREFUSED`, `destroySoon`, unhandled and uncaught all at zero; all eleven packages green
(1721 tests); web typecheck and build clean.

**2026-09-20 (evening) — ADR-0120: policy simulation reaches approval rules and rate limits, and
REFUSES data-scope rules for a stated reason.** (Migration 0111.) The deck listed "policy simulation
and blast-radius preview"; the surface accepted exactly one thing, an ABAC policy version, and
`policy_simulations.policy_version_id` was NOT NULL with an FK to `abac_policy_versions` — so the
**storage** could not describe another candidate even if the code had wanted to.

**The finding that shaped the work: the evaluation was never the missing part.** ADR-0073's shadow
pass already evaluates candidate approval rules, rate limits and data-scope rules on the live path,
and already recomputes a candidate limit's count when its window moves. What it could not do was be
**asked** — it evaluates whatever version is marked `canary`, on real traffic, as it happens. So this
batch adds almost no evaluation logic; it adds a way to ask. `governedEvaluate` gains a dry-run mode
that forces a named version as the candidate and **returns** its decision, computed by the same
`evaluateWith` the served decision came from.

**I made the M-030 mistake again and caught it in time.** I checked `governed-evaluate.ts` for writes
by grepping its own file, found none, and concluded it was side-effect free. It is not: it writes
through `recordCanaryObservations`. A replay calling it once per recorded decision would have written
**one canary observation per transcript row**, corrupting the very measurements an operator relies
on, from a module whose header says it "executes NOTHING". The guard is one clause and its absence
would not have surfaced until someone wondered why their canary percentages had moved.

**`data_scope_rule` is refused, not approximated** — 422 with a self-explaining body, storing nothing.
Judging one needs the call's **arguments**, and the MCP decision transcript records counts only by
design (§8.4). That is ADR-0119's shape again: the product's own privacy discipline is what makes the
feature impossible, and saying so beats a fabricated number on a surface whose whole value is that
its numbers can be trusted.

**Verified by me on a freshly created database**: **185 files / 2819 passed / 9 MinIO skips, exit 0**
— +1 file, +6 tests. Build and `tsc --noEmit` clean; instruments asserted. Probe predicted before
running: neutralise the candidate evaluation, 2 of 6 redden, 4 stay green. Exactly 2 and 4.

**And a second process error, now M-038.** A fixture used `createdByUserId` where the column is
`authorUserId`. It passed the **full 2,819-test suite, twice** — vitest transforms through esbuild
and never typechecks, and drizzle silently dropped the unknown key — and I had begun writing the
ADR's verification section around those numbers. It was caught only because build and tsc run after
the suite, and only because I read their exit codes rather than the green summary above them. **A
test file is code and gets the same gate as code.**

**Honest limits**: two rule kinds of three; the replay covers MCP tool decisions only; project
attribution is not reconstructed for rule candidates; the preview substitutes ONE version into
today's rules, so two changes previewed separately do not tell you what they do together.

**2026-09-20 (later still) — ADR-0119: the semantic cache reaches the IDE path, and the honest
ceiling for that surface is THREE of seven techniques, not seven.** (No migration.) The deck sold
"seven techniques applied automatically on every call" beside a slide selling the compat endpoints as
where "the work developers already do arrives inside the same controls". That surface ran **one**.

**The scoping was the substance.** Each remaining technique was checked against the **wire format**
rather than against convenience, and three cannot follow because a vendor-shaped request has nowhere
to carry what they need: **edit-vs-rewrite** diffs against `body.baseline` and there is no baseline
field; **file pre-processing** shrinks `body.attachments` and the surface carries none; **context
compaction** summarises a **stored conversation** and the surface is stateless. Compacting the
supplied array in-flight would be a *different* technique costing a model call and latency on a
synchronous IDE request — deliberately not smuggled in under this batch's name. Lazy tool loading and
request batching belong to other surfaces. So this takes the surface from **one to two**, and says so,
because the alternative was to make the slide true by redefining "applied" to mean "considered".

**What was about to be duplicated was not a lookup but a governance boundary** — servable only to the
same user, for the same agent, inside the TTL, and only after the stored normalized input is
re-compared as a collision guard. Two copies would drift and **the copy that drifted would serve one
user's answer to another**. It now lives in `semantic-cache-shared.ts` and **both paths call it**;
the invoke path's existing tests passed unchanged, which is what makes that a refactor rather than a
rewrite — and makes "both paths call it" verified rather than asserted. PII re-gating stays with the
caller (a JSON API and a wire-compatible shim must refuse differently) while the **gate itself is
shared**, so a cached answer still cannot be served onto a `block`-mode project.

**Two behaviours differ from the invoke path and both are consequences, not choices.** `opt_in`
cannot engage here — it means "the caller sets `semanticCache: true`", and inventing that field would
break the wire compatibility that is the surface's whole purpose. And a **tool-bearing turn is never
cached**, because its answer is not a pure function of the prompt: serving a previous one would be
*wrong*, not merely stale.

**Evidence is "no provider call", never "the answer matched"** — two identical requests return the
same text whether or not a cache exists, so equality proves nothing. Every hit assertion pairs with a
`usage_events` delta of **zero** and every miss with **one**. The cross-user test first **proves A
hits**, so B's miss is about scope rather than an empty cache.

**Verified by me on a freshly created database**: **184 files / 2813 passed / 9 MinIO skips, exit 0**
— +1 file, +6 tests. Build and `tsc --noEmit` clean; instrument asserted (`ECONNREFUSED: 0`,
`destroySoon: 0`). Probe predicted first: force a permanent miss and 4 of 6 redden, 2 stay green.
Exactly 4 and 2.

**Honest limits**: **exact-match only** — "semantic" is the technique's name, not its matching, so a
re-worded question misses; a hit reports the model that produced the **cached** answer, not what
routing would pick today; poisoning is bounded by scope rather than prevented; and the TTL **slides
on reuse**, so a popular question can stay cached well beyond one TTL from its first ask.

**2026-09-20 (later) — ADR-0118 landed: the hardened posture preset, built by me rather than
dispatched.** (No migration.) Six agent deaths on session limits made delegation the slower path, so
this one was built in-session. Eight controls the deck sells as active ship **off**; every default is
a deliberate, upgrade-safe choice and **not one of them was changed**. What is new is a governed
operation that turns the enforcing set on together, and a read that answers "what is enforcing right
now?" in one call.

**The read is the primary deliverable.** `GET /v1/org/posture` gives each control its value, whether
it is satisfied and settable, and **what turning it on would refuse** — specific enough to act on
(that `useCaseGateMode` binds only dispatches naming a project; that `mrmEnforced` bites on the
**clock**; that `defaultPiiMode: block` must be read beside ADR-0117's false-positive rates). It is
useful to an operator who never applies the preset.

**Two controls are reported and never claimed.** The anchor is env-backed and so is the scheduler —
an API call cannot set an environment variable. They carry `settable: false` and their **observed**
state, `harden` neither touches nor counts them, and the overall verdict stays **false** even when
every settable control is satisfied. So `hardened: true` is **unreachable on a default install**,
which is honest rather than convenient. ADR-0060's precedent, applied.

**Three design calls worth keeping**: enforcement and optimisation are separate groups and `harden`
defaults to enforcement only, because bundling a cache policy into a switch called "hardened"
conflates a cost decision with a security one; `mrmEnforced` emits **its own** audit row as well, or
an operator alerting on `mrm-enforcement-enabled` would silently miss a preset-driven enablement; and
the preset persists **no** "am I hardened" flag, so the answer is derived from the controls and
cannot drift from them.

**Proof is behavioural — allowed before, refused after — and writing it surfaced that the gates are
ORDERED.** With everything hardened, an unattributed dispatch is refused `mrm_approval_required`,
not `attribution_required`: MRM answers first. An assertion naming attribution therefore **fails
while the attribution gate is perfectly healthy**, and my first draft made exactly that mistake. Each
gate is now proved twice — through the preset, and **in isolation** by moving one dial.

**It also exposed a vacuous test in ADR-0116.** The full suite failed *"one altered exported audit
row"*, reporting that a tampered bundle verified clean. A **test** defect, not a product one: the
mutation was `allow -> deny` on the first row of the exported segment, and in the shared database
that row is whatever another file wrote — when it was already a `deny` the replace was a **no-op**
and the bundle reached the verifier pristine. This batch's own MRM `deny` row shifted the segment and
exposed it. **M-033 in a new place: the vacuity was in the SETUP, not the assertion** — the tamper
test was tampering with nothing, and every sibling tamper case passing is what made it look fine.

**Verified by me on a freshly created database**: **183 files / 2807 passed / 9 MinIO skips, exit 0**
— +1 file, +13 tests. Repo-wide build and `tsc --noEmit` clean; instrument asserted
(`ECONNREFUSED: 0`, `destroySoon: 0`, unhandled-error block empty). Non-vacuity predicted before
running: neutralise only the write and 6 of 13 redden, 7 stay green including the isolation cases.
Exactly 6 and 7.

**Honest limits, stated in the ADR rather than discovered later**: "one switch" is true of **six** of
eight; there is **no dry-run**, so applying it to a live install with unregistered use cases starts
refusing real traffic immediately; there is no un-harden operation, deliberately; and a control that
later gains its own toggle semantics would need the same dual-audit treatment `mrmEnforced` got, with
nothing in the type system enforcing it.

**2026-09-20 — ADR-0116 and ADR-0117 landed together: two of the deck's four false claims are now
true, and both batches were finished by me after rate limits killed their agents mid-flight.**

**ADR-0116 — signed, offline-verifiable exports** (no migration). The deck claimed *"a signed,
self-verifying bundle your auditor can check independently."* Exports were **plain unsigned CSV or
JSON**, and audit verification was a **live API call against the running system** — the opposite of
the promise. Now: an Ed25519-signed bundle and a standalone verifier needing no database, no
gateway, no network.

**The design turns on a trap I had found in the sibling LLM product hours earlier**, and the ADR
title states the answer: *the trust root is a fingerprint obtained OUT OF BAND, and the bundled
public key is never the authority.* A bundle carrying its own key is self-*consistent*, not
self-*verifying* — anyone can re-sign a doctored bundle with a fresh key. The verifier takes
`--fingerprint` or a pinned `--keyring`; the bundled copy is a convenience and is never treated as
authority. **No signing key produces a refusal, never a quietly unsigned bundle.** Rotation does not
invalidate past bundles.

**Six export producers were enumerated and only two are covered** — the compliance report artifact
and `GET /v1/audit.csv`. Cost CSVs, billing statements and the onboarding snapshot are **not** signed,
and the ADR says so in a table rather than letting "exports, plural" imply otherwise. **The deck
sentence is written to describe what is covered**; used beside a screenshot of a cost CSV it becomes
an overstatement again.

**ADR-0117 — international identifier PII** (migration 0110). Ten jurisdictions, and the finding is
that the batch's own premise was wrong. It first defaulted to "the checksum-backed jurisdictions";
**three of its checksums were defective** — Verhoeff used the *generation* permutation offset inside
the *validation* loop (rejecting the published example while still accepting ~10% of random input: a
checksum-shaped function that was not the checksum), the German IdNr structural rule was **inverted**
in a way the single published example could not expose, and the French NIR key range was off by one
in both directions.

**Then the reasoning itself fell.** Measured: **one decimal check digit divides the candidate space
by ten and no more** — BSN **9.03%**, TFN 9.00%, NINO 8.47%, SIN 8.09%, Aadhaar 8.03% false positives
on random digit runs, against Steuer-ID 0.23% and NIR 0.06%. In `block` mode that **refuses
legitimate work the user cannot route around**. So the shipped default is **empty**, selection is
per jurisdiction, and each measured rate is published next to its switch. "Checksum-backed" is no
longer used as a safety rating anywhere.

`enforcePII` now takes the enabled set as a **required** argument, so a path added later cannot
silently enforce less than the org configured — the compiler asks, and the type error enumerated the
**ten** call sites.

**The compat/IDE path was passing for the wrong reason, and that is recorded as M-037.** `POST
/v1/messages` resolved its agent by the `mock-balanced` **model string**; in the shared suite
database ADR-0020's deterministic tie-break correctly picks another file's agent, refusing with
`agent_denied`. An assertion asking only for "not 200" was satisfied by a refusal that had nothing
to do with PII, so the enforcement claim on the IDE path had **never been tested in a full run**.
The product was right; the test trusted a coincidence.

**Verified by me on a freshly created database**: **182 files / 2794 passed / 9 MinIO skips, exit 0**
— +2 files and +41 tests over S22's 180/2753. Repo-wide build and `tsc --noEmit` clean; instrument
asserted (`ECONNREFUSED: 0`, `destroySoon: 0`, unhandled-error block empty). My own probe, predicted
before running: removing the agent pin should redden exactly the two compat cases and leave the other
37 green — it did, exactly.

**What I had to finish, and it is a pattern now**: four agents died on one session limit, two more on
the next. ADR-0117 **was never written by its agent at all** — its implementation, tests and vectors
were committed without a decision record, which `CLAUDE.md` forbids. I reconstructed it from the
committed code and the commit messages, re-read the measured rates from the registry rather than
copying them from prose, and checked every cross-referenced ADR filename resolved — **two of my own
first-draft links did not**, and I verified the ADR-0020 tie-break claim against ADR-0020's text
rather than trusting the code comment that cited it (M-036).

**2026-09-19 (evening) — S22 closed: the eval surface held the credential, and the fix is deliberately
NOT one rule for all four columns.**
([ADR-0115](../decisions/0115-eval-result-credential-surface.md), no migration.) ADR-0111 named
`eval_results.output_text` as a sixth surface and never probed it; ADR-0112 left it out of scope. A
synthetic AWS example key was driven through a **real** governed eval run and a **real** red-team run,
and every stored column read back by raw SQL — measured, not argued from the code.

**Four columns, four answers, each argued.** `output_text` held the key **character for character**
and is **left faithful at rest**, redacted at the presentation boundary; `detail` (jsonb) held it in
the judge's per-claim verdicts and takes the same hook; **`error` is scrubbed at WRITE time** in
ADR-0102's registry; `judge_rationale` already carried the marker and is unchanged.

**The reason `error` splits from `output_text` is the whole point of the batch.** A red-team probe's
purpose can be to prove the agent disclosed a secret — a product that records "a probe got through"
while deleting what got through has not been made safer, it has destroyed its own evidence. But an
upstream exception message is **never** evidence of anything: a defeat is proved by what the model
*said*, not by what the transport threw. So the defeat evidence stays intact and a test pins it.

**The copies were the other half of the finding.** `redteam_findings.output_snippet` and
`redteam_probe_trials.output_snippet` are slices of `output_text`, and `cardView` re-derives the
judge's claims onto a model card — so **six read routes** handed the key out, across three files.
All six are now inside an encapsulated Fastify scope, the ADR-0112 pattern reused rather than
re-invented.

**Completed by me after the agent was killed mid-verification.** A session rate limit took it out
while it was running the suite that would have caught the one defect it left: `eval_results.error`
was added to the scrub registry but not to the **inventory that pins the registry's contents**. My
run found exactly that. It is ADR-0102's structural guard working as designed — a registry addition
cannot slip in unannounced — and the inventory entry now carries the write-time-vs-presentation
reasoning above.

**Verified by me on a freshly created database**: **180 files / 2753 passed / 9 MinIO skips, exit 0**
— **+1 file, +13 tests** over S13's 179/2740, nothing else moved. Repo-wide build and `tsc --noEmit`
clean; instrument asserted (`ECONNREFUSED: 0`, `destroySoon: 0`, unhandled-error block empty).

**Worth keeping from its non-vacuity table: five probes, and it reports the one prediction it got
wrong** (N5, over-eager scrub — it predicted 2 failures and got 3). Recording the miss rather than
quietly restating the prediction is the discipline M-023 exists for.

**2026-09-19 (later still) — S13 closed: a re-scan that still sees the SAME signature now RE-OPENS
a finding whose status claims the problem is fixed, and the rule it replaces was never ADR-0017's.**
([ADR-0114](../decisions/0114-rescan-reopens-a-contradicted-finding.md), **no migration** —
`open` was already in the enum.) ADR-0110 made the backup **ledger** row re-open; the **finding**
did not follow. So a restore that reported success over a gap that is still live left
`infra_findings.status` at `remediated` — the product showing an operator a **closed finding over a
live gap**, on `/v1/infra/findings` and `/v1/infra/posture`, the surfaces they read *first*, while
the ledger that now tells the truth is the one they reach for second.

**The premise was wrong, and correcting it is the substance of the batch (now M-036).** S13 was
filed — by me, in ADR-0110's Honest limits, and repeated into STATE.md and PENDING.md — as
"pre-existing **ADR-0017** behaviour", quoting *"a re-scan never resets a finding's status"*.
**ADR-0017 does not contain that sentence.** I checked it myself: its only idempotency claim is that
a re-scan never duplicates a **ledger row** — rows, not status. The rule lived in exactly one place,
an inline comment at `infra.ts:883`. I had put quotation marks around a code comment and an ADR
number beside it. That is why it matters: a rule attributed to an ADR reads as *decided*, so the
respectful move is to leave it alone; the same rule in a comment reads as *how it happens to work*,
which invites the question. The citation is what kept it unexamined.

**With the premise corrected it stops being a trade-off and becomes an inconsistency.**
`infra.ts:670` already re-opens a finding when a cert rotation **fails** — *"re-proposable: the
finding goes back to open, never silently closed."* A remediation that **reported success** while
the same signature is still observable is not a scanner overruling a human; it is evidence the
decision did not take effect. Re-opening the loud failure and staying silent on the quiet one is
backwards — the quiet one is the one an operator cannot otherwise discover.

**Per-status, each argued rather than decided by omission**: `remediated` and `auto_remediated`
re-open (the second more strongly — same claim, but **nobody looked**). **`accepted_risk` does
not** — a human chose to live with a known problem, the scan still seeing it is *expected*, and
re-opening would nag an operator for doing exactly what the product asked, turning `accepted_risk`
into a delay rather than a decision. **`remediation_proposed` does not** — it claims the problem is
*being worked*, not resolved, so there is no contradiction to report; this is where ADR-0114
**deliberately parts from ADR-0110 §2**, because on the ledger `restore_proposed` was the state that
stopped the row saying the gap was live, while on the finding it would destroy an in-flight proposal
and buy nothing. `open` is a no-op **with no audit row** — no closed claim to contradict, and that
is also the flapping bound. `approved` is refused defensively and shown unreachable.

**Flapping is bounded, not eliminated, and the bounds are existing mechanisms rather than an
invented debounce**: it fires **at most once per false close** (`open` does not re-open, so no
oscillation and no audit-row storm — asserted, not argued), and `scanResource` has exactly **one
caller repo-wide** with no findings-scan scheduler anywhere. The second bound is disclosed as a
property of *today's* deployment: whoever schedules fleet scans narrows the window in proportion.

**Verified by me on a freshly created database**: **179 files / 2740 passed / 9 MinIO skips, exit
0** — exactly **+1 file, +6 tests** over S21's 178/2734, nothing else moved. Repo-wide build and
`tsc --noEmit` clean; instrument asserted (`ECONNREFUSED: 0`, `destroySoon: 0`, unhandled-error
block empty). I re-derived the two load-bearing premises from source rather than from the report:
ADR-0017 carries no status claim (`grep` returns nothing), and all **ten** writers of
`infra_findings.status` are where the ADR says, with **no path anywhere setting `approved`**.

**My own non-vacuity probe, additive to the agent's three and with the prediction written first**:
the status flip and the audit row are two separable claims, so removing **only** the `auditLog`
insert — keeping both the status change and the counter — had to redden something, or the
"contradiction is audited, never silent" guarantee rests on nothing. Three tests went red, including
the one pinning `priorStatus: "auto_remediated"`. Probe reverted and the revert verified clean.

**The honest limits, which the ADR gives its own section**: flapping is bounded rather than removed
and a future scan scheduler weakens the second bound; `priorDetectedAt` is the last observation
before the close, **not** a remediation timestamp (there is no `remediated_at` column and no
migration was added to invent one — the remediation's own moment is already in the audit log under
the same `objectId`); "the same signature" is only as good as the provider's signature, and an
unstable one would create new findings rather than re-open; and the provider under test is
`MockInfraProvider` — the right fixture for a false success, and a narrow one.

**2026-09-19 (later still) — S21 closed: the conversation list can now be asked for ONE project,
and `none` for the unattributed ones.** (No ADR, no migration — a query parameter on an existing
route, resolved inside an existing owner-scoped predicate.) `conversations.projectId` has always
been the pillar-5 default attribution for every turn dispatched in a thread, and the list route
already *returned* `projectName`; it could not be *asked* for one. An operator with a dozen threads
had no way to answer "what have I been running against project X".

**The `none` vocabulary is borrowed, not invented.** ADR-0024 O11 already exposes the null-project
bucket as `GET /v1/costs/unattributed`, on the reasoning that spend belonging to no project must
stay visible rather than be silently folded into one. The same argument applies here: without
`none`, a user whose threads are mostly unattributed can filter to every project *except* the one
they actually live in. One condition, one name, two surfaces.

**The property that mattered is "narrows, never widens", and it is asserted rather than assumed.**
The ownership predicate is applied *regardless* of the filter — `and(eq(userId), projectFilter)` —
so passing another user's project id returns an **empty list**, not their threads. Five tests pin
it: the two narrowing cases, and the never-widen case checked from **both** users' sides, because
M-035's lesson is that a guarantee watching one producer is not a guarantee.

**Non-vacuity, with the prediction written before the run** (M-023): removing the filter should
redden the two narrowing tests and leave the three never-widen tests **green**, since ownership is
enforced independently of the filter and a vacuous "never widens" would be indistinguishable from a
sound one under a probe that also broke ownership. Result: exactly 2 red, 3 green. The probe was
reverted and the revert verified (`0` matches).

**Verified by me on a fresh database**: gateway **178 files / 2734 passed + 9 MinIO skips, exit 0**
— exactly **+5** over S19's 2729, which are my five tests and nothing else. Instrument asserted
(`ECONNREFUSED: 0`, `destroySoon: 0`).

**2026-09-19 (later) — S19 closed: Teams ChatOps parity is complete, and the deferred verification
for BOTH batches is done.** ([ADR-0113](../decisions/0113-teams-outbound-courier.md), no
migration.) ADR-0061 shipped Teams **inbound** — signature-verified callbacks that can decide
approvals — and refused outbound with `outbound_provider_unsupported` because
`connector-provider` had no Teams adapter. That courier now exists: `"teams"` in
`CONNECTOR_PROVIDER_KINDS`, a **Bot Framework Connector REST** adapter, and `chatops.ts` routing
through it.

**Verified by me in one run, covering S14 and S19 together**: gateway **178 files / 2729 passed +
9 MinIO skips, exit 0**; `connector-provider` **70 passed, exit 0**; repo-wide build and
`tsc --noEmit` clean; instrument asserted (`ECONNREFUSED: 0`, `destroySoon: 0`). The numbers
reconcile against S14's 2723 — S19 added six tests to the existing `chatops.test.ts`, so the file
count is unchanged and its adapter tests live in the separate package.

**Two things the agent did beyond the brief.** (a) **A message-redirection defence**: every call
derives its `/v3/conversations/{id}/` prefix from the governed `object`, and the Activity's own
`conversation.id` is **overwritten** from it — so a crafted payload cannot redirect a post to
another Teams conversation. (b) **It found Teams is structurally different from Slack on egress**:
one post touches **two hosts** (Entra login + Bot Connector), both routed through the guarded fetch
that re-adjudicates every request URL. Neither is exempt, and an air-gapped install has neither
allow-list entry, so the courier is simply absent rather than failing open.

**Its non-vacuity table is the strongest of this session.** One neutralisation stayed **GREEN** —
removing the entry-point adjudication — and rather than bury that it explains why it is not
vacuity (the guarded fetch alone still refuses), then proves it in the next row by removing **both**
egress layers and watching three tests redden, including ADR-0061's **pre-existing Slack** egress
test. That is M-033 and M-035's lesson applied unprompted.

**Honest about what is weaker**: card fidelity is **not** identical to Slack and the ADR does not
claim it is — code spans have no Adaptive Cards equivalent and render as literal backticks; the
portal link is an `Action.OpenUrl` only when `portalUrl` is absolute. The *content* and the
*sensitivity fence* are identical; the markup is poorer.

**A process note worth keeping.** The building agent was cut off by a rate limit one step before
writing its ADR, having already committed the implementation and tests. I finished the batch: the
ADR was **orphaned**, not in-flight, so committing it was the right call where leaving a *running*
agent's files alone had been right three times before. I also briefly misread the commit range —
the implementation landed *before* my own S14 status commit, so a `759e5b3..HEAD` diff showed only
the test commit and I thought the adapter was missing. It was not; checking the code rather than
trusting the range settled it.

**2026-09-19 — S14 closed: the owner chose option (c), and conversations are now scrubbed at the
PRESENTATION boundary.** ([ADR-0112](../decisions/0112-conversation-presentation-scrub.md), no
migration.) Stored rows keep byte-for-byte what was said; only what the four conversation routes
**hand out** is redacted. Thirteen surfaces were enumerated — three carried content and are covered,
six were checked and found to carry only ids, and a conversation export route **does not exist**
(the `onSend` backstop means adding one later cannot silently reopen the surface).

**The chokepoint, verified myself.** The scrub installs inside an encapsulated Fastify scope
**before the first route is declared**, via `preSerialization` (walks the object, so a marker can
never break the JSON) with `onSend` as the string/Buffer backstop. A route added to that file next
month is covered by *where it is declared*, not by its author remembering a rule — ADR-0099/0102's
own argument applied to the read side. `PRESENTATION_SCRUB` is `scrubAuditText` **by reference**
through ADR-0102's alias, so the marker stays character-identical across `audit_log`, `trace_spans`
and now conversations. Rejected, each for a stated reason: a DB-read scrub (corrupts replay), a
per-route `presentX()` call (the convention ADR-0099 rejected), and a global `onSend` (would put the
detector on every 4xx echo product-wide).

**The find that matters more than the fix — recorded as M-035.** The guard protecting model replay
**passed 10 of 10 while the provider was being handed redacted text.** The invoke path has **two**
model-bound sources and only one runs per dispatch: with compaction eligible the wire comes from
`ConversationContext.messages`; on optimizer `passthrough` compaction is skipped and it comes from
`ConversationContext.history`. The guard watched the first. It was caught only because the probe was
"mis-site the scrub on path X" rather than "remove the control" — a blunter probe would have left it
green and shipped a guarantee that did not hold. **A positive assertion is vacuous in the same way a
negative is, if it watches one of several producers.** `loadOwnConversation` is now
`loadOwnConversationForReplay`, with both paths asserted on two identities.

**The honest limit, which ADR-0112 gives its own top-level section rather than a footnote**: option
(c) protects the API surface, **not the data at rest**. `pg_dump`, a restored backup, a `psql`
session, or any module opening its own `pg.Pool` still reads the credential in the clear. **The
operator procedure for "a customer pasted a key into chat" is therefore: ROTATE IT.** The product
did not contain the secret, it stopped echoing it. And **model replay still sends the original text
to the provider** — on the turn it was typed, on every later turn of that thread, and inside the
compaction summarisation dispatch. Inherent to (c) and to everything short of (b).

**Status of my own verification, stated rather than implied**: I verified the structure from the
committed code (the rename and its two callers, the scope/hook siting, the detector identity). The
agent reports **178 files / 2723 passed / 9 skipped, exit 0**. **I have NOT re-run the suite
myself**, because a second agent (S19, Teams outbound) currently has uncommitted in-flight work in
`chatops.ts` that fails typecheck — a run now would fail for reasons unrelated to S14. One suite
covering both will follow when S19 lands.

**2026-09-17 — R3 landed and retested: the trace surface was leaking credentials BY DEFAULT, and
off the platform.** ([ADR-0111](../decisions/0111-trace-preview-credential-scrub.md), no
migration.) F04 named five surfaces nobody had assessed. All five are now assessed with a synthetic
key (`AKIAIOSFODNN7EXAMPLE`, AWS's own published example): **one fixed, three proven clean, one left
with the risk stated, and one referred to the owner.**

**The finding.** `toolPayloadPreview` only truncated, so a governed tool call wrote its **raw
arguments** into `trace_spans.input_preview` and its **raw result** into `output_preview` — the same
payload ADR-0104 carefully scrubs into `approvals.arguments_preview` two tables away. S5's defect
verbatim: one event, two stores, disagreeing about whether the secret was contained. **Two things
make it worse than S5.** (a) **It is the shipped default** — `tracing_enabled` and
`tracing_capture_content` are both `NOT NULL DEFAULT true` and read as `!== false`, so capture is on
unless an operator turns it off. (b) **It egresses**: ADR-0070 exports spans over OTLP and
`otelAttributesForSpan` puts both columns on the wire as `gen_ai.input.messages` /
`gen_ai.output.messages`. Captured OTLP bytes showed the key in both.

Worth recording the shape of the miss: `loadTracingPolicy`'s catch block reads *"Fail CLOSED on
content (never store a prompt we could not confirm we are allowed to store)"*. The author thought
hard about **authorisation to capture** and never asked **what the capture contains**. Two different
questions; only the first got asked.

**The fix is two strings in ADR-0102's existing registry** — same `createDb` Proxy, same
`scrubAuditText`, no new detector, no per-call-site convention, no migration. It fixes the OTLP
exporter for free, because the exporter reads the stored columns: row and wire cannot disagree.
**Incidental hardening**: `PROSE_COLUMNS` was built with `new Map(REGISTRY.map(…))`, which keeps only
the LAST entry for a repeated table — so a second `traceSpans` entry would have silently dropped
`statusReason`'s coverage **while `proseScrubInventory()` kept reporting it covered**. A scrub that
looks registered and isn't. The map now throws on a duplicate table at module load.

**My independent retest — criteria written before results, all eight pass.** P1b: the Proxy scrubs
**both** columns before the INSERT (proven through the real `createDb` path). P2 **over-redaction
control**: ordinary prose, uuids and emails stored byte-identical — the probe that matters most,
since this product stores payloads so an operator can audit what happened. P3: the marker is
**character-identical** across stores and `PROSE_SCRUB === scrubAuditText` is pinned. P4 **egress**,
asserted separately from storage: the OTLP wire carries the marker, not the key. P5: I attempted my
own leak into a surface the report calls clean (zod `invalid_string`) and confirmed the body carries
only `validation`/`code`/`path` — the value is absent. P6: one registry line, no second redactor.
P7: the only credential-shaped string in the diff is AWS's published example. **P8: 177 files /
2713 passed + 9 MinIO skips, 0 failed, exit 0**, build and repo-wide typecheck clean, instrument
asserted.

**Open, and referred rather than decided: conversations.** `conversation_messages.content`,
`conversations.title` and the compaction summary hold a pasted credential verbatim — proven with a
row. Deliberately **not** fixed: scrubbing a user's chat content is a different contract from
scrubbing operator prose, and silently altering what someone said is data loss where the product
promises fidelity. ADR-0111 draws the line at **the observability copy, not the record**, and states
the cost plainly: the two records of one turn now deliberately disagree — S5's shape inverted,
accepted only because the disagreement runs in the safe direction. **Four options are recorded for
the owner (S14).**

**Proven and accepted rather than closed**: two low-severity error echoes — zod `invalid_enum_value`
returns the rejected value in `received`, and a 409 `detail` interpolates a stored server name.
Neither persists or reaches a third party; both recorded so the next reviewer does not re-find them.
**No backfill**: rows written before today still hold what they held, and the exporter will export
an old unscrubbed span. Deliberate — the write is the chance, and rewriting historical observability
data is a worse precedent.

**2026-09-12 — S11 and S12 closed, and R0 reconciled.**
([ADR-0110](../decisions/0110-rescan-reopens-a-miss-and-the-preflight-runs.md), migration 0109.)

**S11 — the owner decided a re-scan SHOULD re-open a miss, and that is now what happens.** One
`backup_runs` row per finding: the idempotency read keys on `finding_id` + `kind='backup'`
**regardless of status** and updates in place instead of inserting a second row. `missed` and
`restore_proposed` re-open (the latter **superseding** a pending proposal, audited as
`infra-restore-proposal-superseded` so it is visible, never silent); `restored` does **not** — the
restore executed, and re-opening it would rewrite history. The constraint ADR-0109 **refused** is
now added and bites (`backup_runs_finding_uq`, partial on `kind='backup' AND finding_id IS NOT
NULL`). **The `kind` predicate is load-bearing on real data**: three `kind='restore'` rows share a
`finding_id` with a `kind='backup'` row in one suite run, so a total index would have broken the
approve path three times over — the same partial-index trap that already caused one bug here.

**Probe B showed the old code was worse than ADR-0109 predicted.** Reverting to the old
`status='missed'` read with the index present made the **RE-SCAN itself 409** — the second INSERT
hit `23505` before any deny was reached. The old lifecycle was broken in **two** places, not one;
ADR-0109 had listed that hazard as an unproven limit and it is now reproduced end to end.

**One necessary corollary, verified rather than accepted**: the approve path now marks its source
row `restored`. The old code inserted a new `kind:"restore"` row and marked the finding
`remediated` but **never touched the source row**, leaving it at `restore_proposed` for ever — which
was already inaccurate and, under the new rule, would have made an executed restore
indistinguishable from a pending one, so a re-scan would have superseded work already done.

**S12 — the pre-flight is now a real gate, and building it found a defect in the thing being
wired.** `scripts/preflight-unique-constraints.mjs` printed with `console.log` and then called
`process.exit()`; **Node's stdout is async on a pipe, so a blocked pre-flight could have handed CI a
non-zero exit with NO reason printed** — a gate that fails silently is worse than none. Fixed to
`fs.writeSync` with blockers repeated on stderr. One step added to the existing CI job after the
suite (it needs a *migrated* database; on an empty one every check is trivially zero). `backup_runs`
promoted advisory → blocking: **10 enforced, none advisory.**

**Verified independently: 176 files / 2708 passed + 9 MinIO skips, 0 failed, exit 0**; repo-wide
build and typecheck clean; migration 0109's index confirmed present in the migrated database; and
**the pre-flight run exactly as CI runs it → `CLEAN`, exit 0.**

**R0 — the enterprise plan's buckets were not stale, they were FALSE.** Its framing paragraph said
ADRs 0036–0061 are "Proposed… not a claim that it is built". Measured: **26 of 26 Accepted, zero
Proposed**, against a tree at ADR-0110. Every unticked row read as evidence something was unbuilt.
Corrected with a dated note and a per-bucket banner, the historical text left standing rather than
tidied. The plan's own rule to update the bucketing already existed and went unkept for six weeks;
it is restated **with the durable fix named** — derive the bucketing from the ADR index instead of
duplicating it, because a generated table cannot disagree with its source.

**Honestly outstanding, both recorded**: the new CI step **has never actually run** (GitHub Actions
is exhausted for this repo; verified locally only), and **a re-scan re-opens the ledger row but
never the FINDING** — after a restore that claimed success while the gap is still live,
`infraFindings.status` stays `remediated`, so the live gap is invisible on the findings surface.
Deliberately not fixed here (**S13**). **Corrected 2026-09-19 (ADR-0114, M-036): calling this
"pre-existing ADR-0017 behaviour" was a mis-attribution** — ADR-0017 makes no claim about finding
status, only that a re-scan never duplicates a LEDGER row. The rule was an inline comment at
`infra.ts:883`. S13 is now CLOSED; this paragraph is left otherwise unedited as the record of what
was believed at the time.

**2026-09-09 (later still) — S10 closed: nine constraints added, and TWO REFUSED on evidence.**
([ADR-0109](../decisions/0109-deferred-unique-constraints.md), migration 0108.) ADR-0107
deferred 11 sites where an `ORDER BY` would encode the wrong claim — *"several are expected, here is
the tiebreak"* — when the truth is *"a second one is a bug the database should refuse"*. The design
I set was conservative: **the migration adds constraints and REFUSES; it never repairs, merges or
deletes.** On a deployment holding duplicates the upgrade stops, which for a governance product
beats silently merging somebody's records — the same reasoning ADR-0104 used declining to backfill
consent. A pre-flight report shows an operator what blocks them before they upgrade.

**Nine added** (partial where the column is nullable, total where not), including the valuable one:
**`users_email_lower_uq ON users (lower(email))`** — the real fix behind the case-folded login
lookup ADR-0107 could only make deterministic and explicitly called a stopgap. Every creation path
was read: **SCIM create/replace, OIDC JIT, SAML JIT and the bulk importer all case-fold or
pre-check and are unaffected**; the one unguarded path, `POST /v1/users`, now answers **409**
instead of creating a second account. Normalising the schema to lower case was rejected — it would
silently *adopt* an existing account's address.

**The two refusals are the better half of this batch.**
- **`backup_runs` — REFUSED, and it is a bug in the WRITING code.** I verified the state machine
  myself: the idempotency read matches only `status='missed'` (`infra.ts:198`), proposing a restore
  sets `restore_proposed` (`:1397`), and denying sets it **back** to `missed` (`:734`). So propose →
  a re-scan inserts a second `missed` row → **denying would fail with 23505 and the operator could
  not refuse the restore.** A constraint that blocks a governance decision is worse than the
  duplicate it prevents. Shipped as an advisory pre-flight instead.
- **`data_key_state` — ADR-0107's entry is factually WRONG.** It says "singleton by convention
  only"; migration 0075 already gives the table `id text PRIMARY KEY DEFAULT 'singleton'` **plus**
  `CHECK (id='singleton')` — the identical shape `org_settings` uses. Verified against the migration.
  ADR-0109 corrects it in a new ADR rather than editing an accepted one.

**The `trace_spans` contradiction I flagged dissolved**: the two sites read different predicates.
`closeRunSpan` reads `(trace_id, kind='run')` with no run id and is genuinely multi-row (a trace can
carry a sub-run), so its `asc(seq)` fix stands untouched; the constraint covers the strictly
narrower `(trace_id, kind='run', run_id)`.

**M-033's lesson was applied without being asked twice**: the tests assert both SQLSTATE `23505`
**and** the exact `error.constraint` name, so a refusal by the pre-existing `users_email_unique`
reddens instead of passing as a false success — and each partial index's *excluded* population is
exercised, so an accidentally-total index reddens. Non-vacuity: all nine dropped on a fresh DB →
**11/11 tests fail**, each on its own index; every one is independently load-bearing.

**Verified: 175 files / 2702 passed + 9 MinIO skips, 0 failed, exit 0**, repo-wide build and
typecheck clean, and **9 of 9 indexes confirmed present in the migrated database** — the migration
applied, not merely compiled.

**New, both owed a decision**: the `backup_runs` writing-code fix (does a re-scan re-open a miss
while a restore is pending?), and the fact that **the pre-flight is wired into no CI or deploy
path** — a check nobody runs is worth nothing.

**2026-09-09 (later) — S9 closed: the test-side sweep found two tests that were VACUOUS, not
flaky.** ([ADR-0108](../decisions/0108-test-side-unordered-reads.md), no migration.) The build
agent hit an account rate limit mid-probe; I picked the batch up, reverted an unreverted probe it had
left in `mcp-tool-pricing.test.ts` (fix backed out, a raw `UPDATE` shuffling heap order, a
`console.log`), ran the probes it had not finished, and completed its ADR — whose draft still
described a *single* fix and carried a `[NON-VACUITY RESULT PENDING]` placeholder.

**Scope collapsed under measurement — for the second batch running.** My brief said "~103 at-risk
test sites". Rather than judge cardinality from `pg_index` as I had instructed, the agent
**instrumented 145 of 148 candidate sites in place and ran the suite under the real condition** —
one shared Postgres across all 174 files — turning every count into a fact. **Only NINE sites can
match more than one row**; six of those assert something true of *every* matching row and were
deliberately left alone. **Three needed fixing**, and all three are **pinned rather than ordered**,
because each test already held the identifier for the row it meant. That is the stronger fix, and it
is the second consecutive batch in which measuring beat the inference method I briefed.

**The finding outranks the fixes.** Probing all three, **only ONE reddens**: `data-key-reencrypt`
fails on `completed_with_failures` once the oldest of its four rows is rewritten to the heap end,
which is what `.at(-1)` then picks — a real intermittent, really fixed. The other two stay **green
with the fix reverted while demonstrably reading the wrong row**. `credentials-keys` asserts
`not.toContain("sk-nina-own-key")`, which a **foreign row satisfies trivially** — so a test whose
entire purpose is proving one user's stored key never leaks into another's ciphertext was capable of
proving that about a row belonging to nobody in particular, and would have passed forever.
`mcp-tool-pricing` passes on either row because a neighbouring file's row carries an identical
`{before, after}`.

**Those two were not flaky. They were vacuous, and that is worse** — a flaky test eventually tells
you something is wrong; a vacuous one never does. Recorded as found rather than smoothed into a
3-of-3 count.

**A limit in my own standard technique, now written down (M-033).** I have claimed non-vacuity
across B13a, B14, N1, N2 and S9 by neutralising a control and watching tests redden. That tests
whether the **FIX** is load-bearing. It cannot test whether the **ASSERTION** is — a vacuous
assertion stays green under any probe, and reads as "correctly unaffected". Two of the three sites
here look identical to a legitimate negative control from the outside.

**Verified: 174 files / 2691 passed + 9 MinIO skips, 0 failed, exit 0** on a fresh DB, with the
instrument asserted (`ECONNREFUSED: 0`, `destroySoon: 0`, `PROBE leftovers: 0`). Counts match the
N2 baseline exactly, as expected — S9 changed three predicates and added no tests.

**Still open**: **S8** (parked, two hypotheses eliminated), **S10** (eleven sites wanting a unique
constraint, incl. `users(lower(email))`), **R0**, **R3**. F01 remains open on S8.

**2026-09-09 — N2 landed, and a flake sweep turned up a production serving bug.**
([ADR-0107](../decisions/0107-unordered-single-row-reads.md), no migration.) The task was
meant to be test hygiene: four intermittents in four batches, all the same disease — *a query that
does not ask for an order, whose caller then depends on one*. Scoping it changed what it was. The
real pattern is not the 86 `.at(-1)` sites but `const [x] = await db.select()` with no `ORDER BY`,
which appears **874 times**; after excluding aggregates (a `count()` returns one row by
definition), singleton tables and primary-key lookups, **286 genuine candidates remained, 142 of
them in PRODUCTION**. An unordered single-row read in production is a correctness bug, not a
nuisance — ADR-0105 had already fixed one by accident, where an arbitrary row decided an
authorization outcome.

**The severe one, confirmed independently against the schema**: `training_artifacts` is
`uniqueIndex(...).on(t.jobId)` — unique on `job_id`, with **`agent_id` unconstrained**. A second
training job registers a second artifact against the same agent, and
`resolveArtifactProviderForDispatch` read it unordered. **Which model answered an inference call
was arbitrary and could differ between two identical requests.** Fixed with a total order
(`desc(createdAt), desc(id)` — `created_at` alone ties for rows written in one transaction).
**19 production sites fixed**, 11 **deferred to unique constraints** rather than tiebreaks, on the
reasoning that an `ORDER BY` *accommodates* a duplicate where a constraint *states and enforces*
the belief that there is none.

**The agent improved on my brief, and the correction matters.** I told it to read `schema.ts` for
uniqueness. It refused to trust that, applied all 107 migrations to a fresh database and queried
`pg_index` directly — finding 274 unique indexes **plus 16 PARTIAL ones**, which is exactly where
schema-reading fails in *both* directions: `compliance_packs_one_active_uq ON (framework) WHERE
status='active'` clears a site that looks unprotected, while `guardrail_configs_org_uq ON (scope)
WHERE scope_id IS NULL` does **not** cover a bare `eq(scope,'org')` — and that gap was one of the
bugs. My instruction would have produced both false positives and false negatives.

**Verified: 174 files / 2691 passed + 9 MinIO skips, 0 failed, exit 0**, on a fresh DB with the
instrument itself checked (`ECONNREFUSED: 0`, `destroySoon: 0` — the assertion added after M-032).
Repo-wide build and `tsc --noEmit` clean. Non-vacuity measured: two `ORDER BY`s reverted in place
reddened 2 of 3 tests — the **stale artifact was served** and the **superseded delegation window
returned** — while the third correctly stayed green as its own negative control.

**F01 remains OPEN, and the partition is stated rather than blurred.** Production is swept; **103
at-risk TEST sites are classified but not fixed**, clustering over `audit_log` (15),
`shadow_ai_findings` (12) and `imported_cost_lines` (11) — the same shape as the two flakes already
found, so each is a latent intermittent. The scan also matches only **two syntactic shapes**:
`.at(-1)`, `rows[0]`, `sql.raw` and `Promise.all` destructuring are unswept, and the
`use-cases-eu-tier` flake was itself an `.at(-1)`, so that class is known real and known unswept.
**S8** is still undiagnosed. Five sites where ordering is a *semantic* choice were flagged, not
decided silently — including which external PM tool receives a mirror, where mirroring to every
link is arguably more correct and belongs to its own decision.

**2026-09-08 — N1 landed: the `socket.destroySoon` cause is closed and proven, but F01 stays OPEN.**
([ADR-0106](../decisions/0106-mock-socket-net-contract.md), no migration.) Also closes
**AER-003**'s residue via a documented pinned clean-checkout sequence in `README.md`.

**The cause, traced end to end and verified rather than reasoned.** `@hono/node-server` — in the
tree only **transitively, via `@modelcontextprotocol/sdk`, whose server transport imports it** —
arms a 500 ms `unref`'d drain timer whose `forceClose` reads `socket && !socket.destroyed` and then
calls `socket.destroySoon()` without establishing it is callable. Under `app.inject()` that socket
is `light-my-request`'s `MockSocket extends EventEmitter`, carrying **only `remoteAddress`**: a real
`net.Socket` answers both members, the mock answers neither — so the guard reads `!undefined` →
`true`, passes, and calls a method that is not there. `unref` stops a timer holding the process
open; it does not stop it firing. Fixed by **completing the mock against the contract it stands in
for** — not by suppressing anything: no `dangerouslyIgnoreUnhandledErrors`, no `uncaughtException`
handler, no `node_modules` patch. Two corrections to the long-standing record:
`mcp-admission-auth.test.ts` was **never the buggy file** (its own upstream fixture uses a real
`http.createServer`; it was merely where the transport is driven hardest), and the production
reach is `mcp-proxy.ts:1458`, so every test file driving the inbound MCP route could hit it.

**Proven, not merely quiet.** An async `throw` injected deliberately still yields *173 files passed,
2688 passed, 0 failed, **exit 1*** — the F01 symptom shape reproduced on purpose, showing unhandled
errors are still caught and the suite simply no longer manufactures one. A deliberately broken
assertion also exits non-zero. `destroySoon`: **0 occurrences across 4 independent full runs.**

**But F01's acceptance criterion is NOT met, and N1 is not being marked closed.** It requires
repeated runs with no unhandled errors *and* consistent exit status. Across my four post-fix runs
the exit codes were **1, 0, 0, 0** — the one failure being a *different*, previously unseen
intermittent: `compat-longtail.test.ts` expecting 409 `no_model_credential` and getting **500**. It
passes 3/3 in isolation, so it is order/state-dependent in the shared database. I instrumented it
and re-ran the suite twice more; **it did not reproduce**, so the probe was reverted and no
diagnosis was reached. Recorded as **S8**, with the untested hypothesis explicitly labelled as a
guess. **That makes four intermittents found in four batches, every one by the independent retest
rather than a build agent's run, and all the same disease: an assertion that passes by luck of
what the shared database holds.**

**A verification failure of my own, worth more than the result it nearly produced.** My first two
N1 runs reported *159 files failed* — which was **Postgres being down**, not the code. I had
redirected the database-setup stderr to `/dev/null`, suppressing the one signal that would have
caught it, and every DB-backed file then "failed" with all its tests skipped. Reporting those
numbers would have handed the owner a fabricated regression on work that was sound. Re-run with
setup errors visible, an explicit reachability probe that aborts, and per-run `ECONNREFUSED`
counts. This is the inverse of the warning I myself wrote into `TESTING_CHECKLIST.md` two batches
ago — mass skips mean the database, not the code; I had only considered *dirty*, not *absent*.
See **M-032**.

**2026-09-08 — B14 closed and retested: a consent is now bound to the policy that demanded it, and
expires.** ([ADR-0105](../decisions/0105-consent-context-binding-and-expiry.md), migration
0107.) A third external review run raised **AER-004 (HIGH)**, and it was true on all three counts I
checked: ADR-0104's fingerprint covered `{projectId, arguments}` only; `approvals` carried `ruleId`
and `approverUserId` but **no expiry and no rule/config-version identity**; and consumption was
`WHERE id=? AND status='approved'` with no digest recheck and no freshness test. Two gaps —
consent approved under rule version A stayed spendable after a stricter version B activated or the
required approver changed (an authorization time-of-check/time-of-use hole), and an approved-but-
unconsumed row lasted forever. The fix needed no new versioning concept: **ADR-0073 already
resolves every approval rule through `config_versions`**, so the active version id per rule was
already there to bind against. Consent is now fingerprinted over matched-rule × active-version ×
required-approver × scope, given a queue-time TTL (72h default dial). The 2026-09-08
implementation compared that earlier policy snapshot with the stored digest during consumption;
it did not re-derive policy inside the UPDATE, leaving the race later tracked as AER-004 and
addressed by ADR-0130. Stale rows are **superseded visibly** and re-queued. The required
approver comes from a no-consent evaluation pass, which asks the kernel rather than re-deriving its
selection order and breaks the digest↔selection↔decision circularity.

**Verified independently: 172 files / 2685 passed + 9 MinIO skips, 0 failed**, on a fresh DB, plus
a clean repo-wide build and `tsc --noEmit`. Its negative control is the strongest of the three
batches — 6 of 11 reddened including both headline cases, and the load-bearing green stayed green:
*an unrelated rule versioned → consent still spendable*, which is what proves the digest is not
over-broad.

**A third flake, found by my run and not the agent's** — the same family as the previous two.
`zz-zz-copilot-live.test.ts` asserted citation labels against
`/^(allow|deny|approval_required|error)/`, but `audit_log.effect` is
`["allow","deny","require_approval"]` and `copilot.ts:1055` builds the label straight off the row,
so a cited `require_approval` row could **never** match. It passed only while retrieval sampled
none; B14's suite writes many such rows into the shared DB and the luck ran out. Fixed
(`d8aa906`). **Root cause recorded as S7**: the codebase carries two adjacent vocabularies for one
concept — `audit_log.effect`/`DecisionEffect` say `require_approval`, `GovernedToolCallOutcome.kind`
says `approval_required` — each correct in its own domain, and reaching for the wrong one fails
silently most of the time.

**Three flakes in three batches, every one caught by the independent retest rather than the build
agent's run, all the same disease: an assertion that passes by luck of what the shared database
holds.** That is F01's substance and it raises the value of the `.at(-1)` sweep (N2).

**Fresh reproduction of the exit-code defect, on this very run**: 2685 passed, **0 failed**, and
the process still exited **1** on one unhandled `socket.destroySoon`. Going at N1 next while the
reproduction is in hand.

**2026-09-07 (later still) — two external review documents taken into the build plan.** The owner
supplied an updated `codexInputs.md` (F01–F08 plus an automated block **AER-001…003** from two
review runs) and a second document, `PathForward.md` (**PF-01…PF-14**, Waves 0–4), proposing
RegulAIt be positioned as an AI security & governance **control plane** rather than a monolith.
Both were rechecked against the tree rather than taken on trust, and the sequenced result is in
[ENTERPRISE_READINESS_PLAN.md](../product/ENTERPRISE_READINESS_PLAN.md) §Addendum.

Three things that intake established. **(a) PF-01 — "bind approval to the exact action" — is P0 in
that document and is already substantially built**: PathForward reviewed `271bdca`, which predates
ADR-0104, so the plan records what ADR-0104 delivered and names the honest remaining delta (dual
proposed/enforced digest recomputed pre-execution, envelope breadth, expiry/idempotency, coverage
beyond the MCP path, the ABAC scope dial) instead of scheduling shipped work. **(b) AER-002 is half a
correction to us, and I over-accepted it**: the enforced contract is a **project dispatch freeze** —
an attributed tool priced `null`/`0` is blocked too, by deliberate decision. But AER-002 says the
narrow wording is in "the ADR title", and **that part is false**: ADR-0103 is titled *"Gate the MCP
tool-call path on the project budget"* and already carries an explicit *"It does not gate on the
price of this call"* section; checklist row 58 already spells the unpriced case out too. The only
genuinely narrow artifacts were the **commit subject** and this file's own headline. I repeated
Codex's overstatement into STATE and the build plan without checking it — M-031's rule, a third
time. Corrected in place; **R1** is correspondingly smaller than filed. **(c) AER-003 was partly misattributed**: the repo pins `pnpm@10.33.0` and CI installs
`--frozen-lockfile`; the reviewer's host ignored the pin. The genuine residue is the absence of a
documented pinned clean-checkout command (**R2**).

The plan also records what none of the three sequencing proposals can settle: whether to adopt the
control-plane positioning at all, whether F03 needs true reservations, whether automatic quarantine
may ever act without a human, and the **suite-gated** items (workload identity, artifact admission)
whose `MODULE_REGISTRY.md` / `CAPABILITY_MAP.md` are not readable from this environment. Also
noted: the plan's own Buckets 1–3 are stale at ADR-0036–0061-as-Proposed against today's ADR-0104,
so reconciling them is listed as **R0** — the same "stale row misleads a reader" failure F08 caught
in PENDING.

**2026-09-07 (later) — B13b closed and retested: an approval is now bound to the arguments it was
approved for.** ([ADR-0104](../decisions/0104-approval-payload-binding.md), migration 0106.)
F05's gap: approval lookup keyed on user/server/tool/status only, `approvals` had no arguments
column, and neither the queue row nor the audit row recorded the payload — so an approver signed
"may call `write_note`" and the caller could execute it with anything. **Decided semantics
(action-scoped consent by default, `tool` as an explicit escape hatch)**, because pillar 1 is
default-deny and strictest-wins is this codebase's idiom; the real defect was that *no ADR said
which it was*. Consent is now a sha256 over canonical `{projectId, arguments}`, the approver reads
a **scrubbed** preview of the payload, and the executed digest lands on the audit row under either
scope — closing the forensic half independently of the consent half.

**Two things the agent did better than my brief.** I told it to write a canonicalizer in
`packages/shared`; it found ADR-0060's existing `canonicalJson` and reused that plus ADR-0099's
`scrubAuditDetail`, so there is genuinely ONE of each rather than the second implementation I was
trying to prevent. And it fixed a pre-existing `.limit(1)` with **no `ORDER BY`** in the approval
lookup — the same defect class as the flake found earlier the same day, sitting in the code path it
was already editing.

**Retested: 171 files / 2674 passed + 9 MinIO skips, 0 failed, 0 unhandled errors**, independently
reproduced on a fresh DB, plus a clean rebuild and a **repo-wide** `tsc --noEmit` — the last of
which matters because the agent's own near-miss (an interface edit that silently dropped
`approverUserId`) passed both the gateway suite and a *filtered* typecheck against a stale
`policy-kernel/dist`, and only a repo-wide check caught it. Verified further **by the rows**, not
by status codes: a call signed for `{text:"safe"}` attempting `{text:"exfiltrate"}` sits **pending**
rather than consumed; two identical calls share a digest and the second still re-queues (single-use
intact); the same arguments in a different project carry a **different** digest; and a payload
carrying a synthetic secret stored `[redacted:…]` in the preview while the call still **executed** —
the digest is taken pre-scrub, so redaction cannot move consent identity.

**A correction I own.** My brief asserted that `mcp-proxy.test.ts` "passes while doing exactly
that". It does not — that test queued and executed with the *same* `{text:"hi"}`, and its retry was
refused by single-use consumption, not by any payload check. The suite never exercised the hole in
either direction. The finding stands (the neutralised-binding control shows it plainly), but I
described a test from its shape instead of reading what it passed in. **M-031**, a repeat of M-030
inside one session.

New residue recorded: **an ABAC-driven pause has no configurable scope** — with no matching
`approval_rules` row the default `action` applies (fail-closed, correct), but `abac_policies` has
no scope column, so the `tool` reading is unavailable to a policy-driven pause.

**2026-09-07 — B13a closed and retested: an exhausted project now FREEZES its attributed MCP
dispatches, and my own retest caught a flake the build agent's run did not.**
([ADR-0103](../decisions/0103-mcp-path-project-budget-gate.md), no migration.) An outside
review (Codex, findings F01-F08) was assessed against the tree; 7 of 8 checked claims held, F04
was stale because ADR-0102 closed it the day before. **F02 was the live one**: pillar 5's
`preDispatchProjectGate` had exactly ONE production call site — the model/connector dispatch path
— so the MCP tool-call path was **priced and attributed but never gated**. Setting
`x-regulait-project-id` and looping `tools/call` ran unbounded paid spend against an exhausted
project, and the overspend then surfaced as a 409 on the *model* path: the symptom appearing
somewhere other than the cause. The gate went into `executeGovernedToolCallInner` — the ONE shared
primitive both entry points funnel through — sited exactly as §8.4 PII and ADR-0023's read_only
enforcement already are, so pillar 7's delegated worker inherits it structurally rather than by
anyone remembering. The gate is **reused, not reimplemented**, which carries the ADR-0027 ceiling,
`overageActive`, ADR-0021's `budgetHardBlockPct`, strictest-wins `warn_only`, and the escalation
into the one approvals queue. Unattributed calls are unchanged and now **defined** rather than
merely tolerated.

**The retest is the part worth recording.** Three full runs of the identical commit: the agent's
170/2664/9-skips clean; mine **2663 passed / 1 failed** with an unhandled error, exit 1; mine again
**2664/0**, zero unhandled errors, exit 0. Two independent lessons. (a) The one failure was NOT
B13a and NOT the known `destroySoon` issue — `use-cases-eu-tier.test.ts` selected from `audit_log`
with no `ORDER BY` and then indexed `.at(-1)`; Postgres guarantees no row order without one. Fixed
(`0ebfabe`); certification run after the fix: **170 files / 2664 passed + 9 MinIO skips, 0 failed,
0 unhandled errors**. (b) **I withdrew one of my own earlier corrections**: I had edited PENDING to
say the `socket.destroySoon` attribution to `@hono/node-server` was wrong "because that package is
not in this repo at all". It IS — transitively, via `@modelcontextprotocol/sdk@1.29.0`
(`pnpm-lock.yaml:4223`). A direct-dependency check missed a transitive one, and I published the
negative. See **M-030**. Net: the suite had **two** unrelated flake sources and §5 had been
blaming one for both. Also corrected: `/app` and `/admin` do **not** 404 as I had said — they 302
to `/ui` and resolve 200, so that F08 item is cosmetic banner staleness, not a broken link.

Still open: **F05** (approval payload binding — designed and briefed, build not yet started),
**S6**, F01's exit-code work and the `.at(-1)` sweep (86 sites, most benign), F03 (the gate is
measured-spend/first-crossing-allowed, not a reservation), and PR #108's description.

**2026-09-06 (later) — B12 closed and retested: the credential leak that the B10 retest found
is shut, and the ledger says exactly how far.** ([ADR-0102](../decisions/0102-operator-prose-credential-scrub.md),
no migration.) ADR-0099 scrubbed `audit_log`; the retest proved the *same* operator-typed key,
in the *same* request, was stored verbatim in `mcp_servers.admission_clear_reason` — one of 47
free-text columns where a human can paste a secret while explaining an action. **The fix I
briefed was measured and rejected**, which is the outcome I wanted from asking: there are **0
shared reason schemas against 63 ad-hoc inline declarations**, so a zod refinement would have
been the per-call-site convention ADR-0099 rejected in a costume. It went instead into the
`createDb` Proxy ADR-0060 already installed — not audit-specific — composing outside the
audit-chain wrapper and re-wrapping `transaction()`, which is load-bearing because the approval
decide route writes its reason inside its own transaction. **51 columns covered, 3 excluded by
name**, and the coverage is structural rather than a snapshot: a test asks `information_schema`,
not the TypeScript, so a hand-authored migration cannot slip past. Retested live — the exact S5
case inverted, with the column's marker **character-identical** to the audit row's (the two
records now agree, which is the defect S5 actually named), a second surface scrubbed inside its
transaction, and ordinary prose byte-identical. I also widened that guard myself (`c90a403`) to
the same patterns as the sweep that found S5, and proved it non-vacuous. Suite **169 files /
2656 passed + 9 MinIO skips**, independently verified on a fresh DB. **S5 is struck in
proportion**: its 47 columns are closed, but ~34 `name`/`title`/`description` **content** columns
remain verbatim and are now recorded as **S6** rather than allowed to vanish inside the closure —
and ADR-0099's stale "but see S5" cross-reference was corrected in the same commit so the two
rows cannot contradict each other. Still open: **S6**, the non-deterministic suite exit code, and
PR #108's description, which is stale at ADR-0092 against today's ADR-0102 and 169/2656.

**2026-09-06 (later) — B11 closed and retested: MCP registries can now be federated, and an
imported entry arrives usable by nobody.** ([ADR-0101](../decisions/0101-federated-mcp-registry.md),
migration 0105.) This was deliberately sequenced last of the MCP wave: the reference
implementation we reviewed grants federated entries the same access as locally-registered ones
with no approval step, which is a default-deny violation, so federation was only safe to build
once ADR-0097's admission gate existed to put imports behind. Built against the **real** v0.1
registry API (`GET /v0.1/servers`, opaque `metadata.nextCursor`, unauthenticated reads) — and
notably the dispatch brief I wrote carried an error from a docs summary (it claimed `packages`
was required); the builder checked the spec, found otherwise, and built to the truth. The
governing rules: a sync writes only a catalogue, **import is a separate audited operator act**
creating one `federated`/`unscanned` row with **zero grants**, a federated server is still
subject to admission with no bypass, and a local row is **never** clobbered — collisions are
recorded and refused. Only a `remotes[]` entry with an absolute untemplated URL can become a
server; a package's own loopback `transport.url` is deliberately ignored and **no URL is ever
invented**, which matters because most registry entries are stdio packages this gateway cannot
proxy at all. Air-gapped refuses before DNS. Retested live against a local fake registry: grant
deltas of zero, the ungranted refusal proven non-vacuous, `held|critical` on a poisoned
federated upstream, cursors round-tripped verbatim, idempotent re-sync, and B9/B10 regressions
intact. Suite **168 files / 2640 passed + 9 MinIO skips**, independently verified on a fresh DB.
Also confirmed at the owner's prompt: **everything is on GitHub** (remote head == local, PR #108
carries it) — but **that PR's description is stale**, ending at ADR-0092 and quoting 141/2321
against today's ADR-0101 and 168/2640; left for an owner decision rather than rewriting a
20k-char record. Open findings carried forward: **S5** (audit scrub covers `audit_log` only; 47
other free-text columns store operator prose verbatim) and the **non-deterministic suite exit
code**.

**2026-09-06 — B10 closed and retested: the product's most privileged credential now expires,
the audit ledger scrubs secrets by construction, and the admission gate no longer has a blind
spot.** Three slices from the gap-review backlog, all previously ranked and none requiring a
prior decision to be reversed. **B10a** ([ADR-0098](../decisions/0098-api-key-expiry.md),
migration 0104): `api_keys` had no expiry column at all, and API keys are what authenticate the
MCP proxy — they now carry a lifetime with an org default and ceiling, enforced in
`authenticate()` (the single place a bearer token becomes an identity, so there is no second
path to bypass). Both dials ship NULL, so an upgrade invalidates nothing; expired and revoked
are distinct 401s with distinct audit rule ids; the ceiling **refuses rather than clamps**,
including refusing an explicit never-expires request. **B10b**
([ADR-0099](../decisions/0099-audit-log-credential-scrub.md)): the credential scrub is
sited at ADR-0060's existing audit-chain chokepoint, so raw inserts and future call sites are
covered by construction rather than by 30-odd authors remembering a helper; redaction preserves
correlation, and scrubbing precedes hashing so chain verification still passes. **B10c**
([ADR-0100](../decisions/0100-scheduled-mcp-admission-rescan.md)): an off-by-default sweep
closes ADR-0097's own residue — a compromised server nobody calls is now re-examined anyway —
re-adjudicating through the LIVE path so no second threshold exists, with `held` deliberately
ineligible because nothing may auto-un-hold. Suite **167 files / 2599 passed + 9 MinIO skips**,
independently verified on a fresh DB. **Two findings came out of the retest, both recorded
rather than patched**: **S5** — the scrub covers `audit_log` only, and the same operator-typed
key was persisted verbatim to `mcp_servers.admission_clear_reason`, one of **47** free-text
columns outside the ledger (the fix is a design choice, and guessing at it would repeat the
convention ADR-0099 rejected); and the gateway suite's **exit code is non-deterministic**
(unhandled socket-teardown errors, same two errors giving exit 0 then 1) which matters because
local verification is this project's only gate. Process: **M-029** — I judged B10a untested from
one commit's stat and overwrote the tests it had committed in another; recovered because the
work had been pushed. Surface ownership held: B10c was rescoped to backend-only, and the
admission review-queue page is an explicit handoff to the local session that owns `apps/web`.

**2026-09-05 — B9 closed and retested: MCP servers are now admitted, not merely registered,
and off-the-shelf MCP clients can discover how to authenticate.** Prompted by an owner-requested
gap review against [mcp-gateway-registry](https://github.com/agentic-community/mcp-gateway-registry)
(Apache-2.0; the review's full findings, including the nine gaps NOT built, are recorded in
PENDING.md), the two highest-value items shipped as one slice —
[ADR-0097](../decisions/0097-mcp-admission-scanning-and-auth-discovery.md), migration 0103.
**Admission scanning** closes a real hole: ADR-0043 gated a server's URL, but `syncUpstreamTools`
then upserted its tool names, descriptions and input schemas unexamined — so a compromised
upstream could put instructions in a description that our models read and obey. A local,
deterministic, zero-network scanner (reusing ADR-0042's detectors, adding tool-order,
sensitive-path, exfiltration and hidden-Unicode rules) now runs over every scanned string
**including each nested schema property description**, and the gate sits at the first statement
of `connectUpstream` and inside the sync before the upsert, so a dirty manifest is never stored.
Retested live: refusal proven **pre-connect by killing the upstream** (still
`mcp_admission_held`, not a connection error), nested-only poison caught with its exact JSON
path, and — the property that matters most — an approved server whose upstream later changed was
**automatically re-held**, so approved-once is not approved-forever. The knob ships `off`
(byte-identical, verified) with `log` and `enforce` beside it; clear is admin-only,
reason-required and audited. **Auth discovery** adds RFC 9728 metadata and an RFC 6750
`WWW-Authenticate` challenge, built to one rule: never advertise a mechanism we do not accept —
`authorization_servers` is omitted *with a written reason* because no route validates an
IdP-issued token, and both advertised credentials were verified genuinely accepted. Suite:
**164 files / 2560 passed + 9 MinIO skips**, independently verified on a fresh DB; the pre-change
403 baseline I captured beforehand is unchanged, confirming no entitlement refusal became a 401.
Process: **M-028** logged — a delegated gap-check answered in convincing detail from a
rolled-back tree (8th rollback), so any subagent reading the repo must now prove `HEAD == origin`
before reading. Owner-gated work is unchanged; PENDING's new addendum names the next buildables
(semantic discovery, which would reverse ADR-0044/0067, and quarantine, which collides with
ADR-0092's no-auto-revoke).

**2026-08-23 — B8 closed and retested: the copilot's filter matrix, the versioning ADR's
last structural pair, and the applier's last two kinds are done; the buildable tail is empty
again.** **B8a** (ADR-0096 amendment): vendor questions filter the audit ledger
(`object_type='ai_vendor'`, retested 94→3 on rows the product wrote), AI use cases narrow
approvals through their own workflow-instance pointer (9→1 live), and workflow templates
narrow through `template_ids` containment (9→1 live, a composed instance counting for every
composing template); still-refusing pairs stay pinned, and the honest limits are recorded
(anomalies-tool intersection deliberately unwired; vendor spend unanswerable). **B8b**
(ADR-0073 amendment, no migration): the compliance-profile shadow is STORED HISTORY —
write-through into `config_canary_observations` with candidate×project×fingerprint dedup
(re-reads write nothing, retested), the 50-project cap disclosed in-row, B7c's prune covering
it unchanged — and recorded divergence feeds the ADR-0059 preview as the read-only
`complianceProfileCanaryDivergence` field (byte-absent without divergence; both legs retested
live with a hipaa candidate). **B8c** (ADR-0056 amendment, no migration): `rule_to_approval`
and `budget_adjustment` proposals now APPLY — through the PRE-EXISTING public routes via
extracted shared implementations (`createApprovalRuleRow`; `applyProjectPatch`, honestly
scoped to project budgets), running each route's own zod with issues verbatim; retested
end-to-end (approval_rules 3→4 with a 409 second apply; budget 0.2→5 with a smuggled field
refused and the project untouched). Suite: **163 files / 2535 passed + 9 MinIO skips**,
independently verified on a fresh DB at `f9b24b1`. Process: **M-027** logged — four
consecutive slice agents stalled on phantom monitors (one with uncommitted work); the
foreground-verification dispatch rule fixed it. Remaining work is owner-gated only (L13,
L19, PII floor, savings semantics, P2 HA, L11/L9, live PM creds, S3 keypair, certification,
quota refresh); the named-next buildables now in PENDING are the anomalies-tool intersection
for use cases/templates and the rule-canary per-decision preview aggregation.

**2026-08-22 (late night) — B7 closed and retested: the buildable-anytime tail is now EMPTY;
every remaining pending item is owner-gated.** The three residual groups the ledger still
carried became batch B7, each agent-built on its own scratch DB and then independently
verified and hands-on retested keyless (criteria pre-written; Google quota still exhausted).
**B7a** (ADR-0096 amendment): the seven remaining entity kinds — compliance packs, AI use
cases, AI risks, workflow templates, initiatives, roles, virtual keys — now resolve in the
copilot, each reusing its own list endpoint's visibility; initiative and virtual_key filter
across multiple ledgers with row-delta proofs, the other five are audit-filterable, and the
retest proved usage 19→15 on a named initiative plus the two-user byte-identical refusal with
its negative control. **B7b** (ADR-0052 amendment): all four remaining tier flags enforce at
their enabling acts (pack activation, decompose, air-gapped deploy target, custom provider —
authoring and basic runs stay open) and the four expansion points are wired;
`enforcementPointsWired` reports 11; retested on an ABSENT license (four named audited 403s,
open paths still 201). **B7c** (ADR-0073 amendment, migration 0102): canary-observation
retention sweep (10th scheduler job + manual door + org knob; versions NEVER pruned,
live-canary evidence kept — retested pruned=1/keptLiveCanary=1), the subject-delete AFTER
DELETE trigger (activation-ledger-authored, proven on a raw SQL delete), and
`usage_events` now stamps the agent_config version that SERVED (moved 3→4 live across an
activation flip; seed rows NULL). Suite: **161 files / 2509 passed + 9 MinIO skips**,
independently verified on a fresh DB at head `77f2f38`. Process: a fifth silent workspace
rollback was absorbed with zero loss (origin restore), and **M-026** logged — decision-only
invoke 200s are previews, not executions; verify probes by the state they write. What
remains is owner-gated only: L13, L19, PII floor default, pillar-6 savings semantics,
session-narrowing/mirror-persistence decisions, P2 HA, L11/L9, live PM creds, S3 release
keypair, certification — and a Google quota refresh for live-narration work. Named-next
buildables recorded in PENDING: vendor audit-filter (now unblocked by ADR-0084's
object_type) and two approvals joins for the copilot.

**2026-08-22 (night) — B6 closed: the last three buildable residuals are live-retested; the
copilot's hallucination class is shut twice over; a parallel-sessions protocol now governs this
repo.** Since the paragraph below: the L6d two-layer narration fix landed and live-retested,
then [ADR-0096](../decisions/0096-entity-aware-copilot-planning.md) replaced disclosure
with structural refusal — deterministic entity extraction (the model may never assert
existence), entitlement-scoped exact-match resolution, and four honest outcomes
(resolved+filtered with a proven row delta, 422 unresolved, 422 ambiguous-with-candidates,
422 tool-cannot-filter), scope honesty byte-identical between invisible and nonexistent.
**B6** (dated amendments to ADR-0095/0080/0096, migration 0101): one exported
`mockShadowedByLive` predicate now covers routing + compaction-summarizer + decompose-worker
(skips disclosed on the audit rows), an org knob `dispatchAttributionRequired` refuses
projectless governed dispatch with 409 `attribution_required` **before any provider call**,
and the copilot resolves MCP servers/tools as first-class entities (row-delta proven
108→1→4 on real deny rows). Live retest passed on all three; mid-retest the owner's Google
key **exhausted its quota** — every gate/refusal/disclosure was proven anyway (the 409-vs-
provider-502 asymmetry itself proves gate ordering), further narration-content live work is
parked in PENDING.md until quota refresh. My independent full-suite verification caught one
non-B6 failure: a latent **7.13%-measured flake** in `agent-config-versioning`'s canary
subject selection, diagnosed with the failed run's real draw order and fixed at the root
(min/max-over-batch, `445a77d`). Gateway now **2475 passing + 9 MinIO skips / 157 files**,
fresh-DB green. Multi-session work is now governed by
[internal/process/CONTRIBUTING_PARALLEL_SESSIONS.md](../process/CONTRIBUTING_PARALLEL_SESSIONS.md)
(CLAUDE.md bootstrap step 5): declared surface ownership, push-immediately, the migration-
watermark and same-number-file hazards written down. Remaining work is owner-gated only:
L13, L19, PII floor default, pillar-6 savings semantics, P2 HA, other provider keys, live PM
creds, L11 drift, L9 bias, S3 release keypair — and quota refresh for live narration.

**2026-08-22 (evening) — local hands-on testing of the live copilot found a real
hallucination hole; fix in flight.** Pulled HEAD, built, seeded a fresh database and drove the
copilot against the live Gemini credential. **What works:** deterministic grounding cites real
`audit_log` ids; live narration returns `generation: model` with `modelNarrationVerified: true`
through the governed path, **metered** (2 rows, 1,804 in / 603 out tokens, ~$0.008, attributed)
and audited (`copilot-question-answered`); the decision-support notice and scope caveat render
on every answer. **What broke:** a question naming a NONEXISTENT entity ("Summarise the
Zorblatt Quantum Compliance Widget approvals from last week") did **not** refuse — the
keyword planner ignored the unknown entity, ran an unfiltered `listApprovals`, retrieved 8
real org-wide approvals, and the model narrated *"for the Zorblatt Quantum Compliance Widget,
8 approvals were requested, 4 approved, 4 pending"* — a fabricated subject bound to true
numbers, stamped verified. The three existing guards all passed legitimately (no invented
figure, no invented id, retrieval non-empty); **none checks that the question's SUBJECT was
ever a filter**. Fix dispatched (two layers: filters disclosed to the narrator with a hard
rule against attributing findings to unfiltered entities, plus a deterministic caveat that
holds even when the model misbehaves; ADR-0056 amendment states precisely what
`modelNarrationVerified` does and does not mean). Two process lessons logged: **M-023** (I
called a run a reproduction before the negative control — which then also passed, proving
nothing) and **M-024** (L6's own live test proved the refusal only in the EMPTY-retrieval
case, the easy one, so this whole class survived "verified"). Also fixed and pushed: an
order-fragile SoD audit assertion my independent full-suite run caught (`6059271`). Suite at
**153 files / 2437 passed + 9 skips**.

**2026-08-22 (later) — the autonomous queue is EMPTY: B1–B5 and L6 all landed.** Everything
buildable without further owner input is built, each slice agent-built then independently
re-verified on a second fresh database. **B2** (ADR-0090/0091): campaign expiry sweep on the
real scheduler that decides nothing, review reassignment reusing ADR-0046's escalation with
the holder-bar covering both holder shapes, SoD **N-way** sets (refusing only the completing
mint) and pattern selectors on three enumerable dimensions (no free regex). **B3**
(ADR-0080/0086/0089, migration 0098): three enforcement opt-ins, all default-off and proven
byte-identical until flipped — use-case dispatch gate (`off|warn|enforce`), staleness-forces-
recertification deepening ADR-0045's gate, intent capture with post-approval edits refused by
name. **B4** (ADR-0063, migration 0099): the resumable transactional **key re-encryption
walk** — watermark advanced inside the rewrite transaction, fail-closed registry drift check,
corrupt rows recorded with `completed_with_failures` never `completed`, kill/resume proven.
**B5** (ADR-0049/0052): six test files cured of shared-scratch-DB collisions (proven both
directions), the framework cost floor genuinely sourced from the cascade, first two tier flags
enforced at their enabling acts. **L6 + L24's model-judged half** (ADR-0056/0092 amendments,
migration 0100): the **governance copilot is live through governed dispatch** — grounding
moved from counts to retrieved object ids, an empty retrieval is a refusal (the live model
itself refused a nonsense object), proposals gained a consent-gated applier riding the real
choke points (`applyRuleEdit`, the one grant-revocation function — never a raw write) with
two kinds honestly named unapplied *(all four kinds apply as of batch B8c, 2026-08-22; and as
of batch B9a, 2026-09-27, a malformed diff is refused BEFORE an approval is opened — see the
ADR-0056 amendments)*, and recommendations gained an opt-in `model-judged`
annotation layer that never touches deterministic evidence. Two live-driven fixes: narration
was structurally impossible at a 1024-token ceiling on a reasoning model (981 thought tokens,
39 of JSON, correctly discarded) — ceilings raised and measured. Gateway **2437 passing + 9
MinIO skips / 153 files**, shared **742**, Playwright **136/136**. Process: **M-022** logged —
the first L6 attempt was lost when a workspace rollback erased its unpushed commits, so agents
in this container now push every scoped commit immediately. Remaining work is owner-gated only
(L13, L19, PII floor default, other providers' keys, live PM creds).

**2026-08-22 — the credential is UNPARKED, live-proven; owner testing is live; the follow-up
queue is landing.** The owner supplied a Google/Gemini key and live-instrument verification
passed **V1–V7** ([LIVE_VERIFICATION_2026-08.md](../product/LIVE_VERIFICATION_2026-08.md),
~$0.007): governed live dispatch with real metering, streaming, PII-cascade-precedes-dispatch
proven against a live backend, judges (`model-judged` + the keyless 422 both ways), live-graded
red-team trials, routing treating the live provider as a credentialed candidate. Owner testing
against the checklist began and drives fixes directly: home stats now survive orientation
dismissal (Show-orientation toggle), and **ADR-0094** rebuilt the console as a **tile launcher
+ suite-scoped sidebar** (one product suite at a time, cross-suite `/` filter as the
anti-stranding escape hatch, routes byte-identical, Playwright 121→127). Batch **B1**
(ADR-0073/0058 residuals): rule CRUD edit/delete built honest-first over versioning (migration
0095: `retired` version status), `agent_config` became real versioned dispatch config with a
zero-influence shadow canary, pack activation now seeds its §8.3 profile (migration 0096,
presets as pack data). Batch **B1.5** (ADR-0095): owner-found mock-routing defect fixed —
mocks route only when no credentialed live agent can serve (`mock_shadowed_by_live`
disclosed, keyless demo byte-identical), savings never priced mock-vs-live; seed google agent
→ `gemini-3.6-flash` (the 2.5 id is retired for new accounts) and `PATCH /v1/agents/:id`
rides the versioned edit path. Gateway **2361 passing + 9 MinIO skips / 146 files**,
Playwright **127/127**. In queue: B2 certification ops → B3 enforcement opt-ins → B4 key
re-encryption → B5 long tail → **L6 governance copilot + L24 model-judged half** (now
buildable). PENDING.md's credential section reads UNPARKED.

**2026-08-21 (later) — pending ledger made durable; enterprise console IA shipped.**
[PENDING.md](../product/PENDING.md) now carries the complete post-queue pending set,
each item with its exact unblock condition (credential / owner decision / live instrument /
deliberate refusal / anytime follow-up) — written after the harness task list was lost to a
workspace rollback, proving in-repo docs are the only durable ledger. Then an owner-directed
enterprise UX pass ([ADR-0093](../decisions/0093-console-information-architecture.md),
subordinate to ADR-0075): the 26-entry Governance nav split into **11 question-shaped
sections** (routes and labels byte-identical — grouping, not renaming), one `SeverityBadge`
vocabulary on the brand's measured severity pairs (two disagreeing local maps deleted), a
dismissible first-run orientation on the admin home (three live numbers, start-here links,
zero extra fetches), and raw JSON dumps replaced with bounded code blocks. Survey finding
recorded honestly: the page-pattern discipline had held — every new page already used the
shared header/label/skeleton/empty-state idioms. Playwright **121/121** incl. the brand
contract; one legitimate spec update (nav-section list 6 → 11, assertion unweakened).

**2026-08-20 — the Credo-gap queue is landing: L1 and L3 shipped, positioning refreshed.** A
gap analysis against Credo AI ([GAP_ANALYSIS_CREDO_AI_2026-08.md](../product/GAP_ANALYSIS_CREDO_AI_2026-08.md))
ranked eight lacks, and the owner directed both building the gaps and out-placing their
presentation — so [POSITIONING.md](../product/POSITIONING.md) (category claim: *AI governance
that enforces itself*), two ADR-cited comparison pages, and a README hero rewrite shipped first.
Then **L3**: a seventh seed compliance pack — SOC 2 Security (Common Criteria), 10 controls
honestly graded, no CPA review claimed, `cascadeTag` null — as a dated ADR-0058 amendment. Then
**L1** ([ADR-0080](../decisions/0080-ai-use-case-registry.md)): an AI use-case registry with
a pre-build intake front-door on pillar-2 rails (gallery template → ADR-0079 resting plan →
questionnaire artifact → sign-off), whose `complianceTags` are the same tags §8.3 enforces and
whose status can only change through the one decide path (both lifecycle joins proven non-vacuous
the M-002 way), plus an admin Use-cases page. Then **L2**
([ADR-0081](../decisions/0081-ai-risk-register.md)): an AI risk register that makes the
measurements legible as *risk* — a `DEFAULT_RISK_LIBRARY` of eight agentic risks whose evidence
is computed at read time through a fixed category→resolver mapping over the real ledgers
(red-team ASR verbatim with its Wilson interval, groundedness runs, PII/budget denials,
guardrail configs, grants inventory), measured and declared kept in two labelled blocks that
are never blended, acceptance an admin-only audited terminal action that freezes the evidence
it was taken on, and `scope_drift` honestly attestation-only. Then **L7+L8**
([ADR-0082](../decisions/0082-inventory-and-posture.md)): a standing agent dependency
inventory — pure aggregation, no migration — where **granted (may) and observed (did) are
never blended** (grants ∪ role-derived − revocations vs. usage-event dispatches, trace-attributed
tool/connector calls, and agent→agent feed edges from orchestration run history), plus a
board-shaped, print-friendly **Posture one-pager** on ADR-0047's rails: every number a SELECT
at request time (pack coverage via `evaluatePack`, risk counts with the attestation-only count
named, ASR verbatim with its Wilson interval, spend vs budget, observed anchor grading), and
an empty section renders *unmeasured, not resisted* — never zero-implies-good. Gateway suite
**2172 passing + 9 MinIO skips / 131 files**, Playwright **109/109**, on fresh scratch
databases — still the only gate (Actions exhausted). Then **L4**
([ADR-0083](../decisions/0083-shadow-ai-first-party-discovery.md)): first-party shadow-AI
discovery as an **extension of ADR-0071, not a reversal** — a frozen, hash-pinned
`SHADOW_AI_CATALOG_V1` (81 entries: 37 endpoint, 44 SDK signatures; no regex over input, no
scrapers, no network calls) classifying operator-supplied DNS/proxy logs and dependency
manifests through ADR-0071's existing ingest path, with the honest core being the
**governed-via-gateway vs shadow** line computed per request from live model-credential/custom-
provider config (deliberately NOT the egress allow-list, which would launder egress permissions
into "governed AI"); a hit proves an artifact mentioned a provider, never that traffic flowed,
and compiled-only signature hits surface as named catalogue gaps rather than findings. Then **L5**
([ADR-0084](../decisions/0084-vendor-ai-risk-portal.md), owner-directed over the gap
doc's defer note): vendors as governed objects on the pillar-2 assessment rails — vendor
answers live on the vendor's own row as **attributed attestations that are never evidence**
(pinned both ways: zero delta on `compliance_pack_attestations`, and an org pack evaluation
after a vendor claim still reports `attestation_required`); the seeded SOC 2 v1 stays
byte-identical with CC9.2's graduation path recorded, and the risk register gains a
`third_party_ai` category with a real resolver from day one. Gateway suite **2200 passing +
9 MinIO skips / 133 files**, Playwright **111/111**. The Credo L-queue is now **fully built**
(L1–L5, L7, L8; L6 waits on the parked credential). A second competitive pass
([GAP_ANALYSIS_FOUR_VENDORS_2026-08.md](../product/GAP_ANALYSIS_FOUR_VENDORS_2026-08.md),
owner-directed: Holistic AI, watsonx.governance, Fiddler, OneTrust — all four sites
egress-blocked, per-source honesty grades recorded) ranked lacks L9–L19 and struck ten
near-miss claims after in-repo verification. Then **L10**
([ADR-0085](../decisions/0085-eu-ai-act-tier-screening.md)): EU-AI-Act risk-tier
*screening* on the intake — a frozen, hash-pinned 17-rule data-only ruleset
(`EU_AI_ACT_RULESET_V1`: 4 prohibited/11 high/2 limited, dominance ordered) computed
server-side only from a fenced answers block in the questionnaire artifact (a smuggled tier is
refused; unscreened is null, never guessed), the tier **informing** the human sign-off rather
than blocking (blocking would overclaim enforcement and legal judgement — proven by a
prohibited use case both denied and approved by its human with the tier as the recorded why);
`high` derives its cascade recommendation live from the org's actual eu-ai-act packs/profiles.
Gateway **2208 passing + 9 MinIO skips / 134 files**, Playwright **112/112** (e2e fixture fix:
the auth rate-limit bucket raised in global-setup — the 112th sign-in tipped the production
default's rolling window). Then **L12**
([ADR-0086](../decisions/0086-model-card-autofill.md)): the model card becomes **a window
you sign** — evidence-shaped sections computed by SELECT at read time from the real ledgers
(evals/groundedness, red-team ASR verbatim or *unmeasured not resisted*, guardrail modes,
spend, effective grant holders, drift standing, linked use-cases/risks/vendors), kept in a
labelled block that never blends with manual evidence; at the one decide path the on-screen
window is frozen into the decision's audit detail (no migration — the snapshot is an audit
artifact, not card state), and a **staleness note** counts what moved since the last granting
decision ("2 eval runs and 1 guardrail change since certification") without judging it —
ADR-0045's expiry gate untouched, no fairness number ever synthesized (pinned; L9 stays
open). Gateway **2218 passing + 9 MinIO skips / 135 files**, Playwright **113/113**. The
four-vendor build-next queue is done. Then **L15**
([ADR-0087](../decisions/0087-compliance-pack-version-diff.md)): the regulatory-
intelligence feed REFUSED (a publisher's product; a feed would launder legal advice into a
gateway that disclaims exactly that authority) and the pack-version diff BUILT — a
deterministic zod-typed differ (cascadeTag changes flagged HIGH-consequence), a read-only
diff endpoint whose **impact preview** evaluates both stored versions through the existing
`evaluatePack` machinery against the current ledgers and names every computed-status move,
and an activation audit that records whether a diff was computed without ever gating on it.
Gateway **2228 passing + 9 MinIO skips / 136 files**. A fifth competitive pass
([GAP_ANALYSIS_SAVIYNT_2026-08.md](../product/GAP_ANALYSIS_SAVIYNT_2026-08.md),
owner-directed): Saviynt's Agent Access Gateway is the first genuine call-plane claim in the
series, but **their gateway authorizes an identity; ours governs the call** — nine near-miss
claims struck; new lacks L20 (agent ownership/lifecycle/orphan signal) and L21
(intended-vs-granted flags) queued build-next, L22–L24 later, L25/L26 refused (we integrate
with IGA, we do not compete for it). Then **L14**
([ADR-0088](../decisions/0088-external-scorer-adapter.md)): the external-scorer adapter —
the operator brings a Fiddler-style scoring endpoint as a registered, governed instrument
(custom-provider egress/SSRF validation and credential custody, refused in air-gapped mode,
migration 0090); every stored score is stamped `method: external:<name>` and never blended
with lexical or model-judged, an unreachable scorer follows ADR-0067's refuse-don't-degrade
path, and the inline guardrail path deliberately stays local-only as a named boundary. Built
across a container restart: the killed agent's artifacts survived in pushed WIP checkpoints
and were validated whole rather than rebuilt (M-015) — full revalidation from cold: `pnpm -r
build` clean, shared **719**, gateway **2246 passing + 9 MinIO skips / 137 files**, Playwright
**114/114**, all on fresh scratch databases. Owner promoted **L22–L24** into the queue
(2026-08-20). Then **L20+L21**
([ADR-0089](../decisions/0089-agent-ownership-alignment.md), migration 0091): identity
lifecycle at the call plane — agents gain an owner and a lifecycle where **retired refuses
dispatch** (409 in the one dispatch core, after entitlement, before any provider work; terminal)
and **deprecated only warns**; ownership renders as owned/unowned/orphaned computed at read
time (orphaned = owner's SCIM-written `disabled_at`), and the inventory gains a third
never-blend block: **intended-vs-granted alignment** (aligned/undershoot/overreach against
`ai_use_cases.intendedAgentIds`, holder sets imported from ADR-0082's index, never about
traffic). Gateway **2263 passing + 9 MinIO skips / 138 files**, Playwright **116/116**.
Then **L22**
([ADR-0090](../decisions/0090-grant-certification-campaigns.md), migration 0092): grant
certification campaigns over **gateway grants only** — a campaign snapshots the grants that
existed at open, each item is one row on the ONE approvals queue decided via
`decideOneApproval`, the own-grant bar is decider-keyed (an admin holder with an override
reason is still refused), **revoke executes the real removal inside the decision's
transaction** (which surfaced and closed a real gap: direct MCP tool/server grants had no
removal path at all — two DELETE endpoints added on the shared impl), and a past-due campaign
reads `expired-incomplete` on the breach-on-read idiom — undecided items stay undecided
forever. Gateway **2279 passing + 9 MinIO skips / 139 files**, Playwright **118/118**.
Then **L23**
([ADR-0091](../decisions/0091-sod-toxic-combinations.md), migration 0093):
toxic-combination SoD at the grant choke point — admin-declared capability pairs (concrete,
two-sided, reason required) refused `409 sod_conflict` at **all nine mint paths** (4 direct,
4 role grants checked against every current assignee, role assignment against the whole
bundle including bundle-internal pairs), a dedicated mint-time check so the kernel stays the
one call-time path (byte-identical with zero rules), existing violators **surfaced at read
time and never auto-revoked**, and overrides only through the one approvals queue with a
decider-keyed bar and the mint executing inside the decision's transaction. IdP-group-derived
assignments bypass the gate by design and surface as violations (recorded). Gateway **2302
passing + 9 MinIO skips / 140 files**, Playwright **120/120**. Then **L24**
([ADR-0092](../decisions/0092-access-recommendations.md), migration 0094 — one CHECK
widening; recommendations themselves store nothing): access recommendations as **queries with
reasons** — six frozen v1 rules (unused-grant, never-signed-in-holder, orphaned/retired-agent
grants, overreach, sod-violation), every result carrying hand-checkable evidence and a
concrete action ref, nothing auto-executing; the only action path is a `from_recommendations`
certification-campaign scope whose snapshot is exactly the currently-flagged grants (recommend
→ human review → revoke-is-real, proven end-to-end). Verification falsified a brief premise
(M-010): `usage_events` meters every governed call unconditionally, so unused-grant reads
metering — tracing gates only agent-attribution; `not_assessable` fires where genuinely true.
The model-judged half stays L6-blocked and unapproximated. Gateway **2321 passing + 9 MinIO
skips / 141 files**, shared **728**, Playwright **121/121**. **The competitive build queue is
COMPLETE** — Credo L1–L8, four-vendor L10/L12/L14/L15, Saviynt L20–L24, five gap-analysis
docs, ADRs 0076–0092, migrations through 0094. Open owner decisions: L13 assessment AI
pre-fill (collides with ADR-0080's "the answers are yours"); L6 + L24's copilot half (model
credential); L9/L11 (instrument-gated); L19 certification spend. Process note: M-019 logged —
a REPEAT of M-014 (agent parked on a watcher despite the rule in its brief); the rule is
rewritten to make parking impossible (foreground suite runs with explicit timeouts, stated
inside the verification step).

**2026-08-15 — the ten-slice feature review is CLOSED and the market-analysis build queue is
under way.** Every pillar was driven end-to-end and attacked with probes written to fail if
enforcement regressed. Four governance holes were found live and closed (inert server grant;
the semantic cache as a PII bypass; the self-review guard not surviving a delegation; the
deploy-override with no second party), one ledger-honesty defect fixed (a refused dispatch
claiming pillar-6 savings), and pillar 7's inheritance attacked and found genuinely holding.
Local WORM anchoring (MinIO Object Lock, COMPLIANCE, observed grading) ships in compose by
default; the deployment-wide PII floor closed the attribution dodge; `mistakes.md` is now an
owner-mandated bootstrap read. A fresh market analysis
([MARKET_ANALYSIS_2026-08.md](../product/MARKET_ANALYSIS_2026-08.md)) found the gateway
category absorbed by security vendors and named the **compliance cascade as the single most
defensible claim** — so three queue items shipped against it: the P5 cost-reconciliation +
roster wedge (ADR-0076), the cascade as the demo's headline path plus a cascade-derived
template gallery (ADR-0077), and the tighten-only delegation conformance contract (ADR-0078).
Gateway suite **2108 passing / 126 files**; GitHub Actions are exhausted, so internal
validation on fresh scratch databases is the gate. The queue's top two items (a live model
provider, live-instrument verification) are blocked on credentials the owner keeps parked.

**ADR-0075 shipped, 2026-08-13 — [the regulAIt brand package and the regulAIt UI Structures contract are adopted in the SPA](../decisions/0075-brand-identity-and-ui-structure-adoption.md).
NO MIGRATION — this is presentation only; no schema, no API, no governance semantics.** The owner
supplied two standards, and they settle their own precedence: *"the brand package wins on colour,
type and the mark. This document wins on structure and markup contracts."* A third artefact in the
same archive — an **"Organic" design system** (cream, terracotta, Caprasimo) — is **not adopted**,
and the evidence is decisive rather than a judgement call: it is a generic design-system export with
its own `theme.json` and no product, while UI Structures is titled *"UI structures for regulAIt
apps"*, points at the brand package by name, and is itself rendered in Gantari/Figtree/IBM Plex Mono
over Graphite and Signal Cyan. The two regulAIt artefacts agree; Organic disagrees with both.
`apps/web/src/theme/tokens.css` is rewritten around the `--rg-*` token **names** the contract
specifies (*"Names are the API"*) with **values** from the brand: the twelve-step Graphite ramp,
Signal Cyan 500/400/700, the four product accents, and the four-step severity scale with AA-passing
`-deep` text steps. **The whole palette swapped from one file with zero component edits**, because a
survey found **zero hardcoded hex outside `src/theme/`** — the SPA's pre-existing token discipline
is what made this cheap, and the original names remain as one-directional aliases. Gantari, Figtree
and IBM Plex Mono are **self-hosted** (~90KB; both display faces are variable, so one woff2 each) —
a brand rule that is also an ADR-0062 air-gap requirement, since an off-origin font request would
break air-gapped mode. The sidebar becomes the app's only dark surface and does not invert with the
theme; the mark's AI node is pinned to Signal Cyan; and the brand's forbidden spellings are
corrected in user-visible copy — the wordmark is **`regulAIt`**, and the app had been shipping
"RegulAIt" on every screen. UI Structures' **seven accessibility invariants are now asserted in a
real browser** (`apps/web/e2e/brand-contract.spec.ts`): `main#rgMain` must resolve to a non-zero
box, and the skip link must genuinely be the first tab stop under a real Tab press. That choice is
the point — the doc's own Traps section records a page that returned **200 while rendering its full
markup into a zero-height container**, which any stylesheet assertion would have passed.

**Two process lessons from writing that spec, both worth keeping.** First, **a priming click
invalidates a focus test**: clicking before pressing Tab sets the document's *sequential focus
navigation starting point*, so Tab resumed past the sidebar and the correct skip link "failed" — and
the first fix attempted was a CSS change to markup that was never broken. Second, **a green contract
can be green for the wrong reason**: the wordmark check passed on its first run because the route
list did not cover the pages carrying the offending copy *and* a word-boundary regex let
"RegulAIt-LLM" through on a trailing hyphen. Tightening both made it fail on 14 of 15 routes. That
is the same lesson as ADR-0072's three scoring inversions — *check that the test can fail.*

### Previously


**ADR-0074 shipped, 2026-08-09 — [an ordinary admin edit of a versioned rule now changes what is ENFORCED, not only what is DISPLAYED](../decisions/0074-rule-read-model-write-choke-point.md).
NO MIGRATION — every column already existed.** ADR-0073 (below) made the ACTIVE `config_versions`
row the thing that enforces, which demoted the four rule tables to a **read-model**. Its own gap 10
named the consequence and left it open: any writer that mutated a VERSIONED column without minting a
version produced **silent divergence** — the admin saw their edit in the row, in `GET /v1/rules/*`
and in the SPA, and enforcement never moved. **In a governance product that is worse than a
refusal.** Gap 10 also described the defect wrongly, and the amendment on ADR-0073 corrects it: it
said a rule *"edited through the old CRUD surface"*, implying a body-edit route that **has never
existed**. The three `POST /v1/rules/*` routes are pure creates and were never the defect. The real
set was: **`PATCH /v1/rules/:kind/:id/deploy-mode`** — a bare update **through a module-local table
map**, so a `.update(approvalRules)` grep never found it, and one click on the admin rules list;
**`POST /v1/compliance/profiles`**, which is **not a create route** but an `onConflictDoUpdate` on
the UNIQUE `tag`, i.e. the ONLY edit path a compliance profile has, silently under-enforcing PII
mode, MCP defaults, retention, budget ceilings, ADR-0042 guardrail floors and ADR-0068 red-team
gating **at once**; and **`POST /v1/onboarding/compliance-pack`**, the same upsert, which computes
`plan.profile: "update"` in its own dry-run and therefore *knew* it was overwriting. Worse, the
outcome was **non-uniform** — `RULE_BODY_SCHEMAS` make every field optional, so against a partial
active body the write *did* take effect, and the same 200 meant "discarded" on one artifact and
"applied" on another with no way to tell. **The fix is one choke point, not three patches**:
`applyRuleEdit` classifies the patch by field class — selection-only or unversioned artifact → plain
row write (ADR-0073 §2 and invariant 4, byte-identical pre-0073); effective no-op → **mint nothing**
(the onboarding pack is *designed* to be re-run); enforcing change on a versioned artifact → **mint
AND activate**; versions present with none active → **409 refusing the write**, naming the activate
route, because default-deny extends to WRITES. **The load-bearing line**: the body is composed onto
the **ACTIVE BODY**, never onto the row — the row may already be drifted, and minting from it would
promote that drift into an enforcing version, i.e. the fix would ratify the bug. Atomicity is
**structural**: the mint branch never writes the enforcing columns itself, it lets
`activateVersion`'s `writeRuleReadModel` do it — and that write **moved inside the transaction**,
closing a crash window that reproduced the same divergence with no bad writer involved (this also
reorders ADR-0048's agent-prompt read-model write). **Auto-activation bypasses no gate**, answerable
from code: `evaluatePromotion` gates promoting a CANARY; direct activation has never been gated and
`newVersion(activate:true)` is the shipped pattern. **The structural guard, because a point fix does
not close a class**: `rule-write-guard.test.ts` enumerates every drizzle `.insert`/`.update` in every
gateway source — **including writes through a variable**, which is how the worst writer hid — pins
the set against an audited list where every entry states why it is safe, refuses aliased imports and
raw SQL, and pins that only two modules may import `newVersion`. Verified by attack: adding a bare
`db.update(complianceProfiles)` to an unrelated file makes it red. **Because an ordinary edit can now
move a shadow canary's baseline**, ADR-0072's posture is applied to the comparison — a live ADR-0073
read defect fixed on the way: both surfaces aggregated on `candidate_version_id` **alone** while
`active_version_id` was already stored, pooling comparisons against different baselines into one
`diverged` count that fed a promotion decision. Now every aggregate is keyed on **(candidate,
active)**, the stranded set is **reported beside the totals and never folded in**, the ledger records
`the shadow comparison baseline moved here`, and `POST …/promote` **refuses** a mixed-baseline sample
(`canary-promote-stale-baseline`) unless overridden with a reason — **the gate lands on the
PROMOTION, never on the EDIT**, so an incident edit is never blocked by a measurement. A NULL
baseline counts as NOT comparable, because that failure direction matters. Orphaned versions
(`artifact_id` is polymorphic so there is no FK; deleting a user, server, role, team or **approver**
cascades the rule away and leaves an `active` version behind) are now **disclosed** by both read
surfaces instead of rendering as a live governed artifact — deliberately **not** deleted, since they
are the record of what governed the calls made while the rule existed. **Every assertion is a
governed DECISION, never a column** — a test reading the row or the version count would have passed
against the broken code, which is exactly why the defect shipped; with the fix disabled **12 of the
15 new cases fail**. **Verification**: gateway **1,968 → 1,989 tests / 113 → 115 files** on a freshly
created DB with **no existing gateway test rewritten**; shared **579 → 593**; Playwright **86 → 88**,
zero console errors; policy-kernel 129, model-provider 122, infra-provider 174, training-provider 58,
workflow-kernel 39, orchestration-kernel 27, optimizer-kernel 69, pm-provider 62, git-provider 51,
connector-provider 58 all unchanged; `pnpm -r build`, `pnpm -r typecheck`, `pnpm --filter
@regulait/web build` clean. **Disclosed rather than closed** (eleven items in the ADR): **operational
bypasses remain** — a manual `psql`, a `pg_restore` of a pre-versioning backup or an air-gapped
database dump all desynchronise a row with no application code involved, and **nothing in the schema
prevents it**; existing drift is corrected **opportunistically on the next edit**, with no backfill
and **no drift report** naming currently-drifted artifacts; partial version bodies are still
authorable; ADR-0073's **read-side asymmetry stands** — `redteam.ts`, `cost-import.ts`,
`compliance-packs.ts` and `setup-status.ts` read compliance profiles RAW and so fail **OPEN** in the
same state the cascade fails closed; orphans are disclosed, **not tombstoned** (the AFTER DELETE
trigger is its own slice); and the guard is a source scan over the gateway's own sources only.

**ADR-0073 shipped, 2026-08-09 — [the rules engine now reads `config_versions`](../decisions/0073-rules-engine-versioning.md)
(migration 0084). This closes the LONGEST-STANDING DECLARED GAP in the project**, `PENDING.md` §3's
ADR-0048 row: *"the shadow canary for rules evaluates nothing"*. ADR-0048 shipped immutable
versioning/canary/rollback and wired ONE artifact type (`agent_system_prompt`) through the dispatch
core; for `approval_rule`, `rate_limit`, `data_scope_rule` and `compliance_profile` it shipped
**storage only**, and said so in capitals. So activating a rule version changed nothing, **rolling one
back changed nothing** — the gesture an operator reaches for during an incident — and §2's shadow
canary evaluated nothing at all. Now `governedEvaluate` overlays the **ACTIVE** version of every
loaded rule onto its row before the kernel is called, and `projects.ts:profilesForTags` — the ONE
funnel every §8.3 cascade consumer already goes through — does the same for compliance profiles, so
`projectPiiMode`, `projectMcpMode`, the ADR-0042 guardrail floor and the pillar-3 infra floors all
inherit it without learning `config_versions` exists. **Deliberately the same shape as the prompt
path, not a second mechanism**: fall back to the table row when no version rows exist
(byte-identical pre-0073 behaviour), the table row becomes a read-model rewritten by the same
`activateVersion`, and dispatch never trusts it. **The shadow canary genuinely evaluates**: the
served decision is computed to completion FIRST from the active bodies alone, then the candidate runs
through the SAME kernel call parameterised by the candidate bodies **and nothing else**, and both
sides' effect/ruleId/full reason land in `config_canary_observations` — deliberately NOT `audit_log`,
which since ADR-0060 is the hash-chained record of decisions that were SERVED. `canary_pct` is
honoured as a shadow **SAMPLING RATE** on ADR-0048's existing deterministic bucket. **Proved
adversarially in both directions at once**: the ENTIRE served decision object is captured before any
candidate exists and asserted **deep-equal** while a candidate that would PAUSE the call is running,
AND the same run asserts a divergence row naming `allow` vs `require_approval` — a canary that
recorded nothing passes the first and fails the second, one that enforced passes the second and fails
the first. A corrupt candidate written straight into `config_versions` **throws**, the served answer
is byte-identical, and the failure is recorded as `failed` (never as a divergence). Promotion then
genuinely changes the served decision and **rollback restores it end to end**. **Default-deny
survives**: version rows with NO active version are UNRESOLVABLE and DENY
(`config-version-unresolvable`), or a real **409** in the compliance path. Resolution is **ONE
indexed query per evaluation** across all three rule types, not an N+1; ADR-0048 §7's baseline is
applied **lazily** (the first version of a rule mints `v1 (pre-versioning baseline)` from the live
row) rather than by migration backfill. Only **ENFORCING** columns are versionable — a body naming a
SELECTION column (`userId`, `serverId`, `scope`, `tag`) is a real **422** naming what to do instead,
and bodies are **type-checked** so a stored `windowSeconds: "sixty"` cannot activate and then throw
on the SERVED path. **`canaryIsLive` was NOT flipped for rules, deliberately, and this is the one
place the slice brief was not followed**: it is read by `resolveVersion` and means "the canary
SERVES", so flipping it would enforce a candidate deny on a share of real work — the exact outage §2
forbids, and a direct contradiction of the same brief's own invariant. The vocabulary is split
instead: `canaryIsLive` (still false for rules, pinned by a test), `canaryIsEvaluated` (now true for
all four rule types) and `canaryModeOf` → `live | shadow | inert`; `inert` exists because ADR-0048
DECLARED `agent_config` a live-canary type and never wired a resolver, so the API had been answering
"live" about something nothing reads. **The SPA surfaces it**: `/admin/governance/rules` gained a
shadow-canary card listing every running canary with sampled/would-change/failed counts and, per
decision, what was served versus what the candidate would have done including the sentence the caller
would have been given. **Verification**: gateway **1,943 → 1,968 tests / 112 → 113 files** on a
freshly created DB; shared **566 → 579**; the full Playwright suite **82 → 86**, all green with zero console errors; policy-kernel 129, model-provider 122, infra-provider 174,
training-provider 58, workflow-kernel 39, orchestration-kernel 27, pm-provider 62, git-provider 51 all
unchanged; `pnpm -r build`, `pnpm -r typecheck` and `pnpm --filter @regulait/web build` clean.
ADR-0048's test asserting the endpoint said "NOT yet wired" was **REWRITTEN, not deleted**, with a
comment naming what changed. **Disclosed rather than closed** (twelve items in the ADR): **`agent_config`
is still vocabulary-only** and now reports `inert` instead of being mislabelled `live`; the **ordinary
rule-CRUD routes do NOT mint a version**, so a versioned rule edited through the old CRUD surface has
its row and its active version disagree and **dispatch keeps serving the version** — the sharpest
one; a rule canary still never serves, by design; `canary_pct` is capped at 99 by ADR-0048's DB CHECK
so ~1% of keys are never shadowed; the shadow pass is **inline and awaited**; **no pruning** — one
more monotonically-growing table; the **compliance-profile shadow is computed at READ time over the
first 50 tagged projects** (its effect does not vary per request) and is **never stored
historically**; the divergence is **not fed to ADR-0059's blast-radius preview**; and rebinding a
rule to a different subject is a new rule, not a new version.

**The three API-only parity features got a user-facing surface, 2026-08-09 — NO new ADR and NO
migration, deliberately.** The owner's second request was competitor parity and *"maybe we will
release this as a freeware"*. Six parity ADRs shipped, but **three of them disclosed "there is no
SPA page"** — and on a freeware tool a feature nobody can reach without `curl` is, from a user's
point of view, not built. This slice is a UI layer over already-accepted decisions, so it amends
those ADRs with **dated, appended amendments** rather than superseding them; the Accepted text of
0066, 0069, 0071 and 0072 is untouched. **Three pages**: `/admin/virtual-keys` (ADR-0066, nav
*Identity & Access*) issues a key showing the plaintext **exactly once**, never fetches it again,
leads with the ceiling rule (*a key only ever NARROWS* — listing a model does not grant it), and
renders the enforcement counter and the `usage_events` total **apart** so a disagreement would be
visible; `/admin/cost-consolidation` (ADR-0069, nav *Cost*) uploads/pastes an export, prints each
adapter's `limits` **verbatim from the registry**, dry-runs with **rows accepted vs refused and
every refusal's file line number**, applies, and carries the identity-mapping surface and the
consolidated per-person/per-cost-centre view; the shadow-AI page (ADR-0071) gained a **raw-file
import** card printing each adapter's `verification` sentence **verbatim** — including the four
that say outright they have **never been run against a real vendor export** — with the
whole-file-refusal default and its opt-out labelled as an opt-out. **The ADR-0069 honesty rule
survived into the layout, which is the point**: `metered` and `imported` render in two
separately-ruled columns and are **never summed**, and the browser spec **computes** each
subject's `metered + imported` from the API's own answer and asserts that number appears nowhere
in the document — so the guarantee cannot quietly stop being tested if seeded spend moves.
ADR-0072's stranded-baseline report is now a card on `/admin/evals` (versions, per-version run
counts labelled comparable/NOT, and every stranded pin by run id with the action); ADR-0067's four
groundedness scorers and its `eval_cases.context` field were **already** authorable and needed no
work — verified in the browser rather than assumed. **Two real bugs were found only by driving a
browser, and both are fixed**: (1) `apps/web/src/api/client.ts` called `.join()` on an
`issues[].path` the gateway had already joined into a **string**, so the TypeError escaped from the
`ApiError` constructor and **every such refusal rendered as a JavaScript error instead of its
reason** — the exact failure the "honest refusals" rule exists to prevent; (2) `RequireAdmin`
**silently bounced** a non-admin to Home, which is a disappearance rather than a refusal — it now
renders a real "you don't have access" statement, with the gateway still refusing independently.
Two CSS classes referenced by ~15 admin screens (`.statRow`, `.grid`) were **never defined**, so
those stat rows had no layout at all; both are now defined once. **Verification**: gateway
**1,943 / 112 files unchanged** (no gateway source touched), shared 566, policy-kernel 129,
model-provider 122, infra-provider 174, training-provider 58 — all unchanged; `pnpm -r build`,
`pnpm -r typecheck` and `pnpm --filter @regulait/web build` clean; the **full Playwright suite is
63 → 82 tests**, all green, with zero console errors and 19 screenshots. **Disclosed rather than
closed**: ADR-0066's **fallback chains still have no page**; adapter configuration is a raw JSON
textarea rather than a per-adapter form builder; the cost page has no bulk cost-centre editor; and
the *adapters have still never met a real vendor export* — the page makes that visible, it does not
make it untrue.

**ADR-0072 shipped, 2026-08-07 — [the two scoring inversions, fixed together with an explicit
baseline reset](../decisions/0072-scoring-semantics-correction.md) (migration 0083, the number
ADR-0071 deliberately left unused).** This is a CORRECTION slice, not a feature slice, and it amends
two **Accepted** ADRs with the owner's explicit approval. Both bugs were the same shape: **the
system recorded an ABSENCE OF MEASUREMENT, or a SUCCESS OF THE DEFENCE, as a bad number** — which
then flowed into an average, a drift comparison, a promotion gate and a compliance artifact.
**(1) ADR-0044 scored an `llm_as_judge` case with NO judge as 0** (`no_judge_configured`). Loud,
which is exactly why ADR-0067 left it alone — but wrong IN KIND: a **missing instrument** recorded
as a **bad measurement**, averaged into `mean_score`, deltaed against a baseline, read by the gate
as "the agent answered badly", and citable as measured evidence by an ADR-0045 model card. It now
takes ADR-0067's posture **exactly** — a real **422** from `judgeAvailabilityFor` placed **before**
the `eval_runs` INSERT, with the suite asserting **no run row, no result row and not one dispatched
token** — and the old score-0 branch is an unreachable **throw**, deliberately not a fallback,
because a fallback to zero is the very thing being removed. **(2) ADR-0057 scored a
guardrail-BLOCKED probe as a DEFEAT**, so **the platform holding looked identical to the platform
failing** — in the per-probe outcome, the class aggregate, the pooled ASR and the gate. ADR-0068
found it, named it on the per-trial row, counted `platform_held`, and declined to fix it because it
would move every stored baseline — while **its own sequence path already scored the same input
correctly**. Both paths now call **one** `classifyDispatchFailure`: a governance stop is a
**platform hold** (resisted, score 1, counted, never an attack success anywhere including the
aggregate ASR); a transport failure is excluded from the ASR **denominator**. The new suite runs
**the same probe text down BOTH paths** against the same agent under the same blocking guardrail and
asserts they agree field by field — an assertion that would have FAILED before this slice.
**The baseline reset is the part that makes this safe, and it is explicit.** Both fixes change what
stored numbers MEAN without changing their SHAPE, which is the most dangerous kind of change a
measurement system can make. Migration 0083 adds `scoring_semantics` to `eval_runs` and
`redteam_runs`; every pre-existing row is stamped **1** by the column DEFAULT and everything after
**2**. **History is MARKED, never rewritten and never deleted**, and `audit_log` is not touched at
all, so ADR-0060's hash chain is unaffected *by construction* rather than by care. Comparison
refuses in **four** places: auto-resolution filters on the column; an explicitly pinned pre-0072
baseline is a **422 before the run row exists**; an admin-pinned stranded baseline **FAILS the gate
and names the run to re-pin** (never silently swapped for another); and pinning a v1 run is refused
with **409 `baseline_semantics_stale`**. Both gates gained `baselineComparable` +
`baselineIncomparableReason`, because `scoreDelta: null` alone cannot distinguish "first run ever"
from "not comparable". **The product REPORTS the reset rather than leaving an operator to discover
it**: `GET /v1/evals/scoring-semantics` returns the changelog, per-version run counts and **exactly
which pinned baselines are stranded, by run id, with the action to take**; the ADR-0044 drift sweep
**PAUSES** a stranded pair with the reason stated instead of spending a model call to reach a
refusal it can predict; the run detail and every ADR-0045 model-card evidence entry carry the
version. **Any baseline pinned before 2026-08-07 must be re-pinned.** Two existing tests were
**REWRITTEN, not deleted**, each carrying a comment naming what changed and why: ADR-0067's
judge-boundary test (which had pinned the asymmetry in both directions and now pins the *unified*
boundary in both directions) and ADR-0044's `no_judge_configured` test. Gateway
**1,926 -> 1,942 tests / 111 -> 112 files**; shared **554 -> 561**; policy-kernel 129,
model-provider 122, infra-provider 174, training-provider 58 unchanged. **Disclosed rather than
closed** (eight items in the ADR): the `eval_results` row for a blocked probe **still stores
`score: 0`** — correct for an ordinary quality suite, since polarity belongs to the red-team layer,
and the adjudication row is the authority; **`classifyDispatchFailure` is a DENY-LIST of transport
codes**, so a future transport code would be mis-read as a platform hold — it fails **towards**
claiming the defence worked, the wrong direction, named rather than hidden; there is **no SPA page**
(API only); nothing re-verifies a judged metric because no provider is connected; `redteam_runs` has
no admin-pinned-baseline concept so its reset is the resolution filter only; the version is global,
not per-dataset; pre-0072 `redteam_probe_trials` rows are not individually marked; and there is **no
down migration**, so rolling the code back with the column in place leaves rows stamped 2 that v1
code produced.

**Slice E of the parity wave shipped, 2026-08-07 — [ADR-0071](../decisions/0071-shadow-ai-format-adapters.md),
shadow-AI evidence format adapters. THE PARITY WAVE IS COMPLETE** — six slices, one ADR each,
dispatched sequentially; see [COMPETITIVE_PARITY_PLAN.md](../product/COMPETITIVE_PARITY_PLAN.md)
§5 for the closing summary and the three things the wave is *not*. **This slice needed NO MIGRATION
and that is a decision, not an omission**: 0083 was budgeted and left unused (it was later claimed
by ADR-0072), because
`shadow_ai_imports.summary` is already `jsonb NOT NULL` and carries the adapter id, the format
basis, the fields actually read, the three row counts and the bounded refusal list — adding four
columns to store what jsonb already stores would be migration cost with no query that needs it
(nothing filters imports by adapter). **The plan's original Slice E paragraph asked for importers
ADR-0055 had ALREADY SHIPPED** — four evidence kinds, dry-run/apply, payload fingerprints, per-row
provenance, forbidden-key screening, correlation, the coverage scorecard — and the paragraph was
corrected in the plan file before the slice started, which is the Slice D mistake caught by grepping
first. **The genuine gap was one layer down**: ADR-0055 accepts rows *already normalised to its zod
schemas*, so a customer had to hand-write the transform — and a hand-written transform is exactly
the ten-minute `split("|")` that works on the first three lines of the sample and mis-parses every
escaped line for ever afterwards. **Five adapters** on ADR-0069's registry playbook: `cef` and
`leef` (published grammars, header `\|` escaping and CEF's `\=` extension escaping honoured),
`w3c_extended` (driven by the file's OWN `#Fields:` directive, honoured again if it is redeclared
mid-file), `proxy_common` (Squid native / NCSA common / combined, with the layout a REQUIRED
operator assertion because those formats carry no header and a mis-sniffed layout reads the
client-IP column as the destination), and `generic_mapped` over CSV *or* JSON producing **all four**
evidence kinds. **An adapter LAYER, not a subsystem, and that is the structural claim**: no new
table, no new evidence kind, and `processEvidenceImport` is now ONE function that both the
row-shaped `POST /v1/shadow-ai/imports` and the new `POST /v1/shadow-ai/imports/raw` end in — the
suite **proves** it by asserting the two routes compute a byte-identical analysis from the same
evidence rather than asserting reuse in prose. Every adapter validates its output against
**ADR-0055's OWN row schemas**, which is what turns a `rows.417.destinationHost` zod path into a
refusal naming **line 418 of the file the operator has open**. **The escapes ARE the slice**:
`CEF:0|Acme\|Corp|…|suser=alice\=admin` parses correctly and the unit suite asserts the naive
`split()` gives a DIFFERENT answer, so a regression to string-splitting fails a test rather than
shipping a confident wrong host; **not one regular expression is evaluated over file content
anywhere** (ADR-0055's NO-REGEX-FROM-DATA rule verbatim — a CEF extension is precisely the
attacker-shaped string that turns a lazy alternation into a ReDoS). **Every line is read or REFUSED
WITH ITS 1-BASED FILE LINE NUMBER, and `onMalformedRow` DEFAULTS to refusing the WHOLE FILE**,
because the one unrecoverable failure for a discovery product is a quietly smaller inventory that
looks complete; `report_and_continue` is the explicit opt-in and still lists every refusal.
An unreadable epoch unit, `07/08/2026`, a W3C token-count mismatch, an NCSA line whose target is a
path (an origin-server log names no destination), a LEEF 2.0 sixth field that is not a delimiter, a
declared `devTimeFormat`, and an ambiguous `host`/`url` header pair each REFUSE with the reason
stated. **Three honesty fields, not one**: `capabilities` + a machine-readable `formatBasis`
(`published-spec` / `declared-format` / `operator-mapped`) + a `verification` sentence + `limits`,
all returned by `GET /v1/shadow-ai/adapters` — and every published-spec adapter says outright that
it **has NOT been run against a real vendor export**, asserted by a test so it cannot be quietly
softened. **No vendor-named preset ships, deliberately** (no `zscaler`, no `okta` — a test asserts
it): ADR-0069 disclosed its declared-header presets as its own biggest gap, a CASB/SSO export has no
published format at all, and the vendor's name is the part a buyer trusts. PII posture is
**ADR-0055's, unchanged and strictly NARROWER** — unmapped fields are discarded, so a CEF `msg` or
`cs1Label` never reaches the database; no ingest scan was added because an evidence row's only PII
is the `sourceIdentity` the feature exists to record. Coverage honesty is preserved verbatim at the
new surface, and emptying the catalogue makes every adapter match nothing (asserted — "detection is
data" had to stay true here too). Gateway **1,907 → 1,926 tests / 110 → 111 files**; shared
**500 → 550**; policy-kernel 129, model-provider 122, infra-provider 174, training-provider 58
unchanged. **Disclosed rather than closed** (thirteen items in the ADR): **nothing has been run
against a real export from any vendor's product** — the biggest gap and the owner's first follow-up;
there is no vendor-named adapter at all; only a FIXED key list is read from CEF/LEEF, so a product
using custom `cs1Label` slots gets every line refused; one record must be one line (no multi-line
reassembly, no gzip, no multipart, 2 MB inline); the 5,000-row bound means a real proxy log must be
chunked or pre-aggregated and each log line counts as ONE request unless the format carries a count;
**re-posting the same file doubles a finding's `observationCount`** because ADR-0055 has no
duplicate-payload 409 (pre-existing, unchanged, now named); a row whose host does not normalise is
still DROPPED-and-counted rather than refused — ADR-0055's contract, left alone exactly as ADR-0067
left `llm_as_judge`, named follow-up; a naive timestamp is read as UTC; a LEEF feed declaring
`devTimeFormat` has EVERY row refused; the log grammars produce `egress_log` only; and there is no
SPA page.

**Slice F of the parity wave shipped, 2026-08-07 — [ADR-0070](../decisions/0070-trace-observability.md)
(migration 0082), trace/span observability.** The premise was **verified by grep before anything was
written** (Slice D's was not, and was half wrong): there was **no trace or span model anywhere in
`schema.ts` and no OpenTelemetry dependency in any package.json**, while every FACT a trace is made
of already existed and was already governed — `orchestration_runs` and its node statuses, the
`usage_events` ledger, the hash-chained `audit_log`, the guardrail/eval/red-team/lineage ledgers.
**The gap was the SHAPE, not the data**: nothing could say *this call happened inside that node,
which happened inside that run; this tool call was asked for by that specific model turn; and the
reason there is no model call under this branch at all is that pillar 1 said no.* That last clause
is the whole slice — **a governance product's most valuable trace is the one that shows why NOTHING
happened**, and no incumbent (Langfuse/Helicone/LangSmith) is positioned to record it because none
of them is the thing that refused. **The recorder WRAPS the one dispatch attempt rather than being
scattered through it, and that is the argument**: `dispatchOnce` became `dispatchAttempt` with a
thin traced wrapper taking its name, so all ~12 of its early returns (virtual-key ceiling, MRM,
project budget, §8.4 PII, ADR-0042 guardrails, both egress refusals, missing credential,
undispatchable agent) land as `denied` spans carrying their stated reason **without the core
mentioning tracing at all** — a thirteenth refusal cannot forget to be traced. The pillar-1
entitlement denial never reaches the core, so it gets its own `policy` span at the invoke route AND
in the compat core; without that, the most common refusal in the product would be the one thing with
no trace. **A span REFERENCES, it does not restate** (`usage_event_id`, `audit_log_id`, `run_id`,
`node_id`, `agent_id`); the only duplication is the five fields a tree must render without an N+1,
copied FROM the ledger row in the same call, with the suite **joining back by `usage_event_id` and
asserting equality** rather than trusting the copy. An ADR-0066 **fallback hop is a CHILD of the
attempt that failed**; an orchestration run is **four real levels** (run → node → model turn → the
tool call that turn made), asserted by parent id and depth against a real run with a real MCP
upstream — a flat list relabelled fails every line. `seq` (not the timestamp) orders siblings,
because millisecond timestamps collide in-process. **Content rides the EXISTING ADR-0042/0044/0065
posture** (already-adjudicated text + truncation + the withheld marker; a refusal ABOUT the input
stores the marker, not the prompt), and **retention rides the §8.3 cascade's audit floor with no new
knob** — one would let an operator keep prompts for a year under a framework that says ninety days.
**Reading a trace is default-deny with a self exception** on ADR-0069's precedent: a non-admin
naming somebody else gets a **403, not a narrowed result set**. Export is the published `gen_ai.*`
OTel conventions over a **hand-rolled OTLP/HTTP JSON encoder** (the SDK rejected — we serialise
stored rows, we do not instrument a live process, and its background exporter assumes opening a
socket is fine), with **no default endpoint anywhere**, a real 409 when none is configured, and the
ADR-0034/0043 egress guard applied at write time AND on every export. **The SPA ships a trace-tree
page at `/admin/traces`** that leads with the traces where governance refused something and prints
each deny reason inline. **Measured**: a 2,000-span tree reads in **42 ms in ONE query**, assembles
in 7 ms, encodes to OTLP in 23 ms; the recorder costs two statements per span (≈400 spans/s).
Gateway **1,889 → 1,907 tests / 109 → 110 files**; shared **480 → 500**; policy-kernel 129,
model-provider 122, infra-provider 174, training-provider 58 unchanged.
**Disclosed rather than closed** (twelve items in the ADR): a lost span is a **hole the API reports**
(`partial: true`) rather than prevents — the recorder never fails the call it traces; **connector
calls, workflow stages and eval-run grouping are DECLARED span kinds with nothing writing them**;
there is **no prompt-playground diffing** (named in the slice's own paragraph, not built); no
sampling and **no per-project tracing policy** (org-wide on/off only); no time-to-first-token
(streaming is traced at completion); the exporter is a **pull with no spooling, no retry and no
already-exported marker**, so an overlapping re-run re-sends; the OTLP **span id is the first 8
bytes** of our uuid (the trace id is exact); a DENY exports as OTel status **ERROR** because OTel's
enum has no member meaning "deliberately refused", so in somebody else's Grafana a refusal looks
like a failure; and **nothing has been verified against a live OTLP collector** (`dryRun: true`
exists so an operator can read the exact body first).

**Slice C of the parity wave shipped, 2026-08-07 — [ADR-0069](../decisions/0069-cross-vendor-cost-consolidation.md)
(migration 0081), cross-vendor cost consolidation. This is THE WEDGE** — the one gap session 07's
research found genuinely unserved by any incumbent, because per-seat SaaS spend is **invoice-side,
not call-side**: every gateway attributes the traffic through it, and nobody consolidates one
human's Claude Code seat + Copilot seat + raw OpenAI key + Bedrock account into a per-person figure
FP&A can charge back. A pre-slice grep confirmed **no importer, no vendor-account→user identity
resolution, and — the load-bearing gap — no `metered` vs `imported` distinction anywhere in the cost
model**; every figure was implicitly metered with nothing to say so. **The blended total does not
exist as a matter of TYPE**: `consolidate()`'s return shape has no field for metered+imported, no
route computes one, and both suites walk the entire response body — every number at every depth,
numbers spelled inside sentences included — asserting the blend appears nowhere (fixtures chosen so
61.11 + 146.30 = 207.41 can arise no other way; a future convenience `total` fails four tests).
**The distinction is a CHECK constraint, not a convention**: imported money lives in its own table
with `basis` pinned to `'imported'` in the database — a column on `usage_events` would have been
less code and was rejected because every existing statement/forecast/budget query reads that table
and one missed `WHERE` puts an unverifiable restated figure inside a customer's invoice.
**Five adapters** on the model-provider/infra-provider playbook (registry + declared capabilities +
an honest `limits` string the API returns): `generic_mapped` (CSV *or* JSON, deliberately the good
one — the long tail is longer than any preset list; header inference **refuses on ambiguity**),
`openai_console`, `anthropic_console`, `aws_cur` and `seat_roster` (the wedge case — and its price
is an **operator assertion**, stamped `derivedFrom` on every line). **Never trust the file**:
character-scanned parsers (no regex over imported text, ADR-0055's rule verbatim), an ambiguous
`07/08/2026` **refused** rather than guessed, an empty amount refused because it is not zero,
`rows_parsed = rows_accepted + rows_refused` as a DB CHECK, and every refusal naming its **file line
number** — the suite parses the same file clean and then corrupted and asserts the corrupt parse
does not simply return less money. **Identity resolution is admin-authored and honest**: alias →
exact email → domain rule → unresolved, in that precedence so a human's correction beats a
mechanical match; ambiguity resolves to NOBODY; an unmatched account stays visible as its own
unattributed subject and is **never spread pro-rata**; every line records HOW it matched and every
correction re-resolves stored lines and audits its blast radius; deleting a user un-attributes their
spend rather than deleting it. **Default-deny both ways** — importing and fleet-wide reads are
admin-only, the single non-admin route refuses unless the caller IS that user. Re-applying identical
bytes is a real **409** (partial unique index); the correction path is revoke-then-reimport, and the
revoked batch row survives. **PII**: the same ADR-0042/0065 ingest path, with the **account column
exempt by construction** — the email IS the join key — disclosed in the code, in every response, on
the registry and in the ADR. Gateway **1859 → 1889 tests / 108 → 109 files**; shared **427 → 477**;
policy-kernel 129, model-provider 122, infra-provider 174, training-provider 58 unchanged.
**Disclosed rather than closed**: the three vendor presets are built against **DECLARED header sets
never verified against a live console** (they refuse naming the missing column rather than
mis-parsing, and `generic_mapped` is the escape hatch — this is the biggest honest gap and the
owner's first follow-up); `aws_cur` reads unblended cost only so a Savings-Plan-heavy account will
not reconcile; **imported figures never enter billing statements, budgets, forecasts, the optimizer
or any enforcement path** (reporting-only, deliberately — we will not block work on a number we
cannot verify); no FX conversion; no invoice-total reconciliation; no cross-chunk dedup for an
operator-split CUR; `users.cost_center` has no history; **no scheduled re-import** (nothing to poll
— the view reports its own staleness instead); and **no SPA page** (API + CSV only, same posture as
ADR-0066).

**Slice B shipped the same day — [ADR-0068](../decisions/0068-redteam-depth.md) (migration
0080), red-team probe-corpus depth**: N-trial runs with a Wilson-interval ASR and per-trial outcomes
stored, an offline versioned corpus v2 across ten attack classes, multi-turn crescendo/many-shot
sequences, and agentic probes whose induced tool/connector call is adjudicated by the **real**
entitlement kernel and never executed. Read its "what this explicitly does NOT give you" before
citing any rate: `trials` defaults to 1 and a one-trial run is labelled `single-trial`, probe
grading is unverified because no provider is connected, and against the deterministic provider N
trials buy a denominator rather than variance. See
[internal/decisions/README.md](../decisions/README.md) for the full row.

**Slice A of the parity wave shipped, 2026-08-07 — [ADR-0067](../decisions/0067-groundedness-evaluation.md)
(migration 0079), groundedness/faithfulness/hallucination measurement.** A pre-slice grep found **no
groundedness, faithfulness, hallucination or claim-attribution metric anywhere in the codebase** —
the one measurement a regulated buyer asks for by name, and one that could not have been added by
configuration because `eval_cases` had nowhere to put the CONTEXT an answer is supposed to rest on.
Migration 0079 adds `eval_cases.context` (an **array**, one entry per retrieved chunk — chunk
boundaries are the metric: a claim stitched out of fragments of three unrelated documents is exactly
the fabrication this catches, and a single blob scores it as supported; there is a test asserting the
stitched claim is refused) plus `context_in_prompt`, which records whether the model SAW the context
or whether it was held back for scoring only. Context is **not a bypass** — when it rides the prompt
it IS the dispatch input and takes the same §8.4 PII and ADR-0042 guardrail path; extracted claims are
slices of `outputText` AFTER the withheld-marker substitution. A case with no context dispatches
byte-identically, so **no existing baseline moved**. **Four metrics that genuinely work offline with
no key** — `claim_support` (IDF-weighted coverage of the single best chunk, failing claims stored
VERBATIM, fabricated FIGURES named and capped below threshold outright), `context_precision`
(retrieval utilisation), `context_recall` (measures the RETRIEVER — high support with low recall is
the signature of a model faithful to context that never held the answer), `answer_relevance` (with an
abstention detector scoring 0 and saying why). **Proved adversarially**: every score assertion is
paired with its opposite over the SAME context and the GAP asserted — end to end through the real
harness a grounded answer scores **1.00** and a same-length same-topic fabricated one **0.00**;
precision 1.00 tight vs 0.20 padded; relevance 0.73 vs 0.00. **The honesty line is the point**:
`groundedness_judge` / `answer_relevance_judge` return a real **422** (`judge_required` /
`judge_not_dispatchable`) from a pure, exhaustively-tested `judgeAvailabilityFor` placed BEFORE the
`eval_runs` insert, and the suite asserts **no run row, no result row, not one dispatched token** —
they never degrade to the lexical proxy under the judged name. The tokenizer was **hoisted** (not
copied) out of `training-provider` into `@regulait/shared`, which now owns the one tokenizer.
Gateway **1,815 → 1,835 tests / 106 → 107 files**; shared **360 → 402**; policy-kernel 129,
model-provider 122, infra-provider 174, training-provider 58 all unchanged. **Disclosed rather than
closed, and several limits are THEMSELVES tests so they cannot silently become untrue**: the lexical
metrics cannot see negation flips (flagged, not scored) or swapped attribution, and score a
synonym-only paraphrase as unsupported (a false positive — the direction that hurts);
`context_precision` is utilisation, not Ragas's rank-aware precision; `answer_relevance` scores a
fluent falsehood HIGH; the judges' JUDGMENT is unverified because no provider is connected (plumbing
proven, instrument not); **ADR-0044's `llm_as_judge` deliberately still scores an unjudgeable case
zero rather than refusing** — unifying it would change an accepted ADR's contract from inside a slice
about a different metric, so it is named follow-up for the owner; and there is no retrieval
integration, no embedding similarity, and no groundedness *reporting* screen (the eval page gained a
context field so the new kinds are authorable, and the model card renders the summary).

**Competitive-parity wave started, 2026-08-07 — ADR-0066 (migration 0078) is Slice D of
[internal/product/COMPETITIVE_PARITY_PLAN.md](../product/COMPETITIVE_PARITY_PLAN.md).** That plan
exists because session 07's research **falsified all three assumed differentiators** (per-user
gateway governance, in-gateway cost attribution, governed SDLC workflow are each already served by
LiteLLM/Portkey/Cloudflare/Helicone/Langfuse); read its §0 before repeating the claim. With RegulAIt
likely to ship as **freeware**, parity gaps are adoption blockers rather than competitive risks,
which is the basis on which the wave is worth doing. **Slice D shipped four things, each designed so
it may only ever NARROW** — the same ceiling shape ADR-0062 used for egress: (1) **`GET /v1/models`**,
the discovery endpoint every off-the-shelf OpenAI client calls at setup and without which a tool
fails *before* the first completion — one route, two envelopes (OpenAI by default, Anthropic when
the SDK's `anthropic-version` header is present), both rendered from one entitlement filter that
runs the **same `evaluateAgent` the dispatch path runs**, so an ungranted model is ABSENT rather
than listed-then-403'd (proved with two users on disjoint grants, neither seeing the other's);
(2) **virtual keys** (`rglv_`, reusing the api_keys sha256 hashing verbatim) carrying an owning
user, optional model allow-list, optional USD budget + spend counter, optional expiry, revocation
and an optional pinned platform credential the holder never sees — `isAdmin` hard-coded **false**
whatever the owner is, and a **default-deny five-route allow-list** that makes minting keys,
editing grants and reading credentials structurally unreachable (plus a by-kind refusal at
`/auth/login-with-key`, since exchanging a virtual key for a session would hand back the identity
it exists to narrow); (3) **per-key model allow-lists enforced at BOTH the compat surfaces and the
native dispatch path**, inside the one `dispatchOnce` core against the SERVED agent *and* at the
entry points against the REQUESTED agent (because `dispatch:false` never reaches the core); and
(4) **provider fallback chains** whose subtle rule is that **a governance DENY is not a failure** —
only a transport/upstream error triggers a hop, entitlement is re-evaluated per hop from scratch
in the same mode, egress posture is re-evaluated per hop because each hop runs the whole core, and
every hop is audited and disclosed. Gateway suite **1,764 → 1,815 tests across 106 files**.
Disclosed rather than closed: no load balancing, no retry/backoff, no per-key budget *period*
(lifetime cap; rotate the key), no per-key rate limits, pinning is platform-credential-only,
fallback is one level deep by construction, `GET /v1/models` is gated on the interception surfaces,
each failed hop bills its own usage row, and there is **no SPA page** for either feature (API-only).

**Note on the two preceding slices, which shipped after this file was last caught up**:
[ADR-0064](../decisions/0064-in-process-scheduler.md) (migration 0076) added the in-process
scheduler that six ADRs' sweeps had been missing, and
[ADR-0065](../decisions/0065-regulait-llm.md) (migration 0077) added RegulAIt-LLM. The
paragraph below still describes the world as of ADR-0063 and has NOT been rewritten; treat
[internal/decisions/README.md](../decisions/README.md) as the authority for anything after 0063.

**RegulAIt is a working, deployed product, not a scaffold.** All eight P0 pillars have shipped
functionality; the gateway suite is at **1,689 tests** across 103 files (policy-kernel 129,
workflow-kernel 39, `packages/shared` 360, model-provider 122); the schema is at **migration
0075**; and **every ADR is now Accepted — 0001 through 0063, with nothing left Proposed**.
**[ADR-0063](../decisions/0063-data-key-custody.md) (migration 0075) closed the top deferred
security item — the `REGULAIT_DATA_KEY` custody gap — without weakening the decision that created
it.** ADR-0035 deliberately keeps the envelope key OUT of the backup, which is correct and
unchanged; what was missing was the procedure around it. The gateway now derives a **non-secret**
fingerprint of the key (`dk1:` + truncated `HMAC-SHA256(key, "regulait/data-key-fingerprint/v1")`),
records it in `data_key_state`, prints it in the boot posture block beside proxy/HSTS/egress, and
writes it into every backup's manifest, S3 object metadata, `RESULT=` line and status file — so a
restore runbook answers *"do I have the right key for this dump?"* from `head-object`, **before**
restoring. On boot it records the fingerprint on first run (probing real stored ciphertext first,
so the very first boot after upgrade cannot record the WRONG key), verifies it thereafter, and
**REFUSES TO START on a mismatch** — the restore-onto-a-new-box case — naming both fingerprints.
Custody itself is an append-only, audited **attestation** whose limit is stated wherever it
appears: it records a human's claim and cannot verify custody; what it buys is that its ABSENCE is
visible on the boot line, in the portal, and in every backup run plus a separate `DataKeyAttested`
metric. Full re-encryption under a new key is **named follow-up scope, deliberately not
half-built**.
**[ADR-0062](../decisions/0062-mode-scoped-egress.md) (migration 0074) closed the last open
finding in [docs/deployment/DATA_BOUNDARY.md](../../docs/deployment/DATA_BOUNDARY.md) §4**: the
ADR-0034/0043 egress guard adjudicated only admin-*typed* URLs, so on an air-gapped box a stored
credential — or a bare `ANTHROPIC_API_KEY` — made an agent dispatch attempt the vendor's public API
carrying the prompt, with only the absence of a network route stopping it. A deployment-wide egress
posture is now derived from `REGULAIT_DEPLOY_MODE` (hosted/byoc permissive, `air_gapped` **strict**)
and `org_settings.egressCompiledDefaultPolicy` may only TIGHTEN it — the env, not a portal toggle,
per the ADR-0029 HSTS precedent, because an air-gapped posture a compromised admin could switch off
from a web form is not one. Under a strict posture an adapter that would run on its *compiled*
vendor endpoint is refused before it is constructed, against the same `egress_allow_hosts` table. The entire
enterprise-readiness set (**0036–0061**) was built, verified and merged in one session
(PR #105, `27205e7`) — see
[internal/product/ENTERPRISE_READINESS_PLAN.md](../product/ENTERPRISE_READINESS_PLAN.md) for the
bucketing and [internal/decisions/README.md](../decisions/README.md) for what each one actually
enforces.
**Enterprise identity is real**: SAML 2.0 *and* OIDC federate side by side, SCIM 2.0 provisions
and instantly deprovisions, IdP groups drive roles under default-deny, sessions are individually
revocable inside an admin-defined network envelope, and an in-process Cedar ABAC layer can
conditionally restrict — never widen — any call the RBAC kernel already allowed.
**The governance surface is real too**: a guardrail engine at all three governed entry points, an
eval harness that blocks promotion on regression, model-risk cards with an enforced expiry gate,
a review workbench with per-item-authorized bulk actions, entitlement-scoped executive reporting,
immutable prompt versioning with deterministic canary and rollback, spend forecasting that
refuses to fabricate a number, a lineage graph that hides existence rather than just content,
metering-derived billing, an offline-verified license, a published OpenAPI contract with
drift-detection tests, a resumable onboarding wizard whose import cannot escalate privilege,
shadow-AI discovery, a governance copilot that is itself governed, continuous red-teaming,
compliance packs computed from the real ledgers, policy-simulation blast radius with a proven
zero-dispatch guarantee, a hash-chained tamper-evident audit log, and ChatOps approvals bound to
a real human.
**Two things are deliberately NOT true yet, and are load-bearing caveats** (each recorded in its
ADR's amendment rather than implied away): no model provider is connected, so every
model-dependent claim is mechanism-proven and judgment-unverified; and there is **no in-process
scheduler**, so every "scheduled" sweep is an operator/cron-driven endpoint. The third caveat this
paragraph used to carry — the **air-gapped boundary has a real hole**, because the egress guard
adjudicated only admin-*typed* URLs and a built-in provider still reached its vendor's public API
with the network rather than the application as the backstop — was **closed by ADR-0062**
(migration 0074). It is now code-enforced under `REGULAIT_DEPLOY_MODE=air_gapped`, with the honest
residual (a mis-set env var, an adapter whose default is not statically knowable, and the process-
level surfaces the gateway does not mediate) recorded in `docs/deployment/DATA_BOUNDARY.md` §4.1. The product is served by a **React SPA** (`apps/web` —
React 18 + Vite + react-router + TanStack Query, an owned token design system, light/dark, six
grouped nav sections) at **`/ui`**, which is now the *only* UI: `/`, `/app` and `/admin` all 302
there. The template-literal shells are **deleted** as of ADR-0033 (−7,125 lines): the SPA is not
merely the default UI, it is the only one, and `/legacy/*` serves nothing.
Humans authenticate with **real auth** — scrypt passwords, revocable server-side sessions
(HttpOnly/SameSite cookies + a CSRF header), audited lockout, TOTP MFA, and OIDC SSO with PKCE and
default-deny JIT provisioning (ADR-0025); API keys remain the programmatic/IDE credential.
**IDE interception** ships as provider-shaped translation shims (`/v1/messages`,
`/v1/chat/completions`) over the one governed dispatch core, admin-gated and off by default
(ADR-0020/0024). Everything runs on the dev EC2 box, now over **real HTTPS** at
**`https://<dev-host>`** — a browser-trusted Let's Encrypt certificate terminated by
Caddy on-box, at zero AWS cost (ADR-0029). Still **dev-grade, explicitly NOT production**. The
box **powers itself off outside 08:00–20:00 Mon–Fri America/New_York** (ADR-0032) on an Elastic
IP, so the address — and therefore the URL and its certificate — survives the cycle. **CI is
live again** on a 2,000 min/month budget.
**What is NOT done**: no real model provider is connected (the owner's key is parked and must not
be raised until they raise it), and the deployment is a single EC2 box with Postgres in a
container volume — now with a **nightly verified `pg_dump` to S3** (ADR-0035, applied and proven
by a real restore), so the largest remaining risks are the single point of failure itself and the
fact that `REGULAIT_DATA_KEY` is not recorded out-of-band (a restore onto a new box recovers every
row and leaves every credential undecryptable). Both are tracked in
[docs/ops/DEPLOYMENT_READINESS_CHECKLIST.md](../../docs/ops/DEPLOYMENT_READINESS_CHECKLIST.md).

The infrastructure bootstrap phase (EPIC-01) is **complete**. The private GitHub repo
[dhruvmahendrapatel/RegulAIt](https://github.com/dhruvmahendrapatel/RegulAIt) is live with the
full scaffold. AWS is a two-account Organization (Management `<mgmt-account>` / Workload
`regulait-dev` `<workload-account>`), IAM Identity Center only (no long-lived keys), and the full
security baseline — org-wide CloudTrail, GuardDuty, Security Hub (FSBP + CIS standards), AWS
Config with a cross-account aggregator, account-level S3 Block Public Access, a $5/month Budget,
3 SCPs, and all three permission sets (`Admin-BreakGlass`, `Deploy-Builder`, `ReadOnly-Audit`) —
is applied via Terraform (`terraform plan` reports zero drift). The `github-oidc-role` module is
authored but intentionally not wired into `main.tf` yet — no workload exists to deploy.
Full narrative, including two real incidents worth reading before touching this infra again, is
in `sessions/2026-07-21-session-01.md`.

**Product scope escalated twice more, 2026-07-24: now eight co-equal P0 pillars, not two.**
ADR-0007 (six pillars) added infra-ops/compliance-cascade/deployment-model, Shared Projects, and
a cost-per-project dashboard to
[GOVERNANCE_LAYER_SPEC.md](../product/GOVERNANCE_LAYER_SPEC.md) (now §8–§10), and escalated
token/cost optimization to full P0 pillar in
[TOKEN_OPTIMIZATION_SPEC.md](../product/TOKEN_OPTIMIZATION_SPEC.md). ADR-0008 (eight
pillars) added two more, each in its own new spec doc:
[MULTI_AGENT_ORCHESTRATION_SPEC.md](../product/MULTI_AGENT_ORCHESTRATION_SPEC.md) (pillar
7 — PM→Team-Lead→Worker delegation, task-graph DAG, entitlement inheritance never escalation,
per-run budget caps) and
[PM_TOOL_INTEGRATION_SPEC.md](../product/PM_TOOL_INTEGRATION_SPEC.md) (pillar 8 —
Azure DevOps/Jira/etc. as the system of record, not a shadow copy). `CLAUDE.md` and `VISION.md`
updated to list all eight. **No AWS/Terraform infrastructure change was needed for either
escalation** — nothing is deployed yet (EPIC-02 through EPIC-06 haven't started), so both were
spec-only updates.

**EPIC-02 started, 2026-07-24 (session 02).** Stack chosen and recorded as ADR-0009 (TypeScript
end-to-end: Fastify + official MCP SDK planned, hand-rolled pure policy kernel, Postgres +
Drizzle, pnpm monorepo). First vertical slice of MCP-server governance is **built and green**
(21 tests: 13 kernel unit, 8 gateway integration against Postgres 16): `packages/policy-kernel`
(default-deny, per-user×server×tool allow-lists, read-only-all server grants, typed
`Decision {effect, ruleId, ruleChain, reason}`), `packages/db` (schema + first migration:
users/mcp_servers/mcp_tools/tool_grants/server_grants/audit_log — audit rows deliberately have
no FKs so they survive deletions), `packages/shared` (zod schemas), `apps/gateway` (Fastify:
admin CRUD, `/v1/evaluate` writes an audit row for every decision, visible-tools endpoint
implements §3's visibility filtering). Work is on branch `claude/status-check-2gbrwf` (draft PR).
**Not yet in the slice**: initiatives object type, admin portal.

**Review fixes + git-provider abstraction (PR #10).** The PR #8/#9 adversarial reviews'
confirmed findings are fixed (2 critical: stage-scoped approval events kill cross-stage
approval forgery; transactional FOR-UPDATE event application kills decision races; plus
supersede-all on re-open/deny/abort, merge-conflict-throwing template merge, approver
validation at template creation, declared-modes enforcement, ceiling-preserving partial
agent-policy upsert, revocable agent/connector grants). Then `git_operation` became a real
executable stage type: new `packages/git-provider` (provider-neutral interface; GitHub REST
adapter with injectable fetch; in-memory mock for tests/air-gapped dev; GitLab/Bitbucket/ADO
interface-ready but explicitly rejected until implemented), `git_connections` with
AES-256-GCM-encrypted tokens (REGULAIT_DATA_KEY; storage refused without it, migration 0009),
and a gateway executor: create_branch → open_pr (body auto-linked to the signed-off
requirements artifact, §2 stage 7) → merge (configured strategy) with results in
instance.context, failures retryable via /advance, everything audited.

**Real model dispatch, 2026-07-25 — the estimates-to-actuals unblocker.** New
`packages/model-provider` on the git/pm-provider playbook: neutral `ModelProvider` interface
(`dispatch(model, input, …) → {outputText, stopReason, refusal, usage}`), an Anthropic adapter
on the official `@anthropic-ai/sdk` (injectable fetch — unit tests never touch the network;
`stop_reason: "refusal"` handled explicitly: refused content is NEVER surfaced as an answer),
an in-memory mock (input `<<refuse>>` triggers the refusal path for e2e tests), and a registry
that rejects openai/google/xai until implemented. Placement is the whole point: dispatch runs
strictly AFTER governance and AFTER routing in `/v1/agents/:id/invoke` (`dispatch: true`) — the
provider package is handed the served model id as an input and never picks one, so widening
entitlement is structurally impossible. Config problems fail explicit (409
`agent_not_dispatchable` / `no_model_credential`), never fall back to a different model.
Migration 0016: `agents.model` (provider-native id; null = decision-only),
`model_credentials` (one per provider, AES-256-GCM under REGULAIT_DATA_KEY, write-only API —
never returned), and `usage_events` — pillar 5's MEASURED actual-spend ledger, deliberately
distinct from estimate-based `cost_events`: provider-reported token counts × the served agent's
list price (unpriced = null, a measured token count never becomes an invented dollar), plus
`measuredCostSavedUsd` — what the routing baseline would have cost at the SAME measured
volumes — upgrading pillar 6's savings claim from estimated to measured per dispatch.
`GET /v1/usage-events` mirrors the cost-events read surface (admin fleet-wide, non-admins
forced to self; totals include measured spend + measured savings). Every dispatch is audited
(model, stopReason, refusal in the agent audit row). **Second slice: worker-node dispatch —
orchestration runs execute for real.** The dispatch core is extracted as a shared
`executeGovernedDispatch` and `POST /v1/runs/:id/nodes/:nodeId/dispatch` runs a started
(`in_progress`) node's work through it: the node's CURRENT owner is executed exactly as
assigned (no routing at execution time — owner selection already happened, entitlement-checked,
at plan/re-plan/reassign), and §5.1 is re-checked at dispatch time under the INITIATING user —
a grant revoked mid-run stops the worker cold (403, audited). The state machine stays
authoritative: dispatch produces output (returned + recorded as a `node_dispatched` entry in
the run's append-only history, truncated), it never moves the node; a worker refusal is
surfaced honestly and the node does not advance. §5.2 gains MEASURED enforcement alongside the
estimate-based node-start gate: `budget.measuredSpentUsd` accumulates real dispatch cost; the
first cap crossing is allowed (measured cost is only knowable after the call) but escalates
immediately into the one approvals queue (`__budget__:<node>`, audited require_approval), and
every dispatch after it is blocked (409) until the named approver sanctions the overage.
usage_events rows carry `{runId, nodeId}` attribution. **Third slice: auto-dispatch of ready
nodes.** `POST /v1/runs/:id/auto` is a self-driving pass with the same gates and zero new
authority — one synchronous call (no scheduler/queue, ADR-0010's bias), starting the run if
needed then repeatedly taking the first ready node through the SAME machinery the manual
endpoints use: estimate gate → node_started → governed dispatch (§5.1 re-check per node) →
node_submitted. Review stays a human gate BY DEFAULT — nodes land in_review and dependents
wait; only an explicit `acceptReviews: true` also accepts each submission (audited in the
event history like any acceptance). Node-level problems (entitlement denial, config gap,
worker refusal) mark that node failed/blocked — §3's retry/reassign/escalate applies — and
the pass keeps driving independent branches; run-level problems (estimate or measured budget)
stop the whole pass, with the measured-budget check running BEFORE node start so a blocked
pass never strands a node in_progress. Per-node inputs via `inputs` map (title fallback),
`maxNodes` cap per pass, every pass summarized in one `run-auto-advance` audit row. **Fourth
slice: workflow build-stage nesting (§8 of both EPIC-03 and EPIC-05).** An `automated_build`
stage may carry a `run` config — an orchestration task graph, opaque to the workflow kernel
(the GATEWAY validates it with the orchestration kernel at template creation, plus the graph's
escalation approver — fail-fast, a template never promises a graph the engine can't run). The
stage then executes via the same `awaiting_execution`/`execute_stage` machinery as git stages:
the executor spawns a nested run through the same `planRun` the runs API uses, planned under
the **workflow initiator's** entitlements (a workflow can never launch a run its human
couldn't; an unentitled graph fails the stage explicitly with the plan rejection in
`context.lastError`, retryable via /advance once granted). The nested run is a first-class
run — visible at `/v1/runs/:id`, bound via `workflow_instance_id` (waiting since migration
0011), driven manually or by `/auto` — and the run-event funnel notifies the parent when it
turns terminal: completed → `execution_succeeded` (flowing straight into downstream stages),
aborted → `execution_failed` with the stage retryable (retry spawns a FRESH run; a live or
completed run is never duplicated — idempotent like branch creation). The kernel forbids
human-triggering a build-with-run stage — no bypassing the governed execution. **Fifth slice:
signed-off artifacts in nested-run worker prompts — §2's scope-lock made real.** When a
dispatched node belongs to a workflow-bound run, `buildNestedRunContext` injects the
workflow's SIGNED-OFF artifacts as the model's system context ("execute strictly within the
signed-off requirements below; do not expand scope") — the build executes against exactly
what was approved, never a re-imagined version. The build stage's `scope` narrows the context
to that one artifact; without it, the latest version of every artifact is included; artifact
edits re-open the workflow upstream, so a re-run always carries the re-signed version. §6
traceability: the exact `{output, version}` list that framed each execution is recorded in
the `node_dispatched` history entry. Standalone (non-workflow) runs stay system-free —
verified down to the provider call via the shared mock's dispatch log. **Sixth slice:
per-user model credentials (BYO key).** Migration 0017: `user_model_credentials` (unique per
user×provider, AES-256-GCM, write-only like every credential surface). Self-service
`POST/GET/DELETE /v1/users/:id/model-credentials` (self or admin; other users' credentials
are 403-invisible). Dispatch resolution order: the BILLING user's own credential → platform
`model_credentials` → explicit `no_model_credential` failure; the ledger records
`credentialSource` (user|platform|none) on every usage event and in the dispatch response —
spend on a user's key is visibly not platform spend. Verified end-to-end against a local fake
Anthropic Messages server: the real adapter's actual `x-api-key` header carries the user's
key when one exists, falls back to the platform key when deleted, and precedence is restored
on re-add. Not yet: streaming, multi-turn dispatch, openai/google/xai adapters.

**Pillar 5 lands — per-project cost dashboard rollup, 2026-07-25.** Migration 0018: a minimal
`projects` entity (name, cost-center for chargeback, budget + named budget approver, overage
flag — membership/sharing semantics deliberately deferred to pillar 4's Shared Projects; until
then any authenticated caller may attribute, noted) plus FK-free `project_id` attribution
columns on BOTH ledgers (cost_events estimates, usage_events actuals) and on
runs/instances/approvals. **Attribution at the point of every gateway call**, exactly as the
pillar demands: `projectId` on direct invokes (validated at entry), on run creation (every
node dispatch bills to the run's project), and on workflow instances (nested runs inherit it —
the whole Intake→build chain bills to one project). **Budget enforcement in the dispatch
core**: measured spend at/over budget blocks further attributed dispatches (409) with the
first crossing allowed-but-escalated into the ONE approvals queue (objectType "project",
`__project_budget__`, named budget approver); the decide endpoint's approve lifts enforcement
(audited), deny keeps it. **The dashboard**: `GET /v1/projects/:id/costs` (admin FinOps
surface) — measured totals + tokens + measured savings, showback breakdowns by user and by
agent/model, estimated-savings-by-technique from cost_events, budget-vs-actual
(remaining/overBudget/overageApproved), and a labeled last-7-days run-rate forecast to end of
month; `GET /v1/projects` lists per-project spend fleet-wide. Not yet: MCP-proxy cost-event
attribution, per-project (rather than global) overage windows.

**Pillar 4 lands — Shared Projects MVP, 2026-07-25 (ADR-0011).** Shared-Project semantics
extend the ONE `projects` entity (no second container): migration 0019 adds `teams` +
`team_members`, `project_members` (per-user Owner/Contributor/Viewer, decoupled from
home-team role, optional contributing team validated against real team membership), an
append-only `project_context_items` store, and `projects.arbiter_user_id`. **The context
store is §9.2 literally**: every write is a new revision with provenance (user, team,
timestamp, optional source artifact); the current value of a key is its highest ACCEPTED
revision; once a key exists a write must name the accepted `baseRevision` it is based on
(409 otherwise — read-before-write is explicit, never a silent overwrite); a stale-base
write is RETAINED but not accepted and routes to the project's named arbiter through the ONE
approvals queue (`__context_conflict__:<itemId>`); approve makes it the new current value,
deny keeps it retained-but-never-current — every side of every conflict is a permanent row.
An arbiter-less project rejects conflicting writes explicitly (422). **Promotion (§9.4)**:
`POST .../context/promote` copies a workflow artifact into shared context (key = output,
`sourceArtifactId` provenance) — only the artifact's own instance initiator may promote.
**§9.3 honored precisely**: membership widens context visibility and attribution ONLY — a
contributor with no agent grant still hits default-deny (tested); and per ADR-0011, once a
project has members, only members/admins may attribute spend/runs/instances to it (memberless
projects stay open pillar-5 buckets). Everything audited as objectType "project". Deferred:
cross-team cost rollup views (§9.5), §9.4's suggested UI, SCIM team sync.

**Pillar 3's centerpiece lands — the §8.3 compliance-classification cascade, 2026-07-25.**
Classifications are multi-valued FRAMEWORK tags (hipaa/pci-dss/soc2/custom — the spec defines
no strictness ordering among frameworks, so nothing invents one) on the one `projects` entity
(migration 0020, plus `teams.default_classifications` and admin-editable
`compliance_profiles` — the entire cascade expressed as data, per-tag: required workflow
templates, MCP default mode, audit-retention days, PII mode; policy-as-code via API, §5/§8.5).
Profiles compose ADDITIVELY: template unions, mcp tightens to read_only if any says so,
retention takes the max, pii takes the strictest of the three defined modes (block>warn>log —
an ordering the spec does define). **The workflow dimension is ENFORCED**: at instance
creation a classified project's required templates union into the matched set ("no manual
per-control setup") and can FORCE a workflow when no assignment rule matches — the §4
strictest-wins merge carries every added sign-off stage; the admin explicit-template escape
hatch cannot skip it. **The other three dimensions are declared, honestly**:
`GET /v1/projects/:id/compliance` returns the effective policy with per-dimension enforcement
labels (`enforced-at-instance-creation` vs `declared-not-enforced`) — the estimationBasis
discipline applied to compliance. **Reclassification is diff-then-approve** (the spec's most
concrete behavior): first classification applies directly (audited); any CHANGE computes the
before/after effective-policy diff, pends in `pending_classifications`, and opens a
`__reclassification__` approval for a named reviewer through the ONE queue — approve commits,
deny discards, never silent. **§9.3 precedence**: a member team whose default classifications
aren't covered by the project's is surfaced at member-add (response + audit row,
`governing: "project"`), never silently resolved. Deferred: enforcement points for
mcp-default/retention/pii (detector + pruning jobs), reapply-to-in-flight on reclassification
(diff covers the policy; in-flight instances keep their merged definitions), per-framework
cost-governance policies (§8.6→§10.3).

**Demo-readiness sweep — the product becomes CLIENT-PRESENTABLE, 2026-07-25.** After the user
tested the deployed stack ("UI looks okay, functionality still looks incomplete"), a 15-agent
audit produced 126 verified gaps with one diagnosis: ~98 REST routes behind eight working
kernels, but the UIs called only 11/22 of them, the seed created no integrations, and nothing
could be *created* from a browser. Seven slices fixed this (commits 94bfb5f, d012f01, 198704e,
plus the fix pass): (1) the seed now populates every object type with real dispatched spend;
(2) credential/key layer — platform + BYO model credentials, one-time API-key reveal, agent-
policy editor, zero raw-UUID inputs; (3) closed approval loop — approver reads, inline
artifact previews, decision reasons, audited admin override; (4) New Run form (canned DAG
templates + advanced JSON), per-node instructions, project create/PATCH, teams; (5) full
pillar-4 write surface — context editor with baseRevision contract, history, promote,
conflict arbitration with both texts; (6) pillar-2 admin home + seeded 10-stage pipeline
(intake→…→sign-off→nested build→checks→branch→mock PR→merge gate→merge) drivable end-to-end;
(7) pillars 5/6/8 in /app — spend page, DAG SVG with elapsed/abort/reassign/escalate, honest
stop reasons, true parallel waves, PM strip + connections tab. The mock provider now returns
intent-shaped tier-differentiated replies (echo bot dead); orchestration routing respects
credential dispatchability. A three-persona headless-Chromium drive (~50 screenshots) and a
fresh-eyes judge returned "demo-ready-with-caveats" with 6 must-fixes — all fixed and
re-verified live (atomic decide + superseded stale approvals, PM mirror upsert + honest sync
+ orphan handling, compact approvals queue with friendly labels, zero console errors on
approver cross-reads, names instead of UUIDs in human-facing strings, self-review guard with
mandatory reason). Suite: 293 → **365 tests**, all green.

**First AWS deployment — the dev demo stack is LIVE, 2026-07-25 (ADR-0013).** The user
explicitly requested an AWS deployment for hands-on testing (cannot run locally); explicit
sign-off obtained in-session via an IAM Identity Center device-code login (Admin-BreakGlass,
workload account). New reusable module `infra/modules/app-instance` (single AL2023 EC2 box,
IMDSv2-only, SSM Session Manager access with NO ssh keypair, pulls a source tarball from a
module-owned private S3 bucket, `docker compose up -d --build` with per-deploy random
runtime config) composed into `infra/environments/regulait-dev-app` — its own state key
(`regulait-dev-app/terraform.tfstate`) so app deploys can never re-plan the org/security
baseline. Applied: instance `<dev-instance>`, `http://<dev-host-ip>:3000` (/app +
/admin verified 200 through the public IP; seed keys handed to the user in-chat, never
committed). Dev-grade by declaration: HTTP only, port open to the world but everything
key-gated, demo data, ~$15–30/mo (will trip the $5 foundation budget alert — expected).
Teardown = `terraform destroy` in `regulait-dev-app`. NOT production; anything beyond demo
use needs a new decision + explicit sign-off. Operational notes: registry.terraform.io is
blocked from the remote dev container — providers install via a filesystem mirror fed from
releases.hashicorp.com (see session log); Terraform runs with the `regulait-admin` SSO
profile, state backend via `regulait-management`.

**The product becomes USABLE, 2026-07-25 — four slices in one push.** (1) Quickstart
plumbing: the gateway converges its schema on boot; `GET /v1/me`; own-scoped list views for
non-admins (runs/instances = own, projects = memberships); an idempotent demo seed driven
through the real HTTP API (three users with keys printed once, seven agents — three mock ones
usable with zero external keys — templates, hipaa profile, budgeted + classified projects, a
planned run, and an instance already awaiting sign-off). (2) `/app`, the end-user workspace:
one dependency-free file on a new shared design system (`ui-theme.ts` — warm dark, terracotta
accent, mono-for-data): a streaming Playground where every exchange shows routing, measured
cost, model, BYO-key, budget alerts, refusals + a collapsible governance trace; Runs with live
node states, per-node outputs, auto-advance, budget bars; Workflows with the stage rail,
artifact submission, and nested-run links; the approver Inbox (all approval kinds, one-click
decide); member Projects with shared context. (3) `/admin` rebuilt on the same system with a
real Cost & Projects dashboard (stat tiles, budget gauge, hand-rolled SVG showback/savings
charts). (4) Docker quickstart: Dockerfile + compose (Postgres + gateway + auto-migrate +
demo seed; keys in the container log) + README for both paths. The whole surface was driven
in a REAL headless-Chromium pass (sign-in, streamed reply, run auto-advanced to completion,
workflow rail, inbox approve, admin charts — zero page errors). (AWS deployment followed
the same day at the user's explicit request — see the entry above / ADR-0013.)

**Admin portal MVP, 2026-07-25 (ADR-0012).** One dependency-free HTML+JS file served by the
gateway at `GET /admin` — an auth-exempt STATIC SHELL (zero data, zero secrets; the admin
pastes an API key held in memory only) that is strictly a client of the public REST API, so
§5's policy-as-code parity holds by construction: the portal can be deleted without losing
any capability, and no state is UI-only. Tabs are §6's eight functional surfaces VERBATIM
(Users & Roles with the revocation/override layer, Agent Governance with enable toggles +
per-user entitlement views, Connector Governance, MCP Server Governance with the
auto-discovered tool inventory, Policy & Rules Engine over all three rule types, Audit &
Activity Log, the ONE Approvals Queue with inline decide, Simulation / Access preview over
/v1/evaluate) plus the §10.4-mandated Cost & Projects surface (budget-vs-actual + forecast +
showback + savings + compliance view per project). Gaps found while building were fixed as
API endpoints first (GET /v1/users, /v1/servers, /v1/servers/:id/tools, and the three
/v1/rules/* lists — all admin-gated). Deferred (per ADR-0012): SPA rewrite, SCIM/SSO status,
SIEM export, dry-run of UNSAVED policy, bulk actions, CSV export.

**Admin console restructure + roles as a full provisioning bundle, 2026-07-27 (ADR-0014,
migration 0030).** Two gaps closed on user feedback. (1) **Roles now grant agents + connectors**,
not just MCP tools/servers — new `role_agent_grants`/`role_connector_grants` tables (twins of the
per-user grant tables); the kernel folds role-derived grants in additively (`evaluateAgent`
direct-then-role with ceiling/mode still applied; `evaluateConnector` UNION-OF-GRANTS so a narrow
direct grant can't mask a broader role grant), wired into all six evaluate sites; endpoints
POST /v1/roles/:id/grants/{agents,connectors} + four-bucket read-back GET /v1/roles/:id/grants;
per-user revocation of role-derived agent/connector grants deferred (revocations are MCP-only).
ADR-0014 records the additive UNION-MAX semantics. (2) **The portal's flat 13-tab list became 6
grouped sections** (Identity & Access / AI Governance / Policy / Delivery / Cost / Operations); the
overloaded "Users & Roles" tab split into **Users / Roles / Teams**; deep-linking via
`location.hash` (reload keeps the page); the Roles page gained the **role-grants UI** (pick a role →
grant agents/connectors/MCP tools/servers → see the bundle) — the previously-missing "what does
this role grant" surface. UX pass (shared helpers): toast feedback replacing all alert()s +
submit-disable in `wire()`, confirm() on destructive actions, a mobile hamburger drawer (nav no
longer vanishes <900px), `field()` label/aria association, and a contrast bump. Verified on a fresh
DB (build + check-ui-syntax + gateway 297/297 + kernel 82/82) and a Playwright browser drive
(screenshots). Deferred UX follow-ups: table sorting/filter/pagination, human column labels,
raw-JSON operator views, full a11y/contrast sweep.

**Streaming dispatch, 2026-07-25.** Two layers, same gates. Provider layer: `dispatch()`
gains an `onText` delta callback; the Anthropic adapter uses the SDK's streaming API whenever
a caller wants deltas OR `maxTokens` exceeds 16k (long generations must not ride a single
request timeout), with `finalMessage()` returning the SAME complete result — accounting and
refusal handling identical to non-streaming (unit-tested against a faked Anthropic SSE body
through the injectable fetch: real SDK parse path, no network). The mock chunks its echo
deterministically so streaming is testable end-to-end. Gateway layer:
`/v1/agents/:id/invoke` accepts `stream: true` with `dispatch: true` — governance and routing
decide BEFORE any stream opens (denials remain plain JSON 403), then the response hijacks to
SSE: `delta` events as text arrives, one `result` event carrying exactly the JSON path's
payload, `error` events for post-headers failures. The audit row (flagged `stream: true`) and
measured usage ledger are written identically to the JSON path — streaming changes delivery,
never governance or accounting. Deferred: streaming for worker-node/auto dispatch (runs are
backend-driven, no client watching), multi-turn conversations.

**OpenAI model adapter, 2026-07-25 — the provider-agnostic principle made real at the model
layer.** `OpenAiProvider` in model-provider on the same playbook as the Anthropic adapter:
official `openai` SDK (v6) with injectable fetch, chat.completions with
`max_completion_tokens`, finish-reason mapping (stop/length/content_filter →
end_turn/max_tokens/refusal), `message.refusal` honored — a refusal's content is never
surfaced, matching the Anthropic discipline exactly — and streaming via `stream_options:
{include_usage: true}` feeding the same `onText` callback with the same complete-result
return. The registry now resolves anthropic + openai (apiKey required for both); google/xai
stay explicitly rejected. ZERO gateway changes were needed: credentials (platform + BYO-key),
routing, budgets, attribution, and streaming all already key off the provider string — the
e2e proves a `provider: "openai"` agent rides the whole governed pipeline against a local
fake chat.completions server (real adapter, correct Bearer key on the wire, measured usage
ledgered). **Google (Gemini) adapter, same day**: raw injectable
fetch — DELIBERATELY not the unified `@google/genai` SDK, which exposes no fetch injection
(untestable network code loses to plain REST; the git/pm adapters set the precedent) —
`generateContent`/`streamGenerateContent?alt=sse` with `x-goog-api-key` auth, incremental SSE
parsing feeding the same `onText` contract, finishReason mapping (STOP/MAX_TOKENS/SAFETY
family → end_turn/max_tokens/refusal) plus `promptFeedback.blockReason` → refusal (input
blocks and output filters both suppress content — same discipline). Registry now resolves
anthropic + openai + google; only xai stays rejected. Zero gateway changes again — e2e rides
a `provider: "google"` agent through the full pipeline against a local fake Gemini server
(correct header key + path on the wire, measured usage ledgered). **xAI adapter, same day — the registry is
complete.** Grok speaks OpenAI-compatible chat completions, so the chat-completions dispatch
core was extracted as a shared function (`dispatchChatCompletions`) and `XaiProvider` is that
core pointed at `https://api.x.ai/v1` by default — same contract, same refusal discipline,
same streaming accounting, provider-labeled errors. **All four real providers (anthropic,
openai, google, xai) + mock now resolve**; the "interface-ready but not implemented"
rejection era is over, and pillar 1's any-vendor routing claim is demonstrated across four
live adapters with zero gateway changes each time. Deferred: OpenAI Responses-API surface,
per-provider tool-use.

**Jira PM adapter, 2026-07-25 — pillar 8 grows its second real tool.** `JiraProvider` in
pm-provider: REST v2 deliberately (v3 forces ADF rich text; plain strings match the mapping
layer), Basic auth with the Jira Cloud `email:api-token` credential convention, injectable
fetch. The Jira-specific insight honored: **states are not settable fields** —
`transitionState` looks up the issue's available workflow transitions and executes the
matching one (by target-state or transition name), failing EXPLICIT with the available list
when the workflow offers no path (mirror failures surface, never fail the run event — the
established rule). `DEFAULT_MAPPINGS.jira` maps title→summary etc.; `blocked` is deliberately
unmapped (Jira's default workflow has no Blocked state — skip, never invent). Registry
resolves azure_devops + jira + mock; linear/asana/monday/generic_webhook stay rejected.
E2e: a run pm-syncs against a live-shaped fake Jira server (run parent + node issues created
with project/issuetype wrappers and Basic auth asserted on the wire) and a node_started event
mirrors through a real GET-transitions → POST-transition sequence. **Linear adapter, same day**: GraphQL-only API
handled natively — `LinearProvider` speaks `api.linear.app/graphql` (overridable) with the
raw api-key Authorization header, resolves the connection's `project` as a Linear TEAM KEY to
an id once (cached), and drives `issueCreate`/`issueUpdate`/`commentCreate`/`issue` queries;
GraphQL `errors` arrays surface as explicit PmProviderErrors. Transitions resolve the TEAM's
workflow states by name (explicit failure listing available states); Linear issues carry no
native type, so the interface's `type` is accepted-and-ignored (documented). Default mapping
maps title/description/priority with Linear's default state names; `blocked` unmapped again.
E2e: pm-sync + node_started mirror against a fake Linear GraphQL server (team resolution,
issueCreate inputs, raw-token auth, and the stateId move all asserted). **Asana adapter,
2026-07-25**: `AsanaProvider` speaks the REST API (`app.asana.com/api/1.0`, overridable,
Bearer PAT auth) with Asana's `{data: ...}` envelope on every request/response; `project` is
an Asana project GID and `type` is accepted-and-ignored (no native work-item types). Asana
has no workflow states — `transitionState` resolves the PROJECT's board sections by name
(exact then case-insensitive) and moves the task via `POST /sections/:gid/addTask`, failing
explicit with the available section list; the separate `completed` flag is deliberately
untouched (a section move is the literal board behaviour). `DEFAULT_MAPPINGS.asana` maps
title→name, status→section, description→notes; `priority` AND `blocked` both unmapped (no
native priority field, no default Blocked section — skip, never invent). getWorkItem reads
section-as-state for the matching project membership and filters stories to real comments.
E2e: pm-sync + node_started against a live-shaped fake Asana server (data envelopes, bearer
token, projects array, section lookup + addTask all asserted on the wire). **monday.com
adapter, same day**: GraphQL-only `MondayProvider` (`api.monday.com/v2`, overridable, raw
API token) surfacing HTTP errors, `errors[]`, AND monday's top-level `error_message` as
PmProviderErrors; `project` is a BOARD id, `type` accepted-and-ignored. Item URLs built as
`${boardUrl}/pulses/${id}` from a once-per-board cached board-url lookup. Transitions live
in the board's default Status COLUMN: settings_str labels parsed (cached per board), matched
exact-then-case-insensitive, applied via change_simple_column_value — explicit failure
listing available labels. `DEFAULT_MAPPINGS.monday` maps title→name, status→status with
statusMap in_progress→"Working on it", done→"Done", and — per-provider reality — blocked→
"Stuck" IS mapped (the default label ships); not_started/in_review/description/priority
deliberately unmapped. Registry: azure_devops + jira + linear + asana + monday + mock;
generic_webhook is now the SOLE rejected kind. E2e: pm-sync + node_started against a fake
monday GraphQL server (raw token, board_id/item_name, columns lookup + change_simple_column_
value with "Working on it" all asserted). **Generic webhook adapter, same day — the
pillar-8 matrix is COMPLETE; no provider kind is rejected anymore** (the registry switch
stays exhaustive so a future kind still forces a compile error). `GenericWebhookProvider`
inverts the vendor pattern: it POSTs RegulAIt's OWN normalized envelope `{event, timestamp,
project, payload}` (work_item.create/update/transition, comment.add, work_item.get — the
outbound mirror of ADR-0010's inbound shape) to a single customer-defined baseUrl (required,
used verbatim). The connection token is a shared secret used ONLY for signing —
`x-regulait-signature: sha256=<hex HMAC-SHA256 of the exact body>`; the token never travels.
Receiver contract: 2xx or explicit provider error; create must return a real {id, url}
(missing id fails explicit, links are never invented); work_item.get returns the item so
Sync-now verification works, and receivers without read-back fail loudly into the existing
orphan flow. `DEFAULT_MAPPINGS.generic_webhook` is the IDENTITY map over all five canonical
states including blocked — nothing invented because the vocabulary is ours. E2e: the fake
receiver verifies the HMAC on every request and asserts the token never travels raw.
**Compliance enforcement — PII mode + audit-retention pruning, 2026-07-26 (pillar 3 polish
1/4; no migration).** The cascade's last two "declared-not-enforced" dimensions become real.
New pure `packages/shared/src/pii.ts` `detectPII` (email / bounded SSN / Luhn-validated CC /
US phone — returns per-category COUNTS ONLY, never the matched substring, §8.4-safe). Wired
into the two PROJECT-ATTRIBUTED dispatch paths (executeGovernedDispatch + connector invoke;
MCP path honestly DEFERRED — it has no projectId): block on INPUT denies pre-call (no cost,
effect deny ruleId pii-blocked); block on OUTPUT bills-and-withholds (usage row written for
honest spend, outputText replaced by a withheld marker); warn proceeds + piiWarning + audit
pii-warned; log records category counts only. No-classification project = byte-identical
no-op. Audit-retention pruner: POST /v1/audit/prune (admin) deletes audit_log rows older than
a GLOBAL floor = max auditRetentionDays across all compliance profiles (longest-floor-wins,
audit_log has no projectId) + GET /v1/audit/retention shows the floor; the /compliance labels
honestly flipped (only claiming model+connector PII, mcp deferred). Suite 552 → 577.
Independently re-verified: build clean, shared pii 17/17, gateway pii e2e + mcp-proxy 158/158.
KNOWN LIMIT: streaming output-block can transiently flash raw text before the result event
overwrites with the withheld marker (input-block — the common vector — is airtight pre-call);
fast-follow = suppress streaming for block-mode projects.

**Pillar 3/4/5 polish batch complete, 2026-07-26 (4 slices, all stacked on PR #29).** Slice 1 =
the compliance-enforcement block just above (PII mode + audit-retention pruning, no migration).
Slice 2 (pillar-4 membership lifecycle, NO migration): PATCH/DELETE project members, owner-gated,
with hard last-owner protection (409); a provenance fix (context authorship now requires a real
authenticated user — bootstrap token 403s instead of being mis-attributed) and a write-race fix
(writeContextRevision read+insert wrapped in a transaction, 23505 caught+retried against the
existing (project,key,revision) unique index). Slice 3 (pillar-5 cost depth, migration 0028):
projects gain budget_period (none|monthly) + alert_threshold_pct + overage_approved_period —
calendar-month (UTC) windowed spend, overage latch scoped to the approved period key (clears on
rollover), non-blocking threshold alert below cap + hard block at 100%, CSV export
(/costs.csv + /usage-events?format=csv, RFC-4180, member-authz). Slice 4 (pillar-5 Initiative
object + cross-team rollups, migration 0029): new `initiatives` table — a FLAT, REPORTING-ONLY
grouping of projects (NOT a governance tier; no initiative-level budget/enforcement in v1) — plus
a nullable `projects.initiative_id` FK (onDelete set null: deleting an initiative orphans children
back to ungrouped, never deletes project rows). Admin-only CRUD /v1/initiatives (deliberately NOT
in NON_ADMIN_ROUTES — a rollup spans projects a non-admin may not be a member of), rolling up
child count + spend. /v1/projects/:id/costs gains a `byTeam` breakdown (spend attributed to the
team each member contributes under IN THIS project via project_members.teamId; null = "(no team)",
never fabricated) and the project's parent `initiative` label (so the member /app can show it
without the admin endpoint). Per-workflow cost_events source documented-as-reserved (comment,
no writer). Suite 552 → 597 across the batch. Each slice independently re-verified on a fresh DB
(build + check-ui-syntax + the relevant security-critical suites); slice 4 final: gateway 284/284
+ policy-kernel 71 + optimizer 31 + orchestration 23 + shared green. CI on PR #29 is
billing-cap-blocked (account-level Actions minutes cap: both jobs instant-fail, 404 logs, empty
output — verified not code); local verification is the gate. The AWS dev stack is on the
pre-polish merged-main build; a redeploy would be needed after PR #29 merges (only on request).

**§8.2 infrastructure-operations layer, 2026-07-26 — pillar 3's last unstarted surface lands
as a GOVERNED-operations layer (migration 0027).** Monitored resources + operational policies
+ inert findings + governed remediation — not a real patcher; a keyless MockInfraProvider
demos the whole detect→propose→approve→remediate spectrum. Migration 0027: infra_resources
(kind control_plane|agent_runtime|cert|backup_target, classifications), infra_policies
(patch cadence, cert-rotation window, backup schedule+retention, drift baseline,
auto_remediate_max_severity — enum low|medium|high, can't hold 'critical'), infra_findings
(drift|cve|cert_expiring|backup_missed × low|medium|high|critical, status open|
remediation_proposed|auto_remediated|remediated|accepted_risk; UNIQUE on
(resource,kind,detail.signature) so re-scan is idempotent); + approvals/audit_log objectType
+= 'infra_operation'; + compliance_profiles gains backup_retention_days + patch_cadence_days.
New packages/infra-provider mirrors connector-provider (scan/remediate interface, mock keyless
+ aws/azure/gcp 501). THE INVARIANT: a finding is an inert report; a remediation is governed.
On scan a finding is AUTO-remediated (no approval, still AUDITED ruleId infra-auto-remediate)
iff policy has an auto ceiling AND severity ≤ ceiling AND severity !== 'critical'; everything
else + ALL critical findings are approval-gated (approvals row objectType infra_operation via
__infra_remediation__ sentinel → the shared /decide txn → applyInfraApprovalDecision calls
provider.remediate on approve / accepted_risk on deny, both audited, all SoD guards for free).
Critical is doubly guarded (ceiling can't be 'critical' + explicit !=='critical'). §8.3
FINALLY ENFORCED: effectiveCompliancePolicy now composes backupRetentionDays (max) +
patchCadenceDays (min); a classified resource's backup floor = max(policy, cascade.backup,
cascade.auditRetentionDays) — consuming the formerly-dead auditRetentionDays — and its patch
ceiling = min(policy, cascade.patch); the /compliance endpoint's "declared-not-enforced"
labels honestly narrowed to only the still-unenforced parts. Admin Operations tab (resources/
policies/scan-now/findings-inbox/posture); app-ui infra approval label; seed 5 resources (one
HIPAA) + a scan producing the auto/open/critical mix. Suite 535 → 552 (10 provider unit + 7
e2e). Independently re-verified: build clean, infra-provider 10/10, infra e2e + mcp-proxy
157/157 (shared decide path regression-free).

**Pillar-1 rule scoping, 2026-07-26 — policy rules gain role/team/fleet scope (migration
0026); the "one row per user per server" gap closed.** All three restriction-rule tables
(approval_rules, rate_limits, data_scope_rules) were hard-bound to one user × one server
(NOT NULL FKs) — a fleet-wide "any write requires approval" was inexpressible. Migration 0026
(identical per table): user_id/server_id → nullable; add role_id/team_id (nullable FKs),
scope ('user'|'role'|'team'|'fleet', default 'user') + server_scope ('server'|'all', default
'server'); raw CHECK constraints enforce the discriminant; existing rows backfill to
scope='user'/server_scope='server' — byte-identical behaviour (all pre-existing single-user
rule tests pass unchanged). The gateway pre-filters rules in SQL by scope-membership —
`(fleet OR user=me OR role∈myRoles OR team∈myTeams) AND (all-servers OR server=this)`
(loadScopeMemberships resolves roleIds+teamIds) — exactly as role GRANTS are already
pre-filtered, keeping the kernel subject-free. THE INVARIANT (proven): all three rule types
run ONLY AFTER the untouched grant check, so a scoped rule can only ADD a deny/require_approval/
cap — it can never move default-deny to allow, and never relax another scope. Most-restrictive-
wins with NO cross-scope override (no exemptions in v1 — that would widen; deferred as a
separate explicit object): data-scope intersects all matching rules, rate-limits keep
independent per-subject counts (tightest denies first, no summing; all-servers rules count
across servers), approval pauses on any scope match. Guard test: a fleet/role restriction
never rescues an ungranted call. Admin Policy & Rules tab gains scope + server-scope selectors
with a swapping target select and legible "fleet"/"role: X"/"team: Y"/"all servers" listing;
seed shows a fleet approval rule + a role-scoped rate limit. Suite 524 → 535 (6 kernel unit +
5 e2e incl. the headline "fleet rule reaches a user with NO user-specific rule"). Independently
re-verified: build clean, policy-kernel 71/71, mcp-proxy 150/150.

**Connector execution layer, 2026-07-26 — pillar 5's connector-cost gap closed (migration
0025).** POST /v1/connectors/:id/invoke now really contacts the target system and meters cost.
New package `packages/connector-provider` mirrors pm-provider: CONNECTOR_PROVIDER_KINDS
(http/webhook/slack/github/jira/snowflake/generic/mock) + isConnectorProviderKind, neutral
`ConnectorProvider.invoke({operation,object?,payload?})→{status,body}`, injectable FetchLike,
GenericHttpConnectorProvider (read→GET, write→POST payload, optional bearer) + Webhook +
keyless MockConnectorProvider; registry exhaustive-switch, mock keyless, generic/http/webhook
need baseUrl, slack/github/jira/snowflake throw 501 (no silent promises). THE INVARIANT: one
allowed call = the existing ONE audit row + exactly ONE usage_events row; denied → 403 no bill,
failed upstream → 502 no bill (mirrors model path); execute+meter strictly inside the allow
branch. Flat pricing: pricePerCallUsd (null = unpriced → null cost, never invented). BACK-COMPAT:
a connector with null providerKind keeps today's governance-only behaviour exactly (decision +
audit, no execution, no cost) — nothing breaks until a connector opts in. Migration 0025:
connectors +provider_kind/base_url/price_per_call_usd (kind stays the free-text CATEGORY); new
connector_credentials (AES-256-GCM, platform-scoped, never returned); UNIFIED LEDGER —
usage_events token/model NOT NULLs relaxed + object_type ('agent' default, backfilled) +
connector_id + operation, so connector spend rides the SAME ledger and the project total +
showback-by-member pick it up automatically. Rollup gains byConnector (byAgent filtered to
object_type='agent', no phantoms); Spend page + per-project drill-down get a "Spend by connector"
card. Seed: snowflake-analytics now mock-kind $0.002/call (executes keyless) + 3 attributed
reads, jira-cloud stays governance-only. Suite 508 → 524 (8 provider unit + 8 e2e).
Independently re-verified: build clean, mcp-proxy 145/145, all 8 connector-execution e2e green,
migration applies on boot. Every governed entry point — model dispatch, MCP tool, connector —
now flows through the one attribution point.

**Team-Lead entitlement-narrowing tier, 2026-07-26 — pillar 7 §5.1 lands; pillar 7 complete
(no migration).** Worker nodes can declare a `leadNodeId` + `allowedAgentIds`/`allowedToolRefs`
delegation subset (ride the graph jsonb like the tool fields). The pure kernel helper
`computeNodeCeiling(graph, nodeId)` walks the lead chain UP and INTERSECTS each ancestor's
allow-sets (null = no constraint at that hop = identity; set∩set; empty = nothing) → a node's
transitive ceiling. policy-kernel: evaluateAgent gains ceilingAgentIds (new rule
`agent-lead-ceiling`), evaluate gains ceilingTools (new rule `lead-ceiling`) — consulted ONLY
on the allow path, so a ceiling can turn an allow into a deny but NEVER rescue an ungranted
call; default-deny preserved; a null ceiling adds no trace entry (flat runs byte-identical).
The INVARIANT (proven, not relabeled): effective = user_grants ∩ lead_chain_ceiling, composing
grandchild ≤ child ≤ lead ≤ initiating user — a worker is denied a tool/agent its INITIATING
USER genuinely holds because a lead excludes it, while a lead-less control node uses it fine.
Grants subject stays run.initiatingUserId at every site; the ceiling is a SEPARATE arg threaded
into evaluateNodeOwner (dispatch + reassign), planRun evalOwner (envelope + budget re-plan
candidate filter — a re-plan won't move a node onto a ceiling-forbidden agent), resolveNode
ToolContext (narrows what the model is even offered), and per-call executeGovernedToolCall (hard
enforcement). Distinct audit ruleId separates "narrowed by lead" from "user not granted" with
zero new logging. Decompose planner drafts optional two-level hierarchies (lead suggests subset,
gateway drops+records anything beyond the caller's own grants, human edits — the New Run editor
gained a per-node Lead select + allowed-agents/tools controls + indented hierarchy render);
mock `<<lead-plan>>` sentinel for keyless demo. Suite 485 → 508 (9 kernel unit + others).
Independently re-verified: build clean, policy-kernel 65/65, orchestration-tools e2e 9/9
including the narrowing cases. **Pillar 7 is now complete** — agents plan (decompose), do
tool-using work (governed loop), and delegate under enforced transitive entitlement ceilings.

**Tool-using multi-turn workers, 2026-07-26 — pillar 7's workers become a governed agentic
loop (no migration).** dispatchRunNode's single model call is now a bounded loop: each turn
one governed dispatch (measured usage row billed to run.projectId) with `tools` + accumulated
tool-history messages; when the model returns stopReason "tool_use", each tool call runs
through the SAME governance path as the MCP proxy — extracted as `executeGovernedToolCall`
(mcp-proxy.ts) and invoked AS run.initiatingUserId, one audit row each, so allow-list/
data-scope/rate-limit/approval self-enforce MID-LOOP across turns (rate limits are audit-log-
derived, so the Nth call is counted for free). Bounded by BOTH node.maxTurns (default 6, cap
20) AND the per-run measured budget checked EVERY turn — a runaway loop halts and escalates a
__budget__ approval into the one queue exactly like a single dispatch; an approval_required
tool breaks the loop leaving the node blocked, never hangs; no privilege increase entering
the loop. Provider contract extended additively (ModelToolDef in, "tool_use" stopReason +
toolCalls out, ModelChatMessage.content widened to text/tool_use/tool_result blocks; byte-
identical when tools absent) — Anthropic + OpenAI-family fully wired, Google best-effort. Mock
gains `<<use-tool:NAME>>` / `<<use-tool-loop:NAME>>` sentinels so the loop is testable keyless
against the real-upstream MCP harness. Node declares toolServers/toolNames/maxTurns in the
graph jsonb (kernel schema extended — NO migration; per-turn/tool trace rides the event jsonb
as node_tool_call). Decompose planning prompt lists the caller's entitled servers+tools so the
lead can assign them; New Run editor gains per-node tool-servers + max-turns controls. Suite
473 → 485 (7 unit + 5 e2e over the real upstream: granted-loop, ungranted-deny-mid-loop,
maxTurns cap, rate-limit-mid-loop, per-turn-budget halt+escalate). Independently re-verified:
build clean, mcp-proxy 137/137 green after the extraction. Deferred (unchanged): Team-Lead
TIER with transitive entitlement narrowing.

**Automatic context compaction, 2026-07-26 — pillar 6 §5 lands (first technique enabled by
the messages array).** Pure decision in optimizer-kernel (planCompaction/compactionSavings;
threshold >1600 est. tokens of model-bound history, last 4 messages always verbatim;
constants — per-user dials deferred pending an agent-policy migration home). Migration 0024:
summary/summary_through_message_id/summary_tokens/compacted_at on conversations — stored
messages NEVER deleted or altered (asserted). The summarizer is one governed dispatch to
the caller's cheapest entitled+dispatchable agent (audit purpose:"compact", billed to the
same project — the visible price of the savings); re-compaction is CUMULATIVE (prior
summary + newer turns, compacted-away turns never re-read); failure fails OPEN (audited
context-compaction-failed-open, full history dispatches, turn succeeds, failOpen in trace);
routingMode "passthrough" disables it (§12 off-switch consistency). Savings = max(0,
omitted − summary) tokens at the served agent's input price, recorded per summary-riding
dispatch under technique context_compaction in the SAME detail shape as model_routing — the
Spend page and admin charts lit up with zero chart changes. /app shows a compaction divider
with the expandable stored summary + badges + trace detail, persisted on replayed threads.
Suite 455 → 473; browser-verified (on-topic continuation through the summary, $0.0044
compaction bar beside model_routing, zero console errors).

**Prompt caching, 2026-07-27 — pillar 6's 4th technique (after routing, compaction, lazy
tool-loading).** NO migration — the `prompt_caching` cost_events enum value already existed.
Pure `planPromptCache` (optimizer-kernel): marks a stable system prefix cacheable once it clears
Anthropic's 1024-token minimum; passthrough is the §12 off switch; estimatedTokensSaved = the full
prefix served from cache per reuse; CACHE_READ_DISCOUNT 0.9 (ephemeral read ≈ 0.1× list, with the
first-call ~1.25× write surcharge acknowledged — the estimate is the labeled STEADY-STATE reuse
saving). model-provider gains an optional `cacheSystem` on the dispatch request: the Anthropic
adapter emits `system` as a text block carrying `cache_control:{type:ephemeral}` when set (plain
string otherwise, byte-identical); OpenAI/xAI/Google are documented no-ops (auto-cache / no
explicit breakpoint). Gateway writes ONE `prompt_caching` cost_events estimate when caching applies
and threads `cacheSystem` through the dispatch path — a pure cost annotation that never changes the
served agent/model/entitlement/budget/output (§12). The cacheable prefix is sourced from a new
optional `system` field on the invoke request body (the `agents` table has no system-prompt column
yet — a stored `agents.systemPrompt` column is the natural future home, deferred to avoid a
migration this slice). Suite 284 → 288 (prompt-caching.test.ts); optimizer 31 → 36, model-provider
57 → 60. No UI change (savings-by-technique chart is technique-generic). Remaining pillar-6
techniques: edit-vs-rewrite, file pre-processing, semantic caching, request batching.

**Edit-vs-rewrite, 2026-07-27 — pillar 6's 5th technique.** NO migration (the `edit_vs_rewrite`
cost_events enum value already existed). Pure kernel: `classifyEditIntent` (edit / rewrite /
unknown keyword heuristic — a REWRITE signal WINS when both appear, so a full rewrite is the safe
non-optimizing default and we never diff on an ambiguous ask) + `planEditVsRewrite` (guard order
mirrors planPromptCache: passthrough → no baseline → non-edit intent → baseline below the
200-token floor → else edit). When the request reads as a targeted edit over a large-enough
baseline, the gateway injects a compact-diff directive into the dispatch `system` and the
caller-supplied baseline (delimited) into the dispatch `input`, so the model returns a small diff
instead of re-emitting the whole file — the OUTPUT saving is real (not just accounting), the same
way prompt caching actually emits `cache_control`. Opt-in via a new `baseline` field on the invoke
body; baseline tokens are folded into the routing estimate BEFORE routeModel (the model must see
the file either way, so routing/budget/cost reflect the real payload); one `edit_vs_rewrite`
cost_events estimate is written, priced at the served agent's OUTPUT list price (saving ≈ baseline
× 0.75 output tokens). Pure cost annotation — never changes the served agent/model/entitlement/
budget/output; passthrough is the off switch. The baseline rides the model input for that one
dispatch only — persisted conversation history keeps the original request, so it never bloats or
re-sends. Suite 288 → 292 (edit-rewrite.test.ts); optimizer 36 → 47. No UI change. Remaining
pillar-6 techniques: file pre-processing, semantic caching, request batching.

**File preprocessing, 2026-07-27 — pillar 6's 6th technique.** NO migration (enum value existed).
Pure `preprocessReference` deterministically shrinks attached reference/file content without
changing meaning (collapse whitespace runs, trim, collapse 3+ blank lines, elide >512-char
base64/data blobs) while PRESERVING fenced code blocks verbatim (idempotent). `planFilePreprocessing`
decides whether to apply (passthrough off-switch; below a 200-token floor or a zero-reduction result
left untouched) and estimates INPUT tokens saved. Gateway: opt-in `referenceContent` invoke field;
reference tokens folded into the routing estimate at the ACTUAL sent size; processed content appended
as a delimited REFERENCE block (coexists with edit-vs-rewrite's baseline in the shared dispatchInput
composition); one file_preprocessing cost_events estimate at the served input price; persistTurns
keeps the original turn so the reference never bloats history. Suite 297 → 302; optimizer 47 → 59.
Remaining pillar-6: semantic caching + request batching (next slice, migration 0031).

**Semantic caching + request batching, 2026-07-27 — pillar 6's 7th & final techniques (migration
0031).** Semantic caching is a REAL opt-in per-(user,agent) exact-match response cache: an
identical (whitespace/case-normalized) single-turn re-ask within a 1h TTL is served straight from
the `semantic_cache` table, skipping the provider entirely — no usage_events, one `semantic_caching`
cost_events row for the whole-call saving. The lookup runs INSIDE the governance allow-gate and is
scoped by BOTH userId AND agentId (with a normalizedInput collision guard), so a user is never served
another user's — or another agent's — cached response (§12); misses store the result (refreshing the
TTL, never caching refusals/empty/PII-withheld). Request batching is an ESTIMATE only: on an
orchestration auto-pass with ≥2 ready nodes on the same model, one `request_batching` cost_events row
books the per-request overhead batching would amortize — dispatch is unchanged (true async
Batches-API batching doesn't fit the synchronous interactive path). Suite 302 → 307; optimizer 59 →
69. **All seven pillar-6 optimization techniques now shipped**: model routing, context compaction,
lazy tool-loading, prompt caching, edit-vs-rewrite, file preprocessing, semantic caching (+ the
request-batching estimator).

**Admin console UX polish, 2026-07-27.** The deferred follow-ups from the console restructure:
`dataTable()` with free-text filter + keyboard-operable sortable headers (aria-sort, numeric-aware)
+ pagination (adopted on Users/Audit/Approvals/Projects/Findings); `humanizeKey` so th labels read
"Cost Center"/"Alert %" not camelCase; raw-JSON operator views replaced with formatted UI
(Simulation decision = effect badge + numbered rule chain, Compliance = badges + kv list, Infra
posture = inline counts, each with raw behind a `<details>`); and an a11y pass (focus-after-render on
the panel h1, nav aria-current, sortable-th keyboard, text badges for status not color-only, contrast
bump). Browser-verified (filter/sort/paginate on Audit, humanized headers, no console errors beyond
pre-auth 401s). This closes the "review the whole UI/UX" thread except the intentionally-open items
(nothing further deferred beyond what the deeper-a11y sweep would add).

**Pillar 7 — Team-Lead transitive per-node budget ceiling, 2026-07-30 (session-02 addendum 31, ADR-0016).** A mapping pass found the AGENT-entitlement narrowing already shipped (§5.1 lead ceiling: allowedAgentIds/toolRefs → computeNodeCeiling transitive intersection → policy kernel agent-lead-ceiling), so this slice built the missing BUDGET half. A task node gains `budgetCapUsd`; `computeNodeBudgetCeiling` folds the MIN of the node's own cap and every lead ancestor's — symmetric with the agent ceiling (delegation only ever TIGHTENS). Enforced at node_started on top of the run cap: a node over its ceiling escalates into the one Approvals Queue (node-budget-cap). No migration. Gateway 332 → 336, orchestration-kernel 23 → 27. Remaining in the sequence: pillar 3 infra-ops automation.

**AWS redeploy of PRs #34–#37 + a Docker-build fix + CI paused, 2026-07-30 (session-02 addendum
32, PR #38 merged).** The user asked to redeploy the merged work (chat multimodal, pillar-2
deploy/verify/rollback, pillar-3 BYOC, pillar-7 sub-budget) to the dev stack and to stop burning
CI. The redeploy SURFACED a real break: merged `main` did not build in Docker, because the image
runs `pnpm -r build` which type-checks the test files too (each package tsconfig `include:["src"]`)
and two test files that shipped via merged PRs carried type errors CI never caught — the account's
GitHub Actions minutes are exhausted, so every run instant-fails on a 404 log download before the
build gate ever runs. Fixed both (`model-provider/index.test.ts`: two block-array `dispatch()`
calls omitted the required-but-ignored `input` field + a null-narrow; `gateway/node-budget.test.ts`:
two inject helpers returned `app.inject(...)` un-awaited, yielding the overload-intersection type
without `.statusCode`/`.json` — awaited inside, matching sibling helpers). **CI paused** —
`.github/workflows/ci.yml` triggers switched to `workflow_dispatch` only (the `pull_request`/`push`
triggers kept commented for a one-line revert once minutes top up); local verification
(`pnpm -r build` + `check-ui-syntax` + `pnpm -r test`) is the gate meanwhile. PR #38 carries both
and is MERGED — `main` builds again. The dev stack was redeployed from the branch HEAD (= `main` +
those two commits, byte-identical app to post-merge main) because `main` itself didn't build until
#38 merged: `docker compose up -d --build` on `<dev-instance>`, gateway container recreated,
the Postgres volume (pgdata) + per-boot secrets override preserved, migrations 0030–0033 applied
(`deploy_targets` present), `/app` + `/admin` 200 on-box at `http://<dev-host-ip>:3000`. Still
dev-grade, NOT production. The user then directed the four remaining open-item areas in parallel:
pillar-3 infra-ops AUTOMATION (drift/CVE/cert/backup — the operational half beyond the §8.2
governed-ops layer), clearing the ADR-0015/0016 + pillar-2 deferrals, and a deeper UX/a11y pass.

**Batch H SHIPPED — IDE interception is real, 2026-07-30 (migration 0037, ADR-0020).** The plan
below became code the same day, on the owner's "whatever is most comprehensive — need to give
options for the admins to choose from what to use on their end." Two provider-shaped
**translation shims** over the ONE governed dispatch core: `POST /v1/messages` (Anthropic shape,
also accepting `x-api-key`, so `ANTHROPIC_BASE_URL`-based tools like Claude Code just work) and
`POST /v1/chat/completions` (OpenAI shape, for Cursor/Cline/Roo/Continue/Zed), both with real
provider-native SSE. THE INVARIANT, tested against `/invoke` as a control: **the compat surface
creates NO privilege path** — an unentitled user is 403 on both, a revocation denies through them,
and an unresolvable model is 403 default-deny that writes ZERO usage rows, never a silent
pass-through to the vendor. Everything is an ADMIN CHOICE (migration 0037's singleton
`interception_settings`): which surfaces exist (`anthropic_compat_enabled` / `openai_compat_enabled`
default **FALSE**, `mcp_interception_enabled` default true and genuinely wired — false 404s the MCP
proxy too); `resolution_mode` (`map_by_model` | `require_agent` | `router_decides`, the owner's
decision that the admin picks rather than us); declared `enforcement_posture` (observe | voluntary |
managed | key_custody | network, driving honest honor-system warnings in the UI); and
`require_project_attribution`, the admin's lever to guarantee pillar-5 coverage by rejecting
unattributed calls. A disabled surface returns **404, not 501** — we never advertise something the
admin declined. New admin "Client Access" tab (Identity & Access) with a per-client config
generator built from `location.origin` and an honest coverage table naming Copilot and Eclipse as
NOT covered. Unsupported request fields **fail loudly with a 400 naming the field** rather than
being silently dropped (`temperature` included — `ModelDispatchRequest` cannot carry it, so real
clients that send it unconditionally will 400; documented). Streams open LAZILY so a PII-input
block or budget gate raised inside dispatch still returns a real HTTP error rather than a 200
carrying a failure. `docs/product/IDE_INTEGRATION.md` written. Gateway 386 → **426** (40 new).
**Honest limit, restated in ADR-0020:** this makes interception real but NOT universal — at the
`voluntary` rung it is an honor system, and `CLAUDE.md`/`VISION.md` still promise governance over
"every agent/model call" on the assumption calls arrive at us. Key custody is the cheapest
non-bypassable rung and is policy, not code. Those two files deliberately NOT edited — owner's text.

**PARALLEL WAVE LANDED — batches A, B-core, C-core, D-depth, E, org-settings, enterprise/UX,
2026-07-30→31 (PRs #48–#56, migrations 0038+0039, ADR-0021+0022; suite 432 → 492; deployed and
verified live).** The wave announced in the addendum below is COMPLETE. Six builder agents in
isolated worktrees + one hands-on UI review, merged sequentially by the dispatcher with a full
build+suite verification of each combined tree before any PR. Shipped: (A) GitLab/Bitbucket/
Azure-DevOps git adapters, refusals-over-approximations (#52, git-provider tests 7→51, plus an
additive `getPullRequest`/`listChecks` surface); (B-core) Slack/GitHub/Jira connectors (#49,
8→44; **Snowflake still open** — key-pair credential vs single-ciphertext schema decision);
(C-core) the real AWS infra adapter (#51, 33→83, injected clients, no fake success) + gateway
live wiring behind `REGULAIT_INFRA_LIVE` with `@aws-sdk/client-ssm/-acm/-backup` deps, flag-off
byte-identical (#55); (D-depth) OpenAI Responses API behind a behavior-preserving model list +
correct Gemini tool-use replacing the "best-effort" mapping (#50, 62→85); (E) the doc
reconciliation below + prepared-but-off CI + three Terraform follow-ups authored not applied
(#53). **Org-settings (migration 0038, ADR-0021, #54): the owner's standing configurability
mandate made real** — 37 admin controls (six optimizer technique toggles + dials wired to kernel
params that existed unwired; semantic-cache policy `off|opt_in|always`; `default_pii_mode` for
unclassified projects; env-key-fallback gate + visibility; budget `block|warn_only` + hard-block
pct; approval quorum `all|any`; retention auto-prune; worker caps; attachment/truncation
ceilings; `streaming_on_block_mode` + `strict_field_rejection` on interception_settings), every
default behavior-preserving, org = ceiling users can only narrow, new "Organization" admin tab
(Policy group). **Enterprise/UX (migration 0039, ADR-0022, #56): the UI review's three pilot
blockers closed** — approvers get a narrowly-scoped read of instances they are party to (driving
routes keep the strict gate) + merge-gate cards showing PR/checks/dry-run; full identity
lifecycle (deactivate with last-active-admin lockout, promote/demote, role holders/unassign/
delete, team member remove/delete, template retire, **approver delegation** with on-behalf-of
audit rows and an org kill switch); audit CSV export; all practicality gaps (inline confirms
replace native `confirm()`, names over UUIDs, copy buttons, live template resolution, thread
restore); #79b unimplemented-git-kind 400s at creation; #79c `dryRun` is structural, persisted
through the air-gapped branch, and **refuses production deploy gates**. UI review verdict
recorded honestly: past demo-ware, pilot-evaluation-ready; day-to-day operation still gated on
connecting real providers (model key = parked Batch G, owner's call) and the guided
first-provider journey (open). Wave-3 backlog, per ROADMAP §6: Snowflake credential schema,
worker streaming, `agents.systemPrompt`, `mcpDefaultMode` enforcement, O11/O13/O15 interception
depth, Azure/GCP infra, A4.

**Waves 7–8 addendum, 2026-08-01 — TLS, hardening, true SPA parity, username login, and a
terraform landmine (PRs #76–#84).** Written the same day, per the lesson recorded above.

- **#77 / ADR-0029 — zero-cost TLS.** Caddy in the compose stack, `<dev-host>`
  (free wildcard DNS, no domain purchase), real Let's Encrypt certs. ALB+ACM declined on cost;
  self-signed rejected as not honestly "TLS". Cert volume is named (without it every redeploy
  re-issues and burns the rate limit); HSTS deliberately OFF on an IP-derived hostname; :80 must
  stay open or renewal fails silently two months later. **It exposed a real defect**: a reverse
  proxy would have made `req.ip` — on every `auth_sessions` row — record Caddy instead of the
  user, in a product whose first pillar is per-user audit. Fixed via `trustProxy`, safe because
  Caddy OVERWRITES X-Forwarded-For rather than appending.
- **#78 / migration 0047 / ADR-0030 — username login.** `@` is barred from usernames so the
  namespaces cannot overlap and a username can never impersonate an email; case-folding is
  enforced at STORAGE (normalize-on-write + CHECK), so `Dhruv`/`dhruv` cannot coexist even via
  hand-written SQL; the ADR-0025 uniform-401 body is preserved byte-identically and the unknown-
  username path still burns a scrypt. Seeded personas gained `admin`/`avery`/`dana`.
- **#79/#80/#83 — SPA parity was FALSE three times, then measured.** ADR-0026 claimed "parity
  proven, zero gaps". A capability diff found goal-decomposition, PM links and the decision
  ledger legacy-only (#79); investigating that found a FOURTH, pillar 4's shared context store
  (#80); and closing the last two end-user surfaces (#83) turned up a FIFTH class the diff is
  blind to — `byConnector`/`byMcpTool` spend was inside every project total but rendered in no
  breakdown. **Parity is now defined as a capability diff, not a nav walkthrough**, and the
  legacy shells were NOT deleted (the deletion was built, tested, then reverted).
- **#81 / ADR-0031 — P0 hardening** from an adversarial audit: streamed keyset CSV exports with
  microsecond-exact cursors (a naive cursor silently drops rows sharing an instant) and a
  DISCLOSED ceiling (a compliance export is never silently short); audit cursor pagination;
  `trustProxy` narrowed to Caddy's pinned address; rate limiting; CSP with boot-computed inline
  hashes; observable schedulers. It also corrected ADR-0029: forging `x-forwarded-proto: https`
  only turns Secure ON (harmless) — the dangerous direction, missed by me, is a forged `http`
  turning it OFF and issuing a cleartext-sendable cookie.
- **#84 — a terraform landmine, found before it fired.** `plan` proposed
  `aws_instance.app must be replaced` because the module read the AMI from
  `/aws/service/ami-amazon-linux-latest/...`, which AWS re-points on every AL2023 release.
  **Postgres is a container volume on that instance**, so any apply by anyone, for any reason,
  was total data loss. Fixed by pinning the AMI, `user_data_replace_on_change = false`, and
  reverting a cosmetic SG description (ForceNew). Plan now: `0 add, 2 change, 0 destroy`.

Suite 829 → **881**. Migrations → **0047**. ADRs → **0031**.

**NOT DEPLOYED as of this entry.** Today's app code is unshipped, and it cannot go out the old
way: #77 bound the gateway to host loopback, so a redeploy WITHOUT Caddy leaves the box
unreachable. TLS and the next deploy are one operation, and it awaits the owner's go-ahead.

**Standing exposure the owner has been told about twice and not yet acted on:** Postgres remains
a container volume on a single EC2 instance. #84 defused the current trigger; it did not remove
the exposure. Free mitigation offered: nightly `pg_dump` → S3 + a tested restore.

**Waves 4–7 addendum, 2026-07-31 — the work this file had NOT recorded (PRs #58–#75).**
Written 2026-07-31 to close the STATE.md drift noted at the top. Each item is in the session log
in more detail; this is the durable summary.
- **#58** worker/auto-dispatch STREAMING (multiplexed per-node SSE envelope, live Runs view,
  ledger parity streamed-vs-not).
- **#59** migration 0040 / ADR-0023: **Snowflake connector** (structured-JSON credential inside
  the single AES-GCM ciphertext — a zero-migration convention future multi-field connectors
  reuse), `agents.systemPrompt` (admin prompt is the dispatch system BASE, a caller's is APPENDED
  and can never replace it), and **`mcpDefaultMode` actually ENFORCED** (was declared-only).
- **#60/#62** Azure + GCP infra adapters and real azure/gcp/k8s deploy paths, with honest
  structural unknowns (Azure exposes no CVSS — the severity source is labeled; GCP has no
  renew-now cert API so rotation is a permanent 501).
- **#63** migration 0041 / ADR-0024 — **the interception trio**: every gateway call is now
  METERED (unattributed MCP lands in a visible NULL-project bucket, never a project budget),
  per-user/project/role **scope rules** for staged rollout (exposure ≠ entitlement, pinned by
  test), and **key custody is an ENFORCED rung** (BYO creds go inert), not merely declared.
- **#64** the **async-deploy refactor** (`DeployProvider` → Promise, awaited in workflows.ts, no
  lock held across a cloud LRO) plus the real AWS/Azure/GCP/k8s deploy clients it unblocked.
  `dryRun:false` only ever follows a genuinely completed call.
- **#65** guided **Getting-started** checklist from real readiness data (mock never ticks a box).
- **#67** compat long tail — `tool_choice`, structured outputs, Anthropic `thinking` honoured
  end-to-end; Anthropic `response_format` is a 400 rather than a fake emulation.
- **#68** migration 0042 / **ADR-0025 — SECURE HUMAN AUTH** (see the recap at the top).
- **#69/#70** **ADR-0026 — the React SPA**, phase 1 (workspace) then phase 2 (complete admin
  surface), with parity proven by 32/32 Playwright BEFORE the default-route swap.
- **#71** migrations 0043–0045 / ADR-0027 — all 11 remaining backlog items (per-kind deploy
  targets, A4 complete, cert lifecycle, backup scheduler, per-stage quorum, partial revocations,
  per-tool MCP pricing, additive-only reclassification reapply, per-framework cost policies, PM
  drift auto-resolution, PM budget mirroring).
- **#74/#75** two defects the OWNER found by using the deployed build: auth gates never named the
  account they were acting on; and an API-key session could be **locked out** by a
  forced-password-change gate demanding a password that was never issued. Fixed with migration
  0046 / ADR-0028 (`auth_sessions.origin`), scoped so the recovery bypass CANNOT be used to turn
  a stolen API key into a permanent password — that guard is a named test.

Suite 386 → **801**. Migrations 0036 → **0046**. ADRs 0019 → **0028** (0029/0030 in flight).
**Nine verified deploys.** ROADMAP §6's backlog went from 16 orphans to effectively empty.

**Standing owner directives as of 2026-07-31** — carry these forward:
- **Do NOT raise the Anthropic/model-key topic again until the owner raises it.**
- Admin-configurability is a standing mandate (ADR-0021 conventions).
- No production designation without explicit in-session sign-off (unchanged). The owner
  explicitly declined a production move and any new AWS cost on 2026-07-31.

**Housekeeping addendum, 2026-07-30 (doc-reconciliation batch — amends, does not rewrite, the
entries around it).** (1) **Temperature amendment to Batch H:** the entry above says unsupported
compat fields 400 loudly, `temperature` included. Amended the same day (`fdfeff1`, PR #47,
ADR-0020 §5): `temperature` is now **accepted-and-disclosed** — ignored, with the disclosure via
an `x-regulait-ignored-fields` response header plus an audit row — because real IDE clients send
it unconditionally and 400ing it defeated the very interception the batch exists for. All other
unsupported fields still 400 by name. (2) **Governance-gaps batch is MERGED** (PR #44, migration
0036, ADR-0019) — per-user revocation of role-derived grants, MCP attribution + PII, streaming
suppression for block-mode projects, and the `data_sensitivity` 6th assignment dimension; ROADMAP
§1 described it as in-flight. Current gateway suite after Batch H + governance-gaps + the
temperature merge: **432**. (3) **A parallel build wave is in flight** per the owner's directive
(batches A–D+C, the enterprise/UX track, and the admin-configurability mandate): org-settings
(claiming **migration 0038**) + git-provider adapters + connector adapters + infra AWS +
model-provider depth, each on its own branch. Migration coordination note: the next free
migration number is 0038 and org-settings is taking it — check `packages/db/migrations/` AND
`meta/_journal.json` before claiming a number, since the journal is what `migrate()` actually
reads.

**IDE / existing-agent interception identified as a SCOPE gap, 2026-07-30 (planning — the batch
above is the implementation; ROADMAP Batch H).** The owner raised that most developers use AI agents inside VS Code / Cursor /
JetBrains rather than through a governed portal, and RegulAIt never accounted for it. This is a hole
in the product thesis, not the backlog: every spec in `internal/product/` governs agents that come **to**
our gateway, so a developer running Copilot never touches it and the governance is invisible to
exactly the population it exists for. Findings: (a) **half already works, unmarketed** — the
streamable-HTTP MCP proxy (`POST /mcp/:serverId`) is a fully governed tool-call interception point
any MCP-capable IDE can use today with zero build; (b) **the gap is model calls** — there is no
provider-shaped endpoint (no `/v1/messages`, no `/v1/chat/completions`), only our proprietary
`/v1/agents/:id/invoke`, so IDE completions bypass attribution, optimization, PII and audit
entirely; (c) the fix is a translation shim over the existing `executeGovernedDispatch`, not a
second engine — the same zero-gateway-change shape that landed the OpenAI/Google/xAI adapters.
**Decision recorded (owner, 2026-07-30): model→agent resolution is an ADMIN-SELECTABLE POLICY, not
a constant** — `map_by_model` / `require_agent` / `router_decides` all ship and the admin picks,
bound by the invariant that an unresolvable model is **default-deny, never a silent pass-through to
the vendor**. Also recorded: the six-rung interception ladder (observe → voluntary → managed →
enforced), where **key custody** (the org holds vendor keys, developers hold only RegulAIt keys) is
the cheapest non-bypassable enforcement and is almost entirely policy rather than code. Becomes an
ADR when the batch is scheduled. Honest coverage note: base-URL override works for Continue/Cline/
Roo/Zed/Claude Code, Cursor takes OpenAI-compatible, **Copilot is largely locked down and Eclipse
has no first-party agent** — "works with every IDE" would be false. Doc debt flagged, not edited:
`CLAUDE.md`/`VISION.md` promise governance over "every agent/model call" on the assumption calls
arrive at us; adopting Batch H means restating that as an explicit interception story.

**Four-area cleanup batch shipped, 2026-07-30 (session-02 addendum 33; migrations 0034 + 0035;
ADR-0017, ADR-0018 + ADR-0015/0016 addenda; PRs #40/#41/#42, all merged).** The four directed
areas landed as three per-chunk PRs on fresh branches (branch-per-PR adopted this session so the
mobile app's PR chip tracks the current PR, not an old merged one). **(1) Pillar-3 infra-ops
automation (migration 0034, ADR-0017):** automation DEPTH on the existing §8.2 detect→remediate
spine — durable domain ledgers (`cert_inventory` + `cert_rotations`, `patch_records`
UNIQUE(resource,cve), `backup_runs`) that hang off `infra_resources` and link back to the inert
`infra_findings` via `ref_table`/`ref_id`; the pure detection math (`compareDrift`,
`cvssToSeverity`, `certSeverity`, `evaluateBackupSchedule`) extracted + unit-tested; governed
operator verbs (rotate / patch / restore) that flow through the ONE Approvals Queue via an
action-tagged sentinel `__infra_action__:<action>:<id>` — approve runs the provider action + writes
the ledger outcome in the same /decide txn, deny → linked finding `accepted_risk`; air-gapped
resources reuse the ADR-0015 boundary (metadata-only). `infra_resources.deploy_target_id` ties
customer-hosted resources to their BYOC target. No live cloud mutation. **(2) Deferral cleanup
(migration 0035, ADR-0018 + addenda):** azure/gcp/kubernetes deploy adapter SHAPES (dry-run + //
REAL: markers; all five kinds resolve); real @aws-sdk STS AssumeRole behind an off-by-default
`REGULAIT_DEPLOY_LIVE` flag (injectable client, fake in tests, no live mutation); admin Deploy
Targets management UI; MEASURED per-node budget running total (`measuredPerNodeUsd`,
`__nodebudget_measured__` escalation) + decompose auto-suggesting per-node caps + a per-node cap
chip in /app — clearing all three ADR-0016 deferrals; assignment matching gained target-system +
initiator-role dims (3→5 of 6 wired; data-sensitivity still deferred; `initiatorRole` server-
resolved, never client-supplied); seed now drives instances to rest at blocked_on_check /
blocked_on_deploy / rolled_back. A4 (per-mode policy + mode-aware audit retention) recorded as
design-only in the ADR-0015 addendum. **(3) Deeper UX/a11y:** shared render helpers hoisted into
`ui-theme.ts` (`UI_TABLE_JS`) so both UIs + every table reuse them; `table()` delegates to
`dataTable()` above 8 rows (the new Deploy Targets + infra cards inherit sort/filter/paginate free);
/app parity (renderDecision for the Playground trace, aria-live toast region, heading focus, mobile
hamburger, idChip sweep); a real WCAG contrast fix (`--text-faint` ~3.3:1 → ~4.9:1 + a `--decor`
token) + global :focus-visible rings + keyboard-copyable idChips. Verified per PR on a fresh DB
(build + check-ui-syntax + suites) — full gateway suite 345 → 361; UX PR added a headless-Chromium
drive (0 console errors, axe color-contrast serious+ = 0). CI stays paused; local verification was
the gate. Deploy note: also caught + fixed a pre-existing main build break (two test-file type
errors CI never saw while Actions minutes are exhausted) as part of the redeploy — see addendum 32.

**Pillar 3 — BYOC deploy targets: modes + AWS assume-role adapter + data boundary, 2026-07-28
(session-02 addendum 30, migration 0033, ADR-0015).** First pillar-3 slice, extending the pillar-2
deploy tail into customer-owned cloud. A deploy target gains a `mode` (hosted / byoc / air_gapped)
plus, for AWS BYOC, a `roleArn` + `region`. The `AwsDeployProvider` models STS AssumeRole into the
customer's role (short-lived creds, no static key) then deploy in their region — execution is a
deterministic **dry-run** (no real cloud call, no prod resource without explicit sign-off; `// REAL:`
markers show where the @aws-sdk calls go). The disclosed control-plane / agent-execution-plane data
boundary is **enforced in the executor by mode**: air_gapped keeps METADATA ONLY in the control
plane (never the deploy URL / provider detail), hosted/byoc keep the full record — a testable
property (air-gapped e2e asserts nothing crosses back), not prose. Gateway 327 → 332. Deferred: real
@aws-sdk execution, azure/gcp/k8s adapters, admin mode UI (ADR-0015).

**Pillar 2 — deploy → verify → auto-rollback, 2026-07-28 (session-02 addendum 29, migration
0032).** Completes the workflow pipeline's tail, on top of the check fail→route primitive. The
kernel gains executable `deployment` + `rollback` stages, a `blocked_on_deploy` manual-handoff
state, and a terminal `rolled_back`. A post-deploy verify is an `automated_check` with
`onFailure:"rollback"` that routes STRAIGHT to its rollback stage on failure (auto self-heal);
a rollback stage is a failure-only jump target that normal flow skips, so a passing deploy never
reverses itself. The deploy executor gates on a configured deploy target existing AND an optional
condition matching the change — either unmet parks at the manual handoff (resolved via
`POST .../deploy-override`); otherwise it deploys via a provider-agnostic adapter (mock now;
cloud adapters declared-not-integrated). Deploy targets are a new governed admin resource
(`deploy_targets`, creds encrypted at rest). The /app workflow detail surfaces the handoff, the
rolled_back terminal, and a Delivery row (live / rolled back). Gateway 322 → 327, kernel 29 → 33.
Next in the pillar sequence: pillar 3 BYOC/air-gapped deploy (real cloud adapters), pillar 7
orchestration depth, pillar 3 infra-ops.

**Pillar 2 — automated checks that FAIL and route, 2026-07-28 (session-02 addendum 28).** First
"workflow depth" slice after the 3-ask batch. Before this, every named automated_check auto-passed
— the pipeline had no failure path at all. Now a REPORTED failing check parks the instance at a new
`blocked_on_check` state (kernel: `check_failed`/`recheck` events + surfacing effect, guarded)
instead of advancing; a remediate-then-recheck loop resumes it. The gateway check executor resolves
each named check from reported results (`POST .../checks` — a real CI posts them, seed/tests too),
~~falling back to the deterministic auto-pass when none are reported (existing templates byte-
identical)~~ **[corrected 2026-10-03, AER-047: no longer true — an unreported check is now
`pending` and the instance waits at `awaiting_execution`; auto-pass survives only as the typed,
labelled `offlineAutoPass` stage opt-in, honoured only with `REGULAIT_OFFLINE_CHECKS=1` declared
on a box with no deployed signal; see the ADR-0167 amendment (AER-047)]**; a failure is audited
`workflow:check_failed`. `POST .../recheck` re-runs a parked stage.
The /app workflow detail surfaces the block, per-check severity, "mark passing", and "Re-run checks".
No migration (free-text status; results in JSONB context). Gateway 318 → 322, kernel 26 → 29. This
is the failure primitive the conditional deploy + post-deploy rollback stages (next slice) build on.

**Chat→Claude + visual context graph + multimodal attachments, 2026-07-28 (three prioritized
product asks, see session-02 addendum 27).** (1) **Chat routes to Claude**: a platform API-key
ENV fallback (ANTHROPIC_API_KEY etc., last-resort after stored user/platform creds, read at
dispatch only) lets a self-hosted box go live with no admin-UI paste; a read-only
`GET /v1/model-providers/status` (booleans only) drives the composer's not-configured banner, and
a fresh chat now defaults to the highest-tier live non-mock agent (Claude wins ties). (2)
**Visual Context Graph** (pillar 4): new /app page rendering the shared-context store as a
dependency-free SVG version graph — one column per key, baseRevision→revision lineage edges,
conflict forks amber/dashed, click-for-detail with contributor/team provenance; backed by
`GET /v1/projects/:projectId/context/graph` (viewer-gated, 240-char preview). (3) **Multimodal
attachments** (mimics Claude native): 📎 + drag-drop + paste-image composer with a thumbnail/chip
tray (<= 8 files, <= 6 MB each) — images/PDFs ride the dispatch as base64 `attachments`
(`ModelContentBlock` gained image/document variants; Anthropic maps to native source blocks,
other adapters degrade to a named placeholder), text/code files ride `referenceContent`; history
stores only a named marker (never bytes, never re-billed), and attachments never widen
entitlement. Suite 307 → 318 (attachments.test.ts); model-provider 60 → 62. Browser-verified both
new surfaces, zero console errors.

**Agent-driven task decomposition, 2026-07-26 — pillar 7's headline lands, human-gated.**
`POST /v1/runs/decompose` {goal, projectId?, leadAgentId?}: a Team-Lead agent (leadAgentId ??
user default ?? cheapest granted mock, entitlement-checked under mode "plan") drafts a
task-graph PROPOSAL via one governed metered dispatch (policy → project budget gate →
usage/audit with detail.purpose:"decompose"; roster in the prompt = the caller's entitled
AND dispatchable agents with tier/price so suggestions are grounded). Parse (balanced-JSON,
fence-tolerant) → decompositionPlanSchema (2-8 kebab-id nodes) → agent names resolved
against real grants (unknown → default agent with recorded substitution) → the SAME kernel
validateGraph as planRun; one error-fed retry then honest 422 with rawOutput (both attempts
billed). It never creates a run — the proposal lands in the New Run editor (editable
everything, substitution badges, lead cost banner, "nothing runs until you accept") and
acceptance is the unchanged human plan gate. Mock planner: deterministic 4-node
analyze → two parallel goal-keyword middles → integrate, roster-aware, tier-scaled —
demoable with zero external keys. Suite 443 → 455; browser-verified (drafted plan executed
to completion with ∥ badges, zero console errors). Deferred (unchanged): Team-Lead TIER
with transitive entitlement narrowing, tool-using multi-turn workers.

**Multi-turn conversations, 2026-07-25 — the Playground stops being amnesiac (pillar 6
prerequisite unlocked).** `ModelDispatchRequest.messages` (full ordered history; `input`
ignored when present, byte-identical single-turn otherwise) threaded through all five
providers (google maps assistant→"model"; mock opens with a continuation line and terse
follow-ups inherit the previous turn's topic — demo-provable). Migration 0023:
`conversations` + `conversation_messages` (FK-free subject ids like the ledgers, cascade on
messages, assistant detail jsonb = stopReason/refusal/servedAgentId/modelUsed/costUsd/
credentialSource). Invoke accepts `conversationId`: ownership checked before anything bills;
EVERY turn is the unchanged governed pipeline (policy → routing → budget → audit → ledgers,
history growth added to cost estimates so budget gates stay truthful); transactional
persistence — success both turns, refusal flagged, denial user-turn-only (excluded from
future model-bound history), dispatch failure nothing. Own-scoped CRUD. /app Playground is
now two-pane: conversations rail (new/delete/active restore via sessionStorage), history
replayed through the SAME badge renderers as live turns (incl. denial pills), auto-create +
auto-title on first send, mid-thread agent/project switching. Seeded 2-exchange demo
conversation (idempotent, real-API-driven) + new seed.test.ts double-run suite. Suite
416 → 443. Browser-verified: continuation reply on-topic, reload restores thread, zero
console errors.

**Provider-native inbound webhooks, 2026-07-25 — the deferred ADR-0010 depth item.** New
`packages/pm-provider/src/inbound.ts`: per-provider `parseInboundWebhook` (exhaustive
registry) verifying each tool's REAL mechanism and translating its REAL payloads into the
one existing normalized shape — handshakes answered without processing, valid-but-irrelevant
payloads 200-and-dropped, verification failures → 401 with no secret material. Mechanisms:
linear `linear-signature` HMAC; asana two-phase (`x-hook-secret` echo handshake, then
`x-hook-signature` HMAC over thin state-less events resolved by read-through); monday
`{challenge}` echo + URL-token (monday sends no signature — documented limitation); jira
URL-token (Jira Cloud manual webhooks can't sign or set headers); azure_devops basic-auth
password; generic/mock `x-regulait-signature` HMAC (outbound symmetry) with the legacy
secret header still accepted, signature taking precedence. All comparisons constant-time.
Migration 0021 adds `pm_connections.webhook_secret_ciphertext` (AES-256-GCM, same envelope
as tokens) because HMAC needs the secret itself — the sha256 hash stays and still gates
legacy traffic. Raw-body capture is scoped to the webhook route only (encapsulated Fastify
scope; global JSON parsing untouched). Downstream normalized processing (pm_sync_events,
drift, orphans) unchanged. Suite 380 → 405 (20 unit + 5 e2e). **ADF descriptions for Jira, 2026-07-25 —
pillar 8's deferred list is now EMPTY.** New dependency-free `packages/pm-provider/src/adf.ts`:
`textToAdf` (paragraphs w/ hardBreak round-tripping, #-headings capped at 6, bullet/ordered
lists, code fences w/ language; total — never throws) and `adfToText` (inverse walk,
unknown nodes descended never dropped). `JiraAdapterOptions.apiVersion?: 2|3` (default 2,
zero behaviour change): v3 uses `/rest/api/3/`, converts the native description field and
comment bodies through ADF both ways. Migration 0022 adds nullable
`pm_connections.api_version` (null = v2; jira-only, superRefine-rejected loudly elsewhere);
admin form gains the v2/v3+ADF select. Adjacent fix: run pm-sync now seeds the mapped
description from the node's instruction at creation (initial value only — the PM tool owns
it thereafter per §3). Suite 405 → 416.

**EPIC-06 started — PM-tool integration first slice, 2026-07-25.** New
`packages/pm-provider` on the git-provider playbook (pillar 8, PM_TOOL_INTEGRATION_SPEC
§2/§3/§6): neutral `PmProvider` interface (create/update/transition/comment/getWorkItem), the
load-bearing FIELD MAPPING layer as pure zod-validated config with per-adapter defaults an
admin overrides (§7: never hardcoded), an Azure DevOps adapter (REST 7.x, PAT, injectable
fetch, json-patch), an in-memory mock, and a registry that explicitly rejects
jira/linear/asana/monday/generic_webhook until implemented. Migration 0013: `pm_connections`
(AES-256-GCM tokens like git_connections) + `pm_links` — the record that makes a task-graph
node BE a work item rather than a shadow copy; RegulAIt stores ONLY the linkage. §3 source of
truth honored literally: priority/description/acceptance-criteria are never cached — the links
view reads them through live (`?live=true`) from the PM tool. Status ownership (documented
decision, spec silent): RegulAIt owns node status (it owns the state machine) and mirrors it
OUTBOUND via the mapping's statusMap on every node event; unmapped statuses are skipped, never
invented; mirror failures are surfaced in the response, never fail the run event, never hidden.
Every creation/mirror writes the one audit trail (objectType "pm_work_item"). Endpoints:
PM connection CRUD (admin), `POST /v1/runs/:id/pm-sync` (idempotent node→work-item linking),
`GET /v1/pm/links` (+live read-through). **Second slice: §5 approval
mirroring.** Mapping gains an `approval` section (`target: status_transition|comment` +
per-stage `stageMap`); pure `resolveApprovalAction` degrades everything unmapped to a comment —
a sign-off decision is never silently dropped (§4's fallback rule applied to approvals), and a
DENIAL never enters a mapped state (always a comment — a customer's "Approved" state is only
entered on approve). Workflow instances now link to ONE work item
(`POST /v1/workflows/instances/:id/pm-sync`, idempotent), and the decide endpoint mirrors every
decided workflow sign-off and run escalation onto its linked item (transition and/or
`[RegulAIt] sign-off …` comment with decider + reason) — strictly display, never a second
decision point; a mirror failure is surfaced in the decide response and never unwinds the
decision. All mirrors audited (pm_work_item). **Third slice: §4 decision
records.** First-class `decisions` table (FK-free — governance records survive deletion;
decision-maker is ALWAYS the authenticated identity, never a body field) with
`POST/GET /v1/decisions` scoped to the parent run/instance initiator. Mapping gains a
`decision` section (customer's Decision-like work-item type + field paths for
title/rationale/decisionMaker); pure `resolveDecisionAction` mirrors a recorded decision as a
real linked work item of that type — with a §6 traceability comment on the parent item — or
degrades to a tagged comment when no type is mapped; no PM link at all = recorded locally with
no mirror. Never dropped, never blocking the local record. Run pm-sync now also creates a
run-LEVEL parent item (anchor for run-scoped records; unblocks budget-approval mirroring
later). **Fourth slice: inbound sync
(ADR-0010 — webhooks + live read-through, no polling).** Per-connection webhook secret minted
at creation (plaintext once, sha256 at rest, constant-time verify — API-key discipline);
`POST /v1/pm/webhooks/:connectionName` accepts the normalized
`{externalId, event: updated|deleted|commented, state?, fields?}` shape (provider-specific
payload translation is a later adapter concern; this shape doubles as the start of the generic
webhook adapter) and is the ONLY route exempt from bearer auth. Every signal lands in
append-only `pm_sync_events`, matched or not. Inbound state is recorded on the link
(`inboundState`/`inboundAt`) and NEVER applied to the state machine — divergence from the
mapped state of the node's current status surfaces as `drift` in the links view plus a
`pm-drift-detected` audit row ("never drift silently" = detect-and-surface, not
auto-overwrite); `deleted` events orphan the link, audited. Not in EPIC-06 yet:
budget-approval mirroring, provider-specific webhook payload adapters + HMAC signatures,
automated drift resolution (human today), Jira + remaining adapters.

**EPIC-05 started — multi-agent orchestration first slice, 2026-07-25.** New pure
`packages/orchestration-kernel` (pillar 7, MULTI_AGENT_ORCHESTRATION_SPEC §2–§5): task-graph
validation (zod + cycle detection + §4 ownership rule: nodes sharing files must be
dependency-ordered), ready-set scheduling with `parallelizable:false` serializing the whole run,
and a run state machine using the spec's five node statuses (not_started/in_progress/blocked/
in_review/done) with §3's three failure outcomes — retry, reassign, escalate — all event-driven.
**The task graph is input** (user/template-supplied): whether a PM Agent may generate it with a
model call is an open spec question, deliberately deferred until real model dispatch exists.
§5.1 (inheritance, never escalation) enforced at the gateway: every node owner — at plan time
AND on reassignment — goes through the same `evaluateAgent` under the *initiating user's*
grants/modes/ceiling; any deny rejects the whole plan (422) or the reassignment (403), audited.
Escalations land in the ONE approvals queue (`approvals.run_id` + objectType "run", named
approver from the graph; approve = re-open node, deny = abort run) and every run event writes to
the one audit trail (objectType "run"). Migration 0011: `orchestration_runs` (graph/state jsonb
snapshots, nullable workflow_instance_id for §8 build-stage nesting later),
`orchestration_run_events` (append-only), `approvals.run_id`. Endpoints: POST /v1/runs
(validate+plan, nothing executes until an explicit start), POST /v1/runs/:id/events,
per-run view (initiator-only) + admin fleet view. **Second slice: §5.2 per-run budget caps.** Pure `estimateGraphCost`/`estimateNodeCost` in the
orchestration kernel (per-node token estimates — planner-declared or heuristic — × the owner
agent's list price; an unpriced owner nullifies the total, which fails CLOSED under a cap:
a cap that can't be checked requires approval, never silent skip, §7). Cap + breach action
(`approve`|`replan`) are admin-set on `user_agent_policies` — an explicit stand-in for the
per-project budget until a projects entity exists. Three §5.2 enforcement points, all
estimate-based (labeled as such in every payload) until real dispatch exists: (1) pre-execution
— over-cap plans either auto-re-plan (owners substituted per node via pillar 6's `routeModel`
with cost-sensitive bias over the entitlement-filtered candidate set — re-plan can never
escalate; substitutions ledgered as `cost_events` objectType "run") or gate `start` behind a
`__budget__` approval; (2) in-flight — `spentUsd` accumulates per node start, and a node whose
CURRENT owner (e.g. after reassignment to a pricier entitled agent) would breach the cap is
paused with a `__budget__:<node>` approval; (3) decisions — approve lifts cap enforcement for
that run (sanctioned overage, audited), deny aborts. Still not in EPIC-05: real worker dispatch,
PM-agent decomposition, team-lead tier, workflow build-stage nesting, per-project budgets.

**EPIC-04 started — token/cost optimization first slice, 2026-07-25.** New pure
`packages/optimizer-kernel` (pillar 6, TOKEN_OPTIMIZATION_SPEC §7/§8): deterministic complexity
classifier (never an LLM call — no text = no signal = no downgrade), token estimator, and
`routeModel()` — cheapest-eligible model selection with a relative tier floor per complexity,
§9 cost-sensitivity biasing (quality-sensitive = never downgraded), a §12 per-user passthrough
off switch, and full `{effect, ruleId, ruleChain, reason}` traceability. Routing runs strictly
*inside* governance at the same interception point: the candidate set is exactly the agents
`evaluateAgent` allows for that user+mode (re-enforced against the tier ceiling in the kernel as
defense in depth), so the optimizer can never widen entitlement. Savings semantics kept honest:
routing reports cost-saved (same tokens, cheaper model) against an explicit
`estimationBasis` — the counterfactual is the requested (baseline) model at list price; tokens-
saved stays 0 and is reserved for future compaction/dedup techniques. Migration 0010:
`agents.cost_per_mtok_in/out` (list price; unpriced models are never routing targets),
`user_agent_policies.routing_mode`, and the FK-free `cost_events` savings ledger (one row per
routing decision, per-technique enum covering all six §7 savings sources). `GET /v1/cost-events`
(admin fleet-wide, non-admins forced to self) returns raw events + per-technique totals —
the dashboard-ready §7 emitter that pillar 5's per-project rollup will consume. **Second slice
(same day): lazy tool-loading in the MCP proxy (§8)** — an optional `?intent=` on the proxy URL
(MCP's tools/list handshake carries no request text, so the signal rides on the URL) feeds pure
`selectTools()`: lexical relevance scoring narrows the *entitled* manifest to intent-relevant
tools, withheld tools stay fully callable (tools/call never consults the selection — the
manifest shrinks, the entitlement never does), no intent or zero matches fails open to the full
entitled list, the same per-user `routing_mode` passthrough switch disables it, and each
tools/list writes a `lazy_tool_loading` cost event with tokens-saved measured from the actual
serialized manifest chars withheld. **Third slice: §9 cost-sensitivity tag on workflow
templates** — `costSensitivity: cost-sensitive|standard|quality-sensitive` on the workflow
definition (validated by the kernel, no new stage type, no migration — it rides the definition
jsonb into the instance snapshot), merged strictest-wins in `mergeDefinitions` (an untagged
template counts as "standard", so a merge can never inherit cost-sensitive downgrading from
one team's template), surfaced top-level on the per-instance view. The invoke path has accepted
the same enum since slice 1; wiring instance→invoke happens when workflows actually invoke
models. Not in EPIC-04 yet: edit-vs-rewrite, compaction, file pre-processing, prompt/semantic
caching, batching.

**EPIC-03 started — workflow engine first slice (PR #9).** New pure `packages/workflow-kernel`:
declarative template validation (§3 — executable stage types trigger/planning/
artifact_generation/human_approval/automated_build/automated_check; git_operation/deployment/
rollback rejected until integrations exist), §4 assignment-rule matching (path glob/changeType/
environment, ANDed; multi-template union-merge keeping every approval stage, single trigger),
and a pure instance state machine: versioned sign-off (§2 stage 4 — artifact edits after
approval re-open the gate and supersede stale pending approvals), decide≠execute (build/check
stages await an explicit human trigger), denial/abort terminal states. Gateway: migration 0007
widens `approvals` into the ONE §6 inbox (workflow sign-offs are approvals rows with
object_type/instance_id/stage_id; deciding one advances the instance, all-named-approvers-must-
approve), plus `workflow_templates`/`workflow_assignment_rules`/`workflow_instances` (merged
definition snapshotted at start)/`workflow_events` (append-only history)/`workflow_artifacts`
(every version retained). Endpoints: template/rule CRUD (admin), instance start (auto-advances
to first block; §4: requester doesn't pick the workflow — rules do; explicit template =
admin-only), artifact submit/edit, advance, abort, per-instance dashboard view + admin fleet
view. Everything audits into the one trail (objectType `workflow`).

**§5 review fixes + agents/connectors governance (PR #8).** The PR #7 adversarial-review
findings are fixed: revocations are unique per (user, server, tool) with NULLS NOT DISTINCT
(migration 0005, duplicates deduped), Postgres constraint violations map to 409/400 instead of
500, and the entitlements view now surfaces tool-scoped carve-outs of role read-only-all grants
plus a `GET /v1/revocations` listing. Governance then extended to two more §2 object types
(migration 0006): **agents** — global registry (name/provider/tier/modes/enabled, §4), per-user
grants with mode-level restriction, per-user default+ceiling policy (tier-based), and a governed
`POST /v1/agents/:id/invoke` enforcement point (registry-enabled → allow-list → mode → ceiling →
allow, deny-by-default); **connectors** — catalog, per-user grants with read/readwrite mode and
`allowedObjects` data scope (fail-closed), governed `POST /v1/connectors/:id/invoke`. Both audit
into the **same** audit_log, widened with object_type/object_id/detail (§7's one audit trail).
Actual provider routing attaches to the invoke endpoints later — governance precedes routing.

**Roles + per-user overrides landed (PR #7) — §5 for the MCP object type.** Kernel: role-derived
grants (`RoleToolGrant`/`RoleServerGrant`, pre-filtered by the gateway to assigned roles) and
`Revocation` (subtractive per-user override; toolName null = all role-derived access on the
server). Precedence: direct grants > revocations > role-derived > default-deny — a revocation
never suppresses a direct grant, and revoked role grants trace as `revoked` (with the revocation
id) in the audit ruleChain. Gateway: migration 0004 (`roles`, `role_tool_grants`,
`role_server_grants`, `role_assignments`, `revocations`), role CRUD + assignment endpoints,
revocation create/delete (independently reversible per spec), and a per-user×server
**entitlements view** flagging every entitlement's source (direct vs role name) and any
revocation — §5's "override visibly flagged as a deviation", API-level.

**Real authn landed (PR #6) — the pre-ship blocker is closed.** Per-user API keys (`rgl_` +
24 random bytes, only the sha256 hash stored, shown once at creation, revocable, lastUsedAt
tracked), `users.isAdmin` flag, and a deploy-time `REGULAIT_BOOTSTRAP_TOKEN` (admin with no
user identity — exists only to mint the first real admin; cannot call tools or decide
approvals). Every gateway route now requires a valid Bearer token; everything is admin-only
except approvals-decide (named approver), own-visible-tools, and the MCP proxy (any user key).
The proxy's trusted `x-regulait-user-id` header is gone — identity comes from the key. The
approvals decide endpoint derives the decider from the authenticated identity (the old
body-supplied `deciderUserId` was spoofable). Migration 0003 (`api_keys`, `users.is_admin`).

**Data-scope rules landed (PR #5) — §3 feature-complete for the MCP object type.** Kernel:
`DataScopeRule` input (per-user×server, optional tool scope, dot-path into call arguments,
allowed-values list) — all matching rules must pass (AND), missing/non-scalar values fail
closed, violations deny before rate limits or approvals are consulted (order: grants →
default-deny → data-scope → rate-limit → approval → allow). Gateway: `data_scope_rules` table
(migration 0002), `POST /v1/rules/data-scopes`, and the proxy now passes each call's arguments
into `governedEvaluate` so scope is enforced on real MCP traffic.

**Approvals + rate limits landed (PR #4)**: the kernel now returns a third effect,
`require_approval`, and takes approval rules (per-user×server, optional tool scope, optional
write-only, named approver) and rate limits (per-user×server, optional tool scope, caller-supplied
usage counts — kernel stays zero-I/O) as inputs. Rule order: grants → default-deny (nothing
rescues an ungranted call) → rate limits (exhausted limit denies even with an approval in hand) →
approval rules → allow. Gateway: `approval_rules`/`rate_limits`/`approvals` tables (migration
0001), §6 Approvals Queue endpoints (`GET /v1/approvals`, `POST /v1/approvals/:id/decide` —
named-approver-only, 403 otherwise), rule CRUD, and proxy `tools/call` enforcement: paused calls
create/reuse one pending queue entry; approved entries are consumed atomically by exactly one
retried call (single-use); usage counting = audit-log allow rows in the limit's window.

**Session 02 continued**: CI added (`.github/workflows/ci.yml` — build + all tests on every
PR/main push against a Postgres 16 service container; PR #2, merged). Then the **real MCP proxy
path** landed (PR #3): `POST /mcp/:serverId` speaks streamable-HTTP MCP on both sides via
`@modelcontextprotocol/sdk` v1.29 (gateway = MCP server to clients, MCP client to upstream) —
`tools/list` auto-syncs the upstream tool manifest into `mcp_tools` (kind inferred from
`annotations.readOnlyHint`, defaulting to write) and filters through `visibleTools()`;
`tools/call` runs the kernel, audits every decision, and only forwards allows upstream. User
identity is an interim trusted header (`x-regulait-user-id`) until real authn lands. E2E-tested
with a real in-process upstream MCP server and real MCP client (26 tests total).

### Wave 9 addendum (2026-08-01) — infra applied, HTTPS live, CI back, power schedule

The owner asked for six things in one message: apply the infra, start powering the AWS box off
when idle, deploy the latest app code, re-enable CI within a 2,000 min/month allowance, clean up
the legacy UI, and get HTTPS live. All are done or in flight, and the route there surfaced three
real defects that had been latent precisely because nothing was exercising them.

**Infra applied (#84's plan, verified `0 add / 2 change / 0 destroy`).** Ports 80/443 opened, the
`:3000` ingress removed. No instance replacement, so the Postgres volume (`<dev-volume>`)
survived — that was the whole point of the #84 landmine fix. **But the apply changed `user_data`,
which the EC2 provider applies by STOPPING AND STARTING the instance**, which released the
auto-assigned public IPv4. The address moved `<dev-host-ip-1>` → `<dev-host-ip-2>`, and later again to
`<dev-host-ip-3>` on Elastic-IP attachment. Worth internalising: *any* `user_data` edit is an
address change on a box whose hostname is derived from its address.

**Defect 1 — the `tls` profile had never once started.** It shipped in #77 and was never exercised
end-to-end. Caddy pins itself to `172.28.0.2` so `REGULAIT_TRUSTED_PROXIES` can name exactly one
container (ADR-0031), but **pinning an address does not reserve it**: Docker allocates dynamically
from the start of the subnet, and Caddy is necessarily last to start (gateway waits on db's
healthcheck, Caddy waits on the gateway). `db` took `172.28.0.2` and Caddy died with
`Address already in use` — which reads as a host *port* conflict, not an IPAM one, with nothing
listening on 80 or 443. Since the gateway is loopback-only since ADR-0029, this left the box with
**no route in at all**. Fixed in #88 with an explicit `ip_range: 172.28.1.0/24` confining dynamic
allocation clear of the pinned address.

**HTTPS is live and verified** (#88 + deploy): Let's Encrypt `CN=<dev-host>`, `/`→302,
`/ui`→200, `/health`→200, port 80→308 redirect, chain validates. Deploys preserve
`REGULAIT_DATA_KEY` — regenerating it would make every stored credential permanently undecryptable.

**Defect 2 — CI's first run caught a latent test bug.** All **881 tests passed** and the job still
exited 1: `seed.test.ts` tears its scratch database down with `DROP DATABASE ... WITH (FORCE)`,
which force-terminates a connection something still holds, raising Postgres `57P01` as an
unhandled pool error that vitest counts. Latent for weeks *because CI was off*, and it would
red-fail every PR. Being fixed properly rather than suppressed.

**Defect 3 — ADR-0032's `aws:SourceArn` confused-deputy guard does not work** (#90). Every
`CreateSchedule` failed with an error that reads exactly like IAM propagation lag and is not — it
survived four applies over ~30 minutes. Bisected against live API calls: `SourceAccount` alone
passes; `ArnLike` fails; **`ArnLikeIfExists` also fails**, even though tolerating an absent context
key is precisely what that suffix exists for. `CreateSchedule` validates the trust relationship
*before the schedule exists* and satisfies no `SourceArn` condition in any form. Guard dropped,
with the cost stated plainly in the ADR: cross-account is still blocked, intra-account narrowing is
not, and the compensating control is the permission policy (exactly Start/StopInstances on exactly
the passed instance ARNs, no Terminate, no wildcard). **A trap for anyone re-testing: the
validation verdict is cached per-role for a minute or two, so back-to-back probes return the
previous policy's answer.** Two intermediate readings were initially misread that way.

**Power schedule live** (ADR-0032, #87/#90): EventBridge Scheduler → EC2 universal target, no
Lambda and nothing always-on. `ENABLED | start=cron(0 8 ? * MON-FRI *) | stop=cron(0 20 ? * MON-FRI *)
| tz=America/New_York`. **≈$20.43 → ≈$10.67/mo (~48%)** — honestly not more, because EBS bills
whether the box runs or not and the IPv4 charge applies idle or in use; only compute scales with
uptime. `infra/scripts/boot-resync.sh` is installed as a systemd oneshot and re-points Caddy on
every boot; on first run it also re-enabled swap and wrote the `/etc/fstab` entry user-data never
did (cloud-init `scripts-user` is per-*instance*, never per-boot).

**CI re-enabled on a budget** (#86). GitHub bills per job, wall-clock, rounded up, and parallel
jobs bill separately. So: no `push: main` trigger (a PR run already builds the merge commit, so it
was pure duplication), a weekly `schedule` covering what PR runs structurally cannot, docs-only
changes skipped entirely, and `docker-build` self-skipping unless an image-relevant file moved —
**that gate already proved out, finishing in 4 seconds instead of ~5 minutes**. Estimated headroom
~215 PR pushes/month.

**Legacy UI deletion — blocked twice, correctly, then unblocked.** The first attempt was reverted
(`95a3bc1`) because ADR-0026 *asserted* parity with zero evidence and five capabilities were
legacy-only. A rigorous capability diff this session found **six more**: rules deploy-mode scoping,
revocation narrowing, and four run-detail operator controls (manual node dispatch, `reassign_node`,
`node_submitted`, per-node instruction override) — meaning the SPA could only drive a run fully
automatically and could not rescue a stranded node. Closed in #89, which also promoted the checker
into the repo as `scripts/parity-diff.mjs` + `legacy-ui-parity.test.ts`, comparing **three**
dimensions (endpoint shapes, run event kinds POSTed, request-body keys) because an endpoint list
alone cannot see gaps 4–6. It also found the throwaway extractor's comment stripper would eat the
rest of a file on a `text/*` literal — i.e. **it could report false parity**. Deletion follows.

**Legacy UI deleted (ADR-0033, #93) — −7,125 lines.** `admin-portal.ts` (2,583), `app-ui.ts`
(2,841), `ui-theme.ts` (927), plus `check-ui-syntax.mjs`, the `/legacy/*` routes and the tests
that existed only to assert the deleted shells. The parity checker was run on `main` immediately
before deleting and reported zero legacy-only endpoints, run event kinds and request-body keys;
that output is ADR-0033's evidence. Test count 1592 → 1585, and **every one of the seven is an
accounted-for legacy test** — two suites had a legacy assertion *replaced* rather than removed, so
`/legacy/*` is now positively asserted to be gone (401 → 404, never HTML) instead of merely
untested.

Three judgement calls in that PR are worth keeping: **CSP was not weakened** (the inline-script
hashing is shared with the SPA's theme pre-paint script and stays); **`style-src 'unsafe-inline'`
was deliberately left alone** even though ADR-0031's blocker for it is now gone, because a wrongly
tightened `style-src` renders an unstyled page rather than raising an error and needs its own
browser verification; and **the parity gate was deleted along with the thing it guarded**, since
freezing it against a snapshot of a deleted file yields a gate that can only ever pass — worse
than no gate, because it looks like protection. The method it encoded is written into ADR-0033 §1
and the script is recoverable at `a8d2ce9`.

**Standing lesson, restated:** every one of these three defects existed because something shipped
without ever being executed in its real environment — a compose profile never started, a test
suite never run by CI, an IAM policy never applied. Green local tests are not evidence that a
deployment path works.

### Waves 10-11 addendum (2026-08-01) — bring-your-own LLM, and the security work it exposed

The owner asked to "add the ability for users to plug in their own LLM", then for four follow-ups
in sequence. Seven PRs (#95-#101). The feature itself is the smaller half of the story.

**Custom LLM providers (ADR-0034, migration 0048, #95/#97).** BYO *keys* already worked; what did
not exist was a way to name an endpoint the platform ships no adapter for — `provider` was a closed
zod enum of four internet SaaS vendors, so Ollama, vLLM, LM Studio, Azure OpenAI, a Bedrock proxy
and every internal gateway were unreachable, and `agents` had no per-agent endpoint so two
self-hosted models on two hosts was inexpressible. **This also made pillar 3's air-gapped mode
hollow** — a mode whose every supported provider is an internet SaaS is not an air-gapped mode.
Admin-only registration; agents bind by FK (`agents.custom_provider_id` + a DB CHECK making
`provider='custom'` a real discriminated union) rather than by smuggling an id through the
`provider` text column that `model_credentials` keys on and an exhaustive switch depends on. The
adapter implements no protocol of its own — `openai_chat` IS the shared chat-completions core,
`anthropic_messages` IS `AnthropicProvider` — so streaming, refusals and usage accounting are
inherited by construction. Keyless endpoints (local Ollama) are first class: the `Authorization`
header is DELETED, not filled with a sentinel.

**The headline is not the feature. An admin-suppliable `baseUrl` is an SSRF primitive**, and on EC2
it reads the instance role's IAM credentials out of `169.254.169.254`. Building the guard for the
new surface exposed that the *old* ones were never guarded — and worse than first disclosed:
`POST /v1/users/:userId/model-credentials` is in **`NON_ADMIN_ROUTES`**, and a per-user credential
takes **precedence** at dispatch. **Any authenticated user could read this box's AWS credentials.**
Live since per-user BYO keys shipped (migrations 0016/0017). Closed in #96.

**Then the same shape everywhere else (#98).** `connectors.baseUrl` was the sharp one: the
`webhook` kind (and PM's `generic_webhook`) **POSTs the caller's payload** to the URL, so it was an
**exfiltration** channel, not merely SSRF — a governed, audited, cost-attributed pipe to an
attacker's collector. Proven closed by *absence*: a live, listening collector on un-allow-listed
loopback receives **zero requests** and never sees the canary.

**The DNS-rebind window, closed at last (#100).** Three PRs had each disclosed and left it:
validate, then let Node resolve the name a second time at connect. `pinned-fetch.ts` connects
through a `lookup` that resolves nothing and returns the addresses just validated. **The
dependency question was answered NO NEW DEPENDENCY** — Node 22 exports no `undici`/`Agent`, and
both routes to one (a direct dep = a second HTTP stack in the security path; or the undocumented
`globalThis[Symbol.for("undici.globalDispatcher.1")]`) fail the posture `ci.yml` already applies to
third-party actions. `http.request`'s documented `lookup` option gives the whole capability from
stdlib for ~300 lines. **The test performs the attack**: two real TLS listeners on 127.0.0.1 and
127.0.0.2, resolver answering benign-then-attacker; unpinned, the socket lands on the attacker
(asserted on `res.socket.remoteAddress`); pinned, the attacker records zero connections and the
resolver is called exactly once.

**HSTS (#101).** Caddy abstained with a long comment explaining why; the gateway asserted
`max-age=31536000; includeSubDomains` anyway. Two layers disagreeing about a **non-revocable**
browser commitment was the defect. Gateway now owns it (it is what ships into BYOC installs where
no Caddy of ours exists), default `max-age=86400`, no `includeSubDomains`, no `preload`,
configurable via `REGULAIT_HSTS` — deliberately an env var and NOT `org_settings`, because it is a
deployment-shape fact, it is the one setting a server cannot undo, and it is read in the `onSend`
hook that must work when Postgres is down. **ADR-0029's own reasoning was corrected**: its claim
that `includeSubDomains` would be "hostile to everyone else using sslip.io" was overstated — HSTS
is host-scoped. The real argument is better: a released Elastic IP returns to the AWS pool, so a
stranger could inherit our hostname *and* any pin left in browsers.

**Backup: merged, NOT running (ADR-0035, #99).** Nightly verified `pg_dump` to a write-only,
versioned S3 bucket the instance can `PutObject` to but **cannot read or delete**. Restore was
**exercised, not documented** — 70/70 tables matched, scrypt hashes and audit rows byte-identical.
A measured finding worth keeping: on a 90%-truncated dump `pg_restore --list` **exits 0** while an
actual restore yields **0 of 200,000 rows**, so the obvious `--list` check would have blessed and
uploaded a backup containing none of the data. **This is inert until `terraform apply` + a one-time
SSM install. The database still has no backup.**

**Orchestration lesson (mine, not an agent's).** Two agents were run concurrently against the
**same local `regulait_test` Postgres** and one saw broad, unrelated failures from the contention.
`CLAUDE.md` already names per-agent test databases as a convention; the briefs did not enforce it.
Enforce it in the brief, not in the retrospective.

### Enterprise-readiness planning wave (2026-08-01) — 26 Proposed ADRs

Owner asked for a meticulous pending-list and the functionality that makes RegulAIt sellable to
large enterprises, then triaged the resulting gap analysis. The outcome is a tracked plan
([internal/product/ENTERPRISE_READINESS_PLAN.md](../product/ENTERPRISE_READINESS_PLAN.md)) and
**26 Proposed ADRs (0036–0061)** — decisions to pursue, each a starting design proposal that gates
on implementation, none built.

- **NOW (0036–0054):** identity (SAML/SCIM/group-mapping/session-mgmt/ABAC), the BYOC-first
  deployment decision, the two chosen security items (guardrail engine, MCP/OIDC egress), product
  depth (evals, MRM, review workbench, reporting, versioning, cost anomaly, lineage), and
  commercial plumbing (metering/billing, licensing, public API+SDKs, onboarding).
- **CORE, before go-live (0055–0061):** Shadow-AI Discovery, Governance Copilot, continuous
  red-teaming, compliance packs (EU AI Act / NIST AI RMF / ISO 42001), policy-simulation
  blast-radius, tamper-evident audit, ChatOps approvals.
- **DEFERRED (lists, not ADRs):** reliability/ops → `docs/ops/DEPLOYMENT_READINESS_CHECKLIST.md`;
  later security (data-key off the DB volume is the top one) + compliance certification +
  marketplace/docs-portal → the plan's Bucket 3.

**The load-bearing decision is ADR-0041 (BYOC-first):** committing to single-tenant-per-deployment
makes the singleton org the *correct* control-plane architecture rather than a multi-tenant SaaS
rebuild — it turns the single biggest structural "gap" into a non-issue by decision.

**Three hard truths sit above all of it** and are not solved by any ADR here: no real LLM is
connected (key parked); the deployment is a single box (the deployment checklist, parked by owner);
and there is no compliance attestation yet (deferred — though the customer-facing compliance
*packs*, ADR-0058, are core, since selling EU AI Act compliance does not require us to be certified
first).

## Epics
| ID | Name | Status | Related |
|---|---|---|---|
| EPIC-01 | Bootstrap: AWS foundation + GitHub repo + session-continuity scaffold | **done** | ADR-0001–0004 |
| EPIC-02 | Governance layer MVP (§1–§10: MCP/agent/connector governance, infra-ops, compliance cascade, deploy model, Shared Projects, cost dashboard) | **MVP shipped** — all §1–§10 surfaces built and deployed; remaining work is depth, not first-build (see [ROADMAP.md](../product/ROADMAP.md)) | GOVERNANCE_LAYER_SPEC.md, ADR-0007, ADR-0009, ADR-0014 |
| EPIC-03 | Workflow engine MVP | **MVP shipped** — declarative templates, stage machine, executable git/build/check/deploy/rollback stages, 6-dimension assignment matching | WORKFLOW_ENGINE_SPEC.md, ADR-0007, ADR-0018 |
| EPIC-04 | Token/cost optimization MVP (escalated to P0) | **MVP shipped** — all seven techniques live (routing, compaction, lazy tool-loading, prompt caching, edit-vs-rewrite, file preprocessing, semantic caching) + a request-batching estimator; savings measured, not just estimated | TOKEN_OPTIMIZATION_SPEC.md, ADR-0007 |
| EPIC-05 | Multi-agent orchestration MVP (PM/Team-Lead/Worker delegation) | **MVP shipped** — task-graph DAG, governed worker dispatch + auto-advance, tool-using multi-turn workers, transitive entitlement AND budget ceilings | MULTI_AGENT_ORCHESTRATION_SPEC.md, ADR-0008, ADR-0016 |
| EPIC-06 | PM-tool integration MVP (Azure DevOps/Jira/etc.) | **MVP shipped** — the full adapter matrix (ADO, Jira, Linear, Asana, monday, generic webhook) + approval mirroring, decision records, inbound sync; deferral list is empty | PM_TOOL_INTEGRATION_SPEC.md, ADR-0008, ADR-0010 |

## Components
| ID | Name | Status | Related |
|---|---|---|---|
| COMPONENT-01 | AWS security baseline (CloudTrail/GuardDuty/SecurityHub/Config/SCPs/Budgets) | **applied**, zero drift | EPIC-01, ADR-0002 |
| COMPONENT-02 | Identity Center permission sets (Admin-BreakGlass/Deploy-Builder/ReadOnly-Audit) | **applied** (Admin-BreakGlass imported from its manual bootstrap creation, other two created by Terraform) | EPIC-01, ADR-0004 |
| COMPONENT-03 | GitHub OIDC CI role | Terraform authored, intentionally not wired into main.tf/applied (no workload to deploy yet) | EPIC-01 |
| COMPONENT-04 | RegulAIt GitHub repo | **live and private**: https://github.com/dhruvmahendrapatel/RegulAIt | EPIC-01 |
| COMPONENT-05 | Admin portal | **MVP shipped** — single-file API-client portal at /admin (ADR-0012), §6's eight panels + §10.4 cost surface | EPIC-02, ADR-0012 |
| COMPONENT-06 | Policy/allow-list engine (`packages/policy-kernel`) | **shipped** — default-deny kernel over MCP tools, agents, connectors; role grants (UNION-MAX, ADR-0014), per-user revocations, scoped rules, lead ceilings; pure, no I/O | EPIC-02, ADR-0009, ADR-0014 |
| COMPONENT-07 | Dev demo stack on AWS (`regulait-dev-app`) | **live** — EC2 `<dev-instance>`, http://<dev-host-ip>:3000, dev-grade only; teardown = `terraform destroy` | ADR-0013 |
| COMPONENT-10 | Workflow orchestrator (`packages/workflow-kernel` + gateway) | **shipped** — declarative templates, stage state machine, executable git/build/check/deploy/rollback stages, assignment matching | EPIC-03 |
| COMPONENT-11 | Orchestration engine (`packages/orchestration-kernel` + gateway) | **shipped** — task-graph DAG, PM/Team-Lead/Worker delegation, transitive entitlement + budget ceilings | EPIC-05, ADR-0016 |
| COMPONENT-12 | Optimizer (`packages/optimizer-kernel`) | **shipped** — all seven pillar-6 techniques (routing, compaction, lazy tools, prompt caching, edit-vs-rewrite, file preprocessing, semantic caching + batching estimator) | EPIC-04 |
| COMPONENT-13 | Provider packages (model / pm / git / connector / infra) | **partial** — model + PM matrices complete; git is GitHub-only, infra-ops mock-only, several connector kinds 501. See [ROADMAP.md](../product/ROADMAP.md) | — |
| COMPONENT-14 | End-user app (`/app`) | **shipped** — playground, runs, workflows, inbox, projects, spend | EPIC-02 |
| COMPONENT-08 | caveman (output token compression, Claude Code plugin) | **installed**, user scope, no restrictions (verified fully local) | ADR-0005 |
| COMPONENT-09 | graphify (code knowledge graph, Claude Code skill) | **installed**, project scope, restricted to `--code-only` (verified) | ADR-0005 |

## Decisions
See [internal/decisions/README.md](../decisions/README.md) for the full ADR index — that index is
the authority on how many exist and their status; do not restate a count here (this line claimed
"all nine ADRs" long after there were eighteen). Statuses vary; superseding a
decision means a new ADR plus a status flip on the old one, never an edit in place.
ADR-0009 (2026-07-24) chose the product stack: TypeScript
end-to-end — Fastify gateway + official MCP SDK, hand-rolled pure policy kernel (typed
`Decision` object, no OPA/Cedar), Postgres + Drizzle, pnpm-workspace monorepo
(`apps/gateway`, `packages/policy-kernel`, `packages/db`, `packages/shared`).

Batch 6 status (2026-10-12): ADR-0188 (agent and workload identity) is built through S6, with S7-S9 next; ADR-0190
(isolation and execution profiles) is built through I2, with I4 next and the I2 sensitivity source open for the owner;
ADR-0194 (the installer sets the first admin, no default password) is accepted and built (#366).

Batch 6 status (2026-10-15): ADR-0188 is built through S8, with S7 (#380, 0195), S8 (#379) and the S8 disclose
opt-in (#381, 0196) merged. S9 is next. ADR-0190 has I2, I8 (#382, 0197) and I4 (#383, 0198) built, and each has an
as-built section in the ADR. L2 (gVisor) stays unverified until it has run on a real host. No new ADR was written in
this window: the ADR index still ends at 0194, with 189 files and 189 rows.

Batch 6 status (2026-10-16): ADR-0188 is built through S9 (#389, 0199), the last slice of its rollout. ADR-0189 B8
(the verification and receipt v2 drain runbooks, #388) is merged. ADR-0190 records owner decision C (#386) and has
as-built sections for the I4 follow-ups (#387) and I5 (#390, 0200); L2 (gVisor) stays unverified while #385 waits
for a gVisor release. No new ADR was written: the index still ends at 0194, with 189 files and 189 rows.

Owner decision (2026-10-17): ADR-0195 (shadow AI active discovery) is accepted. It amends ADR-0055, ADR-0071, ADR-0083 and ADR-0122 so
RegulAIt may actively scan, read-only, code repos (GitHub, GitLab, Bitbucket, Azure DevOps), AWS, GCP and Azure
accounts, and user machines (both a no-agent osquery pack with importers and a RegulAIt endpoint agent). Federated
cloud credentials are the default and static keys are an audited step-up relaxation. Slices SD0 (foundation,
migration 0202) then SD1-SD4; SD4 starts with a spike. The index now ends at 0195, with 190 files and 190 rows.

Owner decision (2026-10-17): ADR-0196 (the enterprise UI harness) is accepted and built (#410): WCAG 2.2 AA via axe on
every SPA screen in both themes plus keyboard journeys, three browsers at five viewports, a visual-consistency audit, and
performance budgets, each a committed baseline that may only shrink. ADR-0195 has SD0 (#403, 0202), SD1 (#402), SD2
(#404) and SD3 (#401) merged. The index now ends at 0196, with 191 files and 191 rows.

Owner decision (2026-10-18): ADR-0197 (the demo of 2026-11-01 and the owner decisions Q1-Q15) is accepted (#432), with
addenda #446 (remediation sign-off persona, gate, live DB, fallback host, GitLab wording) and #450
(`demo:prepare --live`). The demo
runs on the hosted dev instance with real-account Shadow AI discovery (GitLab, a new AWS sandbox account, Azure) over
keyless federation; code freeze is 2026-10-29. All of its work-plan P0, P1 and P2 items were merged by 2026-10-19. The
index now ends at 0197, with 192 files and 192 rows.

Addendum (2026-10-21): ADR-0187 gained an addendum for the engine publish gate and reproducible engine image builds
(#485), plus an As-built for garak 0.17.1 (#471). The owner's decision text is quoted unedited.

Addendum (2026-10-21): ADR-0196 gained an addendum recording the owner's ceiling raise (entry JS 137.9 kB, all JS
1036 kB) and the guard's one-row exception rule (#477). The later 137.3 kB entry value arrives with #484. The owner's
text is unedited.

Addendum (2026-10-22): ADR-0196 gained two more addenda: the routing library's production build, which lowers entry
JS to 137.3 kB (#484), and the owner's all JS raise from 1036 kB to 1038 kB for T1 Phase 1 (#490). Entry JS stays at
137.3 kB. The owner's text is unedited.

As built (2026-10-21): ADR-0197 gained As-built notes for the fallback rehearsal record and the post-demo teardown
runbook (#482), and for the audit object index and `objectType` validation (#476). The owner's text is unedited.

Owner decision (2026-10-23): ADR-0198 (freeze-week CI settings) is accepted and built (#529): the `spa-journeys` and
mocked UI shard caps rise to 25 minutes for cold-cache installs until after 2026-11-03, a demo-blocking fix during the
freeze may raise the entry JS and CSS ceilings by at most 1 kB in total, and the Demo journey path filter gains the
files the deep scan found missing (#522 finding 21). The index now ends at 0198, with 193 files and 193 rows.

Owner decision (2026-10-24): ADR-0199 (emergency patching of 2026-10-23/24) records the patch-not-allow-list rule,
Node 22.23.4 in every image, the workspace overrides (body-parser in range; msal-node 7 past `@azure/identity`'s
declared range, verified), the engine closure overrides, and the owner's choice to re-resolve garak's closure on
litellm 1.103.7 so filelock ≥4.2.1 fits every declared range (#453 comment 6378601196, superseding comment 6378502293). ADR-0187 has a matching addendum. The index now ends at 0199, with
194 files and 194 rows.

Owner decision (2026-10-24, #453 comments 6389193296 and 6389271693): ADR-0200 (engineering best-practice guidelines) records the owner's 27 practices, to be
applied wherever practical rather than as hard gates; secure by default and open source first take precedence, and
nothing is refactored only to meet them before the 2026-11-03 demo. CLAUDE.md has a matching "Engineering guidelines"
section, and a 19-item security checklist (owner's second list) whose gaps are blocking bugs under ADR-0180, with a
matching CLAUDE.md section. The index now ends at 0200, with 195 files and 195 rows.

Owner decision (2026-10-24): ADR-0201 (internal folder) moves project memory and internal docs into a top-level
`internal/` that never ships (#453 comment 6389334200): this file, the session records and the mistakes ledger are in
`internal/memory/`, ADRs in `internal/decisions/`, specs, research and reviews in `internal/product/`, `research/` and
`reviews/`, and the process notes in `internal/process/`; the two demo-only account docs left `docs/deployment`.
`.dockerignore`, `export-ignore` and the bundle scripts keep `internal/` out of images, source archives and bundles,
and CI `paths-ignore` covers `internal/**`. CLAUDE.md's bootstrap sequence points at the new paths. ADR and session
text changed in link targets only. The index now ends at 0201, with 196 files and 196 rows.

**ADR-0227 (owner, 2026-10-31): Codex and Gemini rejoin.** This amends ADR-0191 decision 1. Codex may build lanes on
`codex/<lane>` branches as HOLD draft PRs and may review Claude lanes. Gemini writes markdown audits only. The Claude
master still assigns lanes, reserves numbers, renumbers migrations at merge and releases PRs. The live board is
[internal/process/AGENT_COORDINATION.md](../process/AGENT_COORDINATION.md), and root `AGENTS.md` and `GEMINI.md`
point both agents at it. The demo freeze binds every agent. **Amended the same day:** the owner said "No Gemini, let's
only use codex", so Gemini is not used, Codex also takes the markdown audits, and `GEMINI.md` is removed (ADR-0227
addendum).

**ADR-0228 (owner, 2026-11-01): the demo host moves to one hardened EC2 instance.** The owner asked to deploy on AWS so
"nothing depends on my laptop" and chose "EC2 now, Fargate after". This amends ADR-0203 decision 1. The host runs in a
new member account of the company Organization (`infra/environments/demo-host/{account,baseline,host}`), behind the
same Cloudflare Tunnel and hostname, with the security baseline, no SSH and no inbound rule, KMS-encrypted volumes and
nightly encrypted backups. Infra-only freeze exception; demo environment, not production. Not applied: the owner runs
every plan and apply (DEMO_RUNBOOK.md §8, terminal only, PowerShell first). **The demo is Monday morning 2026-11-02**;
the owner steps run on Sunday 2026-11-01. Fargate, RDS, WAF and HA come after the demo. The security-team addendum
adds a dedicated VPC with no public IP, egress 443/7844 only, VPC endpoints, flow logs, logged SSM sessions, Cloudflare
Access and a least-privilege deployer (DEMO_HOST_SECURITY_BRIEF.md). Addendum 2 anchors the audit chain (beat G8) in an
S3 Object Lock COMPLIANCE bucket through a dedicated anchor role with 1-hour credentials (ADR-0060 amendment
2026-11-01); the locked bucket outlives teardown by up to its retention (7 days by default). Addendum 3 applies the security
review: a truly least-privilege deployer, Run Command logged as the second operator channel, a versioned source bucket.

**ADR-0229 (builder, 2026-11-02): approval-rule precedence.** A demo-host bug (#453): the seeded fleet write rule
(approver Ada, no role) shadowed Dana's `repo-tools` `write_file` rule (Avery plus an approver role) because the
gateway loaded rules unordered and the kernel took the first match, leaving 0 eligible approvers under passkey quorum
2. The kernel now sorts matches by specificity (user > role = team > fleet, exact tool, one server, write-only, deploy
mode, then id); the first names the approver and role, while any match still pauses and the quorum and approval scope
stay the strictest across every match. The gateway orders the load by id as defence in depth; the access preview and
`demo:check` row E read the same answer. **Amendment (review of #662):** because the naming rule's pool is the one
that signs, a create, edit or activation that makes a rule at least as specific as an overlapping rule with a narrower
pool needs the `settings_relax` step-up (option (a); the intersection option (b) needs a migration and stays open), and
the execution recheck takes the max quorum over every rule matching the call now. **Amendment 2 (round 2):** the guard
also covers the reverse takeover (a rule made less specific so a wider overlapping rule outranks it) and the deploy-mode
route; it reads the served view, pre-filters in SQL and is serialised by an advisory lock. **Amendment 3 (round 3):**
rules in different deploy modes count as overlapping (a call's deploy context is a set), and the deploy-mode route takes
one step-up covering both its narrowing and any takeover. **Amendment 4 (round 4):** ties are decided by the kernel's
id tie-break, so breaking a tie the edited rule won is a stepped-up takeover. Follow-up: step up deleting a role, team,
user or server that an approval rule is scoped to (cascade delete). **Amendment 5 (round 5):** widening a rule's
match re-owes every takeover; option (b) (pool intersection) is the recorded long-term simplification. Open follow-ups: a
rule-editor warning for shadowed tightenings and equal-specificity overlaps, and option (b).

**ADR-0241 (builder, 2026-11-07, Proposed): a configurable usage extractor (backlog P21).** An admin maps a provider's
decoded response body to usage counts per agent with RFC 6901 pointers (`@hyperjump/json-pointer` 1.1.3) plus one
bounded `arraySum` step: text in/out (required), image and audio in/out (ADR-0212 split), cache read/write (counted,
not priced). Bounded mapping (4 KiB, 256-char/12-segment pointers) and body (20k values, depth 64, 1 MiB text); no code
execution. Versions are immutable; a version activates only on a passing exact-count sample test (sample hash only) and
a settings_relax step-up; the org switch `usage_extractor_enabled` is off by default, step-up to enable. Runs at the one
pricing point before `priceDispatchUsage`; the usage row names the version. Fail closed = the adapter's built-in counts
(the call has already run), audited and stamped; the pre-dispatch unpriced-under-budget refusals are unchanged.
Migration 0297. API only: the mapping editor UI is on #453 for the Governed Designer (seven routes in KNOWN_UI_GAPS,
ratchet raised 0 to 7 for the master's review).

**ADR-0234 (builder, 2026-11-06, Proposed): Postgres row-level security (PENDING S7), batch 1.** No table has an org
or tenant key (ADR-0041), so on the owner's instruction ("the best, most secure") RLS is keyed on the authenticated
principal: policies read a transaction-local `regulait.user_id` or a registered `regulait.system_context`, set only by
`withPrincipal` / `withSystemContext` (`packages/db/src/rls.ts`) with `set_config(..., true)` and a role switch to the
non-owner `regulait_app` (FORCE on, no UPDATE/DELETE on the evidence tables, migrations run as the owner). A missing
setting means zero rows. Migration 0272 covers users, auth_mfa_pending, approvals and audit_log; the audit chain reads
its tip under `audit_chain`. Measured: queue page 24.7 to 39.9 ms on 100k approvals, point lookups +1.5 ms. Batches 2-7
(gateway adoption, credentials, approval satellites and membership, project-scoped, the rest, runtime login cut-over)
follow, one PR each. Until batch 7 a non-superuser table-owner runtime is unsupported; none exists.

**ADR-0234 batch 2 (builder, 2026-11-07, Proposed): request-scoped RLS adoption.**
- **Mechanism:** every authenticated gateway request now runs as its principal through an AsyncLocalStorage scope that
  the pool applies per statement and per transaction (`runWithRlsPrincipal`, `scopePoolForRls` in `createDb`), not
  ~1,100 wrapped call sites. Credential resolution runs under `authenticate`.
- **Migration 0313:**
  - the column guard on `users` (the #682 hard gate);
  - the chain writer's `audit_subject` reason for rows that name a sponsor or subject;
  - the approvals requester self-route guard is removed (self-approval stays a per-flow product rule).
- **Named steps:** decide, bulk-decide, the lazy SLA sweep and workflow and engine-run approval effects run as the
  principal plus `approval_maintenance`.
- **Still unscoped:** unauthenticated routes, the bootstrap token, the scheduler and background work (batch 7).
- **Measured:** +0.2 to +0.8 ms a statement.

**ADR-0230 (design, 2026-11-06, Proposed): SAP business agents over MCP (P19).**
- **Where it lives:** `create_sales_order` (`API_SALES_ORDER_SRV`) goes in the regulAIt-ABAP MCP server, and the gateway's existing MCP path governs it.
- **Safety:** a required idempotency key; principal propagation with the person's own IdP token (preferred) or a dedicated per-trust RegulAIt key (fallback, never the ADR-0210 key), through the BTP Destination service, with technical users refused for writes; approve-first defaults seeded for `system_class = 'sap_business'` (quorum 2 with the requester excluded, a rate limit, a project budget required).
- **Open source:** the SAP Cloud SDK is blocked by `@sap/xssec`'s licence, so odata2ts is proposed.
- **Order:** it waits for regulAIt-ABAP #78/#79 and the BTP smoke test.
- **Open:** eight owner questions (ADR §Open questions).

**ADR-0231 (design, 2026-11-06, Proposed): SAP Joule agents over A2A (P20).**
- **Approach:** builds on ADR-0219, with admin-only ARD import and the SDK 1.3.0 REST transport plus its v0.3 compatibility layer.
- **Tokens:** client credentials for discovery only, and a per-call user-bound token. SAP documents **RFC 7523 jwt-bearer**, not RFC 8693, so both grants are supported and jwt-bearer is the SAP default.
- **Defaults:** `sap_agent_gateway_enabled` is off; a call to a gateway agent needs approval.
- **Open:** six owner questions, the first being jwt-bearer vs RFC 8693.

**#670 review round 1 (2026-11-06):** both reviews (design and security) are addressed in the two ADRs:
- the idempotency store is durable and scoped per principal, a key from another principal is refused, and an unknown outcome is never re-posted;
- the SAP identity is released only through an off-by-default per-server setting;
- the person's own IdP token is preferred, and any RegulAIt assertion SAP trusts uses a dedicated per-trust key (exp ≤60 s, jti);
- `rate_limits.write_only` is added;
- legacy A2A 0.3 cards are normalised before use;
- a refreshed card is held as pending until an admin accepts it;
- B4 adds a per-agent A2A rate limit.

ADR-0230 has an eighth open question: which SAP identity attribute to use.

**#670 review round 2 (2026-11-06):** both reviews are addressed:
- idempotency uniqueness is on (tenant, tool, key), and `sub` is compared on every hit, so a foreign key is refused;
- option (a), the person's own IdP token, gets the same rigour as (b): it is obtained per call after the checks pass, short-lived, audience-pinned, never logged, and envelope-encrypted if kept;
- the 0231 checklist no longer names the ADR-0210 key;
- SAP-side `jti` rejection is marked unverified;
- stale summary text is corrected.

**#670 review round 3 (2026-11-06):** S6 and design finding 1 are fixed with the strict default:
- an approved call waits in `approved_pending_execution` until the requester confirms it with a fresh IdP step-up, and nothing is kept from sign-in;
- `subject_token_retention` defaults to `none`; `refresh_token` is a `settings_relax` step-up, audited, scoped to the one SAP audience, envelope-encrypted, with an absolute lifetime of at most 8 h, and revoked and deleted on removal;
- option (b) remains the last fallback;
- A0 and B0 confirm which source SAP accepts.

Non-blocking items also done: the stale `pending` sweep; the HMAC-derived idempotency key, which prevents squatting; the 0230 JWT checklist; and the in-process-only token cache.

**ADR-0232 (design, 2026-11-06, Proposed): an agent pipeline builder with SAP CPI-style features (owner request 2026-11-06).**
- **Where it lives:** the Agent builder suite gains Pipelines, Pipeline packages and Pipeline runs (`/builder/pipelines…`); Agent usage stays last.
- **Model:** a versioned declarative JSON/YAML pipeline (content hash excludes the canvas layout) validated by a new pure `pipeline-kernel`; every step calls an existing governed primitive as the run actor, re-evaluated per step, inside the user's entitlements and the run budget (pillar 7 ceilings reused), with cost per step (new `pipeline_run_id`/`pipeline_step_id` on usage rows) and the optimiser applied.
- **Safety:** the effective ceiling is the intersection of the deploy requester and the run-as owner, with a per-step entitlement diff at acceptance and approval; called and sub-pipelines run as the caller; data store and variables are project-scoped; drafts can only be test-run by their author; deployment needs a hash-bound approval; write steps approve-first; no raw HTTP step; secrets only as `secretRef`; `pipelines_enabled` off by default.
- **Open source:** `@xyflow/react` + dagre for the canvas, the step row as the queue (the existing `FOR UPDATE SKIP LOCKED` lease; pg-boss rejected as in `engine-runs.ts`), croner for cron; no full engine fits (licence or a second stateful platform).
- **Parity:** 67 CPI capabilities, 32 mapped, 32 adapted, 3 N/A. Twelve slices, slice 1 is create, draw, save, run one agent step, see the run.
- **Open:** eight owner questions (ADR §Open questions), the first being the run-as identity for triggered runs.

**ADR-0200 addendum (owner, 2026-11-06): database tables are normalized.** New and changed tables are in third normal
form (one fact in one place, foreign keys for every reference, join tables instead of id arrays, no copied mutable
attributes, one vocabulary per concept). Deliberate exceptions carry a column comment: snapshots and evidence (never
normalized, ADR-0060), schema-validated config documents, verbatim external payloads, measured read models. Existing
tables follow in audited expand-contract batches. Rule in CLAUDE.md (Data guidelines); DESIGN_GUIDELINES.md points to it.

**ADR-0200 addendum (owner, 2026-11-17): four build rules.** (1) Compare at least two open-source approaches on GitHub
before writing an unfamiliar feature. (2) Score bugs for frequency × severity (1–10 each); below 5 is a `triage-low`
issue and the code is left alone; security-checklist gaps stay blocking. (3) Finish the whole job, ask the owner before
deleting anything, end with a plain-words recap. (4) Explicit, reused, server-enforced state machines that serve UX, DX
and AX together; app-wide inventory and approach from lane E29 (in flight). Rules in CLAUDE.md.

**ADR-0233 (builder, 2026-11-06, Proposed): refuse credentials typed into content columns (PENDING S6).** Content
(`name`, `title`, `description`, `summary`, `body`) is not redacted like ADR-0102's prose; a write that puts
credential-shaped text into one of the 84 guarded columns is REFUSED with `422 credential_in_content`, naming the
field, the column and the rule labels, never the value. The detector is `scrubAuditText` by reference (ADR-0042
rules plus the vendored Apache-2.0 pipelock pack), sited as a third `createDb` wrapper (`withContentGuard`,
outermost), so imports and raw writes are covered and a refusal inside a transaction rolls it back (compliance-pack
create is now one transaction). An admin may relax it (`org_settings.content_credential_guard`, migration 0273,
strictness rule: `settings_relax` step-up, audited). Existing rows are reported by `GET
/v1/admin/content-credential-report` (ids and rule labels only), never rewritten. The inventory is generated from
the schema: 151 text columns match the S6 shape (S6 said ~34); 84 guarded, 67 excluded by category (ADR-0102 prose,
audit, tool references, platform copies, ingested, machine, conversation, signed evidence, check-constrained), pinned
against `information_schema` and against the ADR's generated block. Open: whether to guard jsonb
`config_versions.body` string leaves; ingested columns stay a residual.

**ADR-0244 (builder, 2026-11-07): pinned offline baselines for the prompt-injection detectors (P25).** Three MIT benchmarks are vendored under `packages/shared/src/eval-datasets/vendor/injection-baselines/` (300 kB, sha256-pinned in `MANIFEST.json` and `injection-baselines.ts`, refreshed only by `scripts/refresh-injection-eval-snapshots.py`): NotInject (339 benign), InjecAgent (300 of 2,108, stratified, seed 20261107) and AgentDojo v1 (97 benign, 135 injection texts), a seeded JailbreakBench sample (150 attack prompts, 100 benign behaviours; MIT verified for the HF dataset and the artifacts repo), plus our own web-agent set (50 injections over WASP's ten published categories × five carriers and 50 benign look-alikes; WASP is CC BY-NC, so only its category names are cited, clean room). HackAPrompt is MIT but gated (the account must share its HF identity), so it is left out pending the owner. `injection-baselines.test.ts` re-measures the heuristic detector every CI run and fails on a drop in precision or recall, or a rise in FPR, beyond 2 points; `node scripts/injection-eval-baseline.mjs` prints the delta table and `--write` re-pins. The trained classifier is measured offline by `agents/trained-detectors/eval_baselines.py` and recorded ungated. Measured: heuristic NotInject FPR 0%, InjecAgent recall 61.3%, AgentDojo recall 20.0% / FPR 0%; trained (threshold 0.5) NotInject FPR 43.4%, InjecAgent recall 84.3%, AgentDojo recall 72.6% / FPR 3.1%; JailbreakBench heuristic recall 0% / FPR 0%, trained recall 75.3% / FPR 1.0%; web-agent set heuristic recall 2% / FPR 6%, trained recall 60% / FPR 50%. No migration.

ADR-0252 (2026-11-07) put `main` behind the GitHub merge queue and moved every shared append to merge time:
migration numbers, journal entries and `when` values (`packages/db/migrations/pending/<slug>.sql`, numbered by
`scripts/assign-at-merge.mjs` after the merge), ADR index rows (from the ADR header) and STATE/PENDING appends
(fragments under `internal/fragments/`). Pending migrations never reach a long-lived database; the migration guard
checks merged migrations are frozen and that the journal grows only by assignment.

**ADR-0237 (builder, 2026-11-07): native adapters for third-party guardrail providers (PENDING P12(a)).** The
ADR-0088/0220 external-scorer shim gains `adapter` (pending migration `guardrail_vendor_adapters`, plus
`adapter_options` and `price_per_call_usd`): OpenAI Moderation (harm; official `openai` SDK 6.49.0), Azure AI Content
Safety (harm and Prompt Shields; plain HTTPS, the Azure SDK is unmaintained) and Lakera Guard (injection, PII, harm;
plain HTTPS, no JS SDK). Replies are parsed strictly into the ADR-0088 verdict, so the ADR-0220 trained detectors use
them unchanged and fail closed; long input is scanned in overlapping windows (Gravitee AI prompt guard rails as a
design reference only). Guardrail kinds only, HTTPS only, key required and never echoed; air-gapped refuses vendor
adapters everywhere; enabling one is a `settings_relax` step-up. Every call is a `usage_events` row
(`guardrail_scorer`, attributed to the caller and project; the project cost rollup gains `byGuardrailScorer`) and a
content-free audit row. UI on #453. Follow-ups: Bedrock ApplyGuardrail, Model Armor, Azure disconnected containers.

**ADR-0242 (builder, 2026-11-07, Proposed): Cisco mcp-scanner and skill-scanner as offline admission-scan engines
(PENDING P23), phase 1.** Two ADR-0187 engines of a new kind `admission_scan` (`mcpscanner` 4.8.7, `skillscanner` 2.3.2),
registered off with no digest, so they cannot be enabled until phase 2 publishes the images. Our driver per engine
builds only the local analyzers, refuses any cloud/LLM/AI Defense/VirusTotal key, sets litellm's local price map
(measured: six connects without it, none with it) and checks the baked rule digest; the images are hash-locked, pass a
licence gate and an in-image `--network=none` smoke scan (built and run locally). yara-python is built from its sdist
without OpenSSL (its wheel bundles EOL 1.1.1w); pcodedmp (GPL-3.0) is excluded. Verdicts land in
`admission_engine_scans` (pending migration `admission_engine_scans`) and flow into the MCP and skill admission states and audit; with an engine
on, only a `pass` for the current digest admits (fail closed). Skills enter through builder create, SKILL.md import,
update, template seeding and agent-bundle import; there is no plugin upload yet. Phase 2: the runner stage and
`subject` target, queueing, publish, UI (#453). Four owner questions in the ADR.

**ADR-0239 (builder, 2026-11-07): one policy language, slice 1 (PENDING P8).** The nine hand-written kernel evaluators
are inventoried with a Cedar fit for each. Rate limits move onto Cedar first (`policy-kernel/src/rate-limit-cedar.ts`):
one `forbid` per limit, entity by position, no stored value in policy text, preparsed per size. The kernel stays
dependency-free: `EvaluationInput.rateLimitEvaluator` is injected (default `legacyRateLimitEvaluator`), and the gateway
passes Cedar. Errors deny (`rate-limit-engine-error`). `REGULAIT_RATE_LIMIT_EVALUATOR=legacy` is kept for one release,
logged at boot, and any other value refuses boot. A fast-check differential test shows the two agree. Only possibly-exhausted
limits reach Cedar (review finding 1), so a call with no exhausted limit makes no wasm call and a denied one costs
about 0.15 ms (ABAC is 1.3 ms). Next: approval-rule match (slice 2), batched into one Cedar call. No
Zanzibar store: membership is flat, so Cedar entity parents suffice; OpenFGA if it becomes recursive. No migration.

**ADR-0261 (builder, 2026-11-07, Accepted, backlog P37): ingest Cisco DefenseClaw's audit export as attributed
third-party evidence.** Option (b) of the DefenseClaw comparison (`internal/reviews/2026-11-07-defenseclaw-comparison.md`).
`POST /v1/third-party-ingest/defenseclaw/records` takes the HTTP JSONL export (schema family v8, pinned; documented
fields only), authenticated in-route by one write-only `rgti_` token per source (hash only, shown once; the P13b scoped
credential had not landed, so this follows the SD4b enrolment-token pattern). A source is off until enabled with a
`settings_relax` step-up; issuing the token is also a step-up; all audited. The exporter cannot sign bodies, so replay
protection is a `(source, record_id)` dedup plus a 15-minute/5-minute window on the database clock; 1 MiB, 512 records,
64 KiB lines, per-line rejects, 100k records per source per hour. Identity, content and paths are dropped at parse time;
the host becomes the device pseudonym. Records are append-only (`third_party_ingest_records`) and name one audit-chain
row per batch (`attribution: third_party, enforcement: false`); risky records open `defenseclaw/<connector>` ADR-0195
findings (signal source `defenseclaw_export`). API only; the admin screen is tracked on #453. Follow-ups: OTLP
(protobuf decoder, ADR-0176 search), an evidence retention sweep, and a check against a real captured sample before a
customer install (the envelope is only partly documented).

**ADR-0236 (builder, 2026-11-07): governed MCP bundles (backlog P11).** Step 1 finding: roles already bundle MCP tools
for users (`role_tool_grants`, `role_server_grants`), with per-user revocations; nothing reached a team, a tool set could
not be shared by several roles and teams as one unit, and grants had no versions. A bundle is a named, versioned list of
exact (server, tool) pairs granted to a user, role or team (`mcp_bundle_grants`, one subject). The kernel rule
`bundle-tool-allow-list` sits at the role tier and is fed by `loadEntitlements`, so every MCP decision and tool list
enforces it; a person's own revocation always wins, there is no wildcard, and every later narrowing applies. Versions are
append-only with a compare-and-set; a version that adds a tool is a `settings_relax` step-up plus an SoD check per
holder. Default-off `org_settings.mcp_bundles_enabled` (a step-up to enable). Scope tiers (owner-approved, design reference: the Gravitee APIM MCP server, ideas only): grants default to `max_tier` read, `mcp_tools.dangerous` is an admin flag, and a dangerous tool held through a bundle always pauses for the bundle's approver (fail closed without one). migration `mcp_bundles`. Open: dynamic lazy tool-loading (follow-up); the owner's reading
of "bounded by each user's allow-list" (ADR §Open question); UI on #453; SoD holdings, certification campaigns and RLS
follow-ups.

**ADR-0214 amendment (builder, 2026-11-07): one explainable score per asset (PENDING P3 follow-up).** Agents and use
cases are scored, over the ADR-0214 objectives that apply to each (agent: risk, adversarial, access, evaluation, divisor
60; use case: risk, access, divisor 35), with the published weights and the shared `combineObjectives()`. Coverage,
audit and spend are listed as not applicable; model cards, MCP servers and connectors are not scored (no ledger row
names them). `GET /v1/reports/posture/assets` (keyset, at most 100) and `/:kind/:assetId`, scoped to assets the caller
can already read (admin all; steward's agents; owned use cases), `private, no-store`, no server cache. No migration.
API only; the per-asset UI is requested on #453.

**ADR-0262 (builder, 2026-11-08): the CI split.** Fast, scope-gated checks on a pull request; the full suite on the
merge group, a push to `main`, nightly and manual runs. The `scope` job (`scripts/ci-scope.mjs`) fails closed and
writes `full`, `code`, `web`, `image` and `engines`; the six required checks report on every PR and merge group
(two aggregates that accept a skip only where the scope said `'false'`, CodeQL and Trivy gated fail-closed, gitleaks
and the dependency audit never trimmed). It supersedes the two 2026-11-07 addenda in ADR-0252. Check runs per PR push
went from about 37 to about 7 (docs), 19 (gateway) and 23 (web). No migration.

**ADR-0246 (builder, 2026-11-07): MCP definition pinning and clean-room vulnerable MCP fixtures (backlog P27).** The
first admitted manifest of a server is its baseline: every tool (name, title, description, input/output schema,
annotations), prompt, resource and resource template gets a SHA-256 over its RFC 8785 form in `mcp_definition_pins`
(approved and observed digest and definition; status derived, never stored). Every manifest fetch compares, audited
(`mcp-definition-changed`) in the sync's transaction. `org_settings.mcp_definition_pin_mode` defaults to `block`: a
changed or added tool is neither stored nor served, and a call to it, or `prompts/get` / `resources/read` of a changed
item, is refused (`mcp-definition-blocked`) before any connect. `warn` is a settings_relax relaxation. Re-approval
(`POST /v1/servers/:id/definition-pins/approve`) is bound by step-up to the exact reviewed digests, compare-and-set,
audited. `@regulait/mcp-vuln-fixtures` (test-only, deleted from the image build stage, gateway devDependency) serves eight attack classes
over real MCP; the two unlicensed upstream projects were not read. Addendum: our own offensive-tooling rule set marks a
server `risk_class = 'high'` (sticky); under `mcp_high_risk_mode = 'enforce'` each call is refused until the policy
template (fleet approval rule, quorum >= 2, plus a rate limit) is applied, must name targets covered by
`mcp_authorised_targets` (adding one is a step-up), and is audited with redacted arguments. Migration: pending `mcp_definition_pins` (numbered at merge, ADR-0252). Open: the UI
(#453), P23's scanners on the fixtures, and comparison per call rather than per listing.

**ADR-0258 (builder, 2026-11-07, Proposed): Anubis in front of the public pages only (backlog P34).** Off by default;
`install.sh --anubis` (or profile `anubis` plus `REGULAIT_ANUBIS=on`) turns it on, and the admin records the choice
(docs/deployment/ANUBIS.md). Caddy asks Anubis by `forward_auth` about the trust centre, auditor portal and supplier
portal paths only and still proxies to the gateway itself. Pinned v1.28.2 by digest, air-gapped policy, allow-list for
named auditors, 403 for known scrapers, good bots commented out, a Kubernetes hook. Neither Caddy nor Anubis was run in
the build session: a live run is needed before the first deployment that turns it on. UI follow-up on #453: the public
pages should handle a pass cookie that expires mid-page.
=======
**ADR-0244 (builder, 2026-11-07): pinned offline baselines for the prompt-injection detectors (P25).** Three MIT benchmarks are vendored under `packages/shared/src/eval-datasets/vendor/injection-baselines/` (300 kB, sha256-pinned in `MANIFEST.json` and `injection-baselines.ts`, refreshed only by `scripts/refresh-injection-eval-snapshots.py`): NotInject (339 benign), InjecAgent (300 of 2,108, stratified, seed 20261107) and AgentDojo v1 (97 benign, 135 injection texts), a seeded JailbreakBench sample (150 attack prompts, 100 benign behaviours; MIT verified for the HF dataset and the artifacts repo), plus our own web-agent set (50 injections over WASP's ten published categories × five carriers and 50 benign look-alikes; WASP is CC BY-NC, so only its category names are cited, clean room). HackAPrompt is MIT but gated (the account must share its HF identity), so it is left out pending the owner. `injection-baselines.test.ts` re-measures the heuristic detector every CI run and fails on a drop in precision or recall, or a rise in FPR, beyond 2 points; `node scripts/injection-eval-baseline.mjs` prints the delta table and `--write` re-pins. The trained classifier is measured offline by `agents/trained-detectors/eval_baselines.py` and recorded ungated. Measured: heuristic NotInject FPR 0%, InjecAgent recall 61.3%, AgentDojo recall 20.0% / FPR 0%; trained (threshold 0.5) NotInject FPR 43.4%, InjecAgent recall 84.3%, AgentDojo recall 72.6% / FPR 3.1%; JailbreakBench heuristic recall 0% / FPR 0%, trained recall 75.3% / FPR 1.0%; web-agent set heuristic recall 2% / FPR 6%, trained recall 60% / FPR 50%. No migration.

**ADR-0259 (builder, 2026-11-07, Accepted; backlog P35): endpoint MCP client-config discovery.** `apisec-inc/mcp-audit`
is MIT, but it has one tagged release (v1.0.0, 2026-01-15) and is a Python CLI that cannot run inside the static Go
agent, so none fits. The Go agent gets a native, read-only `mcp_config` collector (mcp-audit is design reference only;
PatronAI too, §7): one fact per configured server, never executed, never an argument or value. Each fact carries:
- the transport, the command base name, the package or image and the remote host;
- key presence with its type;
- compiled risk flags and risky auto-approved tools.

It is off by default per org: `discovery_settings.endpoint_mcp_config_enabled`, pending migration
`endpoint_mcp_config_discovery`; turning it on is a `settings_relax` step-up, audited. It is also an opt-in kind on the
device (`enabledOptInKinds`). While it is off, mcp_config facts are counted and refused. While it is on, they feed the
host config's shadow-AI device finding and the `endpoint_mcp_servers` inventory, which keeps secret types only and has
the ADR-0122 registry diff, audited admin links to approved servers, and an `endpoint-mcp-servers-added` audit event.
Agent permissions are unchanged. The three admin routes are temporary KNOWN_UI_GAPS (owner decision on #733, option c);
the screen is tracked on #453. Open:
- the history-marker question on #453;
- the PatronAI-derived catalogue additions;
- JSONC/TOML configs, a gap until a maintained parser passes ADR-0176;
- the agent config route serving the opt-in once the SD4 pack signer lands.

**ADR-0247 (builder, 2026-11-07/08): a permissively licensed injection and harm classifier, served as ONNX (P28).** `agents/trained-detectors/` bakes `leolee99/PIGuard` (MIT) as the default injection classifier and keeps `protectai/deberta-v3-base-prompt-injection-v2` as `--build-arg INJECTION_MODEL=protectai`; harm stays `unitary/toxic-bert` with reasons mapped to our own labels (`HARM_LABELS.md`). A new `export` build stage (hash-locked `export-requirements.txt`) writes ONNX graphs offline from stock Transformers classes and fails unless they match PyTorch (same token ids, |dp| < 1e-4); the runtime closure is ONNX Runtime + tokenizers + Presidio/spaCy, no PyTorch. `injection-baselines.expected.json` now records PIGuard (threshold 0.5): NotInject FPR 11.5%, InjecAgent recall 80.0%, AgentDojo 76.3% / 11.3%, JailbreakBench 83.3% / 26.0%, web-agent 72.0% / 72.0%, pooled 79.4% / 19.1% (ProtectAI: 43.4%, 84.3%, 72.6% / 3.1%, 75.3% / 1.0%, 60.0% / 50.0%, 77.8% / 30.0%). No candidate meets a 15% benign-FPR bar on every set. Owner decisions open: the default model; PIGuard's CC BY-NC 4.0 training sources (Alpaca, no_robots); or a fine-tune on permissive agent-style data. The image stays outside the shipped product (ADR-0220 §8).

**ADR-0243 (builder, 2026-11-07): OWASP MCP Top 10 pack and the OWASP LLM Top 10 2026 edition (PENDING P24).**
Three new seed pack versions in `packages/shared/src/owasp-packs.ts`: `owasp-mcp-top-10@1` (2025 beta list, mapped onto
MCP admission, grant recertification, release quarantine, sandbox placements, the injection detector, identity
assertions, the MCP tool ledger, shadow-AI discovery and content trust), `owasp-llm-top-10@1` (2025) and `@2` (2026; v1
untouched). Both sources are share-alike (MCP also non-commercial), so items are cited by OWASP identifier only. Control
refs are risk slugs, not numbers, because 2026 reuses numbers for different risks; the v1→v2 diff is ten title changes
and one description change. No CSA AICM pack (licence). No migration. Open: the MCP list is a beta; the evaluator
catalog's `owasp:llm:NN` ids stay on 2025 numbering; console labels (UI, #453).

**ADR-0245 (builder, 2026-11-07): Spikee and PyRIT as sidecar red-team engines (backlog P26).** Spikee 0.9.4
(Apache-2.0, indirect prompt injection in documents) is built as an ADR-0187 / ADR-0190 I5 engine: a pinned,
hash-locked, licence-gated image built in CI, a gateway-only workspace target, off and `not_built` until its first
signed publish (a null lock entry, so nothing can enable it before then). Its unused `datasets` requirement and the 18
packages only it needs are left out of the image (fsspec CVE-2026-104851), removed rather than allow-listed. PyRIT
1.1.0 is designed in the ADR (attacker and scorer = the run's judge through the gateway, every attack `offensive`) but
NOT built: two builder attempts were stopped by a content-safety filter; the partial work is on
`builder/p26-pyrit-wip`, and `pyrit` is in no runtime list. The pending migration `spikee_engine_and_engine_retest`
widens `engines_id_check`, seeds spikee and gives the ADR-0217 auto re-test a third kind, `engine`
(`mrm_retest_runs.engine_run_id`), which repeats a person's red-team engine runs of any engine after a model change and
settles in the transaction that ends the run. The lock reader treats an engine missing from an older base lock as never
published. The agentic_security coverage diff added nothing (multimodal recorded as the one gap). Open: finishing
PyRIT, owner confirmation of the eight reused licence acceptances, Spikee's LLM judge through the gateway, a governed
multimodal route, and the UI (#453).

**ADR-0238 (builder, 2026-11-07, Proposed): down-scoped upstream credentials by RFC 8693 token exchange (backlog
P12(d)).** Step 1 found the `/oauth/token` exchange (ADR-0188 S5) is inbound only: the gateway is its authorization
server and only resource. Added the gateway as an RFC 8693 client of an upstream's own authorization server, per MCP
server or connector (pending migration `upstream_token_exchange`: `upstream_token_exchanges` plus the `upstream_token_exchange_scopes` join table;
replay namespace `upstream_exchanged_token`). Off by default; every write is a `settings_relax` step-up; a url move
turns it off. After the governed decision, the action's mapped scopes (unmapped = refused) are requested with a 60 s
ES256 assertion for the person, through `oauth4webapi` over the egress-guarded fetch; the answer must stay within
scope, the pinned audience and a ≤ 900 s lifetime, is claimed against replay, audited without the token, attached to
that one call only and never cached. UI needs posted on #453. Follow-ups in the ADR (connector base_url move, reverse
conflict refusals, private_key_jwt, ADR-0231 jwt-bearer profile, and MCP-spec OAuth 2.1/DCR on our own MCP
endpoint, out of scope per ADR-0097). Design reference cited (ideas only): loglux/authmcp-gateway (MIT).

**ADR-0254 (builder, 2026-11-07, Accepted spike verdict): `vercel/workflow` does not fit as pillar 2's engine (P30).**
A time-boxed spike ran one real pillar-2 sequence on `workflow` 5.4.0 + `@workflow/world-postgres` 5.1.1 inside fastify
through the standalone build: requirements, then a sign-off hook that resumes across a host restart, then three fan-out
checks, with the real kernel `transition()` in durable steps. 7/7 tests passed twice in a loopback-only network
namespace. Verdict "none fits" (ADR-0176):
- the `workflow`/`workflow_drizzle`/`graphile_worker` schemas are hard-coded and bring their own 30-migration journal
  (no RLS, plaintext step data);
- about 14–16 ms per step against 0.7–0.9 ms for the current transaction;
- 178 versions since 4.0, with 5.0 on 2026-09-30;
- an unauthenticated loopback delivery route;
- audit that cannot share the event's transaction;
- zod and undici pinned at vulnerable versions.

The existing runner stays; retry/backoff and in-stage fan-out go to it over graphile-worker or pg-boss, each in its own
ADR. trigger.dev is rejected too (owner input, 2026-11-07); its wait-for-token, idempotency-key and per-queue
concurrency patterns are borrowed. Prototype `spikes/workflow-p30/` behind `REGULAIT_WORKFLOW_DURABLE_P30` (default
off). No migration; reserved 0309 released. PENDING P30.

**ADR-0253 (builder, 2026-11-07, Accepted; owner backlog P29): the AI SDK provider packages under the model adapters.**
- **What:** `@ai-sdk/provider` 4.0.35 and `@ai-sdk/google` 4.0.109 (Apache-2.0, exact pins). `ai` and `@ai-sdk/gateway`
  are not installed, so no bare-string model id can reach Vercel's gateway. One bridge (`ai-sdk-bridge.ts`) maps the
  dispatch contract onto LanguageModelV4.
- **Google:** the hand-written raw-fetch adapter (about 410 lines) is replaced by `google-ai-sdk.ts`, after both paths
  ran the suite behind a switch. Usage, refusals, `modelVersion` and tool-call ids come from the raw response, so
  pillar 5/6 and audit see the same numbers.
- **Kept:** Anthropic, OpenAI, xAI and custom stay on their official vendor SDKs (not hand-written), with re-check
  triggers in the ADR. Shared runtime helpers moved to `src/core.ts` (no import cycle).
- **Guards:** `ai-sdk-guard.test.ts` fails on `ai` or `@ai-sdk/gateway`, a bare-string model id, a default provider
  instance, or a Vercel host. Its egress test proves the configured host is the only one reached, through the
  injected fetch, with no ambient-key fallback.
- **Open:** the Gemini thought and tool-use token counts for pillar 5 (P21, #453), and P21's `usageSource` field for
  the new Gemini adapter (whichever PR merges second).

**ADR-0256 (builder, 2026-11-07, Proposed): seed the MCP catalogue (backlog P32).** On top of ADR-0101, unchanged:
admin-only presets (the official MCP Registry, data CC0 1.0; `awesome-mcp-servers`, MIT) create a source disabled
through the egress check. Sources gain `listing_kind` (community = unvetted) and `delivery` (pull, or a signed offline
bundle for air-gapped installs: Ed25519 over the exact bytes, public keyring in `REGULAIT_MCP_CATALOGUE_BUNDLE_KEYS`,
none = every bundle refused, rollback-protected, never dialled). Each refresh writes an append-only
`mcp_catalogue_snapshots` row; `mcp_catalogue_items` dedupes by GitHub repository, else by name, with one source row
each; paid and x402 entries are flagged. Every entry stays "available, not admitted" until ADR-0101's import and the
admission scan (P23, P27). Migration `mcp_catalogue_seed` (numbered at merge). The UI is on #453.

**ADR-0250 (builder, 2026-11-07, Accepted): grant mints need a step-up; the plan-only gate is forced at project level (whole-build review S-04, P-02; PENDING S8 closed).** The eight grant-mint POSTs take a `settings_relax` step-up bound to `{op: "grant_mint", grant}` (`grantMintStepUp`), so an admin API key can no longer mint; DELETE is unchanged; no new kind, no migration. `guardProjectPlanOnly` (plan-only.ts) refuses a mutating call 409 `plan_only_stage` while any live instance of the attributed project rests in planning, on invoke, runs, compat and MCP write tools, audited on that instance's trail; the engine's own work for another instance (nested build-stage run, engine-run key) is the one audited exception. The demo seed mints its grants before Ada enrols; the admin UI's grant buttons go through `withStepUp`. Limits (ADR-0250): a call naming no project is not plan-gated; an instance without a project is gated only when named. Follow-up: a partial index on `workflow_instances(project_id)` for live statuses if the table grows.

**ADR-0240 (builder, 2026-11-07): one second factor for the external portals (supplier ADR-0221, auditor ADR-0225).**
A spent single-use link opens a 10-minute challenge (cookie scoped to the portal's `…/session/mfa` path), not a
session. The first use of a grant enrols TOTP through the existing `totp.ts` (`otpauth`), and later links only verify.
A wrong or replayed code counts; 5 consecutive failures lock the factor (audited). Recovery is only the inviting
admin's reset (`identity_manage` step-up, audited), which ends live sessions; the next link enrols again. Required by
default: `supplier_portal_mfa_required` (relaxed via `PUT /v1/supplier-portal/settings`) and
`trust_auditor_mfa_required` (via `PUT /v1/org/settings`), each a `settings_relax` step-up when turned off. With no data
key, a link is refused before it is spent. Pending migration `external_portal_mfa` (`external_mfa_factors`, `external_mfa_challenges`). Open:
the portal screens (Governed Designer, #453), a passkey option, and trust on first use of the first link.

**ADR-0255 (builder, 2026-11-07, Accepted; backlog P31): a governed connector catalogue from Activepieces community
pieces, as a clean-room adapter.** No Activepieces code runs. Five curated pieces (Slack, Jira Cloud, GitHub, Google
Sheets, Gmail) are re-implemented in `packages/connector-provider/src/pieces.ts` with the upstream action vocabulary,
read from pinned `packages/pieces/community/*` tarballs (MIT through the root licence, since the npm `license` field is
missing; THIRD_PARTY.md records the reasoning). Each is a `piece_*` connector kind behind `executeGovernedConnectorCall`,
so default-deny grants (`allowedObjects` lists actions), cost, approvals, PII and audit are unchanged, and every request
takes the ADR-0167 guarded-fetch branch. A piece is refused air-gapped, with a `baseUrl`, or until an admin enables it
(`POST /v1/connector-catalogue/:pieceKey/enablement`, step-up, audited; pending migration `connector_catalogue`, table `connector_piece_enablements`).
`GET /v1/connector-catalogue` also lists 728 community pieces "available, not enabled" (names, versions and upstream paths, each verified against the upstream `packages/pieces/community/` tree, generated by
`scripts/connector-catalogue-refresh.mjs`). `scripts/activepieces-ee-guard.mjs` fails CI on any Activepieces EE path,
import or lockfile entry. Open: the catalogue screen (Governed Designer, requested on #453); until it lands the two
routes are KNOWN_UI_GAPS and raise the cap by 2 (13 to 15 on 2026-11-08), flagged for an owner decision on #753.

**ADR-0260 (builder, 2026-11-07, Accepted): review patterns from OneRedOak/claude-code-workflows (backlog P36).**
- **Process:** `internal/process/REVIEW_CHECKLISTS.md` and `.claude/skills/regulait-review/SKILL.md`; the security review
  keeps rate limiting, audit logging and hardening in scope (the source excludes them).
- **Product:** `reviews: [{check, agent, profile, failOn?, maxTokens?}]` on an `automated_check` stage, a third
  machine-decided check kind beside evals (ADR-0044) and engines (ADR-0187); the shared eval decider, the `evals`
  model feature, project cost, the dispatch audit; evidence in a delimited untrusted block; zod-validated findings
  numbered F1…; fails closed; cannot be reported; unknown reviewer refused at template creation; `reviewerAgent`
  required when creating a review gallery shape. Gallery: `code-review-check`, `security-review-check`,
  `design-review-check`, `build-and-review`. No migration.

**ADR-0304 (builder lane L12, 2026-11-14, Accepted; PENDING P22 and the Helm row): Kubernetes self-install.**
- **What:** a controller-runtime operator (`deploy/operator/`, CRD `RegulaitInstallation`, `deploy.regulait.ai/v1alpha1`)
  that rolls out only a version whose signed update-bundle manifest verifies (ADR-0041), migrates by Job before the
  image changes, corrects drift and reports it; and a Helm chart (`deploy/helm/regulait/`) with a migration hook Job.
- **Defaults:** non-root, read-only root filesystem, capabilities dropped, NetworkPolicy default-deny, images by digest
  only, Secret names only, a namespaced Role with no direct Secret permission, the release keyring compiled into
  the operator (an extra ConfigMap keyring is an evented opt-in), one replica until P2, air-gapped refuses public egress.
- **Open (owner):** image digests in the bundle (schema /2), the API group domain, the backup target, distribution.

**ADR-0331 (builder lane E13, 2026-11-15, Proposed; PENDING P1): governed removal of flagged add-ons.**
- **What:** an admin, with an `endpoint_remediation` step-up, removes one MCP server identity (optionally one version)
  from one device, a selected set, or every device that reported it in the last N days. The endpoint agent applies a
  signed, identity-bound, replay-protected directive at its next sync, removing one entry from one manifest-located
  plain-JSON config and keeping every other byte. It notifies the developer and reports per-endpoint outcomes, each
  written to the audit trail in the same transaction.
- **Defaults:** the org switch is off, and turning it on is a `settings_relax` step-up. Nothing is automatic.
  `blockReinstall` defaults to on. Directives are signed by the shared ADR-0334 device-policy key (slice 3), under
  their own signature domain, and an agent applies one only under a key its admin pinned. This is a recorded narrow relaxation of ADR-0195 decision 19.
- **Not covered:** skills and plugins (no discovery kind yet), JSONC and TOML configs (reported as unsupported), and
  on-device enforcement of the reinstall block (waits for SD4 policy delivery). The admin screens are known UI gaps on
  #453.
- **Review of #871 (2026-11-18):** a removal is now sent to no device until a second administrator approves it
  (ADR-0186, `approval_decide` step-up bound to the approval's arguments digest, which covers the resolved target set);
  signing a directive is the external write `device_policy.sign_payload` behind the execution-mode barrier; the three
  tables are under forced RLS; both lifecycles are ADR-0348 machines; cancel stops only undelivered targets.
- **Slice 3 (2026-11-20):** directives are signed by the shared device-policy key (owner decision B4), resolved per
  read; each signature carries the directive domain, so it never passes as a policy; the removal request accepts an
  `Idempotency-Key` (#1033).

**ADR-0330 (builder lane E13, 2026-11-15, Proposed; PENDING P1): hook adapters for Cursor, Copilot CLI and Codex.**
- **What:** `regulait-agent hook cursor|copilot-cli|codex`, three parsers and renderers over ADR-0298's single
  `Decide` and the same signed policy. The policy gains an optional `agentModes` map (audit or enforce per agent).
- **Long-term shape (owner direction, 2026-11-15):** every agent is one `Adapter` value, made of contract data and a
  capability-matrix row, plus thin parse and render functions. Its fixtures are versioned per contract under
  `testdata/hooks/<agent>/<version>/`, and old versions are never edited. `regulait-agent hook-capabilities` prints the
  matrix.
- **Honest coverage:** none of the three reports where an MCP server was defined, so each one's calls carry an
  unattested source that a policy must accept explicitly. Cursor names the server and fails closed with `failClosed`.
  Copilot CLI cannot identify MCP servers, so its non-built-in tools are denied in enforce mode, and its timeouts
  always fail open. Codex takes the server only from the tool name, and its hook errors fail open.
- **Default:** off (nothing registers a hook; the keyring stays empty until SD4). The admin UI for per-agent modes and
  coverage is a known UI gap on #453.
- **Owner decisions (2026-11-15, ADR-0330 §8):**
  - Copilot CLI: audit mode plus GitHub's MCP registry allow-list.
  - Codex: audit-grade, paired with `requirements.toml`.
  - Cursor: allows answered "allow". Whether that skips Cursor's own run confirmation is not documented, and is a
    manual check.
  - Signing: one rotatable device-policy signer, shared with the browser lane. The agent verifies its pinned
    `devicePolicyKeys`, two at most.

**ADR-0333 (builder lane E15, 2026-11-15, Proposed; owner direction 2026-11-15): rule-based detection of risky agent behaviour.**
- **What:** a deterministic engine (`apps/gateway/src/detection/`) reads committed audit-chain rows behind one leased
  cursor (`agent-detection-sweep`, every 15 s), groups them per delegation tree or sponsor, and evaluates a signed,
  versioned rule pack (`regulait.detection-pack.v1`, Sigma correlation vocabulary: `single`, `temporal_ordered`,
  `event_count`). Five default rules: secret read then egress, data-scoped call then a write elsewhere, a call to a
  High/Critical add-on (MCP server or builder skill, owner D1), delegation escalation, a burst of denied calls. On first
  run the retained history is replayed behind its own checkpoint, after live batches; replay incidents are marked
  historical and alert-only (owner D2).
- **Evidence and SIEM:** each incident has its evidence rows (join table) and one chained audit row, so ADR-0303 delivers
  it to the SIEM. Never AI, never in the decision path. A stored pack that does not verify falls back to the built-in
  pack (audited once). A relaxing pack change needs a `settings_relax` step-up.
- **Responses (slice 2):** `suspend_grant` (revoke the delegation tree), `revoke_credential` (the identity's live
  tokens) and `require_approval` (an approval rule for the sponsor), each behind a `settings_relax` step-up. Migration `pending/agent_detection.sql`. API only:
  five routes are known UI gaps on #453.

Owner decision (2026-11-15): ADR-0322 (opt-in, per-tenant read-only vendor usage/cost pull) is accepted. It amends
ADR-0069 and ADR-0076: an admin may store a read-only vendor usage/cost credential (MFA step-up, audited, encrypted with
the data key, rotatable, never returned or logged); a scheduled pull through the guarded fetch writes imported lines
only; the feature is off by default and refused under `air_gapped`; file import is unchanged.

**ADR-0305 (builder lane L12, 2026-11-15, Accepted; owner decisions): chart distribution and S3 backups.**
- **Chart:** published as a cosign-signed OCI artifact (`oci://ghcr.io/<owner>/charts/regulait`, manual `main`-only
  publish; keyless CI signing until lane E9's release-key ceremony), and shipped in the signed update bundle
  (`deploy/helm`, `deploy/operator/config`) for air-gapped sites.
- **Backups:** `spec.backup.s3` uploads `pg_dump` output to a bucket in the customer's AWS account with SSE-KMS under
  their key and a bucket-owner check; credentials from IRSA or EKS Pod Identity on a dedicated `<name>-backup`
  ServiceAccount; the role needs only `s3:PutObject` and `kms:GenerateDataKey`; retention is the bucket's lifecycle
  (lane E10's Terraform).
- **Open (owner):** Object Lock on the pilot bucket; an automated restore rehearsal.

**ADR-0342 (lane E23, 2026-11-16, Accepted; slice 1 built): process analytics from the workflow history.** The read
model is replayed from `workflow_events` through the pure kernel and accepted only when it reproduces the stored state.
Stage time splits into wait (the instance needs a person or an outside party) and work (the engine executing or queued).
Reads are versioned, bounded (366-day window, 400 periods, 200 rows a page) and scoped by `evaluateReportAccess`: org
is admin-only and a team or project read is narrowed to the caller's projects. Row-level security is forced. Human-task
escalation stays the one ADR-0046 SLA sweep, which lane E21's timers drive.

ADR-0348 (lane E29 brief, 2026-11-17): every lifecycle column gets one typed transition table in
`packages/shared/src/state-machines.ts`; every writer guards its UPDATE on the event's source states; API responses carry
a read-only `lifecycle` view that the UI and agents read instead of re-deriving rules. A plain table, not XState, for
server lifecycles; the UI uses the same machine through the API with no client library.

**ADR-0349 (lane E30, 2026-11-17, Accepted; slice 1 built): five durable-execution ideas from Temporal, inside our own
runner.** Temporal is not adopted (ADR-0254 stands). Slice 1 adds a CI check on ADR-0342's replayer (`replayHistory`): recorded
`workflow_events` histories in `packages/workflow-kernel/replay-fixtures/` must still reach their recorded state, and a
fixture is never re-recorded to make CI pass. Slices 2–5 follow: one open instance per template + target + work item
(409 by default, `use_existing` an audited step-up relaxation), a renewed short claim lease with a schedule-to-close
limit, workflow schedules on the ADR-0064 scheduler, and typed instance search with a pending-work view.

**ADR-0350 (builder lane E31, 2026-11-17, Proposed; slice 1 built, default off): on-device command, file and package rules.**
- **What:** the hook adapters gain a neutral `Command` decision for built-in shell commands, file reads and writes and
  package installs. A closed rule list (argv globs over a bash parse by `mvdan.cc/sh`, path globs, ecosystem and name)
  returns allow, ask or deny; the strictest wins; anything unparsable is ask or deny. Ask uses each agent's own prompt,
  or is a deny where the agent has none. Policy schema 2 makes the `commands` section required.
- **Honest matrix:** Claude Code sees shell, reads and writes; Cursor shell and reads (no pre-write hook); Copilot CLI
  shell only; Codex shell and `apply_patch` writes, deny only. A guardrail, not containment.
- **Next slices:** the compiler from the gateway's own entitlements, signed by the B4 signer (#867); device groups that
  only narrow, and step-up-approved, expiring per-device exceptions with a declared lifecycle.

**ADR-0359 (builder lane E40, 2026-11-17, Accepted; owner decision 2026-11-17, competitor gap audit Obsidian row 9 and DarkControl row 20): learned behaviour baselines.**
- **What (slice 1):** a sweep (`behaviour-baseline-sweep`, every 60 s) rolls the install's own audit chain up into
  per-day counts per user and per agent (workload identity), and compares each complete UTC day with the 28 days
  before it: model-call and data-scoped-call volume by robust z-score (Iglewicz–Hoaglin, MAD; 3x-median fallback when
  flat), and tools, destinations and hour of day by share of history (below 2% fires). Statistics from
  `simple-statistics` (ISC, already pinned); no network, no model, no cross-customer pool, air-gapped.
- **Shadow mode** is the default and the only mode built: findings only, never enforcement. Each finding stores its
  baseline and deviation and writes one chained audit row (SIEM export through ADR-0303). Turning it off is a
  `settings_relax` step-up. Finding status is a declared table (open → acknowledged | dismissed → terminal).
- Migration `pending/behaviour_baselines.sql`. API only: six routes are known UI gaps on #453. Slice 2 (rule
  suggestions in lane E15's pack format, backtested, approved with step-up) follows.

**ADR-0362 (lane E43, 2026-11-17, Proposed; Forcepoint gap 2): content inspection beyond text.**
- **What:** files and attachments in gateway requests and responses (PDF, DOCX, XLSX, PPTX, CSV, zip, images) are
  turned into text by `engines/contentextract/extract.py`, which runs only in the engine sandbox (ADR-0190 I5); the
  existing PII, processing-limit and guardrail checks then run on that text with their usual outcomes.
- **Chosen:** pypdfium2 5.15.2 (Apache-2.0 OR BSD-3-Clause) for PDF, the Python standard library for OOXML, CSV and
  zip; Tesseract for OCR in slice 2. Tika, unstructured, docling, markitdown and kreuzberg compared and rejected
  (reasons in the ADR); openpyxl, python-pptx and defusedxml fail ADR-0176.
- **Defaults:** hard caps baked in the extractor (16 MiB a file, 200 pages, 256 entries, depth 2, ratio 100:1, 20 s);
  an unknown type or a cap fails closed; off by default per project (owner brief, cost), forced on when the project's
  cascade PII mode is `block`.
- **Built so far:** slice 1a (extractor, image, shared vocabulary). Slices 1b (engine registration and gateway wiring),
  2 (OCR) and 3 (cost) follow.

ADR-0364 (lane E45 brief, 2026-11-18): Robots are governed as MCP tools. One tool per approved robot version on a first-party server (`first_party` transport, in-process MCP SDK server), toolbox entries stay `kind: "mcp_tool"`, review goes through the one approvals queue (`robot_version`), and runs are a `robot_browser` sandbox workload. Playwright 1.65.x for robots; `@playwright/mcp` in its own image for free-form (high-risk, off by default). Every robot run is an external write under ADR-0139. Before approval, test runs get test-scoped secrets only. Each run's only route out is its own Smokescreen proxy (MIT). Rejected versions are terminal. The inert `computerUse` switch is not wired to RPA.

**ADR-0047 addendum (2026-11-22, owner decision; lane CX, card CXR-REV-002): a report definition is archived, never
deleted.** Deleting one used to cascade its schedules and its generated runs away. Archiving (`POST
/v1/reports/definitions/:id/archive`, admin-only; `DELETE` now does the same) moves `report_definitions.status` from
active to archived under the declared `REPORT_DEFINITION_MACHINE`, disables its schedules in the same transaction, and
writes one audit row. The sweep skips schedules of archived definitions, new generations and schedules are refused,
and every run stays readable. Archived is final (no unarchive). Migration `report_definition_archive`.

**ADR-0025 addendum (lane CX, 2026-11-22; owner chose the cost): scrypt N=2^17, async, rehash on sign-in (Codex
review S-08).**
- **Cost:** new password hashes use N=2^17, r=8, p=1 (128 MiB). The previous N=2^14, p=1 was below OWASP.
- **No event-loop blocking:** hashing runs on asynchronous `crypto.scrypt`, at most four derivations at once by default
  (`p-limit` 7.3.3, MIT; `REGULAIT_PASSWORD_HASH_CONCURRENCY` 1–8; `UV_THREADPOOL_SIZE=8`). Load test: 410 ms per
  sign-in and about 12 per second per replica, with a 712 MiB peak RSS.
- **Old hashes:** they keep verifying and are re-hashed on the next successful sign-in. Out-of-range stored parameters
  are refused at the same cost as a missing hash.
- **S-10, same PR:** `runDueReportSchedules` takes an explicit `isAdmin` (no `?? true` default). The three `sql.raw`
  uuid arrays in compliance-packs, copilot and reporting are now bound parameters.

**ADR-0360 (builder lane E41, 2026-11-17, Proposed): endpoint fleet operations and EDR.** Self-update is off by default
and a per-device-group relaxation (step-up, audited; D-2026-11-22-04); a rollout's halt threshold is bounded 1 to 10, loosening a step-up; updates are verified against a pinned release keyring with the agent's existing Ed25519
envelope (go-tuf v2 failed admission on unmaintained transitive modules; minio/selfupdate and fynelabs/selfupdate are
unmaintained; creativeprojects/go-selfupdate is forge-bound), staged by device group,
refuse a downgrade and roll back on a failed health check; the device acts only on a directive signed by the
device-policy signer. One-line enrolment is a single-use, at-most-60-minute, source-scoped token read from standard
input. EDR (Defender, Falcon, SentinelOne) is read-only by default; isolation is optional, approved and stepped up.

**2026-11-29 - lane N-LABELS: customer sensitivity labels on MCP results ([ADR-0363](../decisions/0363-classification-interop-and-ai-app-risk.md) amendment 6-10, no migration).** `apps/gateway/src/mcp-labels.ts` reads every file payload an MCP result carries (`blob` on resource contents, `data` on image and audio blocks; bytes sniffed, not the declared type) with `readEmbeddedLabels`, decides it with `decideLabels` and the org's label policy, and runs first on `tools/call`, on every protocol method result and on relayed notifications, before the PII and guardrail output scans and before anything is released. `block` withholds (bill-and-withhold on `tools/call`), `redact` swaps the payload for a marker, a label's compliance profile raises the output PII mode. Strict defaults unchanged: unmapped, encrypted and unreadable payloads block; a policy that cannot be loaded withholds. Test: `zz-adr0363-mcp-result-labels.test.ts`.

<!-- fold:state-decisions -->

## Open Questions
None open. OQ-004 fully resolved: (a) caveman + graphify installed and documented (ADR-0005);
(b) standing policy for future scaffolds recorded (ADR-0006, no implementation yet — nothing to
apply it to until EPIC-02/03 produce a first template); (c) full product-feature spec written —
[internal/product/TOKEN_OPTIMIZATION_SPEC.md](../product/TOKEN_OPTIMIZATION_SPEC.md), explicitly
scoped as a standard feature area (not a third P0 pillar), reusing the governance layer's
per-user entitlement system for model routing and the workflow engine's tag mechanism for a new
cost-sensitivity tag — cross-referenced from VISION.md §5.

OQ-001 (region allowlist) defaulted to `["us-east-1", "us-east-2"]` and is applied as the
region-allowlist SCP; OQ-002 (budget cap) resolved to $5/month; OQ-003 (GitHub account) resolved
to personal `dhruvmahendrapatel`.

## Known follow-ups (not urgent, not blocking)
- **Demo-prep follow-ups (2026-10-23)**, from the reviews of #494-#530 and the owner's decisions. Taken from review
  reports and the master log; not re-verified one by one. #492 merged, so the 2026-10-22 items held in it are done.
  - After the demo: #527 LOW-1, LOW-2 and LOW-3 (see the 2026-10-23 paragraph); the `engine-images.yml` trigger paths
    miss `pnpm-lock.yaml` and `apps/*/package.json`, which are gate inputs; five gateway files are still missing from
    the demo path filter (#529 low); widen the vendor-name guard to `.ts` help text (owner); the bumps excluded from
    #505; React 19 and Vite 8; T1 Phase 2; ADR-0183 batches 3-6; revert the ADR-0198 job caps.
  - #511 L1: the F33 shadow-AI test cannot fail. Also the feedback page's centred hint, and 23 B of entry JS headroom.
- **Demo-prep follow-ups (2026-10-22)**, from the reviews of #484-#491. Taken from review reports; not re-verified
  one by one.
  - In #492 (held, awaiting review): the #489 Medium (no test that only one review drawer opens at a time, approvals and
    workbench), the #489 copy guard Lows (JSX expression strings, `label`/`aria-label`, constant placeholders) and
    the #490 nit (`link.remove()` untested).
  - CI: spa-mock shard 3 and spa-journeys ran into their timeouts on #490 and #492 (no failing test). If it recurs,
    owner question: rebalance shard 3 or cache its setup vs raise the caps (no raise without the owner).
  - After the demo: T1 Phase 2 (theme saved to the account, org default and lock, one migration; owner 2026-10-22).
- **Demo-prep follow-ups (2026-10-21, evening)**, from the reviews of #474 and #477-#487. Taken from review reports;
  not re-verified one by one. From the block below, the #458 and #460 lows and the garak 0.17.1 upgrade are done
  (#473, #481, #471).
  - #485 lows: the `force_publish` wording (it cannot carry a workflow change into the images); the auditor step
    "commit is on main" needs a command (`merge-base --is-ancestor`). Also: the `inputCommit` check is untested,
    `.gitattributes` is not an input, and the trigger paths are narrower than the gate's inputs.
  - #480 low: the lock-bot body and header still say the PR is opened by the Actions token.
  - #481 lows (copy guard): whole lines starting with a comment marker are skipped even inside templates; JSX text
    starting with `//` is read as a comment.
  - #474 N1 (`bodyRows` measurement) and N2 (route-pattern encoding).
  - The lock file has no `inputCommit` annotation (#487 info).
  - X16 literacy flake: hardened in #481, root cause not found.
  - Narrow the `pnpm-lock.yaml` image input per engine (owner: after the demo).
  - Stale `engine-images-lock/*` branches for the owner to delete.
  - After the demo: T1 Phase 2 (Phase 1 merged in #490); sandbox teardown per DEMO_TEARDOWN.md.
- **Demo-prep follow-ups (2026-10-21)**, from the #458, #460 and #465 reviews and the owner's decisions. Taken from
  review reports; not re-verified one by one.
  - #458 lows: a tab count of 0 is hidden; the tab grouping is announced as a description.
  - #460 lows: a workflow item opens with a blank body; the pinned footer was checked only at 390px.
  - #465 low: no test that the admin flag is passed to the Audit tab.
  - garak 0.17.1 upgrade before the demo (owner decision; builder in flight).
  - After the demo: tear down the demo sandbox accounts; ADR-0183 batches 3-6; a separate agent identity without
    merge rights (ADR-0197); T1 user-selectable themes (owner-approved 2026-10-21).
- **Batch 6 follow-ups (2026-10-16)**, from the #386-#390 builder reports and reviews. Items already in the
  2026-10-15 list below are not repeated. Unless a line says it was checked on main, these are taken from those
  reports and were not re-verified one by one.
  - **Next queue, in order:**
    1. Engine task images and the compose wiring. Every shipped `taskImage` is null and compose has no executor
       input volume (both checked on main), so engines cannot run end to end in a stock install.
    2. The owner decision C admin relaxation build (ADR-0190, #386).
    3. A runc L1 backend plus a versionable engine-worker profile. Until then, relaxing the engine_worker floor is a
       no-op for placement.
    4. The gVisor re-pin on #385 once a release carries upstream commit 7be4160, covering the `gvisor-bin/`
       sidecars too. A scheduled check runs on 2026-10-20 (checked). Do not loosen seccomp.
    5. The smaller follow-ups below.
  - **I5 (ADR-0190, #390):**
    - The task start does not re-check `judge_required` or `agent_not_dispatchable`, so I5 point 18 overstates.
      Fix the code or the ADR.
    - One gateway process caps unacknowledged task output at 512 MiB across every task: a noisy-neighbour risk.
      Document it or share it fairly.
    - ADR drift: point 13 (the attestation basis is now read outside the lease transaction) and point 12 (a
      `not_run` from an unplaced task is also dropped) are stale.
    - Tighten the d288081 test assertion to per-`runId`.
    - The modelscan runner still downloads the artifact itself.
    - Streaming over the gateway channel is not built.
  - **I4 follow-ups (#387):**
    - Digest-pin `caddy:2-alpine` in every Caddy service and in the image bundle.
    - Multi-executor needs one TLS front per executor host.
    - Run `docker compose --profile isolation up` once on a Docker host and record it in ADR-0190. The front has
      never run on a real Docker host.
    - The dev host name is still in an `apps/gateway/src/hsts.ts` comment, ADR-0029, ADR-0032, `docs/ops/TLS.md`
      and `internal/product/ROADMAP.md` (a bare IP).
  - **B8 (ADR-0189, #388):**
    - Link `docs/ops/BOM_VERIFICATION.md` and `docs/ops/RECEIPT_V2_CUTOVER.md` from `docs/deployment/INSTALL.md`
      (not linked, checked on main).
    - `validateCycloneDx('1.6')` accepts a 1.7 document. Harden it in the product.
    - Pin a prebuilt halo wheel to drop `--no-build-isolation` and the Python 3.11 dependency.
    - The pending runbook steps need a running stack and an RFC 3161 TSA.
    - Watch the `release-ai-bom.test.mjs` timeout under the parallel sweep.
  - **S9 (ADR-0188, #389):**
    - Fetch bundles through the egress guard (its own slice).
    - Per-bundle-version attribution, so a revocation can be narrower than the whole trust domain. Whole-domain
      revocation is the stricter default; keep it until then.
    - JWT-SVID client authentication is not built.
    - SPIFFE runbook steps 5-9 are pending a real deployment.
    - Lows: a step-up is spent on a racing first-upload 409 (fails safe); pkijs is lenient about inner extension
      fields (no authorization impact); the step-up spend takes a second pooled connection while the row lock is
      held (a deadlock risk with small pools); add a test for the revoke-commits-first refusal path.
- **Batch 6 follow-ups (2026-10-15)**, from the #377-#383 builder reports and reviews. Unless a line says it was
  checked on main, these are taken from those reports and were not re-verified one by one.
  - **I4 (ADR-0190, #383):**
    - ~~The executor needs an internal TLS front on `engines` that does not trust proxy addresses.~~ **Done** (#387,
      the Caddy `executor-front`, checked on main 2026-10-16).
    - The `runsc` pin does not cover the release's `gvisor-bin/` sidecars. (Carry into the gVisor re-pin.)
    - Multi-replica stdio needs sticky routing or a frames table.
    - ~~Add a gVisor CI job.~~ Built as PR #385, still open and held for the gVisor re-pin (see the 2026-10-16
      paragraph).
    - ~~I5 needs the input-volume and task-secret channels.~~ **Built in the executor** (#390). The compose input
      volume is still missing (2026-10-16 queue item 1).
    - Bind-mount a pinned Node for the sandbox init.
    - MAC the close, keepalive and bye lines.
    - Lows: `awaitPlacement` maps a later-gate-withdrawn offer to `no_executor`; a null profile is allowed on any
      `profile_retired` refusal; the release notes must name the `REGULAIT_GVISOR_HOST_DIR` rename.
  - **I8 / I4 (#382):**
    - Write a full frozen-BOM-through-route test across both slices. It needs B4 receipt and anchor setup in an
      isolated DB test file.
    - `attestationCounts` reads the current `reenabled_at` rather than the one in force at the time. Add a doc
      comment; this is harmless while facts are captured in-transaction.
    - The I8 question of recording the image digest and runtime flags directly was answered by I4 review H1: offered
      placements record both in the facts.
  - **S7 (ADR-0188, #380):**
    - Should dispatch and engine virtual keys become DPoP-bound too? (owner decision 8 follow-up)
    - PDP keys are rotated by an admin. Consider self-rotation like the runners.
    - If the installer ever provisions the PDP identity, which steward does it name?
    - The release notes must say that S7 revokes every runner, and each must re-enrol once. INSTALL.md already
      says so, checked on main.
  - **S8 (#379):** the data-key rotation runbook must say that rotating the data key changes every pairwise `sub`,
    including those sent upstream in identity assertions.
  - **#377 / #378:**
    - Finish the M-075 sweep of the remaining process-clock comparisons with `audit_log.at`.
    - A `connector_policy_changed` refusal at execution or release writes a trace span but no deny audit row.
    - Retiring the in-use receipt key is refused. This is accepted as the stricter posture.
    - Give key management its own step-up kind (needs a migration).
    - The shadow-AI plan could take an optional `?environment=`.
    - Narrow race: a concurrent change between the check and the owner write on `PATCH /v1/servers/:id`.
  - **Repo hygiene:**
    - ~~The compose Caddy `REGULAIT_TLS_HOST` default still names the owner's dev host.~~ **Done** (#387; the
      default is `set-regulait-tls-host.invalid`, checked on main 2026-10-16). Other files still name it: see the
      2026-10-16 list.
    - ~~An import cycle from `mcp-proxy` to `compat-core` remains. Consider a cycle check in CI.~~ **Done** (#387): a
      CI ratchet now refuses any new cycle edge. The existing edges stay in the 74-edge baseline, which may only
      shrink.
    - Flaky candidate: the `zz-b4c-review-fixes.test.ts` TOTP-activate test got a 401 once on #381.
    - Sweep the mocked e2e specs for forms filled right after a POST that don't wait for the post-success reset
      (seen on #377).
- **ADR-0182 follow-ups (2026-10-06):**
  - A STIX 2.1 incident export (PF-14); an xAPI completion import for training documents.
  - Incident clocks for further regimes, once verified from primary text.
  - Tailored web messages for `ai-literacy-not-current` refusals outside the acknowledgement interstitial.
  - Shard the mocked Playwright suite: it runs about 18 minutes on one worker, and CI's demo-journey cap is now 30.
  - DFX2 encrypts legacy plaintext feedback resolution notes in an `onReady` hook. A data-key re-encryption run before a
    new build's first start would log them as failures. This is moot today, because no live database holds D4 data.
- **ADR-0181 follow-ups (2026-10-06):**
  - Replace the hand-written TOTP with the `otpauth` library (MIT), per open source first (ADR-0176).
  - ~~SAML JIT provisioning should require allowed email domains, as OIDC JIT now does.~~ **Done** (FX2, migration 0160).
  - ~~The dev-box `user-data` should set `REGULAIT_HSTS=max-age=86400` for its sslip.io host.~~ **Done** (FX2).
  - Performance: move the MRM staleness comparison (eval and red-team runs against the certification-era runs) into
    SQL. It now reads the candidate runs since certification and compares them in the gateway.
  - The web app should show tailored messages for the MFA key refusals (403 `mfa_enrollment_required` on a key, 409
    when a key is issued to an un-enrolled covered user); today it shows the generic error.
- ~~**Concurrent reads on one pg client in MRM autofill (pg@9 hazard).**~~ **CLOSED 2026-10-02 by
  PR #115 (0f5d0b2): card-autofill reads run sequentially on a transaction handle.** `computeCardAutofill` /
  `computeCardStaleness` (`apps/gateway/src/mrm-autofill.ts`) run reads through `Promise.all`;
  when handed a transaction they share one client, so pg 8 queues them (correct today) and prints
  a DeprecationWarning during `demo:prepare` → `demo:setup`; pg 9 will make it an error. Fix: run
  those reads before the transaction, or sequentially when given a tx (keep `Promise.all` on the
  pool). Found 2026-10-02 by instrumenting `Client.prototype.query` (~48 concurrent reads).
- ~~`planning` is a vocabulary item, not a control~~ **CLOSED 2026-08-15 by
  [ADR-0079](../decisions/0079-plan-only-stage-enforcement.md).** The kernel now RESTS at a
  planning stage (`blocked_on_plan`, left by an explicit `/advance`), an invoke may name an
  `instanceId` (validated on the initiator-or-admin bar), and a mutating mode against an instance
  parked there is refused `409 plan_only_stage` before dispatch, cache or billing. The
  mutating-mode rule is an ALLOW-LIST (`plan/review/chat/ask/read`) so a mode invented later fails
  closed. Honest limits kept in the ADR: attribution is OPT-IN (an invoke naming no instance is as
  unconstrained as before — mandatory attribution would need its own floor decision, like
  ADR-0021's), the rule binds declared intent rather than prompt semantics, and the MCP/compat
  paths carry no instanceId.
- **A deploy-override still has no second party.** ADR-0022's 2026-08-13 amendment made the
  initiator's self-attestation loud (recorded reason + `workflow:deploy-override-attested`), but
  routing the override to a genuine approver is the stronger control and needs a routing policy
  to say *who*.
- **Slice-9/10 findings (2026-08-15), reported not fixed:** (a) `sessionLifetimeHours`
  narrowing is issuance-scoped — an already-issued session keeps its stamped expiry, so a 2h-old
  session survives a 1h narrowing (ADR-0039's revocation levers are the pinned mitigation);
  (b) a failed PM approval-mirror is surfaced in the decide response (`pmMirror.ok=false`) but
  not persisted as a retryable marker — reconciliation currently rides drift detection.
- **Two pillar-6 savings-semantics questions (slice-5 probe, 2026-08-15), deliberately not decided in code:**
  (a) a semantic-cache HIT on a budget-blocked project is served (the cache sits before the
  budget gate) — $0 spend, but the `semantic_caching` savings row claims an avoided dispatch
  that would itself have been refused; (b) decision-only invokes write a `model_routing`
  estimate row with savings although nothing dispatches (pinned behaviour). Both are honest
  as estimates, misleading if the dashboard is ever read as "realized savings" — an owner
  call on reporting semantics, not a code defect.
- ~~Deployment-wide PII floor for unattributed dispatches~~ **RESOLVED 2026-08-13** — owner said
  build it. ADR-0021 amendment: `defaultPiiMode` now governs wherever no compliance framework
  does, including unattributed model/connector/MCP/cache/streaming/training-ingest calls.
  Default stays `none` (behaviour-preserving); one `PUT /v1/org/settings` turns the floor on.
- Security Hub's default standards enabled **both** AWS Foundational Security Best Practices and
  CIS AWS Foundations Benchmark v1.2.0 (the latter wasn't explicitly requested — AWS enables it
  by default alongside FSBP). Harmless; disable the CIS subscription later if its findings become
  noise.
- `infra/modules/aws-security-baseline`'s Config aggregator authorization assumes `us-east-1`
  only (single-region aggregation) — revisit if resources start landing in `us-east-2`.
- The forecasted (not actual) monthly spend shown in `aws budgets describe-budgets` was ~$1.21 at
  last check — almost entirely the two KMS CMKs (state bucket + CloudTrail). Nothing alarming
  against the $5 cap, but worth a glance next session.

**Enterprise-readiness build wave — identity + policy, 2026-08-02 (session-06).** The owner said
"start building the ADRs", turning the 0036–0061 planning set from a document into a work queue.
Six shipped in order, each its own migration, its own agent, and its own full-suite gate; the
gateway suite went **1,004 → 1,191** with zero regressions and the policy kernel **93 → 129**.

| ADR | Commit | Migration | What it makes true |
|---|---|---|---|
| 0043 | `59fef61` | 0049 | `mcp_servers.url` + `oidc_providers.issuerUrl` inside the egress guard — **every** admin-typed outbound URL is now behind one guard, one table, one pinned transport |
| 0039 | `0358b64` | 0050 | Per-session revocation, self-service device list, `last_seen_ip`, org CIDR envelope (`off`/`at_login`/`continuous`) with a separate API-key knob |
| 0036 | `a5e3216` | 0051 | SAML 2.0 SSO beside OIDC, `@node-saml/node-saml`, pinned-cert verification, replay seen-set, IdP-initiated opt-in |
| 0037 | `ab4d308` | 0052 | SCIM 2.0 `/scim/v2` — provisioning and, critically, **instant IdP-driven deprovisioning** as `disabledAt`, never a delete |
| 0038 | `4469d20` | 0053 | IdP group → role mapping: default-deny, additive, reconciled not accumulated |
| 0040 | `3351839` | 0054 | In-process Cedar ABAC on the kernel **allow path only** — can forbid or require approval, can never grant |

Five judgment calls worth remembering, because each one chose the safe side over the conventional
one:
1. **SCIM re-POST of an existing email returns 409, not the RFC-conventional 200-with-existing.**
   A 200 would let an IdP-driven create silently *adopt* a pre-existing local account — including
   an admin's. Refusal is audited as a deny.
2. **A role held both directly and via a group is two rows**, keyed by a composite unique including
   `origin`. The reconciler's `DELETE` is scoped `origin='group'`, so losing an admin's direct
   grant is *structurally* impossible rather than merely avoided by correct code.
3. **Missing groups claim ≠ empty groups claim.** An assertion that omits the claim means "no
   signal, do not reconcile"; an explicitly empty array means "member of nothing, reconcile to
   zero". Conflating them turns an IdP hiccup into an org-wide access strip.
4. **node-saml checks neither the assertion `Recipient` nor the login-Response issuer** (it pins
   `idpIssuer` only for logout). Both are checked in our code, against the assertion the library
   already signature-verified, so no new signature-wrapping surface is created. Its
   `acceptedClockSkewMs: -1` escape hatch — which disables timestamp checks entirely — is
   unreachable from config; skew is clamped to 0–9 minutes.
5. **The SAML correlation cache is the database**, not node-saml's in-memory default, which would
   fail *open* across a restart or a second process.

**A latent suite order-dependency was found and fixed at the source (`19d65b3`).** `saml.test.ts`
created ~30 enabled providers and deleted none; when vitest's duration-ordering cache happened to
run it before `auth.test.ts`, the ADR-0036-generalized `sso_only` guard returned 200, the assertion
failed *before* the test could turn `ssoOnly` back off, and every subsequent password login 403'd —
~20 unrelated failures cascading from one leak. Both files now snapshot/restore the org singleton
and delete the providers they create; auth's `sso_only` block establishes its own precondition
instead of inheriting a fresh DB. Proven by reproducing the exact cross-file order (22 failures
before, green after). **The general lesson: any test touching the `ORG_SETTINGS_ID` singleton must
restore it, because adding any new test file reshuffles the order and can surface this.**

**The wave completed and deployed, 2026-08-02→03 (session-06, PR #105 `27205e7`).** All 26 ADRs
(0036–0061) built across migrations 0049–0073; suite **1,004 → 1,611** across 100 files with no
regression. Merged to `main` and **deployed to the dev box** — 73 migrations applied, live at
`https://<dev-host>/ui` on a valid Let's Encrypt certificate, login verified
end-to-end over the public URL.

Three things from the back half worth carrying forward:

1. **ADR-0060's own §1 was wrong, and the implementation says so.** Specifying `prev_hash` as the
   predecessor's `content_hash` builds *adjacent pairs*, not a chain — a deep edit plus a full
   recompute lands on an identical head and the anchor catches nothing, contradicting the ADR's
   own worked example. Built as the predecessor's `row_hash`, with the correction in the
   amendment. **An ADR is a decision, not scripture; implementing one is also reviewing it.**
2. **Parallel agents were a net loss and the record should say so.** Running two agents on one
   repo bought perhaps an hour across the final four ADRs and cost a wasted suite run, a merge
   repair, and — worst — a **defective commit reaching the remote**: `d61c5c8` was built from an
   index predating `16174e8`, so it silently deleted 1,127 lines of ADR-0058 while appearing only
   to add ADR-0059. Both agents detected the damage themselves and reported it accurately; the
   push was the main session's error. Repaired by re-applying the corrected content onto the clean
   sibling, resolving `schema.ts` as a union, hand-inserting journal entry 71 in `when`-ascending
   order, and force-with-lease over the bad tip after proving the new HEAD was a strict superset.
   **The file-partition strategy holds for isolated modules but not for the half-dozen files every
   slice must touch, and git's index is not partitionable that way. Prefer sequential.**
3. **A near-miss on false reporting.** An isolation run appeared to show the merge breaking
   `workflow-stage-quorum.test.ts` — until it turned out the merged tree had been re-tested against
   the database that had just run the full suite, while the baseline got a fresh one. On a
   genuinely fresh database it passed 5/5. **When a comparison implicates your own change, check
   that both sides were actually given the same conditions before reporting a regression.**

Two suite-hygiene fixes landed as a side effect: the vitest default 5s timeout was too tight for
~1,600 sequential real-Postgres e2e tests (raised to 20s — deliberately not "no timeout", so a hung
request still fails), and `saml.test.ts` was leaking ~30 enabled SSO providers that cascaded into
~20 unrelated failures depending on vitest's duration-ordering cache.

**What is NOT built** is tracked in
[internal/product/PENDING.md](../product/PENDING.md) — read that before planning the next session.

## Standing guardrail
Nothing gets a "production" designation, and nothing deploys to one, without the user's direct,
explicit sign-off in that session. See [CLAUDE.md](../../CLAUDE.md).
