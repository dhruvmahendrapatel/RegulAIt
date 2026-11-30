# RegulAIt — What Is Not Built

**Status:** current as of 2026-08-03 (after PR #105, all 26 ADRs 0036–0061 built and deployed)

Every ADR 0001–0061 is **Accepted**. That means the *decision* is made and a real implementation
exists — it does **not** mean every clause of every ADR shipped. This file is the honest inventory
of what remains, so no one reads "26/26 Accepted" as "nothing left to do".

Ordered by what actually blocks a sale, not by ADR number.

---

## 0. New items, newest first (ADR-0252)

A PR adds a new item as a fragment file under `internal/fragments/` whose first line is `<!-- fold: pending -->`;
the assign-at-merge step moves it here after the merge. Move an item into its section below when you next edit
this file.

<!-- fold:pending newest-first -->

**P20-B4: approval per call and a per-agent rate bucket for SAP Agent Gateway agents (ADR-0231 §5, lane L2 follow-up).**
Not built in lane L2, because it waits for lane L1's approval queue to merge. Scope:
- `a2a_agents.requires_approval`, true by default for gateway agents;
- the message text bound into the approval payload (ADR-0104);
- a per-agent A2A rate bucket seeded at 30 calls per person per hour, where raising it is a relaxation.

Also open from B3:
- mTLS and jwt-bearer client authentication for the discovery token (with B2);
- a per-remote-agent guardrail override scope.

B2, B0 and B6 stay owner-blocked (P20 open questions 1, 2, 4 and 5 in ADR-0231).

**E43 follow-ups (ADR-0362 §Cost, 2026-11-24).**
1. Give the `contentextract` runner a short idle interval or a long-poll lease. Today an idle runner polls every 5 s,
   and that wait dominates an inspected dispatch's latency. Extraction itself takes about 40–130 ms for text formats
   and about 350 ms per scanned page.
2. Once the image is admissible, time it end to end under gVisor.

**P8a and P8b — DONE (ADR-0239 "As built: P8a and P8b", 2026-11-21, lane E48).** The hand-written MCP and resource
approval-rule matchers are removed; with no engine the kernel refuses, and each Cedar evaluator keeps a transcription
of the old predicate as its oracle. What remains of P8: data scope (slice 3) still waits for a typed argument model.
Resource rate limits are still matched by the `resource.ts` predicate, and they move into the same Cedar request if a
third rule type joins.

**E47 follow-ups — ADR-0224 records of processing (2026-11-21).** All governed paths are now limited. Still open:
per-call declared purpose, per-subject objection enforcement at call time, and an erasure step-up kind. Owner
question unchanged: should `privacy_ops_enabled` stay default-off (owner rule 2026-10-30) or move to on under ADR-0180?

- **P2 context graph follow-ups after slice 2 (ADR-0365, lane E46):** the scheduled sync and the work-item-to-run edges are built. Still open:
  - a git source (repositories and pull requests, with per-repository scope rows; lane E46 next);
  - identity and connector sources;
  - workflow-instance edges;
  - a live title read-through via the PM adapters;
  - the admin bindings screen and the member graph view (#453);
  - provenance and retention by the compliance cascade;
  - the depth-2 neighbourhood walk limit (triage-low).

**E19 slice 2 and the owner-gated checks — what remains of governed vendor agent control (ADR-0338, 2026-11-21, lane
E19).** Slice 1c supersedes the "Slice 1c" bullet of the 2026-11-20 item: connecting a delegated credential and its
refresh-token rotation are built, with a second administrator's approval before the credential is stored.

Remaining:
- **Slice 2: Agentforce, OpenAI and n8n control members.**
- **Owner-gated, needs a live tenant.** Whether Copilot Studio's quarantine calls accept an app-only token, and the
  delegated sign-in against a real Entra app registration (its redirect URI must name the gateway's
  `/v1/discovery/control-credential/delegated/callback`). Until then every control credential reports
  `controlScope: unverified`.
- **#1160 (triage-low): final rows are kept.** Final `vendor_control_delegated_requests` rows are not deleted; each is
  a few hundred bytes, holds no secret (CHECKs tie the verifier and the held token to the open states) and is the
  two-person evidence. Open rows past their window are expired by the `vendor-control-delegated-expiry-sweep` job.
- **Screen.** The admin screen is on #453.

- **MCP 2026-07-28, after slice 2 (ADR-0311 decision 4).** Slices 1 and 2 serve `tools/*` and the governed resources,
  prompts and completions on the 2026-07-28 path. Still to do, in slices:
  - subscriptions (`subscriptions/listen` is refused and audited today);
  - `InputRequiredResult`;
  - per-request log levels (`io.modelcontextprotocol/logLevel`), if wanted at all (logging is deprecated in
    2026-07-28; the new path relays no log lines today);
  - `Mcp-Param-*` header validation (the SDK checks it only for its high-level `McpServer`);
  - the upstream client side: speak 2026-07-28 to upstreams that offer it, fall back to 2025-11-25 (d);
  - the governance of MCP Apps `ui://` resources, default-deny (e);
  - dropping 2024-11-05 and 2024-10-07 once telemetry shows no clients use them (f).

**E19 slice 1c and slice 2 — what remains of governed vendor agent control (ADR-0338, 2026-11-20, lane E19).**
Slice 1b supersedes the "E19 slice 1b" item above: the control credential and the Copilot Studio member are built.

Remaining:
- **Slice 1c: connecting a delegated control credential.** The authorization-code flow with PKCE through
  `@azure/msal-node`, signed in as the named admin, with a `settings_relax` step-up bound to
  `{op: "vendor_control_delegated", sourceId, account}`. The refresh token rotates on use in the same row.
- **Slice 2: Agentforce, OpenAI and n8n control members.**
- **Owner-gated.** Whether Copilot Studio accepts an app-only token needs a live tenant. Until then every control
  credential reports `controlScope: unverified`.
- **Screen.** The admin screen is on #453.

- **AI SaaS remediation follow-ups (ADR-0361 slice 3, lane E42).** (a) The remediation screen on #453 (seven API-only
  routes). (b) Register `ai_saas_monitor_run` and `ai_saas_remediation` in lane E29's `STATE_MACHINES` registry so
  `GET /v1/state-machines` lists them (E29 owns the registry). (c) Owner question: whether a conversation delete
  should stay blocked under a non-`normal` execution mode (built: blocked, through `runExternalWrite`) or be allowed
  as a narrowing action during an incident.

| **E41** | **Endpoint fleet operations and EDR (owner, 2026-11-17).** Slice 1a built by [ADR-0360](../decisions/0360-endpoint-fleet-operations-and-edr.md): the per-device-group self-update relaxation, staged rollouts over ADR-0350 device groups with a bounded halt threshold, one-line enrolment. | Slices 1b (#968), 2 (#979) and 1c (the signed update offer, binary route, spool writer, results that halt a rollout, two people for a rollout's start and resume over a captured device set, and the per-device attempts read, ADR-0360 §4a) are built. Remaining: the operator's release-publishing step (the signed release directory and the release-keys file the gateway reads), and applying lane E15's device quarantine on an `isolated` EDR request when it lands. Both owner questions answered (D-2026-11-22-04) and applied in slice 1a. The fleet screens (#453), which close the nine entries in `scripts/known-ui-gaps/adr-0360-e41-endpoint-fleet-operations.json`. |

**E41 EDR follow-ups (ADR-0360 slice 2, 2026-11-17).** (a) Apply lane E15's device quarantine when an EDR isolation
reaches `isolated` (E15 has none yet; no parallel one was built). (b) List EDR isolation requests in the Approvals Queue
screen (#453). (c) Confirm the Falcon webhook signature format and SentinelOne's custom-header option against live
tenants before GA (built from vendor documentation; contract tests pin it), including whether SentinelOne can send a
delivery timestamp, so freshness need not rest on the event's own `createdAt` (review of #979). (d was done on 2026-11-23: the
isolation lifecycle is `EDR_ISOLATION_MACHINE`, an ADR-0348 `defineMachine` registered in `STATE_MACHINES`.)

- **E39 CMDB sync follow-ups (ADR-0358).** (a) The CMDB connector screen for the nine `/v1/cmdb/*` routes (#453); remove
  the affordance-census exemption for the credential DELETE when it lands. (b) Apply a CMDB-reported owner to a RegulAIt
  agent as an explicit, audited admin act per item (today it is recorded only). (c) OAuth client-credentials auth for
  ServiceNow. (d) A live test against a ServiceNow developer instance (owner-gated, lane E11). (e) A second adapter
  (NetBox, Apache-2.0) if a customer asks.

**E37 follow-ups (ADR-0356).** A retention sweep for `pm_audit_events` following the audit floor (as ADR-0302 does for
third-party ingest); Linear, Asana, monday and generic-webhook trigger signals (one extractor case each); a Jira
Forge/Connect app that registers the webhooks for the customer; the screens for the eleven API-only routes (#453).

**E37 — work assigned from the PM tool (owner, 2026-11-17; MARKET_ANALYSIS_2026-11 G4).** PR 1 built
([ADR-0356](../decisions/0356-pm-assigned-work-triggers.md)): Jira and Azure Boards triggers start a governed workflow
as the linked, entitled person; denials are commented on the item. Open: write-back (PR 2), Rovo/MCP audit-event
ingest (PR 3), trigger signals for Linear, Asana, monday and the generic webhook (one extractor case each), and the
screens for the six API-only routes (#453). Owner questions open: whether triggering needs a dedicated grant rather
than the agent grant, and whether to auto-link people by a verified email.

| **E36** | **Repository agent-config audit (owner, 2026-11-17, from the Manifold review).** Phase 1 built by [ADR-0355](../decisions/0355-repository-agent-config-audit.md): agentaudit v0.1.2 in our offline driver and image, the scored rule catalogue with fix hints, the complementary rules and the PR-check verdict. | Remaining: phase 2 (agentaudit in the engine manifest with the subject shim, the repro matrix and CI image scan, the findings table, the ADR-0195 repo-scan hook, a read-only route with a KNOWN_UI_GAPS entry on #453) and phase 3 (the `automated_check` binding). Owner questions open: the F × S scores, and `failOn` default `low` vs `medium`. |

- **E34 follow-ups (ADR-0353):** (a) the import and review screens for OpenAPI tool sources (five API-only routes, #453); (b) fetching a spec from a URL through the guarded fetch (today the document is sent in the request body); (c) per-user credentials for the target API through the ADR-0238 token exchange (today one static ADR-0204 header); (d) multipart and binary request bodies (skipped at import with a reason); (e) owner questions: whether a drifted operation should keep serving its last-approved definition (built: withheld), and whether `openapi` should stay off by default (built: off, like SSE and stdio).
- **MCP 2026-07-28 (ADR-0353 part 3): a new lane to move the MCP proxy to SDK v2 (`@modelcontextprotocol/server` and `/client` 2.x) and speak both protocol eras.** Gaps scored F×S 15, 15 and 16: a 2026-07-28-only client cannot use the gateway, a 2026-07-28-only upstream is unreachable, and the new era's `inputRequests` and `subscriptions/listen` must be refused and audited before it is enabled. The four binding conditions are in ADR-0353 part 3. Not fixable on SDK 1.32.2 (protocol 2025-11-25 is its newest). DELETE 405 is #997 (`triage-low`).

- **ADR-0352 slice 3 follow-ups (lane E33).** (a) Admin screen for `streamOutputInspection` (design builder, #453).
  (b) A windowed path for streamed thinking (today a request that streams thinking keeps the buffer). (c) Cancel the
  provider call on a window block to stop billing the rest of the answer (needs an abort signal on the adapter
  contract). (d) In-flight redaction instead of stop, once ADR-0137's span contract exists.

- **ADR-0352 slice 2 follow-ups (lane E33).** (a) Admin screen for the meaning-based tier's three org settings and the
  `text_embedding` embedder registration (design builder, #453; API complete). (b) Decide whether the OpenAI/Anthropic
  compat path gets the tier, and which part of a message list is compared by meaning (its key commits to the whole
  request, ADR-0136). (c) Bring `semantic_cache` and `semantic_cache_embeddings` under row-level security in the
  ADR-0234 user-owned batch. (d) Measure hit rate and false-match rate on a real paraphrase set before recommending a
  bar below 0.95.

**E30-5 (lane E30 slice 5, decision in PR #925; UI for #453): instance search fields and the pending-work view have no
screen yet.** The API is built: `GET /v1/workflows/instances` takes `template`, `target`, `workItem`, `owner`, `stage`,
`status` and `complianceTag` (each index-served), and `GET /v1/workflows/instances/:id/pending` says what the instance
waits for. For the design builder: the filters on the Workflows list, and a "waiting on" panel on the instance screen.
Follow-ups: a `deadline` search field once lane E21's stage SLA stores its due time as a column (today it is a
context marker, which the pending view already shows), and `describe` transitions from lane E29 in the pending view
once its state-machine helper merges.

**E30-2 (lane E30 slice 2, PR #925 records the decision; UI for #453): the workflow start conflict policy has no screen yet.** The API is built:
`workItem` on `POST /v1/workflows/instances` (409 `workflow_start_conflict`, or 200 `reused: true` under
`use_existing`) and the org setting `workflowStartConflictPolicy` (a `settings_relax` step-up). For the design builder:
a work-item field on the intake form, the 409 shown with a link to the open instance, and the policy on the
Organisation page's workflow gates tab (`orgPageRelaxed.ts` lists it once the page edits it).

**E30-4 (lane E30 slice 4, decision in PR #925; UI for #453): workflow schedules have no screen yet.** The API is built
(`/v1/workflows/schedules`: create, list, read with recent fire times, edit, pause, resume, backfill, run-due), and the
`workflow-schedules` scheduler job starts due schedules as their creators. For the design builder: a schedules list on
the workflow templates area, a create/edit form (cron, time zone, overlap, catch-up, jitter; a relaxed overlap policy
asks for the step-up), pause and resume with a note, and the fire-time history with each outcome.

**E30-6 (lane E30 incident console, ADR-0349 addition; UI for #453): the incident console has no screen yet.** The API is
built: `GET /v1/workflows/incidents` (stuck or failed instances, with the allowed actions and why not) and retry, skip
(step-up, only a check stage marked `skippable`) and cancel under `/v1/workflows/instances/:id/incident/`. For the design
builder: an incidents list on the Workflows area with the three actions, each asking for a note, and skip asking for the
step-up. Templates gain a `skippable` checkbox on check stages in the pipeline builder.

- **E22 sub-process catalogue: canvas palette.** Calling a sub-process from the builder's palette (and showing a call
  stage as one node) is the lane's next slice, now that the canvas (#893, #895) is on `main`. Until then a call stage
  is written in the stage's Advanced JSON or through the API.

- **AI SaaS monitoring follow-ups (ADR-0361, lane E42).** (a) The AI SaaS monitoring screen on #453 (ten API-only
  routes). (b) Run the ADR-0220 trained detectors on monitored text, with their cost attribution. (c) A federated
  (client-assertion) Entra credential for the Copilot connector, so no client secret is stored. (d) Gemini for
  Workspace, which needs its own review of the Workspace audit and Vault APIs. Slices 2 (ChatGPT Enterprise, Claude
  Enterprise) and 3 (remediation) are in flight on the lane.

- **Rogue-agent containment follow-ups (ADR-0366, lane E52):** lane E40's behaviour-baseline findings (open PR #966) as a signal source once it merges; containing a virtual key or project for `unregistered_ai_traffic`; re-deciding a refreshed episode whose severity escalated; the containments screen and policy settings (#453).

**E12 / ADR-0328 — repetitive ask → smaller model, remaining slices.**
- (2) A settings singleton, off by default, with step-up and audit, plus a background scan of captured `trace_spans`
  for one agent through `findRepetitiveAsks`. It stores clusters as span ids, fingerprints and counts only, never text.
  Each cluster gets a suggested cheaper entitled agent from `routeModel` and a projected monthly saving. A read-only
  admin route, with a route census entry and a KNOWN_UI_GAPS entry for UI-D.
- (3) The eval gate: a sample of the cluster becomes an eval dataset, and `runEvalSuite` must pass for the candidate.
  Then a shadow period.
- (4) The switch: a step-up request decided by a named administrator in the approvals queue. Serving narrows
  `routeModel`'s candidates to the approved agent for asks in the cluster, recorded as a `model_routing` cost event.
  One-action revert.

**E10 — BYOC rehearsal parked (ADR-0325, 2026-11-21, lane E10).** Owner question open: rehearsal role deferred
2026-11-18 (D-2026-11-18-09). The owner has not applied the one-time rehearsal role
(`docs/ops/BYOC_REHEARSAL_ROLE.md`), so items (3) and (4) of the 2026-11-15 E10 pending fragment (the first
rehearsal in regulait-dev and the `aws:FederatedProvider` check) are parked. No AWS step and no `terraform apply` has
been run. When the owner applies the role and sets the `regulait-dev` account alias, the lane runs `byoc-rehearsal`
and reports timing and snags in a PR. Item (2b), operator backups to S3, needs no AWS access and is still open.

- **MCP 2026-07-28, after slice 1 (ADR-0311 decision 4).** Slice 1 serves `tools/*` on the 2026-07-28 path. Still to
  do, in slices:
  - resources, prompts, completions and logging on the new path (the 2025-era path keeps the ADR-0185 G3 surface);
  - subscriptions (`subscriptions/listen` is refused and audited today);
  - `InputRequiredResult`;
  - the upstream client side: speak 2026-07-28 to upstreams that offer it, fall back to 2025-11-25 (d);
  - the governance of MCP Apps `ui://` resources, default-deny (e);
  - dropping 2024-11-05 and 2024-10-07 once telemetry shows no clients use them (f).

**Agentic-governance checklist gaps (owner request, 2026-11-20).** The owner compared the product against a 20-term
agentic AI governance checklist. Against the code on main at `05aa62930`, 16 terms are met and 4 are partial, with no
term missing. The new items are below; items already in flight are listed for completeness.
- **New: memory poisoning (OWASP ASI06).** The ADR-0193 content-trust floor gates only write tool calls. The
  shared-context and memory write route is not gated yet (`packages/shared/src/agent-risk-proofs.ts`, the
  `memory.untrusted_context_write` proof). Put memory and shared-context writes behind the floor plus an injection
  scan, then widen that proof to cover them. Secure by default (ADR-0180): blocking is on unless an admin relaxes it.
- **New: oversight levels enforced at runtime.** The autonomy classes assist, supervised, delegated and autonomous map
  onto in-the-loop, on-the-loop and out-of-the-loop, and each agent has its class (`/v1/builder/agents/:id/autonomy`).
  An unmet floor, though, becomes only a use-case condition or a monitor finding (`apps/gateway/src/autonomy.ts`). Make
  an unmet floor block dispatch for `delegated` and `autonomous` agents until the floors for their risk tier are met.
  An admin may relax this, and the change is audited.
- **In flight: goal hijack (OWASP ASI01).** A runtime check that each tool call fits the agent's declared purpose,
  steering or blocking it when it diverges. Graduated steering responses are open PR #960 (its ADR is in that PR); the
  goal-alignment check itself is not yet specified.
- **In flight: rogue agent (OWASP ASI10).** Per-install behaviour baselines with explainable findings in shadow mode
  are open PR #966 (its ADR is in that PR).
- **New: rogue-agent containment.** An automatic safe-mode trigger when an agent acts out of role. It is not yet
  specified, and #966 does not include it.
- **In flight: scoped credentials and sandboxing.** Credential revocation and the status list are open PR #1117
  (ADR-0315 slice 2). The sandboxed browser robot runner is open PR #1082 (ADR-0364 S3).

- **E49 pipeline runtime follow-ups (ADR-0232 As built, E49 slice 1):** triggers (schedule, webhook, PM event; §12 slice 6); packages, deployments and run-as owners (slice 2); calls, control-flow and data steps (slices 3, 4, 7); `pipeline_run_id`/`pipeline_step_id` on `usage_events`; the step-row lease queue and retries (slice 5); the pipeline runs and run detail screens (#453).

**P8b — Remove the hand-written resource approval-rule matcher (ADR-0239 slice 2b follow-up, 2026-11-20, lane E48).**
The gateway has matched model, connector and A2A approval rules on Cedar since slice 2b. The kernel keeps
`matchingResourceApprovalRules` as `composeResourceDecision`'s default for one release. In the next release, together
with P8a: refuse when no evaluator is given, and keep a transcription as the differential oracle. Resource rate
limits are still hand-written, and they move into the same request if a third rule type joins.

**E47 follow-ups — ADR-0224 records of processing (2026-11-20).** A2A calls and training-corpus ingest
(`regulait-llm.ts`) are not yet limited by records of processing; per-call declared purpose, per-subject objection
enforcement and an erasure step-up kind remain open. Owner question: should `privacy_ops_enabled` stay default-off
(owner rule 2026-10-30) or move to on under ADR-0180?

- **P2 context graph follow-ups (ADR-0365, lane E46):** a scheduled sync (incremental hourly, full daily); a git source (repositories and pull requests, with per-repository scope rows); identity and connector sources; edges from work items to RegulAIt runs (`pm_links`); a live title read-through via the PM adapters; the admin bindings screen and the member graph view (#453); provenance and retention by the compliance cascade.

**E19 slice 1b — vendor agent control credentials and the first vendor member (ADR-0338, 2026-11-20, lane E19).**
Slice 1 ships the vendor-neutral framework only: the `vendor_agent_actions` lifecycle, the request, approval, execute,
settle and cancel routes, the kill-switch guard and the `vendor_agent_control.apply` dial exemption. In production no
registry offers a control and no control credential resolves, so every request answers `409 control_not_offered`.
Slice 1b, after lane E17's adapter code lands: the `discovery_credentials.purpose` column (`discovery_read` |
`platform_write`, fixed at insert) with the live-unique index on `(source_id, purpose)`, the delegated mode behind its
admin opt-in and mandatory expiry (owner decision 1), the control-credential loader wired as `credentialFor`, and the
Copilot Studio `control` member (`VendorAgentControl` in apps/gateway/src/vendor-agent-control-contract.ts). Slice 2:
Agentforce, OpenAI and n8n members. The admin screen is requested on #453 (KNOWN_UI_GAPS
`adr-0338-e19-vendor-agent-control.json`).

- **E45 Robots S2 follow-ups (ADR-0364):** S3 adds the runner, the evidence table and the run columns S2 left out (`mcp_call_audit_id`, `placement_id`, `proposed_version_id`), and writes the passing test runs the submit gate needs. A review that expires leaves its version `in_review` until the robot is retired; S3 should move it back on expiry. Still open with the owner: the free-form browsing budget requirement and the maximum run time.

- **Agent-risk proofs, slice 3b (ADR-0345, lane E26).** The jurisdiction admin APIs, carrying the #1019 notes:
  narrowing is a relaxation, the feed key is validated, and #1036 and #1037 apply. The register view is for the
  design builder on #453.

- **Agent-risk proofs, slice 2c part 2 and slice 3 (ADR-0345, lane E26).**
  - 2c part 2: the `approval_replay`, `approval_expired` and `loop_turn_cap` probes (full dispatch path, sandbox
    fixtures).
  - Slice 3: the read and settings APIs.
  - Owner question: should the ADR-0193 trust floor also gate the shared-context write route?

- **Agent-risk proofs, slice 3 (ADR-0345, lane E26).** The read and settings APIs, with the `settings_relax` step-up,
  the route census and a KNOWN_UI_GAPS entry on #453.

- **Capability-combination follow-ups (ADR-0339 addendum, lane E20).**
  - Owner questions:
    - Should the ADR-0193 write floor count as a mitigation once it also gates calls made without a run context?
    - Should per-call approval rules count as Ask-first for registry agents? Today neither counts (strict default).
    - May a ranked way to break a combination be applied from the agent risk screen, and by whom? It is shown
      read-only until this is decided.

- **MCP 2026-07-28 stateless protocol (ADR-0311 decision 4, proposed).** The work is a staged move to the
  `@modelcontextprotocol/server` and `/client` v2 SDK (Apache-2.0). It serves both protocol generations on
  `/mcp/:serverId`, adds `server/discover`, `resultType`, `ttlMs`/`cacheScope` and the renumbered errors, speaks
  2026-07-28 to upstreams with a fallback to 2025-11-25, and decides the governance of MCP Apps `ui://` resources. It
  needs an owner or master decision on scope and timing; nothing in the spec is removed before 2027-07-28.
- **`outputSchema` on stdio stored manifests (ADR-0311).** A stdio server with a stored manifest has its `tools/list`
  rebuilt with only `readOnlyHint`, so `outputSchema` and the other annotations are lost. Keep the whole tool
  definition from the manifest.

- **E45 Robots (ADR-0364), open owner questions with the secure default built:** (1) should free-form browser control also require a project with a budget? Default yes. (2) Maximum robot run wall-clock: default 5 minutes, admins may lower it without step-up; raising it is a stepped-up relaxation. Slices S2 to S4 follow when rule 15 lifts. S5 (the desktop engine and the workflow "Robot step") comes later. Review follow-ups recorded in the ADR for S2 and S3: the composite secret foreign keys, the evidence digests in the audit chain, and the trace canary test.

- **Agent-risk proofs, slice 2b (ADR-0345, lane E26).** The gateway-probe harness for the eight probes, the ADR-0058
  pack collector, the ADR-0214 posture input, and the `unverifiable` label for a result whose audit row is gone.
  Owner question: should `ai_risks` gain a review-date column? Until then, register hygiene reads `updated_at` as the
  last review.

- **Agent-risk proofs, slice 2c and owner questions (ADR-0345, lane E26).**
  - Slice 2c: the gateway-probe harness for the eight probes.
  - Owner questions:
    - Should OWASP pack versions name the `agent_risk_proofs` collector?
    - Should the proofs carry weight in the posture estimate?

- **Endpoint decision screens (ADR-0310 addendum, lane E1).** `GET /v1/endpoint-decisions/sessions` (permission-bypass
  sessions) and `GET /v1/endpoint-decisions/tamper` (managed-file changes and hook status) are API-only. The screens
  are requested on #453 (Governed Designer).
- **Restore of a changed managed file (ADR-0310 addendum (c)).** Not built. Restoring needs admin approval through the
  Approvals Queue, and an agent-side write of a root-owned file. It is a later step, with its own review.
- **Hook registration in the managed bundle (ADR-0310 addendum, limit).** Bundles do not compile the ADR-0330 hook
  registration, so an admin merges it by hand, and the tamper view's bundle match then reads `none`. Emitting the
  registration in the Claude Code and Codex bundle files would make the bundle hash the tamper baseline. This is a
  bundle-format change and needs a new version.
- **Spool deletion by the device user (ADR-0310 addendum, limit).** The spool lives in the user's state directory, so
  the user can delete unsent events. Counting gaps needs a per-device sequence that the gateway checks, or a
  root-owned spool written by a privileged helper.
- **Lane E31 emits through `decisionlog.Emitter` (ADR-0350 §7).** Command, file and package decisions use emitter
  `command-rules` and the action kinds `command`, `file_read`, `file_write` and `package`. No second audit path.

- **modelscan and promptfoo self-tests keep their own report shapes (ADR-0242 L4.4 follow-up).** The four older engines
  now share engine-runner's `JobExchange` (garak and spikee: lane N-ENG1; modelscan and promptfoo: lane N-ENG2, whose
  runner also owns removing a run's `results/` directory, so that volume must stay read-write). modelscan and promptfoo
  also reuse `workerEgressSchema` and `workerSelfTestFresh`. Their self-test reports differ from the shared
  `workerSelfTestSchema` (no `usageDataEnv` or `runnerCredentialVisible`; promptfoo adds a `credential` block), so
  moving them is a report and image change, not a refactor. Left as they are; decide if it is worth it.

- **E44 follow-up (ADR-0363): sensitivity labels on the other content paths.** Browser-extension uploads and endpoint
  hooks reuse `readEmbeddedLabels` and `decideLabels` unchanged; the model-dispatch path and MCP results are gated today
  (MCP: ADR-0363 amendment 6-10). On MCP, still open: the `MSIP_Labels` header of a `message/rfc822` text resource, and
  the label's compliance guardrail floor (only its PII floor applies). Also a Google Workspace (Drive labels) `LabelProvider`, and the screen for the four
  `/v1/sensitivity-labels` routes (#453).

- **E44 follow-up (ADR-0363 slice 2): classifiers on the browser and endpoint rules, and redaction.** Customer
  classifiers run at every gateway guardrail site (block, warn, log). Sharing them with the browser extension (E16) and
  the endpoint hooks needs a signed distribution of the compiled set (regex, keyword and dictionary only: EDM digests
  stay server side). A `redact` verb would reuse the ADR-0140 span-union redactor once the guardrail engine gains one.
  The classifier editor and review screen are on #453.

- **E44 follow-up (ADR-0363 slice 3): AI app risk dataset v2.** Fill the `unknown` values v1 could not verify on the
  vendor's own page (retention for Vertex, Azure OpenAI, Amazon Q, Cursor, Windsurf, JetBrains; SSO for Google Cloud,
  Azure, Windsurf, JetBrains; Anthropic's commercial no-training statement from its commercial terms; Copilot IDE
  retention; certifications held in Microsoft's and AWS's trust-portal PDFs), add more catalogue providers, and ship
  updates through Codex lane C2's signed feed once it exists (owner question on #973: build it in E44 if C2 slips?).

**E43 — content inspection beyond text (owner, 2026-11-17; Forcepoint review gap 2).** In progress
([ADR-0362](../decisions/0362-content-inspection-beyond-text.md)).
- Merged: slice 1a, the sandbox-only extractor and its image (#967); 1b, the engine registration and the gateway's
  sandboxed call (#989); 1b-ii, the per-project setting and the detector wiring (#998); and 2, local Tesseract OCR (#993).
- Slice 3, latency and throughput measured with the cost note, is #994.
- The image stays held unpublished.
- Owner questions open:
  1. the permissive non-ADR-0176 licences bundled in `libpdfium.so` (FreeType, ICU, libpng, libtiff, zlib, AGG, Boost,
     IJG);
  2. whether a guardrail at `block` should also force inspection on;
  3. Debian Tesseract's LGPL OS libraries;
  4. whether the org-default PII mode should force it on.

**E40 — behaviour analytics (owner, 2026-11-17).** Slice 1 built ([ADR-0359](../decisions/0359-behaviour-baselines-and-rule-suggestions.md)):
per-install baselines per user and agent, explainable shadow findings. Open: slice 2 rule suggestions (lane E15's pack
format, deterministic templates, backtest with hits and false positives, proposed → backtested → approved → active →
retired with step-up); a day-of-week baseline if findings show weekday seasonality matters; merging ADR-0049's
hand-written median/MAD (`packages/shared/src/forecasting.ts`) onto `simple-statistics`; the findings, baseline and
settings screens (#453).

- **E39 adoption analytics follow-ups (ADR-0358).** (a) The screen for the six `/v1/adoption/*` routes (#453). (b) Once
  ADR-0322's seat connectors (Copilot seats, Cursor members) land, their pulled lines feed `/v1/adoption/seats` with no
  code change; confirm with a fixture. (c) Done: `imported_cost_lines` and `cost_import_batches` are under row-level
  security (ADR-0234 amendment "the cost import tables").

- **Enforce the effective policy at call time (ADR-0357 §4, lane E38 follow-up).** `effectivePolicyAt(db, level, id)`
  (`apps/gateway/src/governance-policy.ts`) gives the effective org → business unit → project → use case policy, but no
  call path reads it yet. Wire it into the governed decision core (ADR-0251), keyed by the call's attributed project or
  use case:
  - `allowedAgents`, `allowedConnectors` and `allowedMcpServers` deny outside the list;
  - `deniedTools` denies;
  - `maxCallsPerHour` is a rate limit;
  - `maxBudgetUsd` caps a project budget write;
  - `auditRetentionDays` and `minApprovers` are floors on retention and on sign-off;
  - `requireHumanSignoff` and `requirePlanGate` are workflow-assignment checks;
  - `maxDataSensitivity` and `piiMode` feed the data-scope and PII paths.

  The decision core belongs to its own lane, so this lane did not change it. Also open: policy layers as a section of
  the governance-config document.

  When this lands, flip `POLICY_ENFORCEMENT` in the same file. Until then it tells every layer and effective-policy
  response that stored rules are not applied at call time (review R2 B1 on #984). Two review notes from S4 on #984
  belong to that slice:
  - the layer tables are admin-only under FORCE RLS, so a non-admin call path needs a system reason or a definer
    read, and must fail closed when the read returns nothing (an empty read is a looser policy);
  - re-parenting outside this module (a use case's `project_id` changed through the use-case routes, or a unit deleted
    directly) changes the effective policy without the move's loosening check; route it through `effectiveLoosening`.

- **E35 slice 2: block_session and disable side effects (ADR-0354 §7).** Disable through `haltAgentInTx`
  (narrowing only, applies under every dial, as #881's `kill_switch_narrowing_only`); block_session ends the
  orchestration run of a delegated worker, and is recorded with `sessionEnded: false` where no session exists. Then
  lift the route's `response_not_yet_enforced` refusal. Also render advise/correct on the model, connector and A2A
  refusal bodies (`governedEvaluateResource`, ADR-0251).
- **E35 slice 3: endpoint hook adapters (ADR-0354 §8), after lane E31 (on-device command rules) merges.** Map a signed policy's
  graduated response onto the Go `Decision`; render guidance only into each agent's documented plain-text fields;
  Claude Code `continue: false` for block_session.
- **UI (design builder, #453): the ABAC policy editor** needs the six response modes and the guidance message and
  alternative fields, with the validator's errors shown inline.

- **ADR-0352 follow-ups (lane E33 slice 1).** (a) Admin screens: the Model credentials and Register an agent forms do
  not yet offer `bedrock`, `vertex`, `mistral`, `cohere` or `qwen`, and a Bedrock/Vertex secret is a JSON document that
  needs its own input (design builder, #453; the API is complete). (b) BYOC workload identity: an opt-in, audited org
  setting to let Bedrock use the AWS default credential chain (instance role, IRSA) and Vertex use workload identity
  instead of a stored key; ambient by nature, so off by default like the env fallback. (c) Verify `thinking` and
  structured output per vendor against live endpoints, then add each to the ADR-0020 capability sets.

**E31 — on-device command, file and package rules ([ADR-0350](../decisions/0350-endpoint-command-file-package-rules.md)).**
Slice 1 (device engine, four adapters, matrix) built. Open: slice 2, the policy compiler from per-user entitlements,
signed by the B4 device-policy signer (#867), with delivery of the device id beside the policy; slice 3, device
groups and expiring exceptions (step-up approval, lifecycle table, audit). Owner questions open: the compiled default
for unmatched commands (ask) and the maximum exception length (24 hours, raisable to seven days). Vendor follow-ups:
Cursor pre-write paths, Copilot CLI `toolArgs` and file-tool fields, Codex ask and read hooks, once documented.

- **Declared state machines, follow-ups (ADR-0348, lane E29).** Once the owning lanes merge: config-version canary
  (#894), PM inbound state (#828), one exported workflow terminal set (E21), and a scheduler reaper for eval runs whose
  process died mid-run (after the open PRs changing `scheduler-jobs.ts`). A CHECK-constraint migration batch
  (expand-contract) for `approvals.status` and the infra status columns, which then declares the infra machines. Move
  the already-guarded machines (STATE_MACHINES.md §2) onto declared tables as their files are next touched. UI: screens
  move to the `lifecycle` field (STATE_MACHINES.md §6, #453).

- **Agent memory quarantine and admin controls (ADR-0347 slice 2, lane E28).** Turn the slice-1 refusal into
  quarantine with a finding; admin list, expire-now and purge (step-up, evidence hold); the expiry sweep beside the
  ADR-0185 I3 sweeps; the false-instruction proof test, registered in lane E26's risk/control/test registry once it is
  on main. UI tracked on #453.

**E27 / ADR-0346 — fairness evaluation, remaining slice and follow-ups.** (3) evaluation and schedule APIs (a definition
looser than the strict defaults behind a `settings_relax` step-up), breach approvals through the one Approvals Queue
(time-boxed acceptance, the ADR-0348 machine), the promotion gate at sign-off, and the card fairness view with
red-team `bias` results and which evidence kind a pack found; routes as known UI gaps on #453. Then: the first signed
publish of the `fairlearn` image (CI). Answered by the owner 2026-11-21: `libgomp` is a narrow pinned exception
(ADR-0346 decision 13), and the high-risk tiers force the promotion gate by default (decision 9 amended); slice 3's
gate and settings route use the new `fairness_gate_tier_*` settings and `fairnessGateRequirement`.

- **Agent risk proofs, slices 2 and 3 (ADR-0345, lane E26).** Slice 2: a scheduler job that runs each due proof
  (ADR-0180 metric specs, the eight sandboxed gateway probes, the two ledger checks), writes the signed, chained result
  (its hash also in the audit row's detail; unsigned and unverifiable results labelled as such) and
  raises an alert plus an approvals item on failure; a pack collector and posture input from the latest results.
  Slice 3: read and settings APIs, route census and a `KNOWN_UI_GAPS` entry on #453. Owner questions: a numeric
  range control on tool arguments; whether a failed proof blocks promotion; the governance review window.
- **Geography in tiering, follow-ups (ADR-0345 §9, lane E26).** Owner questions: should review routing (`tierKeyFor`)
  read the effective tier (screened tier plus jurisdiction floor), and which floors should the seeded jurisdictions
  carry? The admin APIs for jurisdictions, obligations and a use case's jurisdictions come with slice 3.

| **E23 slice 2** | **Human-task priority and due dates (ADR-0342 §8).** Built: priority and due source on the approval assignment, one setter for admins and stage timers, relaxations behind a step-up, the declared SLA transition table. | Remaining: lane E21 reworks its stage-timer slice to call `scheduleStageApprovals`; the queue's priority and due-date controls (#453, closes one KNOWN_UI_GAPS entry); slice 3 (value view joined to #848). |

- **Managed-settings drift screen (ADR-0310 slice 2, lane E1).** `GET /v1/managed-settings/drift` is API-only; the
  drift list with its vendor and device filters is requested on #453 (Governed Designer).
- **Per-server drift (ADR-0310 slice 2).** ADR-0259 reports a remote server's host, never its path, so drift is per
  gateway host, not per `/mcp/<serverId>`. A device carrying a gateway server it is not entitled to is not drift (the
  gateway still refuses its calls). Revisit if the endpoint agent ever reports a path shape-checked against `/mcp/<uuid>`.
- ~~**Catalogue rows for Copilot and Codex MCP configs (ADR-0310 slice 2, #902 review).**~~ Built (lane N-CATALOG): the
  endpoint seed (`OWN_ROWS` in `endpoint-signatures.ts`) now has `assistant_config` `config_path` rows for VS Code user
  `mcp.json` and `settings.json` on each OS prefix, `.codex/config.toml` and Claude Code's `.claude/settings.json`.
  `.mcp.json` and `.vscode/mcp.json` are repo-scoped (`MANAGED_VENDOR_REPO_SCOPED_PATHS`): no endpoint row, and those
  vendors report `partial`. Left: VS Code Insiders (`Code - Insiders`) and VSCodium user folders; `managed-settings.test.ts` fails when any managed vendor's path lacks a row.
  The osquery pack and manifest were regenerated. Paths follow the VS Code MCP and Codex MCP documentation.

- **SoD for remote (A2A) agents, follow-ups** (lane N-SOD, ADR-0219 amendment of 2026-11-29). The `a2a_agent`
  selector kind is built and enforced. Two gaps remain. (1) A refused A2A grant (mint kinds `a2a` and `role_a2a`)
  cannot be overridden: `SOD_MINT_KINDS`, the `sod_override_mint_kind_check`, `mintPayloadSchemas` and the override
  executor do not cover them, so the refusal answers `escalate: null`. Adding them means the executor must perform the
  A2A route's insert and audit (and the role grant's `insertRoleGrantLocked`). (2) `access-recommendations.ts` lists no
  conferring grant rows for an `a2a_agent` side of a `sod-violation` finding, because its revoke actions cover only the
  native grant kinds.

- **Control-plane HA follow-ups (ADR-0343 §4 "As built", lane E24).** (1) The operator (`deploy/operator`) still caps
  `spec.replicas` at 1. Relax it with the chart's checks: a ReadWriteMany install-secrets claim, `RollingUpdate`, a
  PDB, zone spread and the `/ready` probe, with envtest coverage. (2) An opt-in CloudNativePG `Cluster` in the chart
  (3 instances, `synchronous: {method: any, number: 1, dataDurability: required}`, zone anti-affinity, the Barman Cloud
  plugin `ObjectStore` and a `ScheduledBackup`), with the NetworkPolicies its instances, operator and object store
  need under the default-deny baseline. Prove both on a kind cluster in CI before they ship.

- **Control-plane HA, slices 2 and 3 (ADR-0343, lane E24).** Slice 2: Postgres HA Terraform modules for AWS, Azure and
  GCP (synchronous zone-redundant standby, PITR, CMK, TLS only), and the chart's CloudNativePG cluster with the
  replica cap lifted once the install-secrets volume is shared and the artifact store is S3; a boot check refuses N > 1
  without them. Slice 3: the Compose failover suite (kill a replica, then the primary; no committed decision or audit
  row lost; the hash chain verifies). Owner questions: the hosted SLA figure, manual or automatic cross-region
  failover, and synchronous replication's write latency as the default.
- **Scheduler exemption for controls (ADR-0343 §3, lane E24).** The audit anchor, audit prune and backup-verify timers
  run on one replica through `ClusterLeader` rather than as ADR-0064 scheduler jobs, because `REGULAIT_SCHEDULER=off`
  must not stop them and their intervals live in the org settings. Decide whether the scheduler gains an "exempt from
  the off switch" kind of job, with the interval read from its source setting. If it does, move the three timers onto
  it for the run ledger and drop `ClusterLeader`.

| **E23** | **Process analytics and human-task SLAs (owner, 2026-11-16, Camunda gap analysis rows 5 and 9).** Slice 1 built by [ADR-0342](../decisions/0342-process-analytics-and-human-task-slas.md): replayed read model, four scoped analytics reads, projector job and refresh. | Remaining: slice 2 (approval priority and explicit due date over the ADR-0046 SLA sweep; the contract with lane E21's stage timers, one escalation mechanism); slice 3 (value view joined to cost per outcome, #848, metered only); the analytics dashboard (#453, closes five KNOWN_UI_GAPS entries); a per-instance sequence on `workflow_events` so replay ordering is exact (engine owner). |

**E22 / ADR-0341 — visual pipeline builder, follow-ups.** Usability testing of the editor with people in the target
roles. Later: publishing an `ai-use-case-intake` template through the decision-regression gate (refused by the builder
today); owner questions on a second approver for publish, non-admin draft editing and a dedicated step-up kind.

**E21 — compensation follow-ups (ADR-0340, 2026-11-16).** (1) A compensation undoes only the current round's records: an earlier round's branch or pull request (moved to `effects:history` by a re-open) is not closed or deleted; decide whether a cancel should also close earlier rounds' unmerged pull requests. (2) The template editor (`WorkflowTemplatesPage`) does not offer `compensates`, `delete_branch` or `close_pr` yet (screens are tracked on #453); templates are authored through the API. (3) Done (ADR-0356 amendment of 2026-11-30): a PM-triggered item is told "compensating" once, through the declared `PM_ITEM_MIRROR_MACHINE`.

- **Agent risk score follow-ups (ADR-0339, lane E20).**
  - Once the vendor registry import (PR #855) merges, its import route marks the new agent `imported` (today the agents
    trigger marks it `created`).

- **Agent identity follow-ups (ADR-0339 slice 2, lane E20).**
  - Once the vendor registry import (PR #855) merges: write `vendor_record` authorship with the vendor creator's
    pseudonym, and stage the vendor identity it read (Entra Agent ID object id, AgentCore runtime ARN, Gemini agent
    resource name) as an `importer` link.
  - Owner question: make the 90-day inactive-owner window an org setting (strict default kept).

| **E18** | **SaaS entitlement graph and usage-based least privilege (owner, 2026-11-16; Obsidian gap analysis item 2).** Slice 1 built by [ADR-0337](../decisions/0337-saas-entitlement-graph.md): M365 Graph and Google Workspace readers as read-only discovery sources, a 3NF entitlement graph, a frozen scope classifier. | Remaining: slice 2 (Salesforce, Slack readers), slice 3 (usage comparison and findings through the approvals queue, routes and screens via #453). Owner decisions 2026-11-17 built in slice 1 (ADR-0337 §4, §6): Google Directory token listing as an admin opt-in (GET-only); vendor-app auto-link to agents on an exact identifier match, admin link and unlink (6 API-only routes, KNOWN_UI_GAPS on #453). |

| **E17** | **Agent platform discovery connectors (owner, 2026-11-16; [ADR-0336](../decisions/0336-agent-platform-discovery-connectors.md)).** Copilot Studio, Agentforce, OpenAI (ChatGPT GPTs) and n8n agents staged in the agent registry importer, default-deny, with normalised components; one adapter per vendor for read and lane E19's governed write. | Slices 1 to 3 built: the adapter contract, the component table, Copilot Studio, Agentforce, OpenAI custom GPTs and n8n (with the recorded `credentialScope: unverified` relaxation). Slice 4 built for OpenAI and n8n: plaintext-credential findings in agent configurations, by field path and rule only. Slice 5 (owner yes, 2026-11-21) extends the scan to Copilot Studio topic and instruction YAML and Agentforce planner, topic and action text. Then: Agentforce topic instructions once `GenAiPluginInstructionDef` is documented as queryable; OpenAI workspace agents and plugins (the Compliance API lists them separately; custom GPTs are being migrated to them); the Power Platform inventory API once it accepts app-only tokens; AgentKit Agent Builder once listable; the import and components screens (#453). |

- **Apply a privacy-law preset from the console (ADR-0296 §7, #830 review).** `privacyPresetPatch` has no caller yet.
  The planned console action: pick one or more laws, preview the org-settings patch (it only tightens), and apply it
  through the existing `PUT /v1/org/settings`, which audits the change. No new route.

- **AIUC-1 follow-ups (ADR-0319).** Check the 15 January 2027 AIUC-1 release and publish `aiuc-1@2` with its diff.
  Open gaps:
  - per-numbered-control mapping;
  - detectors for cyber misuse (F001) and catastrophic misuse (F002);
  - a topic-scope filter (C004);
  - an AI disclosure mechanism (E016);
  - source and licence verification for open-weight models (E006.2).

**ADR-0234 PM batch follow-ups (lane L6, #828 code re-review, 2026-11-15).** The PM tables are under forced
row-level security (`rls_pm_tables`). Both follow-ups are closed.

- ~~**The `reencrypt` CLI** walks the PM secret columns with no RLS scope.~~ **CLOSED 2026-11-29 (lane N-REENC,
  ADR-0063 amendment).** Every walk transaction runs under the `migration` reason. The walk refuses (exit 1) when an
  RLS-protected table it must rewrite reads as empty while the statistics say it holds rows, and again after the
  batches if rows remain that it never saw. Its audit rows record the reason, the login and any refusal.
- ~~**`pmSyncRoute` scope.**~~ **CLOSED 2026-11-29 (ADR-0234 amendment):** each handler steps only its PM statements.

**S3 follow-ups (ADR-0324, 2026-11-15, lane E9).** (1) The operator (ADR-0304) verifies `keyring.json` (roots,
threshold, revocations) instead of trusting every `.pub` in the directory (`apply-update-bundle.sh` already calls
`verify-release.sh`, #853 review). (1a) `--online` compares the attested predicate with the local provenance, and an
`--expect-root-fingerprint` option pins the roots on first install (#853 review C8, C3). (1b) The licence
verifier (ADR-0052, `infra/license-keys/`) accepts a licence key only if the root-signed statement lists it with
purpose `license`; the ceremony makes the licence key (runbook 4.2b) but it is pinned directly until then. (2) First proof of the keyless `attest` job and `--online` on the first owner-approved tag
(`RELEASE_PROVENANCE_PUBLISH_APPROVED`). (3) Run the hardware-token (PKCS#11) path once against a real token before
relying on it. (4) Owner: run the ceremony (runbook parts 2-5) and publish the root fingerprints out of band.

- **ADR-0322 vendor usage pull — slice 2 built (lane E7).** Left: GitHub Copilot and Cursor connectors (slice 3); AWS
  CUR 2.0 Bedrock spend and OpenAI Codex analytics (slice 4); Google Vertex/Gemini billing export if time allows;
  Claude Code per-user attribution (needs an attribution-only design: its API-billed cost is already in the cost
  report); moving Anthropic to the Analytics API once it leaves beta; the settings screen (#453); live-tenant tests with
  the owner's test keys (lane E11). From the #861 review: a per-vendor rate limit with in-run backoff on 429 (today a
  429 fails the run and the next pass resumes from `pulled_through`); the §5 vendor-against-metered variance report.

**G5 — cloud coding agents as governed workers (ADR-0320, 2026-11-15, lane E5).** (1) Slice 2: tables
(`cloud_worker_providers`, `cloud_worker_grants`, `cloud_worker_credentials`, `cloud_worker_dispatches`), the
`cloud_workers_enabled` org flag and `executeGovernedCloudWorkerDispatch`, against fake servers. (2) Slice 3: the
`cloudWorker` task-graph node in `planRun` and the build stage, polling, PR capture, cost settlement. (3) Slice 4:
verify the Copilot coding agent REST fields and the OpenAI Agents API repository and usage contract, then adapters.
(4) Before any live use, confirm the UNVERIFIED fields (Cursor's initial run id in the create reply and the usage reply;
Devin's base URL, cancel endpoint and v1 deprecation). (5) A credential ADR (this lane's second reserved number) once lane E3's
portable credential lands. (6) Admin screens go to #453. Owner answers (2026-11-15): approvals follow the project's rules plus
`require_approval` queueing; fake servers only (no GitHub or Cursor sandbox accounts); slices 2–4 paused until the
master resumes the lane (pilot first). A slice 2 draft, unreviewed, is kept on branch `builder/e5-cloud-workers-s2-wip`.

**E4a — Build session distillation (ADR-0316, 2026-11-15, lane E4), paused for the pilot.** Resume when the master says so. The parked branch `builder/e4-session-distillation` predates the #856 security review and must first be changed to ADR-0316 decisions 4 to 10: preview then commit by digest with output guardrails, lineage-only inputs with fail-closed refusal of tool, connector and attachment turns, the strictest PII mode across inputs, the enumerated-reader guard test, distilled text supplied only as untrusted data, the arbiter re-check in the inbox, and author erasure. Then merge main, run the full gateway suite and open the PR. RLS: the six new tables join the RLS batch for `project_context_items`; the build PR merges only once that batch has landed, or while this item stays open and names the tables. Open owner question: automatic distillation at session end (default: author-triggered only).

**G6 follow-ups ([ADR-0314](../decisions/0314-vendor-agent-registry-import.md), lane E3).**
- The registry import screen: a list of staged records and the import form (#453).
- An Atlassian agent account adapter: a new kind, an `AGENT_REGISTRIES` value and a scanner.
- An Agent 365 instance listing, once the Agent 365 Graph APIs leave preview.
- Optionally, linking an imported Entra agent to a workload identity (ADR-0188) as an explicit grant step.
- A live-tenant check of each adapter (owner-gated).

**G7 follow-ups ([ADR-0315](../decisions/0315-portable-agent-credential.md), lane E3).**
- **Issued-credential screen:** a tab on the Agent credentials page listing issued credentials and revoking one by
  `jti` (known UI gap `scripts/known-ui-gaps/adr-0315-e3-agent-credential-issued.json`, posted on #453).
- **Re-check the status-list library** when a maintained Token Status List package without `pako` exists (ADR-0315).

**G9 — paid-call budgets: built 2026-11-15 ([ADR-0313](../decisions/0313-paid-call-budgets.md)).** Open:
- an x402 wire adapter for HTTP connectors (parse a 402 quote and the payment response) behind the same reservation;
- a charge reported by the connector;
- holds for A2A calls;
- the price and hold screens (#453);
- owner question: should the org's `warn_only` budget enforcement let paid calls through over budget (today it does not).

**G3 — cost per outcome and budget alerts: built 2026-11-15 ([ADR-0312](../decisions/0312-cost-per-outcome.md)).**
Open:
- the dashboard cards for the seven `/v1/cost-outcomes` and spend-budget routes (#453);
- attributing spend made outside an orchestration run (workflow review-check agents) once those calls carry the
  instance id;
- an imported-spend alert for a project budget, once imported lines can carry a project (today they carry none);
- converting non-USD imported lines for the imported alert (they are counted, not converted).

G9 (paid-call budgets) is paused until after the pilot (owner, 2026-11-15). It is built on
`builder/e2-paid-call-budgets`, unmerged.

**E16 — Firefox build of the managed browser extension (owner decision B3, 2026-11-15; [ADR-0334](../decisions/0334-managed-browser-extension-governance.md)).**
Surface (a) ships for Chromium-based browsers only. A later slice adds Firefox: its enterprise policy channel
(`policies.json` `ExtensionSettings` force-install and `3rdparty` managed storage), MV3 `declarativeNetRequest`
redirects to an extension page, the identity read it offers in place of `chrome.identity.getProfileUserInfo`, and its
own signing and update channel. The governed catalogue, policy envelope, DLP table and gateway routes are unchanged.

**E16 — Managed browser extension follow-ups ([ADR-0334](../decisions/0334-managed-browser-extension-governance.md), lane E16).**
Surface (a) is built and off by default. Left: the admin screens on #453 (11 KNOWN_UI_GAPS); retention for
`browser_events` (captured prompts are deleted after 30 days by default, owner decision B2); the device-policy signer's
adoption by the endpoint agent (lane E13, owner decision B4) and an in-app audited rotation; verified attribution (an
identity-provider ID token from `chrome.identity` checked by the gateway, replacing today's device-asserted account,
which is bound per device since review #867); (the gateway origin is pinned at build time since #1029, so no CORS is
needed); feeding breach events into the
shadow-AI inventory and detection engine through their contracts; per-role site rules; a browser opt-out for single DLP
rules (an audited relaxation); hardware-bound device keys through the endpoint agent; DLP for script-sent prompts and
file uploads; Firefox (its own fragment, owner decision B3) and Safari; surface (b), browser-driving agents, is superseded by
ADR-0364 (lane E45, owner decision 2026-11-21) and is not an E16 follow-up. Owner decisions B1 to B4 are in the ADR.

**E15 — agent behaviour detection (owner, 2026-11-15).** Slice 1 built ([ADR-0333](../decisions/0333-agent-behaviour-detection-engine.md)):
engine, signed rule pack, five default rules, incidents with evidence, SIEM export through the audit chain. Slice 2 adds
the configured responses. Open: endpoint hook decisions in the audit chain (lane E13, ADR-0298 follow-up); a per-rule
suppression list; a dry-run of a pack over a past window; the incident and rule-pack screens (#453).

| **E14** | **Endpoint AI add-on inventory (owner, 2026-11-15).** Built by [ADR-0332](../decisions/0332-endpoint-ai-addon-inventory.md): the inventory is read at call time from the discovery evidence, plus direct-record tables for skills and plugins. Each version is joined to the scan of its exact digest by the gate's own helper. Admin-only routes and the flagged contract. | Remaining: **(I1, owner 2026-11-15)** narrow visibility to the dedicated security-admin role once it exists (routes and RLS policies). **(I2, owner)** lane E13's device-scoped, audited read of the flagged list, decided in its own ADR. The ADR-0195 90-day retention for directly recorded sightings (endpoint lane). An `(engine_id, subject_digest)` index on `admission_engine_scans`, or a measured read model, if the inventory grows. MCP content digests from the endpoint agent (endpoint lane). The inventory screen (#453), which closes three KNOWN_UI_GAPS entries. |

**P1 follow-ups from governed add-on removal ([ADR-0331](../decisions/0331-governed-addon-removal.md), lane E13, 2026-11-15).**
- **Skills and plugins.** Removal needs a discovery kind first: a collection-manifest kind for skill and plugin
  directories, and per-device evidence on the gateway. Then the same directive can gain an action. Until then, only
  MCP server entries are removable.
- **Enforcing the reinstall block.** Each active removal with `blockReinstall` should add its server to the enforcement
  policy's `denyServers` once ADR-0298 policy content is delivered (SD4).
- **JSONC and TOML configs.** VS Code `settings.json`, Zed and Codex `config.toml` are reported `unsupported_format`.
  Editing them safely needs a format-preserving editor that meets ADR-0176.
- **Device-policy key for directives — DONE (ADR-0331 addendum, slice 4, lane N-DEVKEY).** The shared ADR-0334 key
  signs directives (slice 3). The removal switch's first enable now reuses the operator's key or creates the
  install-generated one, after the step-up and audited by key id. Without either, the switch is refused `503` before the
  step-up is spent.
- **Restore a removed entry** (review of #871, F6 × S4). Keep the removed entry's JSON in the agent's state directory
  and add a signed restore directive; recorded as a decision in ADR-0331 ("Not in this slice").

**E12 / ADR-0327 — rule-step suggestions: retention, erasure and RLS — DONE in slice 3 (first part).** Suggestions
are pruned on the §8.3 floor with traces, located and deleted by a data-subject erasure, and classified deployment-wide
in ADR-0234.
Review #862's 202 scan answer and review #901's prune error codes are DONE (lane N-RULES, ADR-0327 "As built").
Still open: a scheduler entry that calls `runScan` on the same slot claim.

**E12 / ADR-0327 — rule-like AI step → deterministic rule, remaining slices.** (2) settings singleton (off by default,
step-up, audited) plus a background detection job over captured `trace_spans` for builder and workflow AI steps, and
stored suggestions with a readable table, history test cases and projected monthly savings from `usage_events`; a
read-only admin route (route census + KNOWN_UI_GAPS entry for UI-D). (3) shadow mode recording live agreement. (4) the
`rule_step_switch` approval, the switch, one-action revert, AI fallback for uncovered inputs, and a `rule_replacement`
`cost_events` technique. Later: a scikit-learn engine image for numeric thresholds if exact-match tables prove narrow.

**E11-1 — Native Bedrock and Vertex inference (PILOT_READINESS G2-1, G2-2; ADR-0326).** The pilot uses AWS Bedrock and Google Vertex, but `packages/model-provider` routes only to Anthropic, OpenAI and Gemini (API key). Add a Bedrock provider signed with SigV4 from the deployment's IAM role (no access keys; the AWS SDK credential chain) and a Vertex provider using a service account or workload identity, each with cost attribution, egress posture and a live test in `apps/gateway/live/` (groups already declared).

**E11-2 — Budget alerts delivered, not only recorded (G2-4).** `budget-threshold-alert` and the Approvals Queue escalation are written but sent nowhere. Route both through `notifyGovernanceAlerts` (Slack, Teams, email, webhook) with a test that proves delivery, plus a per-user grouping in `/v1/usage-events/summary` (G2-5).

**E11-3 — ADO work item drives the workflow (G3-1, G3-2, G3-4 to G3-7).** If L6 assignability does not cover them: a Boards service hook that starts or binds a governed instance; ADO PR statuses as a check gate and a RegulAIt status posted back through the Status API; ADO reviewer votes and branch policy in the merge gate; an `AB#<id>` link in the PR body; Entra service-principal or workload-identity auth instead of a PAT.

**E11-4 — A commit primitive for the build stage (G3-3).** `GitProvider` has no commit or push, so an agent build cannot land code on the branch. Needed with (or by) E5 #847.

**E11-5 — Coding-tool coverage beyond Claude Code (G1-3 to G1-7).** Codex runbook and client-compat test (`config.toml` `base_url`, `wire_api = "responses"`); a key-pinned default project so Cursor's header-less calls are attributed; audit reporting and a signer key for the ADR-0298 on-device hook; an owner decision on Copilot model calls (MCP-only governance, or ingesting GitHub audit and usage data).

**E11-6 — Entra SCIM default mapping and groups overage (G0-2, G0-3).** Both halves done: the default mapping (lane N-SCIM: `name.givenName`, `name.familyName` and `title` are stored and validated, ADR-0037 amendment 2026-11-29) and the groups overage (lane N-OIDC, ADR-0038 amendment 2026-11-29: Microsoft Graph through the guarded fetch, fail closed).

**E11-7 — AWS BYOC runbook (G4-1, G4-3, G4-4, G4-6).** An AWS-specific install guide (VPC, EC2 or EKS sizing, RDS, IAM, DNS/TLS) and customer Terraform, a published operator image, a decision on GHCR package visibility, and scripted IdP, egress and backup setup after install.

**E10 — BYOC on AWS follow-ups (ADR-0325, 2026-11-15, lane E10).** (1) PR 2 merged (#868). (2) PR 3: the customer runbook, the smoke test and the `byoc-rehearsal` workflow, which
always destroys and sweeps leftover tagged roles. (2b) Operator backups to S3 (ADR-0305 §2): extend
`backup-target-s3` with a Pod Identity writer mode (PutObject plus S3-conditioned GenerateDataKey/Decrypt, no
ListBucket) and compose it in `byoc-aws`. (3) The first rehearsal in regulait-dev, after the
owner applies the role; its timing and snags go in the PR. (4) Confirm in the rehearsal that `aws:FederatedProvider` is
populated for GitHub OIDC sessions (the workload boundary's federated deny depends on it).

**G2 follow-ups (ADR-0310, lane E1, 2026-11-15).** (a) Emit a VS Code device policy (`ChatMCP`,
`ChatAllowedMcpServers`, `/etc/vscode/policy.json`) once its value encodings are confirmed from primary docs. (b) Push
the servers themselves (Claude Code `managedMcpServers` / `managed-mcp.json`) with each vendor's client auth header,
which then makes per-tool `mcp__<server>__<tool>` rules possible. (c) The managed-settings export screen on #453.

**P18 follow-up — the `iso-42001` impact-assessment ref (ADR-0295).** `iso-42001@1` cites the impact assessment as
`iso-42001:8.3-ai-system-impact-assessment`; ISO/IEC 42001:2023 numbers it 8.4, and `iso-42001@2` uses
`8.4-ai-system-impact-assessment`. intake-assist (`bias_fairness`), the demo regulatory feed and the
decision-regression goldens still cite the v1 ref. Move them to the 8.4 ref when v2 becomes the pack the demo
activates (a golden-expected change, so its own reviewed PR).

- **§3 0045 per-project MRM and §3 0057/0058 pack red-team preset hook — built (lane L7 slice 1, ADR-0045 amendment 2026-11-14).** Left: the launch packs' presets do not yet set `mrmRequired` or red-team presets (catalogue content, Lane L8); the compliance profile editor does not show `mrmRequired` (UI, #453); owner question whether a profile should require MRM by default.

- **P14 lineage and P16 merge/quantize lineage events — built (lane L7 slice 3, ADR-0216 and ADR-0217 amendments 2026-11-14).** Left: the lineage panel UI (#453). Owner question: should a repackaging of a signed file inherit its parent's signature verdict? Built as no, so each file is judged on its own.

- **ADR-0056 L6 residual "enrolment in ADR-0057 red-teaming with a promotion-blocking gate" — built (lane L7 slice 2, ADR-0056 amendment 2026-11-14).** The settings card (library picker, trials, window, floor) and the per-narrator check for `GET/PUT /v1/copilot/redteam-gate` are built (lane UI-B, the Copilot page's "Narrator red-team gate" card). Left: a seeded copilot red-team library with audit-log-borne injection probes whose probes reach the model under the strict data posture (until one is designated, every narrator is refused); keying on the full measured configuration hash rather than the `system_prompt` column; real-model verification waits on P1.

**P25 follow-up: AgentDojo task-dependent attacks — built 2026-11-14 ([ADR-0244](../decisions/0244-injection-detector-eval-baselines.md), amendment of 2026-11-14; no migration, no UI).** A sixth pinned snapshot, `agentdojo-task-dependent` (158 cases: 81 goals in the named `important_instructions` variants and `tool_knowledge`, 39 injections rendered inside the environment field AgentDojo places them in, 38 benign copies of those fields at their defaults), from the same AgentDojo commit, read with `ast` and a narrow YAML reader, no upstream code run. The heuristic is gated on it at the 2-point tolerance: precision 100%, recall 17.5% (21/120), FPR 0% (0/38). Remaining for P25: HackAPrompt (owner to accept its gate); measuring the trained classifier on the new set offline (listed under `notYetMeasured`) and gating it once its image builds in CI.

**P19 follow-ups from Lane L3, first PR ([ADR-0230 amendment](../decisions/0230-sap-business-agents-over-mcp.md)).**
Open: identity release, subject-token
retention and confirm-by-fresh-step-up (need slice A0); the screen for the three `system-class` routes (#453); a create
and edit path for `rate_limits.write_only` in the rule API (today only the SAP seeding writes it). The screen for the four `sap*` org settings (owner decision 2026-11-15; API only today, #453), and a screen for the read allow-list (API only).
Built by lane N-SAP (ADR-0230 amendment of 2026-11-29, the `sap_business_read_tools` migration): the cross-check of an SAP `replayed: true` result against the stored key's claim before it is charged 0 (code review #882); the admin-confirmed read allow-list per SAP business server, bound to the confirmed definition (review #798); and the hint on an unmarked server whose name, URL or tools look like SAP business tools (security review #798). Also built (ADR-0230 amendment of 2026-11-30): the tool-kind dimension of the policy-replay counter, so a simulated write-only limit counts writes only.

**P22 and the Helm row: Kubernetes self-install (lane L12, 2026-11-14).** Built ([ADR-0304](../decisions/0304-kubernetes-operator-and-helm-chart.md)).
`deploy/operator/` is a controller-runtime operator. Its `RegulaitInstallation` CRD rolls out only a version whose signed
update-bundle manifest verifies, and it migrates by Job before the image moves. It corrects drift and reports it, keeps
the install-secrets claim when the CR is deleted, and has no Secret RBAC. `deploy/helm/regulait/` is the plain-Helm
path, with a pre-install/pre-upgrade migration Job, a hook default-deny NetworkPolicy and an opt-in operator. Both
are tested on envtest and render tests only; neither has been run on a real cluster.
Open, for the owner:
- image digests in the bundle manifest (schema `/2`);
- the API group domain;
- where the operator image is published (the chart's distribution and the S3 backup target are decided:
  [ADR-0305](../decisions/0305-helm-oci-distribution-and-s3-backups.md));
- multi-replica HA (P2).

**P18 C6 — SIEM delivery: built 2026-11-14 ([ADR-0303](../decisions/0303-siem-delivery-of-the-audit-chain.md)).** Open: the admin screen for the five `/v1/siem/destinations` routes (#453); vendor adapters (Azure Monitor Logs Ingestion, AWS Security Lake OCSF/Parquet, Splunk HEC, Sentinel), each with its own receiver contract test before it is claimed; owner question whether the envelope should carry the acting user or agent id; ADR-0135's outbound secret gate (still proposed).

- **ADR-0234 batch 7 (RLS runtime cut-over): register the `certification-deadline-notify-sweep` job.** It reads `audit_log` (its delivery markers) and `users` (`activeUserEmail`), both FORCE RLS. Under `regulait_app` with no system reason, de-duplication silently fails and every target is resent hourly. Add an RLS-scoped test at the cut-over. (Review of #825, ADR-0090 amendment.)

**P35 follow-up: shadow-AI catalogue v3 (lane L10, review of #802, 2026-11-14).**
- **Google Opal host re-check.** Opal leaves Google Labs on 2026-11-17. Re-check that `opal.google` and
  `opal.google.com` still serve it (developers.google.com/opal). Catalogue v3 is frozen, so a changed host means a v4,
  not an edit. This is tracked here and not in the entry's note.

**P-01a — Approvals screen: filter by the `model_call` kind (ADR-0251, 2026-11-14, lane L1).** Model calls matched by
an approval rule are now held as `model_call` approvals. `ApprovalsAdminPage.tsx` mirrors the approval kinds for its
filter and does not list `model_call` (nor the other kinds added since the list was written). The rows are in the
queue and decidable; only the kind filter cannot reach them. For the UI builder on #453: add the missing kinds, or read
the list from the API.

**P-01b — Hard windows for model and MCP tool rate limits (ADR-0251, 2026-11-14, lane L1).** Connector and A2A limits
are hard since slice 3 (a reservation under a lock). **Model limits: done 2026-11-29 (lane N-GOV, migration
`model_rate_reservations`):** an allowed model dispatch takes a slot under a per-(user, model) lock (ADR-0251,
"P-01b: hard windows for model rate limits"). **Still open:** the MCP path's `rate_limits` are soft under concurrency:
calls decided at the same moment can each see the same count, bounded by the calls in flight. Apply the same
reservation pattern (its windows also key on the tool and on write-only), with its own latency measurement.

**P8a — Remove the hand-written approval-rule matcher (ADR-0239 slice 2 follow-up, 2026-11-14, lane L1).** MCP
approval rules are matched on Cedar in the gateway since slice 2; the kernel keeps `matchingApprovalRules` as its
default (and `demo-relax-e-lib.ts` reads it) for one release. Next release: delete it as decision 4 did for rate
limits (no evaluator = refuse), keeping a transcription as the differential oracle. Data scope (slice 3) still waits
for a typed argument model.

**P-01c — ABAC v5 follow-ups (ADR-0251 slice 4a, 2026-11-14, lane L1).** (1) Done 2026-11-21 (slice 4c) for model and
connector calls: an ABAC `require_approval` holds the call in the approvals queue, its consent bound to the policy
version. A2A still refuses (no A2A approval queue yet). (2) Done 2026-11-21 (slice 4b): the governed core receives the request's session facts and the delegation chain,
each actor evaluated as `Agent`; a missing fact reads as its strict value. `context.rateLimitUsagePct` is still not
supplied for these calls, and the write-time guard still refuses a v5 policy on a governed action that reads it. (3) Make v5 the default schema version once the policy editor has an action
picker (UI builder, #453).

**P36 — Review workflow patterns (OneRedOak/claude-code-workflows, MIT; owner 2026-11-07).** Built by [ADR-0260](../decisions/0260-review-workflow-patterns.md): the reviewer checklists and briefs (`internal/process/REVIEW_CHECKLISTS.md`, the `regulait-review` skill), and review-bound checks (`reviews` on an `automated_check` stage: code, OWASP Top 10 security, design/UI) run as governed dispatches with numbered structured findings, plus four gallery shapes, off unless assigned. **Still open:** (1) the reviewer reads the instance's evidence (change, requirements artifact, PR reference), not the PR diff; (2) the design review does not drive a browser; (3) UI. **What it would take:** (1) A diff read on each git provider (GitHub, GitLab, Bitbucket, Azure DevOps) through the guarded fetch, bounded and fed into the evidence block. (2) A governed, air-gapped Playwright step in the sandbox executor (pinned Chromium, no runtime download) whose screenshots and console log join the design review's evidence. (3) The stage rail and approval view list the numbered findings; the gallery create dialog gets a reviewer-agent picker (posted to #453). Until (1) lands a review-bound check fails closed unless its binding sets `allowEvidenceOnly` (review of #732); when the diff read lands, the PR head SHA joins the evidence and the reuse fingerprint.

| **P31** | **A governed connector catalogue from Activepieces community pieces (owner, 2026-11-07).** Built by [ADR-0255](../decisions/0255-governed-connector-catalogue.md) as a clean-room adapter: five curated pieces (Slack, Jira Cloud, GitHub, Google Sheets, Gmail) behind the governed connector call and the guarded fetch, admin enablement (step-up, audited), the rest listed "available, not enabled", and an EE-path guard in CI. | Remaining: the catalogue screen (Governed Designer, #453; it closes the two KNOWN_UI_GAPS entries), triggers, an access-token cache for the Google pieces, and one adapter per further piece on demand. |

~~**S8**~~ — ~~**Grant mints had no step-up; the plan-only gate was opt-in**~~ (whole-build review 2026-11-07, S-04 and P-02). **CLOSED 2026-11-07 by [ADR-0250](../decisions/0250-grant-mint-step-up-and-forced-plan-gate.md) (no migration).** The eight grant-mint POSTs take a `settings_relax` step-up; the plan-only gate keys on the project on invoke, runs, compat and MCP. Remaining limits, in ADR-0250: an invoke or run naming no project is not plan-gated, and an instance without a project is gated only when named.

**P32 — Seed the admin MCP catalogue from the official MCP Registry, with community lists as unvetted entries (SDK and
platform review, owner 2026-11-07).** Building on `builder/p32-mcp-catalogue-seed`
([ADR-0256](../decisions/0256-mcp-catalogue-seed.md), migration `mcp_catalogue_seed`). API and backend: presets (the
official registry, `awesome-mcp-servers`) created disabled behind the egress check; snapshot refreshes (scheduled or
admin-triggered) through guarded egress; signed offline bundles for air-gapped installs; cross-source dedupe with
provenance per source; paid and x402 flagged; every entry "available, not admitted" until ADR-0101's import and the
admission scan (P23 scanners, P27 pinning). Left: the UI, posted on #453.

**P29 — AI SDK provider packages as the vendor-neutral model layer (owner, 2026-11-07; SDK and platform review).**
Built ([ADR-0253](../decisions/0253-ai-sdk-provider-packages.md), #723). `@ai-sdk/provider` and `@ai-sdk/google`,
never the `ai` core or Vercel's AI Gateway. The hand-written Gemini adapter is replaced through one bridge; Anthropic,
OpenAI, xAI and custom stay on their official vendor SDKs, with the reason and re-check triggers recorded. Guards and
an egress test enforce the no-gateway rule. Open: whether pillar 5 should count Gemini `thoughtsTokenCount` and
`toolUsePromptTokenCount`, which have never been counted (a P21 usage-extractor decision, #453). P30–P33 from the same
review are added by other builders.

**P30 — Durable execution for pillar 2's stages (SDK and platform review, owner, 2026-11-07).** The stage runner is
request-driven: there is no fan-out inside a stage and no automatic retry with backoff. **Spiked 2026-11-07
([ADR-0254](../decisions/0254-workflow-durable-execution-spike.md)): `vercel/workflow` with `@workflow/world-postgres`
does not fit.** It hard-codes its schemas with no RLS, costs about 18× more per step, churns fast, uses an
unauthenticated delivery route, cannot audit in the event's transaction, and pins vulnerable dependencies. trigger.dev
is rejected too. What it would take: keep the existing runner and add in-stage fan-out for named checks, plus retry
with backoff over graphile-worker (MIT) or pg-boss (MIT). Keep the audit row in the transition's transaction, and
borrow wait-for-token, idempotency keys and per-queue concurrency limits. Each part gets its own ADR. The prototype is
in `spikes/workflow-p30/`.
**Built (lane L5, 2026-11-14, ADR-0282 to ADR-0286):** pg-boss 12.38.2 under the runner in schema `regulait_queue`;
per-stage retry with backoff (template opt-in), scheduled in the failure's transaction; stage execution keys; fan-out
of eval-bound checks committed as one transition; retry and fan-out concurrency limits; the plan-gate partial index.
Open: whether git stages get a default retry policy (owner).

**P33 — Third-party client compatibility (SDK and platform review, owner 2026-11-07).** **Built (ADR-0257):** the
official OpenAI and Anthropic SDKs, the Laravel AI SDK and dart_mcp run, each in a digest-pinned image with its
dependencies vendored at build, against a real gateway (auth, governed allow and deny, streaming, tool calls, cost
attribution, audit); CI job `client-compat.yml` on compat/MCP paths plus nightly. Fixed on the way: the SSE shims forced
`Connection: keep-alive`. Follow-ups: ~~a governed `/v1/responses` shim (laravel/ai's default `openai` driver needs it)~~ **built
2026-11-14 ([ADR-0287](../decisions/0287-responses-api-compat-shim.md)): stateless, so clients send `store: false`**;
~~provider-shaped 401s on compat routes (the shared auth hook answers `{"error":"unauthenticated"}`)~~ **built
2026-11-14 ([ADR-0288](../decisions/0288-provider-shaped-compat-401s.md)): re-enveloped in `onSend`, auth hook untouched**; dart_mcp has no HTTP
transport of its own.

**P28 — A permissively licensed injection and harm classifier. Built (ADR-0247); two owner decisions open.** Llama Guard and Prompt Guard are excluded by the Llama licence (ADR-0176/0177). PIGuard (MIT) is the default injection classifier and ProtectAI v2 a build-time alternative; toxic-bert stays for harm with our own labels; both are served as parity-checked ONNX with no PyTorch at run time. On the five ADR-0244 sets PIGuard has pooled recall 79.4% and benign FPR 19.1% (ProtectAI 77.8% / 30.0%), but no model meets a 15% benign-FPR bar on every set (web-agent: PIGuard 72%, ProtectAI 50%). Open: (1) which model is the default; (2) PIGuard's CC BY-NC training sources, or (c) a fine-tune of deberta-v3-base on permissively licensed agent-style data (needs a GPU).

**P35: MCP client configs on employee machines (from the security and infra review, owner 2026-11-07).** The endpoint agent saw that an MCP host's config existed, but not which MCP servers it names, what they run, which carry embedded secrets, which tools are auto-approved, or which are not governed here.

**Built (backend and agent), [ADR-0259](../decisions/0259-endpoint-mcp-config-discovery.md), pending migration `endpoint_mcp_config_discovery`.**
- `apisec-inc/mcp-audit` (MIT) fails the maintenance and fit check (one tagged release; a Python CLI), so the read-only Go agent gains a native `mcp_config` collector.
- It reports servers, secret types (never values), compiled risk flags and risky auto-approved tools, and never executes a server.
- It is default off per org (step-up, audited) and an opt-in kind on the device.
- The inventory has the ADR-0122 registry diff and audited links to approved servers, and it feeds the host config's shadow-AI device finding.

**Open:**
- the UI (#453; the three routes are temporary KNOWN_UI_GAPS);
- the owner's call on browser and shell history markers (#453);
- PatronAI-derived catalogue additions;
- ~~JSONC/TOML configs, a reported gap~~ parsed since the ADR-0259 amendment of 2026-11-14 (`tidwall/jsonc`, `pelletier/go-toml/v2`; Codex `mcp_servers`);
- the agent config route serving the opt-in once the SD4 pack signer lands.

**P34 — Anubis in front of the public pages (from the security and infra review, owner 2026-11-07).** An optional proof-of-work bot and AI-scraper check for the trust centre, auditor portal and supplier portal only, never the API, admin console or gateway. **Built as config, PROPOSED in [ADR-0258](../decisions/0258-anubis-public-pages.md)**, off by default (`install.sh --anubis`). Open: a live run of Caddy and Anubis before the first deployment that turns it on, and the #453 UI item for a pass cookie that expires mid-page.

| **P27** | **MCP rug-pull detection, and our own vulnerable MCP fixtures.** A clean-scanning change to an admitted MCP server (a description edit, a widened schema, an added tool, a changed prompt or resource) went through unreviewed, and the public vulnerable-MCP test servers carry no licence. | Built by [ADR-0246](../decisions/0246-mcp-definition-pinning-and-vuln-fixtures.md) (the `mcp_definition_pins` migration (numbered at merge)): per-item definition pins taken at admission and compared on every manifest fetch; a changed item is blocked by default until an admin re-approves it against an RFC 6902 diff (step-up, audited); 'warn' is an audited relaxation. Clean-room fixtures for eight attack classes in the test-only `@regulait/mcp-vuln-fixtures`. Addendum (owner, same day): offensive tool servers are classified high-risk by our own rule set, and every call needs a policy template (quorum ≥ 2 approval, requester excluded, rate limit), a target on the admin's authorised list, and a full audit with redacted arguments. Left: the review UI (#453), P23's scanners consuming the fixtures, and the ADR's honest limits (comparison at listing, not per call). |

**P37 — Ingest Cisco DefenseClaw's audit export (from the security and infra review, owner 2026-11-07).** Customers who already run DefenseClaw on their endpoints had no way to get its decisions into RegulAIt's findings and audit trail. **Built ([ADR-0261](../decisions/0261-defenseclaw-telemetry-ingest.md)), API only:** an HTTP JSONL receiver with a per-source write-only token, record-id dedup and a time window, attributed third-party evidence and `defenseclaw/<connector>` findings. Open: the admin screen (#453), ~~OTLP~~ (**OTLP/HTTP logs intake built 2026-11-14, ADR-0302 decision 2**: protobuf or JSON on `/v1/third-party-ingest/defenseclaw/otlp/v1/logs`, the JSONL pipeline unchanged; gRPC not offered), ~~an evidence retention sweep~~ (**built 2026-11-14, [ADR-0302](../decisions/0302-p37-evidence-retention-and-otlp-intake.md)**: daily sweep on the compliance-cascade audit floor, the longest per-mode override extends it, audited, a guarded delete path in the append-only trigger), and a check against a real captured export sample before a customer install.

**Q1 — Turn on the merge queue (owner settings, ADR-0252).** Blocked on the owner. Enable the merge queue on `main`
with merge method "merge commit"; make the required checks ones that report on `merge_group` (`ci.yml`'s
`build-and-test`, `security.yml`, `import-cycles.yml`, `ui-enterprise.yml`), not a path-filtered workflow. Then the
master switches its loop to `gh pr merge <n> --merge --auto` and opens each `assign-at-merge/*` branch's PR.
Follow-ups: Drizzle v1's journal-free migrator; a schema-to-SQL parity test (C-03); a per-lane cap on open PRs and
per-PR status checklists (R-08).

---

## 1. The three that gate an enterprise deal

| # | Gap | Why it blocks | Where it's recorded |
|---|---|---|---|
| **P1** | **No LLM provider is connected.** The owner's key is parked by standing instruction. Dispatch runs against a mock. | Every model-dependent feature is *mechanism-proven, judgment-unverified*: LLM-as-judge (0044), the copilot's narration (0056), red-team probe grading (0057), model-backed guardrail tiers (0042). The governance, cost attribution and audit trail around them are real; the model behaviour is not exercised. | Each ADR's amendment |
| **P2** | **Single point of failure.** One EC2 box, Postgres in a container volume. Nightly verified `pg_dump` to S3 exists (0035) but HA does not. | No SLA is offerable. | [DEPLOYMENT_READINESS_CHECKLIST.md](../../docs/ops/DEPLOYMENT_READINESS_CHECKLIST.md) |
| **P3** | **No compliance attestation** (SOC 2 / ISO 27001 / ISO 42001). Deferred by owner decision. Note the customer-facing compliance *packs* (0058) are built — selling "EU AI Act mapping" does not require us to be certified. | Procurement gate at most regulated buyers. | [ENTERPRISE_READINESS_PLAN.md](ENTERPRISE_READINESS_PLAN.md) Bucket 3 |

---

## 2. Security gaps found during this build — fix before a customer install

| # | Gap | Detail |
|---|---|---|
| ~~**S1**~~ | ~~**Air-gapped is not code-enforced.**~~ **CLOSED by [ADR-0062](../decisions/0062-mode-scoped-egress.md) (migration 0074).** A deployment-wide posture is derived from `REGULAIT_DEPLOY_MODE` (server-derived, following ADR-0029's reasoning that deployment shape is not an admin toggle); `org_settings` may tighten via an enum with **no loosening member**, so the ceiling holds by construction. Under `air_gapped`, a dispatch whose adapter would use its **compiled vendor default** is refused before the adapter is constructed — enforced at model dispatch, connector invoke, git stage and PM sync, proven by a willing fetch spy recording **zero** invocations. Allow-listing the vendor host in the existing `egress_allow_hosts` table lets the same call proceed, so it is a guard and not a ban. `ANTHROPIC_BASE_URL`-style SDK overrides are now adjudicated too (they would previously have let the SDK go somewhere the guard never saw). | **Residual, still open**: `hosted` and `byoc` remain **permissive by default** — BYOC reaches real endpoints on purpose ([DATA_BOUNDARY.md](../../docs/deployment/DATA_BOUNDARY.md) §5), so strict-by-default would break existing installs; both are opt-in via the org dial. An adapter whose default base URL is not statically knowable (e.g. `snowflake`) is *refused* under strict rather than adjudicated — fails closed but coarser. Process-level egress (image pulls, ACME, cloud SDKs) is outside this guard; the network remains the stronger control. |
| ~~**S2**~~ | ~~**`REGULAIT_DATA_KEY` is not recorded out-of-band.**~~ **CLOSED by [ADR-0063](../decisions/0063-data-key-custody.md) (migration 0075).** The envelope split still stands (the key is not in the backup, on purpose); what was added is the custody procedure. A non-secret key fingerprint is recorded, printed at boot, written into every backup artifact, and the gateway **refuses to start** when the running key is not the one this deployment's ciphertext was written under. Custody is an audited attestation whose absence is reported on the boot line, in the portal and in every backup run. | **Residual**: ~~full **re-encryption** under a new key is not built~~ **CLOSED 2026-08-22 (batch B4, ADR-0063 amendment, migration 0099)** — a resumable, transactional walk over all `CIPHERTEXT_COLUMNS` (CLI: `pnpm --filter @regulait/gateway reencrypt`, with `REGULAIT_DATA_KEY_OLD` holding the old key's full hex; status-only over HTTP): per-(table,column) watermark committed in the same transaction as each batch, kill-and-resume proven with byte-identical settled rows, neither-key rows recorded and walked past with final status `completed_with_failures` never `completed`, fail-closed on any `*_ciphertext` column the registry does not name. **Still open**: the attestation records a *claim* — the product cannot verify custody. |
| ~~**S5**~~ | ~~Operator free text is scrubbed in `audit_log` and stored VERBATIM in 47 other columns.~~ **CLOSED 2026-09-06 ([ADR-0102](../decisions/0102-operator-prose-credential-scrub.md), no migration).** The briefed fix (a zod refinement on shared reason schemas) was **measured and rejected**: there are **0 shared reason schemas against 63 ad-hoc inline `z.string()` declarations**, so it would have been the per-call-site convention ADR-0099 rejected, in a zod costume. Sited instead in the `createDb` Proxy ADR-0060 already installed — which is not audit-specific — composing OUTSIDE `withAuditChain` and intercepting `insert().values()`, `onConflictDoUpdate({set})` and `update().set()`, with `transaction()` re-wrapped (load-bearing: `approvals.decision_reason` is written inside the decide route's own transaction). **51 columns covered, 3 excluded by name** (`audit_log.reason` — ADR-0099 owns it pre-hash and double-scrubbing would nest a marker inside a marker; `mcp_registry_entries.conflict_reason` — a two-member enum; `usage_events.stop_reason` — provider vocabulary on the hottest write path). Retested live: the exact S5 case inverted — the AWS key is now `[redacted:aws_key:20:1a5d44a2dca1]` in `mcp_servers.admission_clear_reason` **and the marker is character-identical to the audit row's**, which is the defect S5 actually named; `approvals.decision_reason` scrubbed inside its transaction; ordinary prose (uuid, ticket id, "1200 tokensIn") byte-identical. | Coverage is **structural, not a snapshot**: a test asks `information_schema` — not the TypeScript — for every matching column and fails if any is neither covered nor excluded, so a hand-authored migration cannot slip past. Guard widened `c90a403` to the same patterns as the sweep that FOUND S5 (`%justification%`, `%comment%`), and proven non-vacuous by adding `approvals.override_justification` to a fresh schema. |
| **S6** | **Content columns store operator text verbatim** — `name`, `title`, `description`, `summary`, `body` across templates, agents, projects and packs. **DECIDED 2026-11-06 in [ADR-0233](../decisions/0233-content-column-credential-guard.md) (Proposed; PR pending owner/master release), migration 0273.** Content is not redacted (a description may be needed byte-exact); a write carrying a credential shape is REFUSED with `422 credential_in_content`, naming the field and rule labels, never the value. Same detector as ADR-0099/0102 (`scrubAuditText`, by reference; includes the vendored open-source pipelock pack). Sited as a third `createDb` wrapper, so imports and raw writes are covered. An admin may relax it (`content_credential_guard`, `settings_relax` step-up, audited). Existing rows are reported (`GET /v1/admin/content-credential-report`), never rewritten. The count was stale: the schema has **151** matching text columns, **84 guarded and 67 excluded by category**, pinned against `information_schema`. | Residuals: jsonb bodies (`config_versions.body` and six summaries) are not guarded (owner question in ADR-0233); ingested columns (MCP tool names/descriptions, registry entries, IdP display names) are not guarded; application-layer only; shape-based. |
| ~~**S-03**~~ | ~~**PM inbound webhooks had no replay protection.**~~ **CLOSED 2026-11-07 ([ADR-0010 amendment](../decisions/0010-pm-inbound-sync-webhooks-plus-read-through.md), migration `pm_webhook_deliveries` (pending, numbered at merge)).** Per-connection delivery record (body hash, plus the provider delivery id) answers a duplicate 200, audited and unprocessed; Linear and generic signed timestamps within 300 s; the static header and the legacy hash fallback removed. Review of #717: providers that sign no timestamp (Jira, monday, ADO, Asana) also need an in-body creation time within 7 days. | **Follow-ups:** ~~(a) move the OUTBOUND generic contract to the timestamped signature (`<ts>.<body>`) so receivers can apply the same window~~ **built 2026-11-14 ([ADR-0010 amendment](../decisions/0010-pm-inbound-sync-webhooks-plus-read-through.md)): one shared signer, body-only signature removed**; (b) Jira/monday URL-token rotation rides the G6 rotate route on #605 (HOLD; its ADR is not yet on `main`) — until it merges, rotation is delete and re-create. |
| **S3** | **No real release keypair.** ADR-0041's update-bundle verifier and ADR-0052's license verifier both pin a **dev** public key whose private half was not retained. **Runbook and tooling PREPARED 2026-11-15 ([ADR-0324](../decisions/0324-release-key-ceremony-and-release-verification.md)):** 2-of-3 offline root keys sign a keyring statement authorising the release signing key; `verify-release.sh` (signature + SBOM + SLSA provenance, offline); `release-ceremony.sh dry-run` proves it with throwaway keys; CI builds only unsigned candidates. | **Owner:** run the ceremony per [docs/ops/RELEASE_KEY_CEREMONY.md](../../docs/ops/RELEASE_KEY_CEREMONY.md) parts 2-5, retire the dev key in the same change, publish the root fingerprints out of band. |
| **S4** | Deferred by owner decision, still open: SAST/SCA/secret-scanning in CI (D3), third-party pen test (D4), WAF/DDoS at the edge (D5), HSM/FIPS option (D7). **2026-10-02 ([ADR-0167](../decisions/0167-security-review-batch.md), SEC-02/CFG-05):** `@xmldom/xmldom` is pinned to 0.8.15 by a root `pnpm.overrides` entry — the ONE runtime-reachable HIGH advisory in `pnpm audit` (9 open advisories on 0.8.13, incl. quadratic parsing, under the auth-exempt SAML ACS); node-saml 5.1.0 / xml-crypto 6.1.2 declare `^0.8.10`, so the pin is in range. Remove the override once they raise their own floor. The remaining HIGHs (fastify schema/URL, drizzle identifier escaping, fast-uri, ip-address, js-yaml, react-router) were each traced to an unreachable or dev-only path; the `pnpm audit --audit-level=high` CI gate stays deferred with D3 until that upgrade batch lands, because it would fail today on advisories that do not apply. | ENTERPRISE_READINESS_PLAN Bucket 3 |
| ~~**S-02**~~ | ~~**Published dev secrets are accepted unless a deploy signal is set, and the public compose profiles set none** (2026-11-07 whole-build review, high).~~ **CLOSED by PR #728 ([ADR-0167 amendment 2026-11-07](../decisions/0167-security-review-batch.md), no migration).** The published bootstrap token and data key boot only on a loopback-only listener, or with `REGULAIT_ALLOW_DEV_SECRETS=1` (a banner and an audit row); an https non-loopback `REGULAIT_PUBLIC_URL` is a deploy signal; the base compose forwards `REGULAIT_HSTS`; the bootstrap credential retires once an active admin exists (audited, `REGULAIT_BOOTSTRAP_AFTER_ADMIN=1` relaxes it); minting an API key for another user is an `identity_manage` step-up. | `apps/gateway/src/dev-secrets.ts`, `auth.ts`, `app.ts`, `boot.ts`, `docker-compose.yml`; tests `dev-secrets-s02.test.ts`. |
| **S7** | **Postgres row-level security is not enabled** (owner, 2026-10-24: post-demo backlog, #453 comment 6390166382). No migration enables RLS; each deployment is single-tenant with one org ([ADR-0041](../decisions/0041-byoc-primary-motion.md)) and tenant scoping relies on the gateway's object-level checks. Item 14 of the [ADR-0200](../decisions/0200-engineering-best-practice-guidelines.md) security checklist asks for RLS on tenant-scoped tables as defence in depth; [ADR-0060](../decisions/0060-tamper-evident-audit.md) lists it as a follow-up. | **In progress (2026-11-06): [ADR-0234](../decisions/0234-postgres-row-level-security.md) (Proposed).** The inventory found no org or tenant key, so RLS is keyed on the authenticated principal. Batch 1 (migration 0272: the `regulait_app` role, the transaction layer, users, auth_mfa_pending, approvals, audit_log, the measured cost) merged in #682; batch 2 (migration 0313, request-scoped adoption in the gateway) merged in #700; batch 7a (a named scope for every path with no principal: `system_task`, `credential_request`, `public_ingest`, `bootstrap_admin`) and 7b (requests on the install-generated per-database `regulait_runtime_<database>` login, boot refusal of a privileged login with an audited dev opt-in, the owner-only `audit_retention` prune, the demo journeys on the runtime login) are open as two PRs; batches 3-6 (the remaining tables) follow; `model_drift_ingest_credentials` (ADR-0223 amendment 1, looked up by token hash before any principal exists) belongs in the `public_ingest` scope with the `auth_mfa_pending` shape (FORCE RLS). Not demo-blocking. |
| **P-01** | **Pillar 1 is uniform only for MCP** (whole-build review 2026-11-07, P-01 high, with S-05 and S-06). Approval rules, governance rate limits and Cedar ABAC apply to MCP tool calls only; model calls are allow or deny with model rate limits off by default; connectors have no governance rate limit; A2A never calls the policy kernel (no kill switch); connector and A2A calls may run unattributed. | **In progress (2026-11-07): [ADR-0251](../decisions/0251-one-governed-decision-core.md) (Proposed), lane `builder/gov-core-unify`.** One `governedEvaluate` core for every call type, default deny, error is deny; slices connector, model, A2A, then ABAC v5 after #707. ARCHITECTURE.md corrected. Slices 1-3 built on #715; remaining: ABAC v5 actions (after #707), an approval queue for model and A2A calls (they refuse on a matching rule until then), admin routes with step-up and audit for `resource_approval_rules` and `resource_rate_limits`, and hard (reserved) rate-limit windows (soft under concurrency today). |

---

## 2b. Product gaps found by a market comparison — post-demo backlog (owner, 2026-10-26)

The owner put these on the backlog after RegulAIt was compared with a governance product for employees' AI tools
(#453 comment 6416122421). Neither is demo-blocking, and neither is built before 2026-11-03. Each needs its own ADR.

| # | Gap | What it would take |
|---|---|---|
| **P1** | **On-device enforcement.** Endpoint coverage only discovers: the agentless MDM/EDR inventory import and a read-only endpoint agent ([ADR-0195](../decisions/0195-shadow-ai-active-discovery.md), [ADR-0197](../decisions/0197-demo-2026-11-01-plan-and-owner-decisions.md)). Nothing on an employee's machine blocks an unapproved model endpoint or MCP server. Calls through the gateway are governed; calls that bypass it are only discovered. | A signed, MDM-deployable client that enforces the same per-user policy locally: block unapproved model hosts and MCP servers, and steer AI tools to the gateway's single governed endpoint. It needs signed policy pulled from the control plane, tamper reporting into the audit chain, and an honest offline mode. Search for open-source endpoint-policy components first (ADR-0176). **Plan (owner, 2026-11-07):** a clean-room build in `agents/endpoint/`, informed by the [DefenseClaw comparison](../reviews/2026-11-07-defenseclaw-comparison.md) (option (c)); DefenseClaw itself is not embedded. Its ADR comes first. Until then, P37 ingests DefenseClaw for customers who already run it. **Slice 1 built, default off ([ADR-0298](../decisions/0298-on-device-enforcement.md), 2026-11-14):** a Claude Code `PreToolUse` hook (`regulait-agent hook claude-code`) that allows MCP tool calls only to policy-approved servers from accepted definition sources, from an Ed25519-signed, time-bounded policy, and fails closed. The policy keyring is empty until the SD4 signer lands. **Slice 2 built, default off ([ADR-0330](../decisions/0330-hook-adapters-cursor-copilot-codex.md), 2026-11-15):** adapters for Cursor (`beforeMCPExecution`, fail closed with `failClosed`), GitHub Copilot CLI (`preToolUse`; no MCP server identity in its contract, so non-built-in tools are denied in enforce mode) and Codex (`PreToolUse`; server from the tool name only, and errors fail open), behind the same decision and signed policy, with an optional per-agent mode. Next: decision audit, tamper reporting, version checks, governed add-on removal, and a proxy slice for model hosts. |
| **P2** | **A live, synced context graph.** Shared Projects ([ADR-0011](../decisions/0011-shared-projects-on-one-project-entity.md), pillar 4) hold a governed context store with provenance, but nothing continuously ingests people, customers, tickets and documents from the source systems into one graph that agents can query. | Incremental sync from the existing connectors and PM, git and identity integrations into a graph. Every node and edge carries its source's access control, and queries are filtered by the caller's per-user entitlements, so a graph never widens what a user could already read. Provenance and retention follow the compliance cascade. Use an existing open-source graph or index store rather than a hand-built one (ADR-0176). |


## 2c. Gaps found by a wider market review and a gateway re-check — post-demo backlog (owner, 2026-10-27; P14–P17 added 2026-10-29)

The owner added these after two reviews (#453 comment 6430632046): a 30-product review of AI-governance tools, and a fresh
comparison with an API-gateway product. The vendor findings come from public material only and were not tested hands-on.
None is demo-blocking, nothing is built before 2026-11-03, and each needs its own ADR. Open source is checked first for each
item (ADR-0176). An open-source scan on 2026-10-26 named candidates; each still needs an osv-scanner pass on the exact
version before it is pinned.

| # | Gap | What it would take |
|---|---|---|
| **P3** | **Ranked actions and an explainable score.** *Org-wide estimate, objective cards and ranked actions built in [ADR-0214](../decisions/0214-posture-estimate-and-ranked-actions.md) (2026-10-30); the per-asset score (agents and use cases) is built in its 2026-11-07 amendment, API only; the per-asset UI is requested from the Governed Designer on #453.* The [ADR-0082](../decisions/0082-inventory-and-posture.md) posture report already covers pack coverage, open risks, red-team, evals, audit anchoring, governance activity over a 30-day window, and spend against budget for the current month. It does not rank what to fix first or give one score. | Objective cards with an outcome metric, a ranked action list with a link to fix each item, and one score per asset and per organisation whose weights an admin can open and read, so the score always explains itself. Builds on the ADR-0082 report. |
| **P4** | **A supplier-facing portal.** [ADR-0084](../decisions/0084-vendor-ai-risk-portal.md) already runs a versioned assessment workflow per vendor and records the vendor's answers as attributed attestations against pack controls. A platform user types in what the supplier sent, because no external sign-in surface exists. | A scoped portal where a supplier signs in and submits evidence against the applied framework directly, plus a builder for custom questionnaires. Supplier access is default-deny, scoped to one vendor and expires (ADR-0180). Results flow into the existing ADR-0084 attestations and approvals. **In build (2026-10-30, `builder/p4-supplier-portal`, [ADR-0221](../decisions/0221-supplier-portal.md), migrations 0256-0257): first slice delivered behind a default-off setting; follow-ups (e-mail links, a scanner behind the hook) listed in the ADR. Supplier MFA: built, [ADR-0240](../decisions/0240-external-portal-mfa.md) (2026-11-07, migration `external_portal_mfa`; the screens are with the Governed Designer).** |
| **P5** | **Framework content imports and a wider regulatory feed.** [ADR-0158](../decisions/0158-regulatory-intelligence-impact.md) already ships a curated regulatory feed joined to the organisation's active packs and use cases. Control text in compliance packs is still typed by hand, and the feed is curated by hand. | Versioned imports from public-domain and permissively licensed sources: MITRE ATLAS, the NIST AI RMF Playbook data and OSCAL catalogs. Add a feed that is not curated by hand, and packs for US state laws. Extends ADR-0158. Content licensed share-alike or non-commercial is cited by ID only. |
| **P6** | **AI-drafted vendor questionnaire answers.** [ADR-0149](../decisions/0149-governed-intake-assistant.md) already lets a model draft the use-case intake narrative through governed dispatch, labelling each section's source, and the [ADR-0056](../decisions/0056-ai-governance-copilot.md) copilot proposes configuration changes. The vendor questionnaire in [ADR-0084](../decisions/0084-vendor-ai-risk-portal.md) is deliberately not prefilled by any model, so a person reads each supplier document and types the answers. | Draft vendor questionnaire answers from the documents a supplier provides, the same way ADR-0149 drafts intake: governed dispatch, each answer's source and reasoning shown, accept or edit per answer, and a human sign-off. Lifting the ADR-0084 rule is part of this item's ADR. Separately, the template comments in `apps/gateway/src/use-cases.ts` that still say intake is "not pre-filled by any model" are stale after ADR-0149. **In progress (2026-10-30):** [ADR-0213](../decisions/0213-vendor-questionnaire-drafts.md), lane `builder/p6-vendor-drafts` — governed, source-labelled drafts behind a default-off setting; the ADR-0084 rule is narrowed there. |
| **P7** | **Trained runtime detectors.** The [ADR-0042](../decisions/0042-guardrail-engine.md) detectors are heuristic, and fairness under [ADR-0045](../decisions/0045-model-risk-management.md) is a declared slot rather than a measurement (§3). | Run permissively licensed models and libraries behind the existing external-scorer shim: a PII recogniser, an injection classifier and a harm and groundedness model. Each runs air-gapped with its weights baked into the image. Fairness metrics come from a permissively licensed library once the owner settles scope (P13). **First slice built ([ADR-0220](../decisions/0220-trained-runtime-detectors.md), lane `builder/p7-trained-detectors`, 2026-10-30):** the PII recogniser, injection classifier and harm classifier, opt-in per organisation, at every enforcement site, fail closed, with a reference service in `agents/trained-detectors/`. Still open: groundedness at run time, an ONNX image and a CI build of it, the owner decision on the transitive licences in its `THIRD_PARTY.md`, and trained detectors in the tuning sandbox and training-corpus scan. |
| **P8** | **One policy language. Slice 1 BUILT ([ADR-0239](../decisions/0239-cedar-consolidation-and-relationship-store.md), `builder/p8-cedar-consolidation`): rate limits evaluate on Cedar; `REGULAIT_RATE_LIMIT_EVALUATOR=legacy` and `legacyRateLimitEvaluator` are removed in the next release. Next: slice 2 (approval-rule match, batched into one Cedar call); data scope after a typed argument model. Zanzibar store not adopted (membership is flat); OpenFGA if it becomes recursive.** ABAC already evaluates on `@cedar-policy/cedar-wasm` in `packages/policy-kernel`, but allow-lists, approval rules and rate limits are still hand-written evaluators. Team and Shared Project membership is stored in tables ([ADR-0011](../decisions/0011-shared-projects-on-one-project-entity.md)) but not evaluated by a relationship-based engine. | Assess moving the remaining rule types onto the Cedar engine already in use, keeping every existing test. Evaluate a relationship-based store (Zanzibar model) for pillar-4 membership, used alongside Cedar rather than instead of it. |
| **P9** | **Wider discovery sources.** [ADR-0195](../decisions/0195-shadow-ai-active-discovery.md) scans repos, clouds and machines. It already covers the three clouds' native ML services, but not SaaS apps, identity-provider app grants or standalone ML platforms outside those clouds. Findings already have an admin disposition, and a finding can be registered as a use case. | Add those sources as read-only, default-deny scanners that feed the existing finding lifecycle. Assess whether reconciling a finding into the asset inventory, not only into a use case, needs its own step. **In progress (2026-10-30, `builder/p9-discovery-sources`, [ADR-0235](../decisions/0235-wider-discovery-sources.md)):** SaaS inventory API, Entra ID app consents and MLflow-compatible platforms, each behind a default-off switch; the assessment found no separate inventory step is needed (follow-up: link a finding to an existing use case). |
| **P10** | **Agent-to-agent protocol.** Pillar-7 workers talk only through our own orchestrator, with no A2A support. | Govern A2A calls at the same interception point as MCP: the per-user entitlement check, cost attribution and audit. Use the permissively licensed A2A SDK. **First slice built 2026-10-30 (ADR-0219, migration 0253, `builder/p10-a2a-governance`):** default-off setting; admin registry, credential and per-person grants; one governed call with the grant, lead ceiling, guarded egress, cost row and audit. The project budget gate and the project PII mode were added after review. Orchestration wiring, reply-side PII and guardrails, streaming and tasks, and role grants are follow-ups (ADR-0219). |
| **P11** | **MCP server bundling.** Admins approve MCP servers one at a time. | A governed bundle of MCP servers and tools that can be granted as one unit, still bounded by each user's allow-list. Check what role-bundled grants already cover before building. **Built 2026-11-07 (ADR-0236, migration `mcp_bundles`, `builder/p11-mcp-bundles`):** roles already covered per-user tool bundles, so the slice adds what was missing: team holders, one versioned unit shared across users, roles and teams, governed versions (append-only, compare-and-set, step-up to add a tool) and a default-off switch. Enforced by the kernel's `bundle-tool-allow-list` rule at the role tier through `loadEntitlements`; a person's own revocation always wins. Scope tiers (read < write < dangerous; design reference: the Gravitee APIM MCP server, ideas only, no code) are built: grants default to read, and a dangerous tool held through a bundle always pauses for the bundle's approver. Open: the owner's reading of "bounded by each user's allow-list" (ADR-0236), the bundle editor UI (#453), SoD holdings and certification campaigns for bundles, **dynamic lazy tool-loading** (a list/describe/execute meta-surface, pillar 6; ADR-0236 follow-up), and a per-bundle usage view. Compared with Lunar MCPX, AISIX and MetaMCP as design references; none fits as a dependency (ADR-0236 §5a). |
| **P12** | **Gateway parity items.** | (a) Native adapters for third-party guardrail providers on top of the scorer shim. **(a) built 2026-11-07 (ADR-0237, pending migration `guardrail_vendor_adapters`, `builder/p12a-guardrail-adapters`):** OpenAI Moderation, Azure AI Content Safety and Lakera Guard adapters; off by default, step-up to enable, air-gapped refuses, every call attributed and audited; UI on #453. (b) Pricing by modality (text, image, audio) in cost attribution. (c) Rate limits per model; today they are keyed on user, role, team or fleet and on server or tool. (d) OAuth token exchange: **built (ADR-0238, pending migration `upstream_token_exchange`, branch `builder/p12d-token-exchange`).** The existing `oidc-provider` endpoint is inbound only; added the outbound exchange for down-scoped, per-call upstream tokens on MCP and connector calls (off by default, step-up, default-deny per action). Open: its admin UI (#453) and the ADR's follow-ups. |
| **P13** | **Scope questions for the owner.** These need a product decision before any ADR. | Four questions: fairness and bias testing; drift and explainability for classical (non-LLM) models; privacy operations and consent-based limits on what customer data AI may use; and outward trust pages (a trust center, a per-system AI card and an auditor portal). **(a) fairness and bias testing: built in [ADR-0222](../decisions/0222-fairness-testing.md) (migration 0271, PR from `builder/p13a-fairness`), default-off; follow-ups listed there.** **(b) drift and explainability: first slice built on `builder/p13b-classical-drift` ([ADR-0223](../decisions/0223-classical-model-drift-explainability.md), migration 0281), held for review; follow-ups in the ADR. Tracked follow-up (security review, #628): a scoped, write-only ingestion credential per monitor; until it lands, pipelines push summaries with an admin API key.** **(c) privacy operations: first slice built on `builder/p13c-privacy-ops` ([ADR-0224](../decisions/0224-privacy-operations-consent-limits.md), migrations 0251–0246): records of processing, data-subject requests with locate and erasure, and the processing limit at model dispatch behind a default-off setting. Connector and MCP paths, per-subject objection enforcement and the Organization page control are its listed follow-ups.** |
| **P13 (d)** | **Outward trust pages — BUILT (owner yes 2026-10-30, #453 c6527069781).** | [ADR-0225](../decisions/0225-outward-trust-pages.md), migration 0247, `builder/p13d-trust-pages`: public trust centre, AI system cards from the register, auditor portal (single-use link, scoped, audited), off by default. Follow-ups in the ADR: sending the link from the product, consolidation with the P4 supplier portal (begun: the second factor is shared). Auditor MFA: built, [ADR-0240](../decisions/0240-external-portal-mfa.md) (2026-11-07, migration `external_portal_mfa`; the screens are with the Governed Designer). |
| **P14** | **Signature checks on model files.** Uploaded model artifacts ([ADR-0187](../decisions/0187-batch5-sidecar-engines.md)) are stored by sha256, which identifies a file but does not prove where it came from. Signing exists only for RegulAIt's own release images and SBOM, and the AI-BOM snapshot signature covers the snapshot, not the model. | Verify model signatures at upload and before serving, following the OpenSSF model-signing format through a permissively licensed library. Air-gapped installs need a key-based or private-transparency-log mode. Record lineage from a repackaged or derived file back to its parent artifact. |
| **P15** | **Unverifiable models as a blocking risk.** The model-file scanner ([ADR-0187](../decisions/0187-batch5-sidecar-engines.md)) only records a result that a model card can cite as evidence. A scan result never blocks dispatch or the model-risk check, never opens a risk entry, and the risk register has no supply-chain category. | Make an unsigned, unscanned or unsafe-format artifact a default-deny condition at the model-risk check, which an admin can relax with an audit record (ADR-0180). Open a risk entry automatically, with an owner, under a new supply-chain category. |
| **P16** | **Automatic re-testing after a model change.** Today a new or fine-tuned version is caught in two ways. A model or configuration change counts as certification drift, and by default (`mrmEnforced` and `mrmStalenessRecertEnabled`, ADR-0181) drift forces a new human sign-off before dispatch, on the same 409 path as [ADR-0045](../decisions/0045-model-risk-management.md) expiry ([ADR-0086](../decisions/0086-model-card-autofill.md) §3 follow-up, an org may turn it off). A served model that differs from its card's pinned version also raises a high alert that blocks deploy ([ADR-0175](../decisions/0175-document-study-build-now.md) decision 9). Nothing re-runs evals or red-team for the new version: the eval-drift and red-team sweeps only repeat pairs a human chose. Merging and quantizing are not tracked as version changes. | When a model version, fine-tune, merge or quantization changes, queue the required eval and red-team classes for its risk tier against that version automatically, and attach the results to the recertification. Record merge and quantization as lineage events. |
| **P17** | **Full risk treatment.** A risk can be open, mitigating, accepted or closed (`packages/shared/src/risks.ts`). Risk management standards also expect "transferred" (for example, to insurance or a supplier contract) and "avoided" (the use stopped). | Add transferred and avoided treatments, each with required evidence (the contract or the decision that stopped the use) and an owner, recorded through the existing acceptance and audit path. A database migration is needed, written by hand. |

---

## 2d. Coverage check against an AI governance frameworks map — post-demo backlog (owner, 2026-10-31)

On 2026-10-31 the owner shared a one-page map of AI governance frameworks and asked for it to go into future work. The map
groups the laws, standards, roles and controls behind enterprise AI governance. Its nodes are listed below so this item
does not depend on the image. Nothing is built before the demo. The first step is a check of how far the product
already covers each node, and that check feeds the lanes.

| # | Gap | What it would take |
|---|---|---|
| **P18** | **No node-by-node coverage check against a full governance framework map.** Packs, controls and roles have grown ADR by ADR. Nobody has checked them against one complete map of the field, so coverage gaps and overlaps are not visible in one place. The map's nodes are listed after this table. | **Step 1, an audit (Codex, markdown only, ADR-0227):** for each node, record built / partial / missing, with the evidence (ADR, file, pack ID) and, for gaps, a one-line scope. Record it under `internal/reviews/`, with no new claims of compliance or certification. **Step 2, the master:** turn confirmed gaps into lanes, each with its own ADR. Use the order of ADR-0176 open-source-first imports first, then packs, then controls. Content licensed share-alike or non-commercial is cited by ID only (as P5). **Step 1 done 2026-11-07:** [internal/reviews/2026-11-07-p18-framework-coverage.md](../reviews/2026-11-07-p18-framework-coverage.md) (57 nodes: 16 built, 21 partial, 20 missing; ranked lanes A1–A5, B1–B8, C1–C6 for step 2). |

**Map nodes to check:**

- **Regulation:**
  - AI-specific laws:
    - the EU AI Act: prohibited practices, high-risk systems, transparency obligations and general-purpose AI models;
    - other jurisdictions: South Korea's AI Basic Act, Japan's AI Promotion Act, China's generative AI measures and the
      Council of Europe AI Convention.
  - Related laws:
    - privacy: GDPR, CCPA, India's DPDP Act and Brazil's LGPD;
    - sector rules: financial model risk, medical devices, hiring and employment, and consumer protection.
  - Cyber and resilience: NIS2, DORA and the Cyber Resilience Act.
- **Standards:**
  - ISO/IEC 42001 (management system), 23894 (risk management), 42005 (impact assessment) and 22989 (terminology);
  - the NIST AI RMF 1.0 (Govern, Map, Measure, Manage) and its Generative AI Profile;
  - principles: the OECD AI Principles, UNESCO AI Ethics and the G7 Hiroshima Code;
  - AI security: the OWASP LLM Top 10, the OWASP Agentic Top 10 and MITRE ATLAS.
- **Roles:**
  - EU AI Act operators: provider, deployer, importer and distributor;
  - in the organisation: AI governance board, data protection officer, model owner, chief AI officer, CISO and
    internal audit.
- **Controls:**
  - AI inventory;
  - risk assessment: risk tiering and impact assessment;
  - model assurance: evaluations, bias testing and red teaming;
  - data controls: classification, lineage, DLP and retention;
  - monitoring and audit: logging, audit trail and incident response;
  - human oversight;
  - agent controls: agent identity, least privilege and tool permissions.

## 2e. SAP agents and SAP Joule — PRIORITY post-demo backlog (owner, 2026-11-03)

The owner put these at the top of the post-demo backlog on 2026-11-03. P19 and P20 are prioritised together. Each needs
its own ADR, and open source is checked first (ADR-0176).

| # | Gap | What it would take |
|---|---|---|
| **P19** | **SAP business agents.** Agents call SAP business APIs through MCP under governance. The first is Sales Order create (`API_SALES_ORDER_SRV`); after it, anything SAP exposes as an API. regulAIt-ABAP ships development (ADT) tools today, but no business-API write tool. | regulAIt-ABAP: <ul><li>land #78 and #79 after the BTP smoke test, so writes, free SQL and transport writes are off by default;</li><li>add narrowly scoped business tools on its plugin framework, starting with `create_sales_order`, each with an idempotency key;</li><li>add principal propagation through the gateway and the BTP Destination service.</li></ul> Gateway: <ul><li>an approval rule on every SAP write tool (quorum, requester excluded);</li><li>rate limits and a project budget on those tools.</li></ul> |
| **P20** | **SAP Joule agents as governed remote agents.** SAP exposes Joule agents to third-party clients through its Agent Gateway over A2A (inbound GA, October 2026): ARD discovery, an AgentCard per agent, an OIDC agent identity in SAP Cloud Identity Services, and a client-credentials token for discovery. Invoking an agent needs a user-bound token, and the agent acts within that user's SAP authorisations. RegulAIt already governs A2A remote agents ([ADR-0219](../decisions/0219-a2a-governance.md)), but two gaps block Joule. First, the client accepts only JSON-RPC cards, and SAP's gateway is reported as A2A 0.3.0 over HTTP+JSON. Second, credentials are a single static header, with no per-user token. | Additions to `a2a.ts`: <ul><li>per-user OAuth: client credentials for discovery, and an RFC 8693 token exchange per call, as a new credential kind stored like the others;</li><li>the A2A HTTP+JSON binding, after checking whether `@a2a-js/sdk` supports it;</li><li>an ARD catalogue import, so admins can register the agents the customer's ACL allows.</li></ul> Customer side: <ul><li>register RegulAIt in SAP for Me as an "Agent Gateway Consumer";</li><li>run SAP's identity, trust and ACL formations;</li><li>federate users through an IdP that SAP trusts.</li></ul> Later, the reverse direction: Joule calling RegulAIt agents ("bring your own agent") needs an A2A server endpoint, which RegulAIt does not have, and SAP's outbound A2A is still on its roadmap. Sources: SAP Architecture Center, [Agent Gateway A2A news (2026-10-27)](https://architecture.learning.sap.com/news/2026/10/27/a2a-agent-gateway-interoperability) and [A2A and MCP at SAP](https://architecture.learning.sap.com/docs/ref-arch/76ec36). |

## 2f. Design references from the Gravitee open-source review (owner, 2026-11-07)

The owner had the 220 public `gravitee-io` repositories reviewed for reuse. None can be adopted as a dependency or
sidecar: the useful parts are Java plugins that run only inside Gravitee's own gateway, and its AI, MCP and A2A proxy
layer is an Enterprise Edition feature. Four are taken as **design references only** (ideas cited, no code copied). Two of
them went straight into running lanes: prompt-guard windowing and thresholds into P12(a), and read / write / dangerous
tool tiers plus lazy tool-loading into P11. The other two are new items:

| # | Gap | What it would take |
|---|---|---|
| **P21** | **A configurable usage extractor for every provider.** Cost attribution reads token counts through per-adapter code, and modality pricing ([ADR-0212](../decisions/0212-modality-pricing-and-model-rate-limits.md)) only works where an adapter reports a modality split. A new or custom provider cannot be priced without a code change. | An admin-defined mapping from a provider's response (JSON pointers) to text, image, audio and cached input and output token counts. It feeds the existing pillar 5 attribution and ADR-0212 modality pricing, validated and bounded, with a sample-response test before activation, and audited. Reference: `gravitee-io/gravitee-policy-ai-prompt-token-tracking` (Apache-2.0, Java; its custom JSON-pointer extractor covers text tokens only). Extend it to modalities and cached tokens. |
| **P22** | **A Kubernetes operator for BYOC installs.** Pillar 3's BYOC mode is deployed from Terraform and container images, with no declarative, in-cluster way for a customer to run and upgrade RegulAIt. | An operator with CRDs for a RegulAIt deployment, covering version, mode (byoc / air_gapped), the data-key reference, backup policy and egress posture. It reconciles toward the signed update bundle (ADR-0041) and reports drift (pillar 3). Air-gapped: no image pulls outside the customer registry. Reference: `gravitee-io/gravitee-kubernetes-operator` (Apache-2.0, Go) for CRD shape and reconcile design. Use an established operator framework (ADR-0176). Post-demo, needs its own ADR. |

## 2g. AI security tools from the 2026 roadmap scan (owner, 2026-11-07)

The owner approved these on 2026-11-07. Each needs its own ADR, and open source is checked first (ADR-0176).

| # | Gap | What it would take |
|---|---|---|
| **P23** | **Cisco mcp-scanner and skill-scanner as offline admission engines.** MCP manifests are scanned only by our own in-process rules, and builder skills (SKILL.md) by the ADR-0175 A6 rules; no external engine scans either supply-chain surface. | [ADR-0242](../decisions/0242-mcp-and-skill-scanner-engines.md). **Phase 1 built (this PR):** both engines registered (kind `admission_scan`, off, no digest); hash-locked images with baked rules, an offline driver that builds only local analyzers and refuses cloud keys, and an in-image no-network smoke scan; yara-python built without the EOL OpenSSL its wheel bundles; GPL pcodedmp excluded; verdicts in `admission_engine_scans` (pending migration `admission_engine_scans`), folded into the MCP and skill admission states and audit, fail closed. **Phase 2:** the runner stage and `subject` target, queueing at sync/save/re-scan, publish and lock, UI (#453). Five owner questions in the ADR. **Owner scope added 2026-11-07 (ADR-0242 §7):** anthropics/skills corpus measured (SKILL.md 18/19 pass; bundles 10/19 held); ATR 3.5.6 already ships inside skill-scanner; follow-ups: ATR 4.3.0 + ATLAS/OWASP ids + ATR on MCP tools, SKILL.md frontmatter validation at import, offline OSV at MCP admission, any new skill channel (e.g. Dart `skills` CLI) must create a `builder_skills` row. |
| **P24** | **OWASP compliance pack content.** No pack mapped the OWASP MCP Top 10, and the OWASP LLM Top 10 had no pack (only the 2025-numbered evaluator vocabulary) while the 2026 edition renumbers it. | **CLOSED by [ADR-0243](../decisions/0243-owasp-mcp-and-llm-2026-packs.md) (2026-11-07):** `owasp-mcp-top-10@1`, `owasp-llm-top-10@1` (2025) and `@2` (2026), cited by ID only. Open: the CSA AICM is not shipped (licence); the MCP list is a beta (final list → `@2`); the evaluator catalog's `owasp:llm:NN` ids stay on 2025 numbering; console labels for the two frameworks (UI, #453). |
| **P25** | **Measured injection-detector baselines.** The heuristic and trained prompt-injection detectors had no recall or false-positive numbers on public benchmarks. | **Built (ADR-0244).** NotInject, InjecAgent (sampled) and AgentDojo v1 vendored as pinned snapshots, a JailbreakBench sample, plus our own 100 web-agent scenarios (WASP categories, clean room); CI gates the heuristic at a 2-point tolerance, the trained classifier is measured offline. Left: HackAPrompt (owner to accept its gate), AgentDojo's task-dependent attacks, gating the trained classifier once its image builds in CI. |
| **P26** | **Two more red-team engines: Spikee (indirect prompt injection) and PyRIT (multi-turn attacks).** garak and promptfoo cover single-turn probes; nothing covered payloads hidden in documents or attacker-driven conversations. | [ADR-0245](../decisions/0245-spikee-pyrit-redteam-engines.md) (pending migration `spikee_engine_and_engine_retest`): Spikee built as an ADR-0187 sidecar engine, and the ADR-0217 re-test extended to engine runs. Left: **PyRIT's build** (designed in the ADR; partial work on `builder/p26-pyrit-wip`; two builder attempts were stopped by a content-safety filter), the first signed Spikee image publish (then an admin enables it after its self-test), the Engines-page UI (#453), and the ADR's open questions. |

## 3. Structural gaps — the ADR shipped, a named half did not

These are cases where an ADR is Accepted and genuinely working, but a specific clause is
**wired-but-inert** or **absent**. Each is stated in that ADR's own amendment.

| ADR | What is structural rather than behavioural |
|---|---|
| ~~**0048**~~ | ~~**Largest single gap.** Rule and compliance-profile *versions* store, activate and roll back — but the kernels still read their own tables, so the **shadow canary for rules evaluates nothing**.~~ **CLOSED by [ADR-0073](../decisions/0073-rules-engine-versioning.md) (migration 0084), 2026-08-09.** `governedEvaluate` overlays the **ACTIVE** version of every loaded `approval_rule`/`rate_limit`/`data_scope_rule` onto its row before the kernel is called, and `profilesForTags` does the same for `compliance_profile` — so activating and **rolling back** a rule version genuinely changes evaluation, proved end to end through the kernel. The **shadow canary genuinely evaluates**: the candidate runs through the kernel a second time and each sampled comparison is stored in `config_canary_observations` with both sides' effect/ruleId/full reason. Resolution is ONE indexed query per evaluation; an artifact with versions but no active one **fails closed** (`config-version-unresolvable` deny, or a real 409 in the compliance path). **`canaryIsLive` stays FALSE for rules on purpose** — it means "the canary SERVES", and flipping it would enforce a candidate deny on a share of real work; `canaryIsEvaluated` is the new predicate and is now true for all four rule types. **Residual, still open**: ~~`agent_config` is **still vocabulary-only**~~ **CLOSED 2026-08-22 (batch B1, ADR-0073 amendment, migration 0095)** — agent_config resolves at the dispatch core (model + list price) with a genuine SHADOW canary writing `config_canary_observations`, reported `shadow` everywhere; ~~the **ordinary rule-CRUD routes do NOT mint a version**~~ **CLOSED 2026-08-22 (same amendment)** — the ADR-0074 correction established no body-edit route ever existed, and batch B1 BUILT the surface honest-first: `PATCH /v1/rules/:kind/:ruleId` mints + activates through `applyRuleEdit` on a versioned rule (plain write on an unversioned one), and `DELETE /v1/rules/:kind/:ruleId` keeps the version history while demoting active/canary pointers to `retired` with `artifact_deleted` ledger entries. ~~**Still open**: the compliance-profile shadow is computed at READ time over the first 50 tagged projects and is never stored historically; the divergence is not yet fed to ADR-0059's blast-radius preview~~ — **both CLOSED 2026-08-23 (batch B8b, ADR-0073 amendment, no migration)**: the divergence read now WRITES THROUGH into `config_canary_observations` (dedup key = candidate × project × sha256 fingerprint of both effective bodies; re-reads write nothing — retested live; the 50-project cap stands, now visible in each row's detail; B7c's prune covers these rows with the live-canary guard unchanged), and `POST /v1/policy-simulations` + its GET surface recorded profile divergence as the named read-only field `complianceProfileCanaryDivergence` (byte-absent without recorded divergence — both legs retested live). Still open from this pair: the RULE canary's per-decision divergence is not on the preview (its own aggregation slice); ~~there is still **no pruning**; the FK-cascade rule-delete path still orphans pointers; and `usage_events` stamps only the PROMPT version~~ — **all three CLOSED 2026-08-22 (batch B7c, ADR-0073 amendment, migration 0102)**: `canary-observation-prune-sweep` (10th ADR-0064 job + manual door + org knob `canaryObservationRetentionDays`, default 90d) prunes OBSERVATIONS ONLY — `config_versions` are never pruned and a live canary's evidence is kept regardless of age (retested live: pruned=1, keptLiveCanary=1, versions intact, audited fact); `config_versions_retire_on_subject_delete()` AFTER DELETE triggers on the four rule tables + `agents` give raw-SQL/cascade deletes the exact route semantics, writing the activation ledger (deliberately not the hash-chained audit_log), retested live with a trigger-authored `artifact_deleted` entry; and `usage_events.agent_config_version_id`+`_version` stamp what SERVED (FK-free like the prompt stamp, NULL for unversioned, never the shadow candidate), retested live across a v3→v4 activation flip. New disclosed residue: pruning is age+canary-protection only — no per-artifact row cap. |
| **0042** | All four detectors are **heuristic rule sets, not classifiers**. Model-based and external tiers are interface-only and unwired. `semantic_dlp` sees declared markers and secret *shapes*, not scored sensitivity. Ships at `log` by default for exactly this reason. |
| **0045** | Bias/fairness is a **declared, evidenced slot — not a measurement** (needs a provider). Per-project MRM enforcement via the §8.3 cascade did not ship. |
| **0049** | The inline pre-dispatch acceleration gate is **not built**; ~~the framework cost floor is unit-tested but the gateway passes `null`~~ **CLOSED 2026-08-22 (batch B5, ADR-0049 amendment)** — `decideEnforcement` now receives the genuine ADR-0027 §9 floor, sourced per project from the SAME `complianceProfilesForTags` funnel the dispatch gate reads (`budgetEnforcement` block→'block', warn_only→'warn', none→null; untagged resolves with no query, byte-identical), proven by a block-tagged project whose `alert` policy is raised to `require_approval` on the real approvals queue with ruleId `spend-anomaly-enforced-framework-floor` while untagged and profile-less-tag controls stay alert-only; per-user baselines remain modelled-only (the evaluator computes project-level baselines — a separable, larger slice, left deliberately). |
| **0050** | Content-level lineage has **no cascade switch** (metadata only). Several node subtypes exist but nothing writes them. No rebuild-from-ledgers command. |
| **0052** | ~~Tier flags are correct and reported but **no feature reads them yet**~~ **PARTLY CLOSED 2026-08-22 (batch B5, ADR-0052 amendment)** — `sso_saml` and `scim_provisioning` are now ENFORCED at their enabling acts (`POST /v1/auth/saml-providers`, `POST /v1/scim/tokens`): 403 naming feature + tier + the flag reader's ruleId, audited deny, via `refuseIfFeatureNotLicensed` reading the same `featureEnabled` the status API reports — including the ABSENT state, which now refuses per the posture table ("every tier feature is closed") where it previously succeeded silently. ~~Still reported-only: `compliance_packs`, `advanced_orchestration`, `airgapped_mode`, `custom_model_providers`; still unwired expansion points: connector/MCP-server/model-provider/PM-connection creation (`enforcementPointsWired` on the status API lists the four live points).~~ **CLOSED 2026-08-22 (batch B7b, ADR-0052 amendment)** — all four flags enforce at their enabling acts (pack ACTIVATION / `POST /v1/runs/decompose` / air-gapped deploy-target creation / custom-provider creation; pack authoring and basic hand-authored runs stay open) and connector/MCP-server/model-provider/PM-connection creation are wired expansion-class; `enforcementPointsWired` reports **11** points. Retested live on an ABSENT license: four 403s naming feature + `license-absent-feature-closed`, audited; pack seeding and a basic run still succeed. Honest non-close recorded in the amendment: no §4 flag exists for connector/MCP/PM creation (adding tier-matrix features is a licensing-schema decision) `deploymentMode` is **still recorded, not enforced** — cross-checking it against the running mode is its own decision (what does a mismatched install DO?), named in the amendment rather than smuggled in. |
| **0053** | **One SDK language.** TypeScript only — Python/Go/Java are not built and not claimed. Route responses declare no schemas, so client response types are `unknown`. |
| **0054** | ~~The **PM project/work-item importer is not built**.~~ **Slice 4a built 2026-11-14 ([ADR-0289](../decisions/0289-pm-work-item-importer.md), migration `pm_work_item_import` (pending, numbered at merge)): dry-run-by-default, apply-what-was-previewed, linkage-only importer onto an Initiative, mock + generic webhook listing.** Still open: Jira/ADO/Linear/Asana/monday `listWorkItems` (slice 4b); linking a run node to an imported item instead of creating one (pm-sync follow-up). |
| **0055/0056/0057/0058** | Shadow-AI ingests **customer-supplied evidence only** (no traffic sniffing). *(Amended 2026-10-17 by ADR-0195: active, read-only scanning of code repos, AWS, GCP, Azure and user machines is decided; built in slices SD0-SD4, not yet shipped.)* The copilot's approved proposals are **not applied by anything** (no diff-applier). Red-team probes run once, not over repeated trials, and per-class gating presets aren't driven by the cascade. ~~Compliance packs don't auto-create a `compliance_profiles` row, so the §8.3 preset half is unwired~~ **CLOSED 2026-08-22 (batch B1, ADR-0058 amendment, migration 0096)**: a pack carries a `cascadePreset` as data and activation find-or-creates the profile — never overwriting an existing one — with the cascade proven enforcing end-to-end; red-team gating presets are still NOT shipped by packs, and the launch packs still carry `provenance.reviewedBy: null` — **no domain review**. |
| **0059** | Candidate is an **ABAC policy version only** — no `approval_rules`, `rate_limits` or role-grant deltas. |
| **0060** | S3 Object-Lock sink is **built but not wired** (`tamperResistant: false` is reported honestly). Measured ceiling: ~300–350 rows/s on the tip lock; concurrency does not help. |

---

## 4. One cross-cutting absence — CLOSED by ADR-0064 (2026-08-03)

**There is now an in-process scheduler.** [ADR-0064](../decisions/0064-in-process-scheduler.md)
replaced the six ad-hoc "an operator or cron must call this endpoint" disclosures with one
decision (migration 0076). All six are registered as jobs that **call the functions their
endpoints already call** — four sweeps were extracted out of their Fastify handlers rather than
duplicated, so there is exactly one implementation per sweep and the endpoints remain the
manual/on-demand door:

- ADR-0044 eval drift sweeps · ADR-0045 MRM expiry sweep · ADR-0046 SLA breach detection ·
  ADR-0047 report schedules · ADR-0049 spend evaluation · ADR-0057 red-team runs

External cron was rejected because ADR-0041 makes air-gapped the primary motion; a queue/worker
service was rejected for the second process to operate inside a single-tenant BYOC install. The
claim is a three-statement transaction taking `SELECT … FOR UPDATE` on the job's own row, so two
instances on one database cannot double-fire — proven with two schedulers, independent pools, a
counter reading exactly 1, and the loser recording a `skipped` run.

**What remains, and must be understood rather than fixed:**

- **It is OFF by default in every environment** (`REGULAIT_SCHEDULER=on` to enable). A fresh
  install still runs no sweeps until an operator opts in. The boot line, the admin page and every
  sweep endpoint's own response say so out loud, but an operator who reads none of them has the
  pre-ADR-0064 behaviour.
- **Timeliness is bounded by the box being up.** ADR-0032's nightly power-off means a sweep due
  inside the off-window simply does not run — it is picked up once, late, on the first tick after
  power-on. Catch-up policy is "once, late", deliberately.
- **It is not a job queue.** No fan-out, retry policy or per-item durability; a job that must
  outlive a deploy or run for hours needs a different mechanism, not a longer lease.
- **Two of the six cost money.** `eval-drift-sweep` and `redteam-sweep` dispatch models on every
  pass (hence a daily default, and scoped to pairs a human already chose). They run under the
  entitlements of the human who pinned the baseline / last ran the probe, and skip with a stated
  reason when that human is gone.
- **Two capabilities deliberately got NO job**: billing-period close (ADR-0051) and licence
  re-verification (ADR-0052). Cutting a period is a commercial act with an invoice on the other
  side of it. Their disclosures now say *why* rather than claiming no scheduler exists.
- **Escalation still notifies nobody** (ADR-0046's own gap, §3) — the SLA sweep detects a breach
  on time now; pushing it anywhere is still ADR-0061 territory.

The invariant that made all six survivable is unchanged and is now itself a test: MRM still
refuses a lapsed card at dispatch with the scheduler disabled entirely, and SLA breach is still
caught on read. **The sweeps buy timeliness, never correctness.**

---

## 5. Test-infrastructure debt

- **S20 — chat-to-dispatch: let a Teams/Slack message BE a governed agent turn. QUEUED, and it
  needs an authorisation decision before any code (opened 2026-09-19).** ChatOps today mirrors
  **approvals** and accepts **decisions**; it does not let a user converse with an agent from chat.
  The plumbing to do so largely exists — ADR-0061 already solved the two hard parts (**admin-managed
  identity binding**, because a chat user id is an *assertion* and a self-serve claim would let
  anyone bind to anyone; and **signature-verified inbound**, which already works for Teams) — and
  `conversations` already carries `projectId`, so a dispatch from chat would inherit that project's
  budget gate, PII cascade, compliance tags and cost attribution for free.

  **What must be decided first, not discovered later.** ADR-0061's fence exists because *a chat tap
  is not a re-authenticated session*; that reasoning binds harder here. Approving from chat is
  bounded by an approval that already exists and was already scoped. **Dispatching from chat spends
  real project budget and reaches real tools from a client we do not control.** Questions owed an
  answer: is chat dispatch opt-in per workspace (mirroring `allowFencedDecide`)? Is it refused
  outright for `block`-mode projects? Which agent does a bare message reach, and who chose it? Does
  a chat turn inherit the full entitlement set of the bound user, or a narrower one? Until those are
  answered this stays queued — building it first would decide them by accident.

- ~~**S17 — GitHub Copilot is invisible to shadow-AI discovery (opened 2026-09-19).**~~ **CLOSED 2026-11-14 (lane L10):** catalogue v2 already carried the Copilot API, proxy, origin-tracker and telemetry hosts (verified 2026-10-17); they were re-checked against the Copilot allow-list reference on 2026-11-14 and still match it, and `SHADOW_AI_CATALOG_V3` adds the documented cloud-session WebSocket hosts (`production-copilot-host*.webpubsub.azure.com`). Detection only, as below. Measured:
  `packages/shared/src/shadow-discovery.ts` carries **37 endpoint signatures**, and the only Copilot
  entry is `ep-microsoft-copilot-web` → `copilot.microsoft.com`, annotated in our own code as
  *"Browser usage, not an API integration."* **There is no GitHub Copilot signature at all**, so the
  IDE case — the one an enterprise actually cares about — is neither governed nor even *detected*.
  Small and cheap: add the signature(s) so it becomes visible on the Shadow-AI surface.
  **Do NOT take the hostnames from this entry — there are none here on purpose.** Whoever builds it
  must verify GitHub Copilot's real endpoints against current documentation or observed traffic
  rather than inheriting a guess; a wrong signature is worse than none, because it reports clean.
  Detection only — it does not make Copilot governable (see S18 and the enforcement ladder).

- ~~**S18 — document the Copilot-via-MCP path in `IDE_INTEGRATION.md` as a supported configuration
  (opened 2026-09-19).**~~ **CLOSED 2026-11-14 (lane L10):** written up as "GitHub Copilot (tool calls only,
  through MCP)" in `docs/product/IDE_INTEGRATION.md`, with the coverage-matrix row corrected. The framing below
  is kept, and GitHub's own enterprise MCP allowlist is described as GitHub's control, not ours. **No new code — this is documenting a capability that already ships.**
  `POST /mcp/:serverId` is a standard streamable-HTTP MCP endpoint, and GitHub Copilot supports MCP
  servers; pointing its MCP config at our proxy puts every tool call it makes through entitlement
  checks, data scope, approvals (ADR-0104/0105), project budget (ADR-0103), PII/guardrails and the
  audit trail. That governs what Copilot **does**, which is the strongest honest claim we have here.
  The write-up must keep `IDE_INTEGRATION.md`'s existing framing rather than soften it:
  - **It governs actions, not completions.** Copilot's model calls still go to GitHub's backend.
  - **`key_custody` — our cheapest non-bypassable rung — does NOT apply to Copilot.** That rung
    works by withholding raw provider keys; Copilot's credential is a **GitHub entitlement**, not a
    vendor API key the org issues, and it does not speak to an OpenAI-compatible endpoint that could
    be repointed. Only the `network` rung closes the completion path, and that is infrastructure at
    the customer's boundary, never product code.
  - A developer can remove the MCP server from their own config, so on the ladder this is
    `managed`/`voluntary` for the tools too unless the MCP servers themselves are only reachable
    through us.

- ~~**S14 — conversations hold a pasted credential verbatim**~~ **CLOSED 2026-09-19 by
  [ADR-0112](../decisions/0112-conversation-presentation-scrub.md)** — owner chose **option (c)**:
  stored faithfully, redacted at the presentation boundary. Three residuals carried forward:
  **(1) AT REST IS UNPROTECTED — the operator procedure for "someone pasted a key into chat" is
  still ROTATE IT.** A `pg_dump`, a restored backup or a `psql` session reads it in the clear; (c)
  stopped the API echoing it, it did not contain it. **(2)** `eval_results.output_text` — named by ADR-0111, not taken by ADR-0112 — was assessed
  and closed as **S22** by ADR-0115 (scrubbed at the API boundary; at-rest exposure retained, as for
  conversations).
  **(3)** the live `POST /v1/agents/:id/invoke` response echoes the current turn unscrubbed, by
  deliberate decision — it is the caller's own answer travelling back to the caller who just typed
  the input, persisting nothing and reaching no third party. Recorded alongside ADR-0111's 5b/5c so
  it is not re-found.

- **S22 — the eval surface held the credential. CLOSED 2026-09-19 by
  [ADR-0115](../decisions/0115-eval-result-credential-surface.md), no migration.** Probed with a
  synthetic key through a real eval run and a real red-team run. `output_text` held it verbatim and
  `detail` held it in the judge's verdicts — **both left faithful at rest** and redacted at the
  presentation boundary, because a red-team probe's purpose can be to prove the agent disclosed a
  secret and deleting the disclosure destroys the evidence. **`error` splits from them and is
  scrubbed at WRITE time**: an exception message can carry the credential that caused it and is
  never evidence of anything. Six read routes across three files were covered, including the
  `output_snippet` copies in `redteam_findings`/`redteam_probe_trials` and the model-card re-derivation.

- **S14 (original entry, superseded above) — conversations hold a pasted credential verbatim. OWNER DECISION (opened 2026-09-17,
  ADR-0111).** Proven with a row: `conversation_messages.content` (both the user turn and the
  assistant turn), `conversations.title` via `autoTitle`, and the compaction summary. **Deliberately
  not fixed** — scrubbing user chat content is a different contract from scrubbing operator prose,
  and getting it wrong is silent data loss where the product promises fidelity. ADR-0111's interim
  position scrubs **the observability copy, not the record**, which closes the egress path today at
  the stated cost that the two records of one turn now disagree. **The four options as recorded**:
  (a) leave it; (b) scrub like any other column, accepting fidelity loss; (c) scrub the read/export
  surfaces while storing faithfully; (d) detect-and-warn at intake without altering what is stored.

- **S15 — two error echoes, proven and ACCEPTED rather than closed (2026-09-17, ADR-0111).** zod
  `invalid_enum_value` returns the caller their own rejected value in `received`; a 409 `detail`
  interpolates a stored `name` the same caller can `GET`. Nothing persists either and no third party
  sees them, and the fix would put a scrub on every 400 in the product. Neither is claimed *safe* —
  they are recorded so the next reviewer does not spend the afternoon re-finding them.

- **S16 — no backfill, and no scrub-on-read (2026-09-17, ADR-0111).** Trace rows written before
  today still hold unscrubbed payloads, and the OTLP exporter will export them. Deliberate: the
  write is the chance, and rewriting historical observability data is a worse precedent than leaving
  it. An operator who needs the old rows gone must decide that themselves.

- ~~**S9 — 103 at-risk TEST sites still unswept, plus two unswept syntactic shapes**~~ **CLOSED
  2026-09-09 ([ADR-0108](../decisions/0108-test-side-unordered-reads.md)).** The "103" was a count of
  syntactic candidates, not of defects: instrumenting 145 of 148 sites and measuring them under the
  real shared-database condition showed **only nine can match more than one row**, six of which
  assert something true of every matching row. **Three fixed, all pinned rather than ordered.**
  **The finding that outranks the sweep**: two of those three tests were **vacuous, not flaky** —
  they pass while reading the wrong row (`credentials-keys` asserts `not.toContain(...)`, which a
  foreign row satisfies trivially). Original scope note retained below for the record.

- **S9 (original framing, superseded above) — 103 at-risk TEST sites, plus two unswept syntactic
  shapes (opened 2026-09-09, ADR-0107).** N2 swept production (19 fixed, 11 deferred to constraints) but deliberately stopped
  there. The remaining test sites cluster in `cost-import.test.ts` (9), `spend-monitor.test.ts` (8),
  `data-key-custody.test.ts` (7), `shadow-ai-adapters.test.ts` (7), and by table over `audit_log`
  (15), `shadow_ai_findings` (12), `imported_cost_lines` (11). Each is a latent intermittent of
  exactly the shape that has now bitten four times. **Separately**, the scan matched only
  `const [x] = await db.select()` and `.limit(1)`; **`.at(-1)`, `rows[0]`, `sql.raw` and
  `Promise.all` destructuring are unmatched** — and the `use-cases-eu-tier` flake was an `.at(-1)`,
  so that class is known real and known unswept. A follow-up batch owes both.

- ~~**S10 — eleven production sites want a UNIQUE CONSTRAINT**~~ **CLOSED 2026-09-09
  ([ADR-0109](../decisions/0109-deferred-unique-constraints.md), migration 0108)** — **nine added,
  two refused on evidence.** `data_key_state` needed nothing: ADR-0107's "singleton by convention
  only" was factually wrong, as migration 0075 already gives it a PK plus `CHECK (id='singleton')`.
  `backup_runs` was **refused because the constraint would break a governance decision** — see S11.
  Original entry retained below.

- ~~**S11 — `backup_runs` re-opens a miss while a restore is pending**~~ **CLOSED 2026-09-12
  ([ADR-0110](../decisions/0110-rescan-reopens-a-miss-and-the-preflight-runs.md), migration 0109)** —
  owner decided a re-scan **should** re-open. One row per finding; `missed`/`restore_proposed`
  re-open with the superseded proposal audited, `restored` does not; the constraint ADR-0109 refused
  is now added and proven to bite.

- ~~**S12 — the duplicate pre-flight is wired into nothing**~~ **CLOSED 2026-09-12** — one CI step
  after the suite, 10 checks enforced. **Residue: the step has never actually executed**, because
  GitHub Actions is exhausted for this repo; it was verified locally in all three exit states
  (clean 0 / blocked 1 / unreachable 2). Building it also found a defect in the script itself:
  `console.log` + `process.exit()` means Node's async stdout on a pipe could drop the output, so a
  blocked pre-flight could have failed CI with **no reason printed**. Fixed to `fs.writeSync`.
  **Correction 2026-10-03 (F01/F08 — a stale claim)**: "GitHub Actions is exhausted for this repo"
  and "the step has never actually executed" are no longer true and are withdrawn as present-tense
  statements. The `pull_request` workflow runs again: `.github/workflows/ci.yml`'s budget header was
  re-measured on 2026-10-02 from runs 37050080219 / 37045578961 / 37042881890, and run 37036782298
  at exact head `21b3094` executed the whole `build-and-test` job — this pre-flight step included —
  green (`codexInputs.md` F01). The 09-12 text above stands as the record of that day.

- **S13 — a re-scan re-opened the ledger row but never the FINDING. CLOSED 2026-09-19 by
  [ADR-0114](../decisions/0114-rescan-reopens-a-contradicted-finding.md), no migration.** A re-scan
  that observes the **same signature** now re-opens a finding whose status claims the problem is
  resolved (`remediated`, `auto_remediated`), audits the contradiction as `infra-finding-reopened`
  with what was CLAIMED and what was OBSERVED, and leaves `accepted_risk` and `remediation_proposed`
  alone with a stated reason for each. **The entry's own premise was wrong and is recorded as
  M-036**: this was filed as *pre-existing ADR-0017 behaviour ("a re-scan never resets a finding's
  status")*, and **ADR-0017 contains no such claim** — its only idempotency statement is that a
  re-scan never duplicates a LEDGER row. The rule was an inline comment at `infra.ts:883`, and the
  ADR citation is precisely what kept it from being revisited for a week. Flapping is **bounded,
  not eliminated** (fires at most once per false close; no findings-scan scheduler exists today) —
  see the ADR's Honest limits before adding one.

- **S11 (original entry, superseded above) — `backup_runs` re-opens a miss while a restore is pending (found 2026-09-09).** The
  idempotency read matches only `status='missed'` (`infra.ts:198`); proposing a restore sets
  `restore_proposed` (`:1397`); denying sets it back to `missed` (`:734`). So a re-scan between
  propose and deny inserts a SECOND `missed` row, and with a unique constraint the **deny would fail
  with 23505 — an operator could not refuse a restore.** The constraint was therefore not added.
  The fix is to widen the idempotency read to `status IN ('missed','restore_proposed')`, but that is
  a behaviour change owed a product answer: **should a re-scan re-open a miss while a restore is
  pending?** Until then the duplicate is visible through the advisory pre-flight.

- **S12 — the duplicate pre-flight is wired into nothing (found 2026-09-09).** ADR-0109 ships
  `deferred-unique-preflight.ts` and `scripts/preflight-unique-constraints.mjs` so an operator can
  see what would block migration 0108, but no CI job or deploy step runs it, and today it depends on
  someone reading the migration header. **A check nobody runs is worth nothing.** Small, and it is
  the natural companion to F01/PF-04's "one pinned verification command".

- **S10 (original entry, superseded above) — eleven production sites want a UNIQUE CONSTRAINT, not an ORDER BY (opened 2026-09-09).**
  Deferred out of ADR-0107 because a schema change deserves its own decision. The reasoning is
  worth keeping: an `ORDER BY` *accommodates* a second row, a constraint *states and enforces* that
  there should not be one. Sites: `approval_id` on `grant_certification_items`,
  `model_card_approvals`, `training_jobs`, `sod_override_requests`; `workflow_instance_id` on
  `ai_use_cases`, `ai_vendors`; `cert_inventory(resource_id, common_name)`; `backup_runs`;
  `trace_spans(trace_id, run_id) WHERE kind='run'`; `data_key_state` (a singleton by convention
  only); and **`users(lower(email))`** — the most valuable, and the real fix behind the case-folded
  login lookup that ADR-0107 could only make deterministic.

- ~~**S8 — a FOURTH intermittent, order-dependent test failure. OPEN, and NOT diagnosed (2026-09-08).**~~
  **REPRODUCED, DIAGNOSED AND FIXED TEST-SIDE 2026-10-03 (F01).** Reproduced on a fresh database
  on the **second of three ordered attempts**, each file in its own `vitest run` so the order is the
  order written: (1) `compat-longtail` alone — 30/30; (2) `mcp-proxy.test.ts` then
  `compat-longtail` — **"THE ASYMMETRY, provider side" returns 500, expected 409**, every time;
  (3) `env-fallback` → `setup-status` → `compat-longtail` — 30/30, `model_credentials` empty. With
  `DEBUG_ERRORS=1` the 500 is `Error: Unsupported state or unable to authenticate data` thrown by
  `decryptSecret` (`secrets.ts:109`) from `dispatchAttempt` (`agents-connectors.ts:1748`) — not a
  `ModelProviderError`, so the dispatch core rethrows and the app-level handler answers `500
  internal`. **Cause**: `mcp-proxy.test.ts` upserts a PLATFORM credential for `anthropic` (and
  `openai`, `google`, `xai`), each pointing at a loopback fake it closes on the way out and each
  encrypted under *its* data key (`"a"×64`), and deleted none of them; `compat-longtail` boots with
  `"d"×64`, finds a stored anthropic credential, cannot decrypt it, and never reaches the
  no-credential 409. **Why intermittent**: four files wipe the anthropic slot (`env-fallback`,
  `setup-status`, `mock-shadowing-rosters`, `routing-mock-honesty`), and whether one of them lands
  between the pair depends on vitest's sequencer — failed-first, then slowest-first from the local
  results cache, largest-file-first without one — so the order moves from run to run and box to
  box. **The 09-09 forensics were right and could not have found it**: `model_credentials` *is*
  empty at end-state in every run because a later file always wipes it; the leak lives between two
  files, not in the end state. The 09-20 model-string hypothesis is **eliminated by reading**: only
  this file registers model `clt-claude`, so the tie-break never selects a foreign agent. **Fix**
  (test-side only, no product code): `mcp-proxy.test.ts`'s `afterAll` now deletes exactly the four
  platform slots it wrote, the discipline `env-fallback` already follows. Verified in the failing
  order on a fresh database: fixed file 30/30 with zero rows left; HEAD file restored → the same
  single test fails 500≠409; fixed file restored byte-for-byte (`cmp`). **Honest limit**: the
  property is now held by one file's cleanup, not enforced — a future file that writes a platform
  credential under its own key and forgets to delete it reopens this exact shape. The full-suite
  "N repeated clean runs" F01 asks for are not recorded here; this closes the one named intermittent.
  Original entry retained below.

- **S8 (original entry, superseded above) — a FOURTH intermittent, order-dependent test failure. OPEN, and NOT diagnosed (2026-09-08).**
  `compat-longtail.test.ts` — *"THE ASYMMETRY, provider side"* — asserts that a dispatch to an
  `anthropic`-provider agent with no credential configured returns **409 `no_model_credential`**.
  On one full-suite run it returned **500**. Observed **once in four** post-ADR-0106 runs
  (`n1w1` exit 1; `n1w2`, `diag1`, `diag2` all exit 0 at 2688 passed). It passes **3/3 in
  isolation** on a fresh database, so it is order/state-dependent inside the shared database, not a
  defect of that file in itself. A temporary probe was added to capture the 500 body and the suite
  re-run twice more; **it did not reproduce**, so the probe was reverted and no diagnosis was
  reached. Recorded rather than guessed at.

  **A THIRD HYPOTHESIS, opened 2026-09-20 by M-037 — untested, and stated as a hypothesis.**
  ADR-0117 found that `POST /v1/messages` resolves its agent by the MODEL STRING, and that in the
  shared suite database ADR-0020's tie-break legitimately selects another file's agent carrying the
  same model. S8 is a **compat-path** test (`compat-longtail.test.ts`) that got a 500 where it
  expected 409 `no_model_credential`, is order-dependent, and passes 3/3 in isolation — the same
  shape and the same surface. If that file also resolves by model string, the agent it actually
  reached may not be the one whose credential absence it is asserting about. **This has NOT been
  checked**; it is recorded so the next session starts here rather than re-deriving it.

  **Investigated 2026-09-09 — two hypotheses ELIMINATED with evidence, cause still unknown.**
  The 409 requires three simultaneous absences (`agents-connectors.ts:1636`): no user credential,
  no platform credential, and no env-key fallback. So a 500 means one of them was present.
  - **A leaked PLATFORM credential — eliminated.** `model_credentials` is **empty** in the failing
    run's surviving database *and* in a passing one. Both files that write an anthropic platform
    credential (`env-fallback`, `setup-status`) delete it in `afterAll`.
  - **An unrestored `ANTHROPIC_API_KEY` — eliminated for the two files that set it.**
    `env-fallback.test.ts` and `setup-status.test.ts` both `clearEnv()` *first* in `afterAll` and
    then restore only originally-defined vars, so a var that started unset ends unset;
    `setup-status` also clears inline immediately after use. Neither leaks.
  - **Confirmed and relevant**: `org_settings.env_key_fallback_enabled` is `true` with `anthropic`
    allow-listed at end-state in **every** run, failing and passing alike. That is the shared
    singleton which makes the 409 depend entirely on whether `process.env.ANTHROPIC_API_KEY` is set
    at that instant — so the remaining suspect is a *transient* process-env or timing condition,
    not stored state.

  **Why the forensics stopped there, stated honestly**: the state that would settle it —
  `process.env` at that moment — is not persisted, so comparing end-state databases cannot reach
  it, and the failure did not reproduce under instrumentation. What remains is a stress/repeat
  approach or per-file env assertions, not more reading. **No further guess is recorded here**;
  the previous entry's hypothesis is withdrawn as eliminated, not carried forward.

  **Consequence for F01**: the `socket.destroySoon` half is closed and proven (0 occurrences in 4
  runs), but F01's acceptance criterion — *repeated runs complete with no unhandled errors AND
  consistent exit status* — is **not yet met**, because this unrelated intermittent still moves the
  exit code. ADR-0106 closed a cause; it did not make the suite deterministic on its own. **F01
  stays OPEN.**

- **S7 — TWO ADJACENT VOCABULARIES FOR ONE CONCEPT (found 2026-09-08).** `audit_log.effect` and the
  kernel's `DecisionEffect` spell it **`require_approval`**; `GovernedToolCallOutcome.kind` spells
  it **`approval_required`**. Both are correct inside their own domain, and neither is worth the
  wide, risky rename — but the pair is a live hazard, because an assertion or a switch that reaches
  for the wrong one is silently almost-always right. It has already caused one defect:
  `zz-zz-copilot-live.test.ts` asserted audit-row labels against the OUTCOME vocabulary, so a cited
  `require_approval` row could never satisfy it, and the test passed for as long as its scoped
  retrieval happened to sample none (fixed `d8aa906`). Recorded as a **cause**, not an instance:
  any future assertion over either surface can repeat it. **Mitigated (lane N-TESTS):** `AUDIT_EFFECT` / `AUDIT_EFFECT_VALUES` are exported from
  `@regulait/db`, and gateway tests assert audit rows against the constant.

- **The gateway suite's EXIT CODE is not trustworthy (found 2026-09-06).** Two unhandled
  `TypeError: socket.destroySoon is not a function` exceptions escape while
  `apps/gateway/src/mcp-admission-auth.test.ts` runs (ADR-0097's own e2e file, which starts real
  local HTTP upstreams). All tests pass — 166 files / 2583 + 9 skips — but `vitest` exited **0 on
  one run and 1 on the next with the identical two errors**, so the exit code is a coin flip.
  Two reasons this is not cosmetic: (a) **local verification is this project's only quality gate**
  (CI is Actions-cap-blocked), so a non-deterministic exit code trains readers to judge by the
  summary line and ignore the status — precisely the habit that lets a real failure through; and
  (b) vitest itself warns *"This might cause false positive tests"*, which means the suite's
  verdict is not fully sound while these are unresolved. Not attributable to any slice after
  B9 — present in every post-ADR-0097 run checked.

  **ATTRIBUTION CORRECTED 2026-09-07 (B13a retest).** An earlier revision of this entry said the
  `@hono/node-server` attribution was a misattribution because "that package is not in this repo
  at all". **That correction was itself wrong, and is withdrawn.** The package IS present, as a
  TRANSITIVE dependency of `@modelcontextprotocol/sdk@1.29.0` (`pnpm-lock.yaml:4223`) — which is
  why it appears in no workspace `package.json` and why a direct-dependency check missed it. The
  stack frame is unambiguous:
  `Timeout.forceClose (@hono/node-server@1.19.15/dist/index.mjs:390:14)` ← `listOnTimeout`. So the
  fix is NOT ours to make inside the test file alone: a timer inside the MCP SDK's bundled HTTP
  server fires after the socket has already been torn down. Mitigations available to us: await the
  upstream servers' close before the transport's, or keep the socket alive until the SDK transport
  is done with it.

  **Intermittency measured 2026-09-07** — three full runs of the IDENTICAL commit (`9aea2ae`):
  run A 2663 passed / 1 failed with the unhandled error present, exit 1; run B 2664 passed /
  0 failed with **zero** unhandled errors, exit 0; the agent's own run matched B. So the
  `destroySoon` error is itself intermittent, not a constant that only sometimes changes the exit
  code — which is a different and slightly better-behaved bug than this entry previously described.

- **A SECOND, independent non-determinism source — found and fixed 2026-09-07 (B13a retest).**
  Run A's single failure was `use-cases-eu-tier.test.ts:260`, and it was NOT the `destroySoon`
  issue and NOT caused by B13a. `screeningAudits` selected from `audit_log` with a WHERE and **no
  `ORDER BY`**, then the v2-recompute assertion indexed the result with `.at(-1)`. Postgres
  guarantees no row order without `ORDER BY`, so that read heap order — usually insertion order,
  occasionally not. Fixed in `0ebfabe` by ordering on `at`. Recorded here because it establishes
  that the suite had **two** unrelated flake sources, and the exit-code entry above was absorbing
  the blame for both.

- **OPEN — the same defect class is probably not isolated.** `.at(-1)` appears **86 times** across
  the gateway tests. Most index API-response arrays, which carry the route's own ordering, so this
  is NOT 86 bugs — but every one that indexes a raw `db.select()` without an `ORDER BY` is the same
  latent flake. A sweep belongs with F01's "make the quality gate dependable" work; it was
  deliberately not widened into B13a.

- ~~**`seed.test.ts` uses a fixed-name scratch database** (`regulait_seed_test`) and
  `DROP DATABASE … WITH (FORCE)` in `beforeAll`. Two concurrent suite runs on one host destroy each
  other's database. This caused spurious failures repeatedly during the build wave and is a real
  hazard for any parallel CI.~~ **CLOSED 2026-08-22 (batch B5)** — every scratch-DB suite now
  derives a per-RUN unique name (`_${pid}_${timestamp}` suffix) and drops it in `afterAll`. The
  sweep found and fixed the same disease in five more files: `audit-chain`, `data-key-custody`
  (two databases), `scheduler`, `data-key-reencrypt`, and `worker-streaming` (whose
  URL-derived name was still shared by two runs pointed at the same `DATABASE_URL`);
  `onboarding`'s drift section was already pid-suffixed. Proven both directions: two concurrent
  `seed.test.ts` runs on one `DATABASE_URL` both pass with the fix, and with the fixed name
  restored both fail (duplicate `CREATE DATABASE` in one, `database does not exist` mid-suite in
  the other). A run killed hard enough to skip `afterAll` leaves a uniquely-named orphan an
  operator can drop cold, which is the accepted residue.
- A general rule earned the hard way: **any test mutating the `ORG_SETTINGS_ID` singleton must
  restore it**, because vitest orders files by cached previous-run duration, so adding any test file
  reshuffles the order and can surface a latent leak.

---

## 6. Commercial, deferred by owner decision

- **G5** AWS/Azure/GCP Marketplace listings · **G6** in-product support, docs portal, admin guide.
- Provider-invoice importer for genuine `reconciled` billing; extract `packages/billing-provider`
  when a second backend exists.

---

## Suggested order, if the goal is a first pilot

1. **S1 + S2** — the two that make an install genuinely defensible (air-gap enforcement, key custody).
2. **P1** — connect a provider; it converts a dozen "mechanism-proven" claims into verified ones.
3. **The scheduler decision** (§4) — one ADR unblocks six features' last mile.
4. **0048's rules half** — the largest single structural gap in a shipped ADR.
5. **P2** — HA, when there is a customer to serve. Not before.

---

# Addendum — pending as of 2026-08-21 (after the competitive queue, ADRs 0062–0092)

Everything above this line is the 2026-08-03 inventory; several of its items have since
CLOSED (S1/S2 by ADR-0062/0063, §4 by ADR-0064, 0048's rules half by ADR-0073, 0057's
trials/gating by ADR-0068, 0058's cascade preset by ADR-0077-era work, 0060's sink wired +
observed by the review wave). This addendum is the complete pending set NOW — each item
states **what information or decision unblocks it**, so any future session can proceed the
moment that arrives. Recorded here because in-repo docs are the only ledger that survives
harness resets (proven twice on 2026-08-21).

## ~~Blocked on the owner's model credential~~ — UNPARKED 2026-08-21 (Google/Gemini key)
Live-instrument verification ran the same day: **V1–V7 all PASS**
([LIVE_VERIFICATION_2026-08.md](LIVE_VERIFICATION_2026-08.md), ~$0.007 total spend) — live
governed dispatch with real metering, streaming, PII-cascade-precedes-dispatch proven against
a live backend, groundedness judges (`method: model-judged`) with the keyless 422 still
holding, llm_as_judge, live-graded red-team trials with a real-denominator Wilson interval,
and routing treating the live provider as a credentialed candidate. P1's
"mechanism-proven, instrument-unverified" disclosures for the GOOGLE adapter and
judge/probe grading are now VERIFIED (other providers' adapters remain fake-server-proven).
Environmental finding: the seeded `gemini-2.5-pro` model id is retired for new Google
accounts — seed refresh + an admin agent-model edit route queued (batch B1.5). ~~**L6 and
L24's model-judged half are now buildable** and queued behind the B-batches.~~ — **both BUILT
and live-verified 2026-08-22** (see the two closed rows below). Second environmental finding
from that run, recorded here because it will recur: `gemini-3.6-flash` is a REASONING model,
so an output ceiling sized for the answer alone is a ceiling the reply never reaches — the
copilot's 1024-token narration budget produced `finishReason: MAX_TOKENS` after 981 thought
tokens and 39 tokens of JSON, and the gateway (correctly) discarded the truncated reply. Any
future internal-dispatch budget must be sized for thoughts + answer, not answer alone.

**Quota status 2026-08-22 (evening):** the key hit its Google quota ceiling during the B6
live retest ("You exceeded your current quota" — provider-side 502s on otherwise-passing
calls). Every gate, refusal, disclosure, and row-delta in that retest was proven before or
despite the ceiling; what is parked until the owner refreshes quota (or supplies another
key) is further *narration-content* live work — new live copilot answers, live judge
annotations, live-graded red-team runs. Everything committed still passes keyless.

**B1.5 follow-ups CLOSED 2026-08-22** ([ADR-0095](../decisions/0095-mock-routing-honesty-and-agent-model-edit.md)):

- **F1 (owner-experienced mock-routing defect)** — a mock-provider agent is no longer a
  routing candidate while a credentialed live agent in the caller's entitled roster can
  serve (disclosed as `mock_shadowed_by_live` in `skippedCandidates`); direct mock
  invocation and the keyless demo are untouched, and `measured_cost_saved_usd` is never
  recorded where a mock served against a non-mock baseline. One residue stays open, named
  in the follow-ups section below: the compaction-summarizer and decompose-worker rosters
  are not mock-narrowed.
- **F2 (retired seed id + missing edit affordance)** — seed's google agent now pins
  `gemini-3.6-flash` (fresh installs only: the seed never mutates existing rows, stated in
  the seed), and `PATCH /v1/agents/:agentId` edits model + list prices through the
  ADR-0073/0074 versioned `agent_config` path (mint + activate for versioned agents, plain
  row write for unversioned), with a Model & pricing card on the Agents admin page.

### The table below is retained for history (written while the credential was parked)
| Item | What gets built when a credential arrives |
|---|---|
| ~~**L6 governance copilot**~~ (Credo gap; GAIA-equivalent) | **CLOSED 2026-08-22** ([ADR-0056 amendment](../decisions/0056-ai-governance-copilot.md#amendment--2026-08-22-the-copilot-goes-live-l6al6b-migration-0100), migration 0100). L6a: answers are grounded in RETRIEVED OBJECT IDS with a named grounded-refusal shape when the retrieval finds nothing, narration rides the governed dispatch (live Gemini, metered, cross-checked), and `modelNarrationVerified` became an honest per-answer flag. L6b: an APPROVED proposal is applied by an admin through the same public choke points an admin would use (`applyRuleEdit`; the one-per-kind grant removal) — ~~`rule_to_approval` and `budget_adjustment` stay **unapplied and named**~~ — **applied 2026-08-23 (batch B8c, ADR-0056 amendment)**: both ride PRE-EXISTING public routes through extracted shared implementations (`POST /v1/rules/approvals` via `createApprovalRuleRow`; `PATCH /v1/projects/:id` via `applyProjectPatch`, honestly scoped to project budgets), the applier runs each route's OWN zod with issues surfaced verbatim, and all refusal legs are pinned (pending, second-apply, target-gone, schema-refused, smuggled-field) — retested live end-to-end. **Hardened 2026-09-27 (AER-035, ADR-0056 amendment ×5):** the applier was not transactional and not concurrency-safe — twenty simultaneous applies of one approved proposal created TEN approval rules from one human's consent, measured; it is now ONE transaction over a `SELECT … FOR UPDATE` proposal row, with the mutation, the applied marker and the audit row committing together or not at all, and refusals audited after the rollback so a refused apply is still on the record. **And 2026-09-27 (batch B9a):** a malformed diff is refused BEFORE any approval is opened (it used to be recorded, consented to by a named human, and only then refused), and the propose half finally has a UI — it had none, so the product's single most governed write was unreachable without curl. Still open from this line: enrolment in ADR-0057 red-teaming with a promotion-blocking gate; and the approval row is read inside the applier's transaction but not locked, so a `decide` that denies it can commit in a narrow window before the mutation (stated in the amendment's limits — closing it means choosing a lock order and testing for deadlock). |
| ~~**L24 model-judged half**~~ (ADR-0092) | **CLOSED 2026-08-22** ([ADR-0092 amendment](../decisions/0092-access-recommendations.md#amendment--2026-08-22-the-model-judged-half-as-an-annotation-and-nothing-else-l6c-migration-0100), migration 0100). Opt-in, default-off org knob; when on AND a judge is dispatchable (ADR-0067's own `judgeAvailabilityFor`) each DETERMINISTIC finding may carry a `method: "model-judged"` annotation that can neither create a finding nor touch its evidence/severity — asserted byte-identical against the knob-off report. Judge unreachable → report unchanged + `judged: unavailable`. The campaign feed (the only action path) never consults the judge. |
| **L9 LLM-half bias/fairness** (four-vendor doc) | Measured bias/fairness for LLM outputs; classical-ML audit business stays refused. |
| **L13 AI pre-fill of assessments** | ALSO needs the owner decision below — credential alone is not consent. |

## Blocked on an explicit owner decision (a sentence from the owner unblocks)
| Item | The decision needed |
|---|---|
| **L13 assessment AI pre-fill** (four-vendor L13) | Whether pre-filling questionnaires is acceptable at all — it collides with ADR-0080's deliberate "the answers are yours" stance. |
| **L19 certification spend** | Whether to pursue SOC 2 / ISO 27001/42001 for RegulAIt itself (P3 above; money + auditor, not code). |
| ~~**PII floor default**~~ | **RESOLVED 2026-10-05 by ADR-0181 (strict defaults):** `defaultPiiMode` ships `block`; an admin relaxes it with one audited PUT. ~~`defaultPiiMode` ships `none` (behaviour-preserving); one PUT flips deployment-wide. Recommend `block` for any shared install.~~ |
| **Pillar-6 savings semantics** (two questions, STATE.md Open Questions) | How optimizer savings are counted/attributed in edge cases. |
| **Session-narrowing issuance scope; mirror-failure persistence** | Recorded in STATE.md open decisions since the review wave. |
| **Dev/CI object store after MinIO (opened 2026-10-03; CLOSED 2026-10-06, ADR-0183 §3, batch 2.5)** | MinIO removed its community images (September 2026) and CI plus the compose quickstart had pinned the frozen, unpatched `bitnamilegacy/minio:2025.7.23-debian-12-r5`. **Replaced by SeaweedFS 4.48 (Apache-2.0)**, official image `chrislusf/seaweedfs:4.48@sha256:4e61d15fd35994cb1e43e1e553dff106794841fd9a99ade2fc8c8bfce4d7872d` (multi-arch index; linux/amd64 `sha256:aba492e2…cd931`), in `ci.yml` (which starts the compose `objectstore` service and its init, S3 published on the runner's loopback :9000) and `docker-compose.yml` (`objectstore` + `objectstore-init`, replacing `minio` + `minio-init`; gateway default endpoint `http://objectstore:9000`; the env names the gateway reads are unchanged). **Proof first, then the switch:** the release binary (`linux_amd64.tar.gz`, MD5 `867076808db89e5e3800aa0a2120a7ae` matching the published `.md5`; SHA-256 `4a7d1083…61124`; commit `530be3e`) ran the ADR-0060 real-bucket suite **9/9 green** (69/69 in `audit-chain.test.ts`) three ways: `weed server`, `weed mini` (the image's default command) and the compose command. A direct probe also showed COMPLIANCE refusing a versioned delete, a retention shortening and a GOVERNANCE downgrade even with `BypassGovernanceRetention` and an Admin identity (403), GOVERNANCE refusing a plain versioned delete and allowing it with the bypass header, and a bad signature refused (403). The first run failed 7/9 with `InternalError` — not Object Lock: the master's 30 GB default volume size left a 9.7 GB disk no volume slots ("No writable volumes"); compose now sets 64 MB volumes and `mini` sizes them from free disk. **Found and closed on the way:** SeaweedFS's filer HTTP API is unauthenticated by default and a `DELETE` on it removed a COMPLIANCE-locked version the S3 API had refused, so compose binds master, volume and filer to loopback inside the container and puts only the S3 listener on the network (verified: filer, master and volume ports refused from a non-loopback address). **Follow-ups closed the same day:** (1) the S3 listener's companion gRPC port cannot be bound apart from S3 in 4.48 (weed/command/s3.go) and, measured from a non-loopback address, its `PutIdentity` created an Admin identity that then listed every bucket; compose now sets a random per-boot filer signing key, which makes every RPC on that service demand a signed JWT, and the same call is refused ("missing authorization metadata"). (2) Volume slots: each bucket claims volumes from a slot count fixed at start-up; with 64 MB volumes and the default growth of 7 volumes per bucket, bucket 19 of 50 and then the anchor bucket failed on a ~7 GB-free disk. Compose now grows one volume per bucket with an explicit 200 slots: 50 buckets plus the anchor bucket wrote fine, under 1 MB on disk. The ADR-0060 suite passed 69/69 twice against that hardened, 50-bucket store. CI now starts the compose service itself (a `services:` entry cannot pass a command), so CI runs exactly this configuration. `audit-chain.test.ts` reachability no longer calls the MinIO-only `/minio/health/live` (SeaweedFS answers it 403): it is a signed `ListBuckets`, which also fails CI-01 loudly on a wrong credential. Still a dev/CI stand-in: a customer install anchors to AWS S3 or its own Object-Lock store (ADR-0060). Remaining proof: the first CI run of the `objectstore` service. |
| ~~**L1 — `automated_check` stages pass on silence (opened 2026-10-03, review lead, CONFIRMED high)**~~ | **RESOLVED 2026-10-03 per recommendation (b)** (Codex AER-047; recorded as the [ADR-0167 amendment](../decisions/0167-security-review-batch.md)). A check nobody reported is `pending`: the instance waits at `awaiting_execution` on the stage with a `workflow:checks-awaiting-report` audit row, and CI's next `POST .../checks` re-evaluates it; a reported failure still blocks. The per-template opt-in is the typed `offlineAutoPass: true`, and it **fails closed**: honoured only when the process declares `REGULAIT_OFFLINE_CHECKS=1`, and refused on a box that shows a deployed signal (`REGULAIT_DEPLOY_MODE` / `REGULAIT_HSTS`) — the refusal and its reason are audited. Every auto-pass is labelled (rail badge, merge-approval warning, "N checks had no reported result") and audited `workflow:checks-auto-passed`. Check results are bound to their round: a re-open clears them. The demo opts in explicitly (seeded `complete-pipeline` / `deploy-verify-pipeline` check stages; the seed and the presenter's gateway declare the variable). Commits `f734abd`, `6477266`, `2542ae2`, `6079d47`, `d9b01fc`, `e137fdf`. Left open, stated in the ADR: no wall-clock timeout (a missing report stays pending); on a bare compose deploy with `SEED_DEMO=1` the seeded demo instances auto-pass, labelled (demo fixtures only). Original decision text, kept: ~~`apps/gateway/src/workflows.ts` (the check executor, ~line 720): a named check with no reported result falls back to a deterministic offline auto-pass, and `workflow-checks.test.ts` pins that as the contract ("with NO reported results a check stage auto-passes"). Re-proven end to end on 2026-10-02: a template with `unit_tests` + `security_scan`, the gate approved before any CI posted, the stage evaluated every check `passed` and advanced; a `failed` security_scan reported afterwards was refused as a late report. ADR-0167 AUTHZ-06 stamps self-reports but says nothing about absence. The fix is a one-line policy change — a check nobody reported is `failed` (or `pending`, parking the instance until CI posts) — but it breaks every existing template that relies on sailing through, including the demo's. Decide: (a) keep auto-pass and DISCLOSE it in the stage rail and the approval view ("no result was reported for N checks"), or (b) make silence a failure with a per-template opt-in `offlineAutoPass: true` that the demo template sets. Recommendation: (b) after the demo, (a)'s disclosure line now.~~ |
| ~~**Outlook ChatOps cannot post outbound (opened 2026-10-03, found fixing AER-015)**~~ | **RESOLVED 2026-10-06 by ADR-0183 batch 2.6 ([ADR-0121 amendment](../decisions/0121-outlook-send-only-chatops.md#amendment--the-send-half-built-2026-10-06)):** `outlook` is in `CHATOPS_OUTBOUND_PROVIDERS` and the courier sends a Graph `sendMail` carrying the request summary (same ADR-0061 fence) and a portal link, never a decide-by-reply affordance; the app registration is stored encrypted on the connector, both Microsoft hosts go through the egress guard, the app-only token is cached and refreshed, and inbound stays `inbound_unsupported_by_design`. ~~An outlook ChatOps connection registers, but `postCard` answers 501 `outbound_provider_unsupported`: `CHATOPS_OUTBOUND_PROVIDERS` (apps/gateway/src/chatops.ts ~125) is slack and teams only and `outlookMessageForCard` is unused, so ADR-0121's outlook approval courier is not reachable end to end. Decide: add outlook to the outbound list with a Graph sendMail branch, or amend ADR-0121 to inbound-only.~~ |
| **Compat cache identity vs native (opened 2026-10-03, AER-011 review)** | The compat (IDE) semantic-cache key commits `cacheSystem` (prompt caching); the native invoke key deliberately leaves prompt caching out because it "changes billing only". Compat is conservative (a miss is safe) and a test now pins it. Decide whether compat should match native (ADR-0136). |
| **cert_rotate kill-switch refusal audited as a provider failure (opened 2026-10-03, AER-018 review)** | At the cert_rotate action-decision site, a kill-switch refusal is recorded as a decided FAILED rotation (200, approval consumed, rule `infra-cert-rotation-failed` whose reason says the provider failed), while the finding site returns 409 and rolls back. Safe — the provider is never called — but the audit wording calls a barrier refusal a provider failure. Decide: its own rule id, or a 409. |
| **LICENSE and SECURITY.md absent (Codex P23, 2026-10-03)** | The public repository has no LICENSE, LICENSE.md or SECURITY.md. Choosing the licence (and whether the repo stays public) is the owner's call. |
| **L3 — bodies are parsed before the credential check (opened 2026-10-03, review lead, low–medium)** | The auth gate is a `preHandler` hook, so an unauthenticated request's JSON body (up to the 1 MiB `bodyLimit`) is parsed before any credential is looked at — CPU amplification per junk request. The pre-auth IP-keyed limiter (ADR-0167 §1) caps how many such requests one address gets, which is why this verified low–medium rather than high. Moving the gate to `onRequest` changes hook ordering for every route (the interception gate at ~line 883 already runs there) and is a wide, demo-adjacent change. Decide whether it goes in the post-demo hardening batch or waits for a measured need. |
| ~~**AER-049 — a re-open past merge/deploy can complete on v1's merge and deploy (opened 2026-10-03, found reviewing AER-048, should-fix)**~~ | **RESOLVED 2026-10-03 — the owner chose: a change after shipping runs an additional review round, and the number of reviews is configurable** (ADR-0168 afternoon amendment items 1-2; option (a), per-round effect records). Built and merged on `wt-g2-int` (`90cfb1b`, then `f0adbd2`, `a1b679e`): effect records are stamped per round, a re-open archives the re-run stages' records (the git chain as one unit) into `effects:history`, and the new round opens a `-r<round>` branch and a NEW PR, then merges and deploys again; merge refuses an earlier round's PR (`workflow:merge-refused-stale-pr`); the kernel `reopen` targets only a review at or before the first PR / merge / deploy stage. Tests (5)/(6) rewritten to assert the fresh merge and deploy. Limits: an earlier round's unmerged PR stays open on the provider; the history is not shown in the UI. Codex ledger row AER-049 (CLOSED for Codex to confirm); [ADR-0168](../decisions/0168-governance-flow-registry-lifecycle-review.md) implementation status; [WORKFLOW_ENGINE_SPEC](WORKFLOW_ENGINE_SPEC.md) stages 8, 10, 11. *Original question:* Workflow effect records (`deploy:<stage>`, `mergeSha`, `prId`, `branch`) survive a re-open — the AER-048 fix deliberately salvages them so a discarded executor result never causes a second merge or deploy. But after a re-open past merge or deploy, the new round re-runs the build (`runId:<stage>` is cleared) and then skips merge and deploy because their records are present, so the instance can complete as "merged/deployed" when only v1 shipped. `workflow-check-round.test.ts` tests (5) and (6) currently assert the skip. Decide: **(a) scope effect records per round** — stamp each with the round that produced it; earlier-round records become history, and the new round must merge/deploy its own artifact; or **(b) refuse a re-open past merge**, or force a new PR and deploy for it. **Recommendation: (a)** — safer, because "shipped" then always means this round's artifact; a re-open after merge then needs a fresh PR, or an explicit, audited "the same artifact already shipped" decision to reuse the earlier records. Either choice rewrites tests (5) and (6). Codex ledger row AER-049; [ADR-0167 AER-048 amendment](../decisions/0167-security-review-batch.md) honest limits. |
| ~~**ADR-0168 items 7-8 — board roles / risk acceptance as configuration; agent stewardship (deferred to after the 2026-10-05 demo)**~~ | **BUILT 2026-10-03** — the owner moved them before the demo (ADR-0168 afternoon amendment). Item 7: the review policy (migration 0131; one or more role reviews per EU AI Act tier, risk acceptors, `acceptRisks` on approve), plus resubmission and the `use-case-recertification` expiry sweep. Item 8: agent stewardship (migration 0132; steward = the owner column, successor, lifecycle incl. `suspended` → `409 agent_suspended`, 6/12-month review cadence, Orphaned flag). Evidence and limits: [ADR-0168](../decisions/0168-governance-flow-registry-lifecycle-review.md) implementation status — afternoon amendment. |

## Blocked on a live instrument/integration (credentials or a real endpoint)
| Item | What unblocks |
|---|---|
| **L11 live-traffic/embedding drift** (four-vendor) | A live provider plus real traffic; ADR-0044/0064 sweeps stay dataset-anchored until then. |
| **Live Jira/PM verification** (market queue #5) | Customer/PM-tool credentials — adapters are fake-server-proven. |
| **External-scorer live verification** (ADR-0088) | A real scoring endpoint; contract + governance proven against a local fake. |
| **S3 (real release keypair)** | Offline key ceremony per [docs/ops/RELEASE_KEY_CEREMONY.md](../../docs/ops/RELEASE_KEY_CEREMONY.md) (ADR-0324, tooling ready); dev key still pinned. |

## Deliberate refusals — re-open only on explicit owner pull (all recorded with reasons)
Fabric-wide identity/service-account discovery and the identity fabric itself (Saviynt
L25/L26 — "we integrate with your IGA, we do not compete for it", ADR-0089ff); vendor-named
shadow-AI scrapers (ADR-0071/0083); the regulatory-intelligence feed business (ADR-0087);
non-gateway ML monitoring and SHAP-style explainability (four-vendor L17/L18); classical-ML
bias-audit business (L9 note).

## Named follow-ups riding shipped ADRs (buildable anytime, none blocking)
~~Use-case approval does not yet GATE dispatch (0080)~~ — **closed 2026-08-22 (batch B3a,
ADR-0080 amendment, migration 0098)**: org opt-in `use_case_gate_mode` (off|warn|enforce,
default off = byte-identical); enforce refuses a governed dispatch attributed to a
use-case-LINKED project (the honest optional `project_id` join — unlinked/unattributed
dispatch untouched in every mode) with a named 409 before any provider work; warn records the
refusal-shaped fact without blocking; ~~**still open from that line**: nothing mandates that a
dispatch be attributed to a linked project at all — attribution stays the pillar-5 opt-in, so
the gate cannot see a call naming no project~~ — **closed 2026-08-22 (batch B6b, ADR-0080
amendment, migration 0101)**: org opt-in `dispatch_attribution_required` (default off =
byte-identical) refuses a governed dispatch naming NO `projectId` with a named 409
`attribution_required`, audited, before any provider work; the two knobs are INDEPENDENT by
construction (this acts only where projectId IS NULL, the use-case gate only where it is NOT,
so there is no precedence rule) and all four combinations are a committed test; the compat
shims' `require_project_attribution` (ADR-0020) and the MCP proxy's `require_mcp_attribution`
(ADR-0024 O11) are neither replaced nor duplicated — three distinct error names for three
distinct edges; **remaining**: it refuses a MISSING project, never a WRONG one, and a project
no use case links is still untouched in every mode (ADR-0080's honest join, unchanged); ~~SoD pattern/N-way selectors (0091)~~
— **closed 2026-08-22 (batch B2c, ADR-0091 amendment, migration 0097)**: N-way sets (2..8,
refused only on the FULL set — any N-1 subset allowed) plus pattern selectors over exactly
three enumerable dimensions (agent lifecycle status, agent provider kind, connector mode;
no free-regex, resolved at check time against current objects); ~~campaign
scheduler/notifications + review delegation (0090)~~ — **the scheduler and reassignment
halves closed 2026-08-22 (batch B2a/B2b, ADR-0090 amendment)**: an off-by-default ADR-0064
job records one audited `campaign-expired-incomplete` fact per past-due campaign (it decides
NOTHING — expiry stays breach-on-read), and admin item reassignment exists (audited,
reason-required, riding ADR-0046's one approver-moving write, never to the grant's holder);
**still open from that line**: ~~notifications (nobody is emailed at a deadline)~~ (**closed 2026-11-14,
ADR-0090 amendment, lane L11**: once-per-campaign due-soon and expiry notices through opted-in ChatOps workspaces,
named reviewers mailed, nothing operator-typed in the message) and periodic
auto-campaigns (deliberately refused in the ADR), while review DELEGATION was always ADR-0022's
existing mechanism, unchanged; ~~drift-forces-recertification
(0086)~~ — **closed 2026-08-22 (batch B3b, ADR-0086 amendment, migration 0098)**: org opt-in
`mrm_staleness_recert_enabled`/`_threshold` (default off/1) deepening the ADR-0045 dispatch
gate — a live-certified card whose `computeCardStaleness` drift count reaches the threshold
refuses on the expiry gate's own 409 path with the evidence named, recertification resets the
clock, and with `mrm_enforced` off the knob gates nothing (it creates no gate of its own);
guardrail-path external scoring (0088 boundary); ~~pack v2 auto-profile creation
residuals (0058); `agent_config` canary still inert + rule-CRUD does not mint versions
(0073 residuals)~~ — **all three closed 2026-08-22 (batch B1: ADR-0058 + ADR-0073
amendments, migrations 0095/0096)**; what remains of those two ADRs' residual lists:
read-time-only compliance-profile shadow, no ADR-0059 blast-radius feed, no observation
pruning, the FK-cascade delete-orphan trigger, pack red-team gating presets;
~~key re-encryption walk (0063)~~ — **closed 2026-08-22 (batch B4, ADR-0063 amendment,
migration 0099)**: resumable transactional walk over `CIPHERTEXT_COLUMNS` as a CLI with
per-batch watermark, honest `completed_with_failures`, fail-closed registry check, and
boot-time incomplete-walk awareness; `hosted`/`byoc` egress strict-by-default
(0062 residual); ~~intent-capture flow for alignment where no use case records intent
(0089)~~ — **closed 2026-08-22 (batch B3c, ADR-0089 amendment)**: intended agents are captured
through the existing PATCH + the use-case detail's new field, feeding the ONE
`intendedAgentIds` column the alignment reads, editable only pre-decision (post-decision
intent edits refused by name — changing intent after approval is a NEW use case), proven
end-to-end propose → capture → approve → aligned/undershoot on the inventory;
~~mock-shadowing for the compaction-summarizer and decompose-worker rosters (0095 narrowed
ROUTING selection only — a mock summarizer/worker can still be picked when live agents
exist, same disease class, deliberately its own call)~~ — **closed 2026-08-22 (batch B6a,
ADR-0095 amendment, no migration)**: the rule is now ONE reused predicate
(`mockShadowedByLive`) consumed by all three rosters, so a mock can no longer summarize a
conversation or plan a task graph while a credentialed live agent in the same roster can
serve; the keyless demo is byte-identical (nothing is shadowed unless a non-mock member of
the SAME roster is dispatchable), an explicit choice is still honoured (routing's requested
agent, ADR-0021's `summarizerSelection: 'fixed_agent'`, decompose's `leadAgentId`), the skip
is disclosed as `mock_shadowed_by_live` on both new audit rows, and neutralising the one
predicate reddens ADR-0095's own routing test alongside the three new ones — which is what
proves the reuse; **remaining**: offline-only proof (stubbed adapter, as F1), and a
decision-only invoke still previews mocks (it executes nothing);
~~**ENTITY-AWARE COPILOT PLANNING (0056 L6d residual, added 2026-08-22)** — the copilot's
NL-to-query step is keyword-based, so an entity named in a question that matches no keyword
rule is silently IGNORED rather than narrowing the query.~~ **CLOSED 2026-08-22
([ADR-0096](../decisions/0096-entity-aware-copilot-planning.md), no migration)**: candidate
subjects are extracted DETERMINISTICALLY (quoted spans, uuids, conservative capitalised runs —
never a model call, because a model must never assert that an entity exists) and resolved by a
real, exact-match, entitlement-scoped lookup over six kinds whose visibility rules are all
re-uses of predicates the product already enforces. A named subject is now either **filtered
on** (the plan carries the object, the SQL genuinely narrows — proved by row-count difference,
not by a reported filter) or **refused by name** in one of three distinguishable shapes:
unresolved, ambiguous (candidates listed, never a tiebreak), or resolved-but-this-tool-cannot
-filter-that-kind. The scope-honesty rule — an invisible object refuses byte-identically to a
nonexistent one — is proved with two users. `subjectFiltered`'s meaning narrows to "narrowed to
your subject" whenever a subject was named; the L6d caveat is KEPT for questions that name none.
**What is still open**: extraction is conservative, so a subject with no capitals, quotes or id
is still missed and falls through to L6d's caveated broad answer; resolution is exact-match, so
a near-miss refuses rather than suggests; ~~and **MCP servers/tools**, compliance packs, AI use
cases, AI risks, workflow templates, initiatives and roles remain UNRESOLVABLE — MCP is the
most valuable next slice and is blocked on the per-(user, server) tool-level visibility
predicate plus the non-global uniqueness of `mcp_tools.name`~~ — **MCP closed 2026-08-22 (batch
B6c, ADR-0096 amendment, no migration)**: both named blockers solved — visibility RE-USES the
kernel's own `loadEntitlements` + `visibleTools` pair (the one the MCP proxy enforces per call),
proved tool-level by a one-tool grantee who resolves `Docs/lookup` and gets the ordinary
unresolved refusal for `Docs/digest` on the SAME server; and non-global uniqueness is solved by
REFUSING — a bare tool name on two servers is the existing ambiguous outcome, listing both
candidates server-qualified and never tie-breaking, while `server/tool` resolves uniquely
because `mcp_servers.name` is globally unique. Both MCP kinds filter on all FOUR read tools
(`audit_log`/`approvals` carry first-class `server_id`+`tool_name`; `usage_events` narrows via
`object_type`+`operation`+`detail->>'serverId'`), so `listApprovals` gains a kind for the first
time and no fourth outcome was added — the tool/kind refusal is simply unreachable for MCP. The
mandatory no-op-filter probe reddens 5 tests (`expected 12 to be 3` …). ~~**Still unresolvable**:
compliance packs, AI use cases, AI risks, workflow templates, initiatives, roles, virtual
keys~~ — **all seven closed 2026-08-22 (batch B7a, ADR-0096 amendment)**: initiative and
virtual_key filter across multiple ledgers with row-delta proofs (initiative via its project
set on all four tools; virtual_key via first-class `usage_events.virtual_key_id` + audit
`object_type`), the other five are audit-filterable via `object_type` values the gateway
already writes (every other tool refuses with `copilot_tool_cannot_filter_entity` naming the
kind), each reusing its own list endpoint's visibility (admin-only kinds resolve only for
admins — real ≡ nonexistent for everyone else, proved byte-identically). Live-retested
2026-08-22: usage 19→15 on a named initiative, role two-user proof with negative control,
pack × spend refusal naming kind+tool. MCP tool names still usually need QUOTING to be
extracted (unchanged honest limit). ~~**Vendor note updated**: a vendor audit-filter is now BUILDABLE — named in the B7a
amendment as the next candidate, alongside two deferred approvals joins~~ — **all three
closed 2026-08-22/23 (batch B8a, ADR-0096 amendment)**: vendor × audit filters via
`object_type='ai_vendor'` (retested live 94→3 on product-written rows; spend still refuses),
ai_use_case × approvals via its own `workflow_instance_id` (9→1 live), workflow_template ×
approvals via `template_ids @>` containment (9→1 live, a composed instance counting for every
template that composed it). Remaining honest limits: `listAnomalies` is now technically
satisfiable for use cases/templates but deliberately unwired (its own row-delta slice);
non-admin vendor narrowing honestly yields zero rows (ADR-0084 rows carry no project
attribution); vendor spend remains unanswerable.

## Enterprise-deal gates unchanged from §1
**P1** (credential — see above) · **P2** (HA/SLA — build when there is a customer to serve)
· **P3** (certification — L19 decision).

---

# Addendum — gap review against agentic-community/mcp-gateway-registry (2026-09-05)

The owner asked whether anything in [mcp-gateway-registry](https://github.com/agentic-community/mcp-gateway-registry)
(Apache-2.0, FastAPI + nginx + MongoDB, Compose/ECS/EKS) is worth taking. It converges on the
same control-plane/data-plane split as pillar 1, so most of it is parallel work — but eleven
capabilities were checked against our tree at HEAD `d809f9e` (96 ADRs, verified before reading;
an earlier pass answered from a rolled-back snapshot — see M-028). Recorded here because a
finding that lives only in a chat session does not survive it.

**CLOSED 2026-09-05 (batch B9, [ADR-0097](../decisions/0097-mcp-admission-scanning-and-auth-discovery.md), migration 0103)** — both built, independently verified (164 files / 2560 passed + 9 MinIO skips on a fresh DB) and live-retested keyless; see the session log for the A/B/C evidence table:
1. ~~**MCP tool-description admission scanning.**~~ **DONE** — a local, deterministic,
   zero-network scanner (reusing ADR-0042's `prompt_injection` + `semantic_dlp` detectors and
   adding `mcp.tool_order` / `mcp.local_path` / `mcp.exfil` / `mcp.hidden_unicode`) runs over
   tool names, descriptions and the whole input schema **including each nested property
   description**. Org knob `mcpAdmissionMode` = `off` (default, byte-identical) | `log` |
   `enforce`; enforcement sits at the first statement of `connectUpstream` and inside
   `syncUpstreamTools` before the upsert, so a dirty manifest is never stored. Drift re-holds an
   approved server. **Still open**: the FIRST sync of a new server necessarily connects (nothing
   dirty is stored or returned); grandfathered rows stay trusted until re-synced; ~~no scheduled
   re-scan~~ **CLOSED 2026-09-06 ([ADR-0100](../decisions/0100-scheduled-mcp-admission-rescan.md))** — an
   off-by-default ADR-0064 sweep re-adjudicates through the SAME live path (`connectUpstream` →
   `syncUpstreamTools` → `recordManifestScan`), so there is no second threshold; `held` is
   deliberately ineligible (nothing auto-un-holds) and a `cleared` server on its unchanged digest
   is left alone. Retested live: a server nobody called went `clean` → `held` on the sweep; no manifest signing or
   publisher attestation; no SPA surface — the review queue and clear are API-only.
2. ~~**MCP spec auth discovery.**~~ **DONE** — RFC 9728 metadata at the default and
   resource-scoped paths plus an RFC 6750 `WWW-Authenticate` challenge on every 401 of the MCP
   route. `authorization_servers` is omitted unconditionally and on the record, because no code
   path validates an IdP-issued access token; DCR and an authorization-server surface are
   documented out of scope. **Still open**: if RegulAIt ever accepts IdP-issued tokens, this
   document must gain `authorization_servers` in the same change — the omission is load-bearing.

**Verified gaps NOT being built — each with what unblocks it:**
| Gap | State in our tree | What it would take |
|---|---|---|
| **Semantic/NL tool discovery across the catalog** | PARTIAL — an *entitlement-filtered* intent ranker exists (`mcp-proxy.ts` → `selectTools`), but ranking is stopword-stripped term overlap, single-server, and needs `?intent=`. **No embeddings anywhere**; ADR-0044 and ADR-0067 both declined embedding similarity deliberately | An embedding store + a cross-catalog route. Reversing a stated ADR decision — an **owner call**, not a default. Note our version would beat theirs: their design never specifies entitlement-filtering of discovery results |
| ~~**External registry federation**~~ | **CLOSED 2026-09-06 ([ADR-0101](../decisions/0101-federated-mcp-registry.md), migration 0105)** — built against the REAL v0.1 API (`GET /v0.1/servers`, opaque `metadata.nextCursor`, unauthenticated reads). **The condition this row carried was met**: a federated entry arrives usable by nobody. A sync writes only the catalogue; import is a separate audited operator act creating one `origin='federated'` row that is `unscanned` (never `grandfathered`) with **zero grants** — retested live as a table delta (`tool_grants` 3→3, `server_grants` 0→0), with the ungranted refusal proven non-vacuous (a matching grant moves the identical call from "no grant matches" to "Approval required"). It is still subject to ADR-0097 admission with no bypass (retested: `held|critical`, refused, upstream dead). Local rows are never clobbered — `name_taken`/`url_taken` recorded and refused 409, local row byte-identical in SQL. Only a `remotes[]` streamable-http/sse entry with an absolute untemplated URL becomes a server; everything else is inert `catalogue_only` and **no URL is ever invented** (a package's own loopback `transport.url` is deliberately ignored). Air-gapped refuses outright, before DNS. | Residues: no auto-import, no publisher identity (a registry is a directory, not a trust anchor — name-squatting undetectable), no version pinning, no SPA surface; a truncated pass detects no disappearance; `sse`-only remotes import then fail honestly at connect. |
| **Virtual MCP servers** (one endpoint composing several backends) | NONE — `/mcp/:serverId` is hard-bound to one backend; `mcp_tools` is unique per `(serverId, name)` only | New composition entity + member table + alias/collision policy + a new endpoint shape. Plays directly into role-bundle provisioning. Their own doc notes virtual servers drop streaming |
| **Per-user egress auth brokering** (OAuth 3LO / OBO / PAT vault) | NONE — connector and model credentials are org-wide singletons; `mcp_servers` carries no auth field at all and the proxy sends no caller credential upstream | Authorization-code flow, per-user token vault, refresh/rotation, upstream auth injection. Large, and high value for real enterprise MCP use (users' own Jira/GitHub tokens) |
| **A2A interop** | NONE — `DELEGATION_CONFORMANCE.md` §110-132 already says so outright | Inbound agent card + outbound client + task/artifact mapping. An ecosystem bet; **owner decision** |
| **Skills as a governed asset type** | NONE — no table, route, or ADR; "skills" appears only as a competitor capability in VISION.md | Whole asset type: registration, entitlement, versioning, audit. Timely product bet; **owner decision** |
| **Runtime quarantine of an abusive identity** | PARTIAL — identity-keyed buckets exist but exceeding one only 429s; auto-suspension exists solely for failed logins (ADR-0025) | **Conflicts with a stated principle**: ADR-0092 says there is no auto-revoke anywhere. Needs an ADR reconciling that before any code |
| ~~**OpenTelemetry metrics**~~ | **CLOSED 2026-11-14 ([ADR-0301](../decisions/0301-otlp-metrics-push.md))**: the ADR-0185 meter (Prometheus `/metrics`) now also pushes OTLP/JSON to an operator-set endpoint through the egress guard, off by default. | Several declared-but-unwritten span kinds remain |
| **Helm chart / k8s install for RegulAIt itself** | NONE — we ship Compose on one EC2 host (ADR-0013); `deploy-k8s-client.ts` deploys *customer* workloads, not us | A chart + manifests + migration Job + the replica story. Natural vehicle for **P2 HA**, still open |
| ~~**Gateway-issued token TTL**~~ | **CLOSED 2026-09-06 ([ADR-0098](../decisions/0098-api-key-expiry.md), migration 0104)** — `api_keys.expires_at` plus org dials `apiKeyDefaultTtlDays` and `apiKeyMaxTtlDays`, enforced in `authenticate()` (the one place a bearer token becomes an identity, so there is no second path). Both dials ship NULL so an upgrade invalidates nothing. Expired and revoked are distinct 401s with distinct audit rule ids; the ceiling **refuses rather than clamps**, including refusing an explicit never-expires request. Retested live: enforced on two surfaces with a control, and an expired key at the MCP proxy gets ADR-0097's RFC 6750 challenge while the ledger still records `api-key-refused-expired`. | Residue: expiry cannot be extended, by design — a key past its date is reissued, not renewed. |
| ~~**Credential scrubbing over audit rows**~~ | **CLOSED 2026-09-06 ([ADR-0099](../decisions/0099-audit-log-credential-scrub.md), no migration)** — sited at ADR-0060's existing audit-chain chokepoint (`appendChainedAuditRows`), so raw `db.insert(auditLog)` calls and future call sites are covered by construction rather than by convention; proven on a raw insert and one inside a caller's own transaction. Redaction preserves correlation (`[redacted:<rule>:<len>:<fingerprint>]`), and scrubbing precedes hashing so ADR-0060 verification still passes — retested live, `status: ok` with a redacted row in range. | ~~But see S5~~ — **the 47 columns were closed 2026-09-06 by [ADR-0102](../decisions/0102-operator-prose-credential-scrub.md)**, which reuses this scrubber by reference (a test pins `PROSE_SCRUB === scrubAuditText`) so the two paths cannot drift. What remains is **S6** (content columns), not audit prose. |

**One discipline worth adopting outright, no code**: their invariant that every configuration
parameter must be expressible with identical semantics on every deployment surface, and a
feature is not done until all of them support it. Our BYOC and air-gapped modes are exactly
where that drifts.

**Two of their choices we deliberately refuse**: federated entries inheriting local access
without approval, and discovery results that are not entitlement-filtered.

---

# Addendum — external review by Codex (2026-09-07), findings F01–F08

> **Sequenced version lives in the build plan.** This section records the *findings*; the bucketed,
> sequenced treatment of them — together with the second review document (`PathForward.md`,
> PF-01…PF-14) and the automated block AER-001…003 — is in
> [ENTERPRISE_READINESS_PLAN.md](ENTERPRISE_READINESS_PLAN.md) §Addendum (2026-09-07). Two items
> from that intake are corrections to **our own** records rather than new gaps:
> **AER-002** — the enforced contract is a **project dispatch freeze on exhaustion**: an attributed
> tool priced `null` or `0` is blocked too. **Partly over-accepted on intake and corrected
> 2026-09-07**: AER-002 places the narrow wording in "the ADR title", which is false — ADR-0103 is
> titled *"Gate the MCP tool-call path on the project budget"* and already carries an explicit
> *"It does not gate on the price of this call"* section, and checklist row 58 already spells out
> the unpriced case. The only genuinely narrow artifacts were the **commit subject** (immutable
> history) and `STATE.md`'s headline. **R1** was therefore smaller than filed and is now done.
> **AER-003** — the reviewer's host violated the declared package manager; **this repo pins it
> correctly** (`packageManager: pnpm@10.33.0`, CI installs `--frozen-lockfile` via an action that
> reads that field). The real residue is that `README.md:69` documents no pinned clean-checkout
> command; tracked as **R2**.

The owner had another agent (Codex) review the project and hand over recommendations. Its own
caveat is accurate and worth preserving: it read source but did **not** start the application, run
tests, call providers, or inspect a deployment. Every finding below was therefore rechecked against
the tree at HEAD `2c90396` (102 ADRs) before being acted on. **7 of the 8 held**; the eighth was
stale by one day.

| # | Verdict on recheck | State |
| --- | --- | --- |
| **F01** — untrustworthy test gate | **TRUE**, already ours (§5 above) | **OPEN**, and now better understood — see §5's correction |
| **F02** — budget not enforced on MCP path | **TRUE** | ~~**CLOSED** — [ADR-0103](../decisions/0103-mcp-path-project-budget-gate.md)~~ **Correction 2026-10-03**: the 09-07 closure covered the MCP and model paths only; `POST /v1/connectors/:connectorId/invoke` still executed and billed on an exhausted project (Codex F02 recheck). **CLOSED 2026-10-03** — the same `preDispatchProjectGate` now sits on the connector invoke ahead of credential/PII/guardrail/egress/provider work ([ADR-0103 amendment 2026-10-03](../decisions/0103-mcp-path-project-budget-gate.md), `connector-project-budget.test.ts`). F03's first-crossing semantics still apply on all three paths. |
| **F03** — cap semantics under concurrency | **TRUE**, design question not defect | **OPEN** — named honestly in ADR-0103's limits |
| **F04** — secrets outside `audit_log` | **STALE** — S5 closed 2026-09-06 by ADR-0102 | ~~Its *extension* is new and open: exports, backups, traces, conversations were never assessed~~ **Correction 2026-10-03: the extension is CLOSED, and has been since 2026-09-17/18** — every named surface was assessed one at a time with a synthetic secret: [ADR-0111](../decisions/0111-trace-preview-credential-scrub.md) (traces leaked *and were exported*: fixed at ADR-0102's chokepoint; exports, backups and anchors proven clean), [ADR-0112](../decisions/0112-conversation-presentation-scrub.md) (conversations: the owner's option (c), redact at the presentation boundary) and [ADR-0115](../decisions/0115-eval-result-credential-surface.md) (`eval_results`, column by column). The Codex ledger carries F04 as CLOSED; this row simply never caught up. Declared residuals stand: S6 content columns (owner), S15, S16. |
| **F05** — approval not bound to payload | **PARTLY TRUE** | **CLOSED** — [ADR-0104](../decisions/0104-approval-payload-binding.md), migration 0106 |
| **F06** — prove end-to-end journeys | verification programme, not a finding | **OPEN**, largely owner-gated |
| **F07** — install/upgrade/recovery | verification programme, not a finding | **OPEN**, largely owner-gated |
| **F08** — documentation contradictions | 4 of 5 **TRUE**, 1 overstated by *me* | Partly closed below |

### Addendum 2026-10-03 — the F table as it stands today (HANDOFF)

The table above is the 09-07 record pinned to HEAD `2c90396` and stays as written (two of its cells
carry dated corrections of their own). These are the same eight rows on 2026-10-03, each with where
its status is proven. Every SHA and ADR below was checked against the tree; what could not be
checked from here is said in the row. `469b192` and `9869264` are SHAs on the gates-docs worktree
branch — if integration rewrites them, their subjects begin `test(f01): S8 diagnosed` and
`ci(f01): gate the phase1/phase2 SPA journeys`.

| # | Status 2026-10-03 | Evidence, and what is still unmet |
| --- | --- | --- |
| **F01** — untrustworthy test gate | **PARTIAL** | [ADR-0106](../decisions/0106-mock-socket-net-contract.md) (the suite's exit code made deterministic); [ADR-0107](../decisions/0107-unordered-single-row-reads.md) / [ADR-0108](../decisions/0108-test-side-unordered-reads.md) (unordered single-row reads swept, production side then test side); the 10-02 order-independence fixes `0fba74c` and `1515f23`. **Today**: S8 reproduced on a fresh database (`mcp-proxy.test.ts` then `compat-longtail.test.ts`, one `vitest run` each — 500 ≠ 409 every time), diagnosed to four platform credentials that file left behind under its own data key, and fixed test-side in its `afterAll` with a negative control (`469b192`; §5, S8); the stale "Actions exhausted" claims withdrawn (`4e13d79`; the two ROADMAP.md Track-0 rows that one missed, struck 2026-10-03 after review); `phase1.spec.ts` and `phase2.spec.ts` gated by the new `spa-journeys` job in `ci.yml` (`9869264`), whose first local run found phase2 assertions left stale by `cb55473` and repaired them — 39/39 locally; the job has not yet executed on a GitHub runner. **Unmet**: N repeated clean full-suite runs recorded against one head — left to the dispatcher's integration gate, not run in this change. |
| **F02** — budget not enforced on MCP path (and, found 10-03, the connector path) | **CLOSED 2026-10-03** | The MCP path since 09-07 ([ADR-0103](../decisions/0103-mcp-path-project-budget-gate.md)). The connector path the 09-07 closure missed: `4229704` (local branch `wt-sec2`, no longer on any ref here) landed on `dhruv/active` as `aa233bd` — the identical patch (same `git patch-id --stable`) — putting `preDispatchProjectGate` on `POST /v1/connectors/:connectorId/invoke` ahead of credential/PII/guardrail/egress/provider work, with `connector-project-budget.test.ts`; that commit also carries ADR-0103's 2026-10-03 amendment and the dated correction in the F02 row above. Ledger close: `0be5e93`. `3dc13d2` is batch C's review follow-up on `dhruv/active`, but its diff (one anchor sink per process, credential-name scrub, a preflight comment) does not touch the connector gate, so it is **not** confirmed here as an F02 follow-up. F03's first-crossing semantics apply on all three paths. |
| **F03** — cap semantics under concurrency | **PARTIAL — owner decision** | ADR-0103's honest limits (measured spend, first crossing allowed); [ADR-0125](../decisions/0125-shared-enforcement-counters.md) (run charges posted as a delta under `FOR UPDATE`, `shared-budget-charge.test.ts`). **Unmet**: the owner's choice between a documented threshold and a hard reservation (hold ledger); the permitted overshoot per cap (project, run/node, virtual key) is undefined; no concurrent near-boundary test of `preDispatchProjectGate`. |
| **F04** — secrets outside `audit_log` | **CLOSED** | [ADR-0102](../decisions/0102-operator-prose-credential-scrub.md) (S5), then the extension surface by surface: [ADR-0111](../decisions/0111-trace-preview-credential-scrub.md) (traces leaked and were exported — fixed; exports, backups, anchors proven clean), [ADR-0112](../decisions/0112-conversation-presentation-scrub.md) (conversations — the owner's option (c)), [ADR-0115](../decisions/0115-eval-result-credential-surface.md) (`eval_results`). The row above said "open" until `4e13d79` corrected it today. Declared residuals S6 (owner), S15, S16 stand. |
| **F05** — approval not bound to payload | **CLOSED, extended three times** | [ADR-0104](../decisions/0104-approval-payload-binding.md) (payload binding, migration 0106); [ADR-0105](../decisions/0105-consent-context-binding-and-expiry.md) (consent bound to the policy that demanded it, with expiry — AER-004); [ADR-0144](../decisions/0144-approver-action-review.md) (the approver reviews the effective action; the five browser journeys in demo.yml's `approval-review` job); [ADR-0166](../decisions/0166-consent-bound-to-mcp-target.md) (consent bound to the MCP target — AER-039, `749ee75`, `297d0b9`). |
| **F06** — prove end-to-end journeys | **PARTIAL — owner decisions first** | Real seeded-database journeys through `global-setup.ts`; `demo-intake.spec.ts` and `mcp-action-review.spec.ts` gated in demo.yml; phase1/phase2 gated today (`9869264`). **Unmet**: a cost-bounded real-provider journey (needs the owner's credential and spend), a browser-driven staged workflow (plan → sign-off → build → checks), restart / provider-loss / expired-credential recovery, and the plan-only no-instance boundary (`plan-only.test.ts:301`, the owner's to decide). |
| **F07** — install/upgrade/recovery | **PARTIAL — owner decisions** | ADR-0063 key custody and re-encryption tests, ADR-0062 mode-scoped egress, `setup-status.ts`, backup verification, the ADR-0110 pre-flight in CI, the 09-26 D01/D02 fixes, `demo:prepare` from an empty database. **Unmet**: an upgrade-from-prior-version proof, a restore drill since ADR-0035, a release keyring anyone can sign with (`infra/release-keys/README.md`), air-gapped egress validation on a real deployment; `docs/ops/DEPLOYMENT_READINESS_CHECKLIST.md` parked by the owner's 2026-08-01 decision. |
| **F08** — documentation contradictions | **All five named items closed; awaiting Codex confirmation** | `1b9d6cb` (10-02) cleared the AER-002/004/005 texts. `4e13d79` (today): `boot.ts` prints `/ui` (and README's "now 404" corrected), the F04 row above corrected, the "Actions exhausted" claims withdrawn (S12 here, CONTRIBUTING_PARALLEL_SESSIONS §4.7, and, after review found them missed, ROADMAP.md's "Re-enable CI" and "While CI is paused" rows; ADR-0110's "CI DID NOT EXERCISE THE NEW STEP" bullet remains a dated record in an ADR), and the guardrail and training capability claims assessed against the source (both hold — §F08 below). The F02 row's false closure was corrected by `aa233bd`. The structural point in §F08 stands: a supersession disclaimer did not stop a reader being misled, so this addendum states what is true now beside what was true then. |

## F02 — closed 2026-09-07 (ADR-0103, no migration)

`preDispatchProjectGate` had **exactly one production call site** (`agents-connectors.ts`, the
model/connector dispatch). MCP tool calls were priced (`mcp_tools.price_per_call_usd ??
mcp_servers.price_per_call_usd`) and attributed (a `usage_events` row carrying `projectId`, which
`projectSpendUsd` reads) — **metered and attributed, but never gated**. Two properties made it
worse than a plain missing check: the overspend surfaced later as a 409 on the *model* path, so the
path that overspent was the one path that never complained; and nothing in the repo asserted it.

Fixed in the one shared primitive both entry points funnel through, so the direct proxy route and
pillar 7's delegated worker inherit it structurally. Proof is stronger than an error code: the test
upstream counts **both** HTTP requests and tool-handler invocations and every blocked case asserts a
zero delta on both. Non-vacuity measured — 5 of 8 tests redden under a neutralised gate, and the 3
that correctly stay green are the ones asserting *unchanged* behaviour.

**Residue, stated not hidden**: this is a measured-spend, **first-crossing-allowed** gate, not a
reservation — that is F03, and it needs a hold ledger rather than another call site.

## F05 — closed 2026-09-07 (ADR-0104, migration 0106)

Approval lookup keys only on user/server/tool/status (`governed-evaluate.ts:201-212`); `approvals`
has no arguments column (`schema.ts:1148-1220`); queueing and the audit row both omit the payload.
An approver signs off on "may call `write_note`" and the caller may execute it with entirely
different arguments.

**One claim in an earlier revision of this entry was wrong and is withdrawn**: I wrote that
`mcp-proxy.test.ts` "currently passes while doing exactly that". It does not. That test queued its
approval with `{text:"hi"}` and executed with `{text:"hi"}` — matching arguments — and its retry
with `{text:"again"}` was refused by **single-use consumption**, not by any payload check. So the
existing suite never exercised the hole in either direction. The hole is nonetheless real: a
neutralised-binding control showed an approval signed for `{text:"safe"}` executing
`{text:"exfiltrate"}`. I asserted a test's behaviour from its shape instead of reading what it
passed in — the same error as M-030, one file over.

**Two compensating controls the review missed**, which bound the exposure to a one-shot swap per
approval cycle rather than unlimited reuse: consumption is atomic and single-use, and
`data_scope_rules` (`argPath`/`allowedValues`) constrain permissible values **before** approval
satisfaction and fail closed. The real defect is that **no ADR states the intended semantics**, and
neither the queue row nor the audit row records the payload — so the approver decides blind and
there is no forensic record of the arguments actually executed.

**Built as decided**: action-scoped consent by default with an explicit `tool` escape hatch; consent
is a sha256 over canonical `{projectId, arguments}` reusing **ADR-0060's `canonicalJson`** and
**ADR-0099's `scrubAuditDetail`** rather than adding a second canonicalizer or a second redactor;
the approver reads a scrubbed preview; the executed digest lands on the audit row under either
scope, closing the forensic half independently of the consent half. Both traps were handled: the
pending-entry dedup keys on the digest under action scope (and deliberately not under `tool`), and
strictest-wins runs over the rules that *actually matched*, using the kernel's own predicate.

Verified by the rows rather than by status codes: a call signed for `{text:"safe"}` attempting
`{text:"exfiltrate"}` sits **pending**, not consumed; two identical calls share a digest and the
second still re-queues; the same arguments under a different project carry a **different** digest;
a payload with a synthetic secret stores `[redacted:…]` in the preview while the call still
executes — the digest is pre-scrub, so redaction cannot move consent identity.

**Residue, stated not hidden.** (a) Legacy `approved` rows with a NULL digest do not satisfy an
action-scoped call — they re-queue, self-healing within one cycle. Backfilling was rejected as
manufacturing a consent no human gave. (b) **NEW — an ABAC-driven pause has no configurable
scope**: with no matching `approval_rules` row the strictest-wins default `action` applies
(fail-closed, correct), but `abac_policies` has no scope column, so an operator who legitimately
wants the `tool` reading for a policy-driven pause must author a parallel approval rule. (c) The
digest binds the arguments, not the state they act on.

## F08 — documentation, partly closed

- **CLOSED**: PENDING's stale rows on the S3 Object-Lock sink ("built but not wired" — contradicted
  by `audit-chain.ts`) and the copilot diff-applier ("nothing applies proposals" — contradicted by
  B8c). Both sat inside a dated inventory that *does* carry a supersession disclaimer, and an
  external reviewer was misled anyway. **That is the finding**: the disclaimer is not working.
- **CLOSED**: `STATE.md` front matter was `2026-08-13` against a narrative current to `2026-09-06`.
- **CORRECTED, and the correction is mine to own**: I reported that `boot.ts` prints `/app` and
  `/admin` which "now 404". **They do not** — both 302 to `/ui` and resolve 200. The item is real
  but cosmetic: a stale boot banner, not a broken link. I asserted the stronger claim without
  probing it. **CLOSED 2026-10-03**: the banner now prints the one surface, `UI: <address>/ui`;
  `/app` and `/admin` stay as 302s into it (`app.ts`, kept for SSO's `returnTo` whitelist and old
  bookmarks) and are no longer advertised. README's quickstart blockquote, which said those paths
  "now 404", was wrong the other way and is corrected in the same change.
- ~~**Not assessed**: the marketing-claim items (guardrails as heuristics, training-provider as
  retrieval + classical classification rather than local transformer training). Both look right on
  their face and neither is a code defect.~~ **ASSESSED 2026-10-03 — both claims hold at the
  source, and neither overclaims.** (1) *Guardrails are heuristics*: `packages/shared/src/guardrails.ts`
  says so at the point of implementation (lines 10–36): every shipped detector is a deterministic,
  local regex/term-list rule set carrying `tier: 'heuristic'`; no model-backed or external tier is
  registered (the `tier` field exists so one can be, behind the same interface); the file lists
  what the rules miss (obfuscation, non-English, novel framings) and why the shipped posture is
  `log`, not `block`. The gateway half (`apps/gateway/src/guardrails.ts`) only resolves modes and
  writes audit rows — it adds no detection. (2) *Training is retrieval + classical classification,
  not local transformer training*: `packages/training-provider/src/index.ts` (lines 1–60) is built
  around exactly that sentence — the `local` backend's methods are `retrieval_index` (a TF-IDF
  inverted index; no weights updated anywhere) and `text_classifier` (multinomial logistic
  regression by gradient descent over bag-of-words); the three LLM fine-tuning methods (`lora_sft`,
  `full_sft`, `dpo`) are reachable only through the four credentialed remote adapters, which refuse
  with `credential_required` when nothing is configured and are stated in the file to have never
  spoken to a live service. The admin screen (`RegulAItLlmPage.tsx`) renders each backend's own
  `limits` string next to the picker, including `local`'s "IT DOES NOT FINE-TUNE A LANGUAGE
  MODEL". Verdict: accurate capability claims, no code defect, nothing to change.

---

# Addendum — found while walking the demo runbook on a docker-less box (2026-09-26)

## ~~D01 — a malformed `REGULAIT_DATA_KEY` boots clean and fails later as a bare `500`~~ — **CLOSED 2026-09-26, and the original write-up was WRONG**

**Correcting myself first.** The heading above is what I wrote before testing it, from reading
code rather than running it. **The gateway does not boot clean.** `keyBytes` throws, so
`verifyDataKeyOnBoot` → `fingerprintOrNull` → `dataKeyFingerprint` → `keyBytes` raises before
anything starts. Verified by booting with a base64 key: exit 1, nothing listening. I asserted the
stronger, more alarming claim without probing it — the same error as F08's last bullet, and the
second time in one day that I wrote down a conclusion I had not executed.

**What was actually wrong** turned out to be two narrower things, both now fixed:

1. **The refusal was right and the message was not.** `keyBytes` threw a plain `Error`, and
   `main.ts` only converts `DataKeyBootError` into the operator sentence — everything else it
   re-raises. So the one place in this product written to be read at 3am mid-restore printed a
   stack trace from three frames down instead. There is now a `malformed_key` code, decided
   **first** in `decideDataKeyBoot` (ahead of every custody question — with a recorded fingerprint
   present the old ordering would have reported `key_missing`, sending an operator hunting a lost
   key rather than fixing a typo), filed to the ledger under `data-key-malformed`, and thrown as a
   `DataKeyBootError`.
2. **The seeder had no gate at all, and that is where the `500` came from.** `seed.ts` calls
   `buildApp` directly rather than `startGateway`, deliberately — constructing an app is not
   putting a deployment into service. But the seeder is usually the *first* thing run on a new
   deployment, so it is the first place the key can be wrong; it sailed through migrations and
   most of the seed and failed at `POST /v1/git/connections` as `500 {"error":"internal"}`. It now
   checks the value's **shape** up front and exits 1 saying so. Shape only: continuity is a
   question about a database in service, and the seeder's job is to populate one that is not.

**A real bug was found while fixing it.** The `switch` in `verifyDataKeyOnBoot` is what stops a
boot — `decision.ok === false` stops nothing, the `throw` does. It had no exhaustiveness check, so
adding `malformed_key` without a case would have made the gateway **come up on a key it had just
refused**. There is now a `never` default. That is the more dangerous defect of the two and it
existed only for as long as it took to add a code.

**Root cause of my own error, worth keeping:** `secrets.ts` said hex, `audit-scrub.ts` said base64,
and the format was only truly knowable from `Buffer.from(x, "hex")`. There is now one exported
authority, `dataKeyFormatError`, which `keyBytes` itself uses — so the validator cannot be more
lenient than the parser — and a test asserts exactly that.

## D02 — the runbook's first command does not run without docker

`docker compose up -d db minio minio-init` is step 1 and there is no container runtime on every box
this gets demoed from. Closed by **DEMO_RUNBOOK §1.1** (native Postgres 16, three env vars, steps
2–5 unchanged). The only real loss is MinIO and therefore the WORM anchor: without an Object Lock
bucket `resolveAnchorSink` (`apps/gateway/src/audit-chain.ts:601-606`) falls through to the **local
buffer**, not to `off`, so the posture ceiling is **6 of 7** with the anchor row reading
`tamperResistant: false`. §2 now argues that row is worth showing rather than apologising for.

## D03 — a branch outside `main` holds 2,751 lines, including SAP

`claude/authorized-foundation` is the one branch in this repository whose pull request (**#82**) was
**closed without being merged**. Every other branch's PR carries a `merged_at`. It holds two commits
and about **2,751 insertions** that are on no other branch:

- `packages/db/src/authorized/` — the "regulAIt Authorized" schema, including **`sap.ts` (508
  lines)** and `risk.ts`
- `scripts/gen-authorized-schema.py`
- an ADR that was renumbered 0031 → 0032 on that branch

Tip: `462591fc93bea1f02bab326a4aafb8361fec8bab`.

**Why this is recorded rather than left to be found.** The demo runbook tells whoever drives a demo
*"do not promise SAP — there is no code."* That is **true of the product** and stays true: nothing
here is on `main`, built, tested, migrated or reachable. But it is **not true of the repository**,
and somebody told the stronger version who then goes looking will find half a thousand lines of SAP
schema and reasonably conclude they were misled about something else too. The runbook states the
narrower, exact claim and points here.

**What this is not.** Not a feature, a roadmap item, or a commitment. It is dead code on a branch,
disclosed because an honest "we do not have this" has to survive somebody checking.

**If it is ever picked up**, treat it as a fresh design decision rather than a resumption: it
predates ADRs 0032–0127, the schema has moved a long way underneath it, and the ADR number it claims
is taken.

*(History, because it is short and the branch nearly went: excluded from the 2026-09-26 branch
cleanup for the reason above, deleted anyway in the sweep that followed, then restored the same day
from the SHA recorded here. Intact and verified against that SHA.)*

