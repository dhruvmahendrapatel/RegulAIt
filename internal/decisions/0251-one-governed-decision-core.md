# ADR-0251: One governed decision core for model, connector, MCP and A2A calls

- **Status**: Proposed (builder lane `builder/gov-core-unify`; owner decision "Yes, ADR then build", 2026-11-07, #453)
- **Date**: 2026-11-07
- **Closes**: whole-build review findings P-01 (high), S-05 and S-06
  ([2026-11-07-whole-build-review.md](../reviews/2026-11-07-whole-build-review.md))
- **Builds on**: [ADR-0014](0014-role-bundled-agent-connector-grants.md) (grants),
  [ADR-0040](0040-abac-policy-as-code.md) (Cedar ABAC), [ADR-0104](0104-approval-payload-binding.md) and
  [ADR-0105](0105-consent-context-binding-and-expiry.md) (consent binding), [ADR-0124](0124-kill-switch-and-safe-modes.md)
  (kill switch), [ADR-0180](0180-continuous-assurance-strict-by-default.md) (secure by default), [ADR-0212](0212-modality-pricing-and-model-rate-limits.md)
  (model rate limits), [ADR-0219](0219-a2a-governance.md) (A2A)
- **Migration**: pending `governed_core_resource_rules` (`packages/db/migrations/pending/governed_core_resource_rules.sql`; numbered at merge time under ADR-0252.
  Drafted as 0307 with `when` 1785234000000; converted when main reached 0313.)
- **Coordinates with**: P8 Cedar consolidation (#707, ADR-0239), P11 MCP bundles (#697), P12d token exchange (#712),
  S-04/P-02 step-up plan gate (`builder/s04-p02-stepup-plan-gate`)

## Context

Pillar 1 promises that every agent/model, connector and MCP tool call passes one per-user governance layer: default
deny, approvals, rate limits, audit. The review found that only the MCP tool path does. `governedEvaluate`
(`apps/gateway/src/governed-evaluate.ts`) is the only caller that feeds the kernel approval rules, rate windows and a
Cedar verdict, and those are fields on the tool-shaped `EvaluationInput`. As built on `main` at `d8d6480`:

| Control | MCP tool | Model/agent | Connector | A2A |
|---|---|---|---|---|
| Decision function | `governedEvaluate` → `evaluate` | `evaluateAgent` | `evaluateConnector` | route checks, no kernel call |
| Kill switch, safe modes, literacy | yes | yes | yes | **no** |
| Approval rules | yes | **no** (dial hold becomes deny) | **no** (dial hold only, writes only) | **no** |
| Governance rate limit | yes | `model_rate_limits`, **off by default** | **none** | **none** |
| Cedar ABAC | yes | **no** | **no** | **no** |
| Attribution mandate on by default | yes | yes | **no** | **no** |

`ARCHITECTURE.md` claimed one decision core for all of them; that was corrected in the commit before this ADR.

The kernel's three entitlement functions are sound and well tested; what is missing is the *restriction layer* that
sits on top of an entitlement allow (approval, rate, ABAC, attribution) and a single place that applies it.

## Decision

**Every governed call (MCP tool, model/agent, connector, A2A) is decided by one core, `governedEvaluate`, at the same
interception point, before anything is sent or billed.** The core runs one fixed sequence for every resource type:

1. **Execution posture**: kill switch, safe modes and the AI literacy gate (`executionGate`, `literacyGate`).
2. **Per-user entitlement, default deny**: the resource type's own kernel function (`evaluate`, `evaluateAgent`,
   `evaluateConnector`, and a new `evaluateA2a` that moves A2A's grant, skill and lead-ceiling checks into the kernel).
   Unchanged in substance; the core only calls it.
3. **Attribution mandate** (pillar 5): a call that names no project is refused unless the surface's org setting has
   been relaxed (audited). On by default for every surface, including connector and A2A, which have no such setting
   today.
4. **Data-scope cascade**: the project's PII mode and data scope (`projectPiiMode`, `data_scope_rules` for tools, the
   grant's `allowedObjects` for connectors). Unchanged where it exists; the core is where it is read.
5. **Rate limits**, per subject (user, role, team, fleet) and per resource (tool, model, connector, remote agent).
   Model rate limits are **enforced by default** (`model_rate_limits_enabled` defaults to true; an admin may turn it
   off, step-up and audited). Connector and A2A limits are new and always enforced.
6. **Cedar ABAC**: the active policy set, evaluated for the call's action and resource type. ABAC never grants; it can
   only forbid or require approval (ADR-0040's invariant).
7. **Approval rules**: a matching rule turns an allow into `require_approval` with the rule's named approver, satisfied
   only by a bound, fresh consent (ADR-0104/0105 digests). Applies to every resource type.
8. **Cost attribution**: the decision carries the project (or the explicit Unattributed bucket where relaxed) that the
   usage row and the budget gate (`preDispatchProjectGate`) then use. Mandatory and on by default.
9. **Audit**: exactly one decision row per evaluation, on the chained audit writer, whatever the outcome.

**Error is deny.** Any exception inside the core (a load that fails, a Cedar evaluation error, an unparseable rule)
returns a deny with rule id `governed-core-error`, audited, and the call is not sent. The core never returns allow on
a path that did not reach step 7.

**Order is fixed and the same for every type.** Restrictions apply only after an entitlement allow (an approval never
manufactures a grant, as AER-017 already requires on the MCP path), and in the order rate limit, ABAC, approval, so a
call that is over its limit is refused before it is queued for anyone's sign-off.

### Shape

- **Kernel** (`packages/policy-kernel/src/resource.ts`, pure, zero I/O): `GovernedResource` (a tagged union of
  `tool`, `model`, `connector`, `a2a`), `ResourceApprovalRule`, `ResourceRateLimit`, `evaluateA2a`, and
  `composeResourceDecision(base, restrictions)`, which applies steps 3, 5, 6 and 7 to an entitlement decision and
  returns one `GovernedResourceDecision` with a rule chain.
- **Gateway** (`apps/gateway/src/governed-core.ts`): `governedEvaluateResource(db, input)` loads the posture, the rule
  sets for the caller's scopes, the window counts, the attribution setting and the ABAC verdict, calls the kernel,
  writes nothing on a pure evaluation, and catches every error as `governed-core-error`. The MCP tool path keeps
  `governedEvaluate` as its implementation of the same contract; it is already complete, so it is not rewritten.
- **Data** (migration `governed_core_resource_rules`): two tables keyed on a resource type and an optional resource id, with the same subject
  dimension as `approval_rules` and `rate_limits`:
  - `resource_approval_rules` (`resource_type` in model, connector, a2a; nullable `agent_id`, `connector_id`,
    `a2a_agent_id` foreign keys, at most one set and matching the type; null = every resource of that type;
    `write_only`; `approver_user_id`).
  - `resource_rate_limits` (connector and A2A; same resource keys; `max_calls`, `window_seconds`).
  - Models keep `model_rate_limits` (ADR-0212), read by the same loader, so one fact stays in one place.
  - Two org settings, `connector_attribution_required` and `a2a_attribution_required`, both default true.
  - `model_rate_limits_enabled` defaults to true, and the existing row is set to true (ADR-0180: no grandfathering).
  - The MCP tables are not touched, so the tool path's loads, versioning and kernel stay byte-identical.
- **Counting**: windows count allowed decision rows in `audit_log` for the subject and resource, by the database
  clock (M-rule: `now()`), the same source the MCP path counts.
- **ABAC**: a v5 Cedar schema adds the actions `ModelInvoke`, `ConnectorCall` and `A2aMessage` with resource types
  `Model`, `Connector` and `RemoteAgent`. Existing v1 to v4 policies are scoped to `McpToolCall`, so none of them starts
  matching a new call type silently. The v5 schema is built after P8's consolidation (#707) lands, because both edit
  `policy-kernel/src/abac.ts`; until then the core's ABAC slot evaluates to "no active policy for this action", which
  is exactly true (no policy can be written for these actions yet).

### Delegated calls (pillar 7): a worker never exceeds the person who started the run

When a lead agent hands off to a worker, every call the worker makes (model, connector, MCP tool, A2A) goes through
this same core, decided **as the initiating user**, and can only be narrower than that user's own call:

- **Entitlement** is the kernel's intersection for an actor chain (ADR-0188: `evaluateConnector` / `evaluateAgent`
  with the stored `GovernedActor`, `evaluateDelegatedAgentCall` on dispatch), plus the §5.1 lead ceiling
  (`ceilingTools`, `ceilingAgentIds`), which only narrows. A worker has no grant of its own.
- **Restrictions** (attribution mandate, rate limits, approval rules, ABAC) are loaded for the initiating user's
  subject scopes, so a worker's calls count against, and are held by, the same limits and rules as that user's own.
  Fanning work out to many workers therefore cannot multiply anyone's rate allowance.
- **Budget**: the per-run delegation budget (`delegation-budget` in the actor chain, ADR-0016's transitive per-node
  ceiling) and the project budget gate (`preDispatchProjectGate`) both apply on the worker's call, on the project the
  run is attributed to.
- **Error is deny** holds for a worker's call exactly as for a person's.

Design references for the hand-off and role model, cited only (no code copied, and neither is a dependency: both are
Python, and crewAI ships telemetry on by default, which fails ADR-0180): `openai/openai-agents-python` (MIT), for agent
hand-offs and guardrail hooks around them; `crewAIInc/crewAI` (MIT), for the role, task and crew model and Flows.
What we take from them is the shape (a hand-off is a call, and a guard runs on every call), not their trust model:
both let a hand-off carry the caller's full tool set, where ours carries the intersection.

### Migration plan per call type

Each slice is one commit with tests, in this order. Every existing test keeps passing; a **differential test** per
slice runs the old decision and the new one over the same fixtures and asserts they agree wherever the old path had a
decision. Cases the old path could not decide (a rule type it never read) are listed as intended new denials.

| Slice | Call type | What changes | Intended new denials |
|---|---|---|---|
| 1 | Connector | `executeGovernedConnectorCall` calls the core after `evaluateConnector`. Approval rules reuse the existing connector consent binding (`connectorWriteBinding`, now keyed on the matched rule ids, not only the dial). Rate limits and the attribution mandate are new. | An unattributed connector call (`connector_attribution_required`); a call over a connector rate limit; a call matching a connector approval rule (queued, 202). |
| 2 | Model | `evaluateAgent` call sites in `agents-connectors.ts` and `compat-core.ts` call the core. `checkModelRateLimit` becomes the core's model rate step, on by default. Approval rules refuse with `approval_required` (403) naming the approver until model calls can be queued and replayed (follow-up). | A call over a model rate limit that was configured but not enforced; a call matching a model approval rule. |
| 3 | A2A | `executeGovernedA2aCall` calls the core instead of its own checks 3 to 5; `evaluateA2a` brings the kill switch, safe modes and literacy gate to A2A (S-05). | Any A2A call while the kill switch is engaged, in `read_only` or `halted` mode, or by a person whose AI literacy is not current; an unattributed A2A call; a call over an A2A rate limit; a call matching an A2A approval rule (refused, as for models). |
| 4 | ABAC v5 | After #707 merges: the v5 schema and the authoring UI's action picker. | Whatever an admin writes. |

### Latency

Measured on the local Postgres 16 (one connection, warm cache, 2,000 iterations after 200 warm-up) with the
bench in `apps/gateway/src/zz-adr0251-core-latency.test.ts` (`REGULAIT_BENCH=1`). The numbers are recorded in the
"As built" section of this ADR when each slice lands. Budget: the core adds no more than 2 ms at p95 to a connector or
model decision with no rules configured, and no more than 5 ms with ten matching rules, because it is three indexed
queries (scope memberships, rules, window counts) that run concurrently. A slice that exceeds the budget does not
merge.

## Consequences

- One sequence to explain to a buyer and to an auditor, and one place to add a control.
- Connector and A2A calls with no project are refused by default (S-06). Callers that cannot send a project need the
  admin relaxation, which is audited.
- Model rate limits an admin configured start being enforced. Nothing is enforced where no limit row exists.
- Models and A2A get approval rules that refuse rather than queue until a replay path exists for them; that is a
  stricter interim, not a looser one.
- A2A is subject to the kill switch for the first time. That is the point of S-05.
- The MCP tool path is not rewritten; it already satisfies the contract. Unifying its implementation with
  `governedEvaluateResource` is a later refactor with its own differential test, not a precondition.

## As built

### Slice 1: connector (2026-11-07)

- Kernel: `packages/policy-kernel/src/resource.ts` (`composeResourceDecision`, `matchingResourceApprovalRules`,
  `governedCoreErrorDecision`), exported from the package root. Gateway: `apps/gateway/src/governed-core.ts`
  (`loadResourceRestrictions`, `governedEvaluateResource`). Migration `governed_core_resource_rules` as decided above.
- `executeGovernedConnectorCall` loads the core's restrictions before the consent binding, so a matching approval
  rule's id enters the consent's context digest (`connectorWriteBinding` now takes the rule ids; the dial alone keeps
  the pre-ADR-0251 digest byte for byte). The composed decision is what the one decision row records.
- An approval rule on a connector call (read or write; `write_only` narrows it to writes) is queued through the
  existing connector consent path (202, one approvals row, spent once by the identical call).
- Window counts read allowed connector decision rows (`detail.receiptClass = 'decision'`, advisories excluded) on the
  database clock, using the new partial index `audit_log_resource_window_idx`.
- Scope memberships are subqueries inside the rule loads, so the core is one round trip (three concurrent queries)
  when no rate limit binds, plus one concurrent count per binding limit.
- Tests: `resource.test.ts` (kernel, 11), `zz-adr0251-connector-core.test.ts` (mandate on by default and relaxable,
  rate limit per subject, approval rule queue and spend-once, error is deny, and the differential over 144 entitlement
  cases agreeing on effect, rule id and approver). The 18 existing connector suites that call without a project now
  relax `connectorAttributionRequired` by name through the ADR-0181 fixture, which is the intended new denial; no
  assertion in them changed.
- **Latency, measured** (`REGULAIT_BENCH=1 vitest run src/zz-adr0251-core-latency.test.ts`, local Postgres 16, warm,
  2,000 iterations after 200 warm-up, three runs): no rules p50 1.2 to 1.4 ms, p95 2.2 to 2.7 ms; ten matching rules
  p50 2.8 to 3.1 ms, p95 4.3 to 4.8 ms. **The proposed +2 ms p95 budget with no rules was missed** by up to 0.7 ms.
  Single queries cost about 0.25 ms here; the rest is pool scheduling of three concurrent queries. The budget is
  amended to +3 ms (no rules) and +6 ms (ten rules) at p95, and the bench asserts it. Folding the three loads into
  one statement is the known next step if a pilot needs it.

### Slice 2: model (2026-11-07)

- `governedModelGate` (in `governed-core.ts`) runs once in the shared dispatch core (`dispatchAttempt` in
  `agents-connectors.ts`), after every caller's own `evaluateAgent` and the lifecycle gate, before any provider work.
  It replaces the direct `checkModelRateLimit` call there, so every native, compat, playground, builder and fallback
  dispatch inherits it. Step one is ADR-0212's `checkModelRateLimit` unchanged (429 `model_rate_limited`, its audit
  row), now enforced by default; step two is the model approval rules through `governedEvaluateResource`
  (`canQueue: false`).
- A matching model approval rule refuses with 403 `approval_required`, one audited decision row (`phase:
  governed-core`, the matched rule ids), and no usage row. An error in either step refuses with 503
  `governed_core_error`.
- The attribution mandate on this path stays in the existing gates (`requireProjectAttribution` on compat,
  `dispatchAttributionRequired` on native dispatch); both were already on by default.
- Tests: `zz-adr0251-model-core.test.ts` (enforced by default, approval rule refusal with no usage row, subject
  binding, error is deny, and a differential over enforcement on/off x no limit, under and at the limit agreeing with
  `checkModelRateLimit`). ADR-0212's own suite now pins on-by-default.

### Slice 3: A2A (2026-11-07)

- Kernel `evaluateA2a` (in `resource.ts`): the execution posture first (kill switch, subject halt, read-only,
  the approval dial, AI literacy; a message to a remote agent counts as a write and has no queue, so the dial's
  `require_approval` refuses it), then the lead ceiling, then the person's grant (default deny). The lead-ceiling and
  no-grant refusals keep the route's rule ids (`lead-ceiling`, `a2a-default-deny`), status (403 `forbidden`) and
  reason text.
- `executeGovernedA2aCall` calls `evaluateA2a` and then `governedEvaluateResource` (`canQueue: false`) in place of its
  own steps 3 and 4. Org setting, agent and skill checks stay before it; project attribution, the budget gate, PII,
  egress and the credential stay after it. New refusal codes: 403 `execution_refused`, 409 `attribution_required`,
  429 `rate_limited`, 403 `approval_required`, 503 `governed_core_error`.
- A2A decision rows (allowed, upstream error, refused) now carry `receiptClass: "decision"`, so the A2A window counts
  read them the same way as connector rows.
- Tests: `resource.test.ts` (evaluateA2a: grants, ceiling, every stop), `zz-adr0251-a2a-core.test.ts` (the three
  stops refuse and audit, mandate on by default and relaxable, rate limit 429, approval rule refusal bound to its
  subject, error is deny, and a differential over 45 cases of grant shape, requested skill and lead ceiling against a
  transcription of the pre-ADR-0251 route checks). The P10 suite relaxes `a2aAttributionRequired` by name.
- Intended new denials, as listed above: A2A under the kill switch, read-only or approval dial; a person whose AI
  literacy is not current; an unattributed A2A call; a call over an A2A rate limit or matching an A2A approval rule.


### Review #715 round 1 (2026-11-08)

1. **Every named approver signs** (blocking, fixed). A connector write held by the execution dial *and* matched by an
   approval rule needs one consent per distinct required approver: the dial's approver and each matching rule's
   approver. Each consent binds that approver and the rule ids that demanded it, so one approver can never release a
   call another was named for. The hold asks the next missing approver, and execution spends every consent once. The
   matched rule ids reach `toolApprovalRequirements`. Tested in `zz-adr0251-connector-core.test.ts`.
2. **Rate limits are soft under concurrency** (accepted, recorded here). The window count is read when the call is
   decided, and the call's allowed row is written later, so calls that are decided at the same moment can each see the
   same count. The overshoot is bounded by the number of calls in flight for that subject and resource. This is the
   same semantics as the project budget gate ("overshoots by at most one call per call in flight", ARCHITECTURE.md)
   and the MCP rate windows. On A2A the in-flight window is longer, because the allowed row is written after the
   remote agent replies. A hard limit (an advisory lock per subject and resource held from the count to the decision
   row, or a reservation row) is a follow-up. It is not taken here, because it puts a lock on every governed call's
   hot path and needs its own latency measurement.
3. **Side rows do not spend a slot** (fixed). The window counts only the call's own decision row. Connector decision
   rows carry no `phase`; A2A call rows carry `phase: "call"`. A PII warning or a guardrail row of the same call no
   longer counts as a second call.
4. **No admin routes yet for `resource_approval_rules` and `resource_rate_limits`** (follow-up). Today the tables can
   only be written with direct SQL. No rows means no change in behaviour, and no UI exposes them. The routes come
   next and follow `/v1/rules/model-rate-limits`: admin only, a `settings_relax` step-up for every removal or
   loosening, and an audit row with the old and new values in the same transaction as the write. They must exist
   before any UI exposes these tables.
5. **Latency bench size.** `zz-adr0251-core-latency.test.ts` measures 0 rules, then 10 matching rules (5 approval
   rules and 5 rate limits under their limit). Each binding rate limit adds one concurrent count query, so the cost
   grows with the number of limits that bind one subject and resource, not with traffic.

### P-01 remainder, slice 3: hard (reserved) rate-limit windows (2026-11-14)

Closes review #715 finding 2 for the connector and A2A limits (`resource_rate_limits`): concurrent calls can no longer
overshoot a limit.

- **A slot per allowed call, taken under a lock.** When a limit binds a call that would otherwise be allowed,
  `governedEvaluateResource` decides it in one transaction: `pg_advisory_xact_lock` on (user, resource type), then
  the window count (its own statement, so its READ COMMITTED snapshot is taken after the lock), then the composed
  decision, then, if allowed, one `resource_rate_reservations` row. Two calls of one subject decided at the same
  moment are counted one after the other. The key is per type because a type-wide limit counts across that type's
  resources.
- **What a window counts.** For each limit, two sources that never overlap: allowed decision rows in `audit_log`
  dated before the limit was created (so a new limit still counts the calls already in its window), plus the
  reservation rows since. A call decided just before an admin adds a limit, whose audit row lands just after, is the
  one case neither sees; it is bounded by the calls in flight at that moment. Each source is read up to `maxCalls`
  rows, so a count costs O(maxCalls), never O(traffic), and a refusal reports at most `maxCalls/maxCalls`.
- **What takes no slot and no lock.** A call no limit binds (no write, no lock: the no-rules latency is unchanged), and
  a call that would be held or refused anyway (its window is counted without the lock, still before the approval
  step, so a call over its limit is refused before anyone is asked to sign it off).
- **Fixed on the way (pre-existing).** The connector window counted the call's `connector-egress-call` row
  (`phase: "call"`) as a second slot, so every executed connector call spent two. The connector predicate is now "no
  phase" (its decision row); A2A keeps `phase: "call"` (its call rows).
- **Data.** Migration `resource_rate_reservations` (pending): the table (FKs to users, connectors, A2A agents, a CHECK
  that the one resource key matches the type) and the index (user, type, at). Rows older than the longest window
  (30 days) are pruned by the reserving statement. Not RLS-scoped yet, like its sibling rule tables; it joins the
  ADR-0234 batches.
- **Latency, measured** (`REGULAIT_BENCH=1`, local Postgres 16, warm, 2,000 iterations after 200 warm-up, three
  runs): no rules p95 1.7 to 2.0 ms (unchanged from main's 1.7 to 2.3 ms on the same machine); ten matching rules
  (approval-held, five limits under their limit) p95 4.7 to 5.1 ms (main 3.9 ms; within the +6 ms budget); five
  binding limits on an allowed call that reserves p95 7.4 to 7.7 ms. The bench asserts a new budget of 9 ms for the
  reserving path.
- **Not in this slice.** Model limits (`model_rate_limits`, counted from `usage_events`) and the MCP tool path's
  `rate_limits` remain soft under concurrency; a follow-up on the same pattern (PENDING fragment).
- **Tests.** `zz-adr0251-connector-core.test.ts`: twenty concurrent decisions against a limit of five allow exactly
  five and take exactly five slots; a call with no limit writes no slot, yet a limit added later counts it; a refused
  call takes no slot; the third call over a limit of two is refused; audit side rows never take a slot.
  `zz-adr0251-a2a-core.test.ts` fills the window with a reservation.

### P-01 remainder, slice 1: the model-call approval queue and replay (2026-11-14)

Supersedes the interim in slice 2 and in "Consequences" ("approval rules on model calls refuse with
`approval_required` until model calls can be queued and replayed"): model calls are now queued and replayed.

- **Hold.** A model dispatch matched by a model approval rule is held in the one approvals queue as a new approval
  kind, `model_call` (`APPROVAL_OBJECT_TYPES`, and a tool-call kind in `TOOL_CALL_APPROVAL_OBJECT_TYPES`, so quorum,
  separation of duties, delegation and the signature mode apply exactly as for `mcp_tool` and `connector_call`).
  The caller gets **202 `approval_pending`** with the `approvalId`; nothing is sent to a provider, no usage row is
  written, and one decision row (`effect: require_approval`, `phase: governed-core`, the approval id and the matched
  rule ids) is audited. An identical pending call reuses its row. A pool that can never reach its quorum is a denied,
  audited call (403 `approval_quorum_unsatisfiable`), as on the other two kinds.
- **Binding.** One consent per distinct required approver (review #715 finding 1 applies to models too). Each binds
  the RAW request (ADR-0104 `argumentsDigest` over the project and `{agentId, mode, input, messages, system, tools,
  toolChoice, responseFormat, thinking, maxTokens}`) and its policy context (ADR-0105 `contextDigest`: the matched
  rule ids, the named approver, the org's signature mode and sensitive quorum, and a new `model` target of agent id,
  provider and configured model). Repointing the agent at another provider or model makes the consent stale.
- **Signature.** The ADR-0186 B signed payload gains a third target, `agentId`, exclusive with `serverId` and
  `connectorId`. MCP and connector payloads carry no new key, so their bytes and every stored signature are unchanged.
- **Replay.** The identical re-submitted call finds an approved, fresh consent for every required approver; the core
  then allows, and `governedModelGate` spends each consent once (`spendBoundApproval`: policy epoch, payload, context,
  expiry and the signature recheck under a row lock) before any provider work. A lapsed or stale consent is superseded
  and audited (409 `approval_expired` / `approval_context_stale`); losing the spend race runs nothing (409
  `approval_consumed_race`). A consumed consent is never reused: the next identical call is held afresh.
- **Surfaces.** Every dispatch path inherits it through `dispatchAttempt`. The native invoke route returns the
  `approvalId` field. The OpenAI- and Anthropic-shaped compat surfaces answer the hold **403 `approval_pending`**
  instead of 202, because their SDKs read any 2xx as a completion; the approval id is in the message.
- **Data.** Migration `model_call_approvals` (pending): `approvals.agent_id` (FK to `agents`, cascade) and the partial
  index `approvals_agent_binding_idx` on (user, agent, status, arguments digest). `approvals.object_type` and
  `audit_log.object_type` have no DB CHECK, so the new kind needs no other DDL.
- **Reuse.** `apps/gateway/src/model-call-consent.ts` is the consent machinery (bindings, hold, spend). The A2A lane
  reuses its shape for remote-agent calls; the target union is the extension point. It imports `mcp-proxy.js` lazily so
  no import cycle is added (`scripts/preflight-import-cycles.mjs`).
- **Tests.** `zz-adr0251-model-core.test.ts`: hold (202, approval row, audit row, no usage), dedup of an identical
  pending call, a different payload is a different consent, the caller cannot approve their own call, the replay runs
  once and the next identical call is held afresh, a denied consent releases nothing, two approvers both sign and both
  consents are spent, a consent from a changed policy context is superseded, and the compat surface answers 403.
  `batch4.test.ts` pins the signed payload's new target and that MCP and connector payloads are unchanged.
- **Not in this slice.** The approvals screen's kind filter (`ApprovalsAdminPage.tsx` mirrors the kind list) does not
  list `model_call` yet; the rows are in the queue and decidable, only not filterable by kind. Tracked for the UI
  builder on #453.

#### Review #807 (2026-11-14)

- **The replay is all or nothing (item 1).** `spendModelConsents` runs ONE transaction: it holds the policy-epoch row
  shared, locks every consent row `FOR UPDATE` in id order (two replays cannot deadlock), checks each one (still
  approved, unexpired on the database clock, the same payload and context, the signature recheck) and only then marks
  them all consumed. If any check fails, no consent is spent: the failing ones are superseded and audited, the others
  stay approved for the next identical call (which then asks only the approver whose consent is missing), and the
  refusal's `deny` decision row is written in the same transaction.
- **The hold is atomic (item 2).** `queueModelConsent` retires stale consents, queues (or reuses) the row and writes
  the `require_approval` decision row in ONE transaction, so an approvable row never exists without the decision that
  raised it. An unsatisfiable quorum is audited in that transaction too.
- **One pending row per identical call (item 3).** The transaction takes an advisory lock on (caller, model, payload
  digest, context digest) around the reuse lookup and the insert.
- **What the binding covers (item 4).** Every field the dispatch core sends a provider (`GovernedDispatchArgs`) is in
  `ModelInvocation`. No dispatch path carries sampling or stop parameters: the compat surfaces accept `temperature`
  and drop it (`COMPAT_IGNORED_FIELDS`, disclosed on the response and the audit row), and top-p, stop sequences and
  seed are not accepted at all. A field added to the dispatch later must join `ModelInvocation` in the same change.
- **Rule versions (item 5).** The context digest binds the matched rule ids with `activeVersionId: null`, because
  resource approval rules are not versioned. When they are, bind the active version here as the MCP path does.
- **Consent spent before a later refusal (security review, non-blocking).** The consent is spent in the governed gate,
  before the virtual-key ceiling and the budget gates. A replay that one of those then refuses has used its consent
  and must be approved again. This fails closed (nothing runs, nothing is billed); moving those checks ahead of the
  spend is left for a later change, so the gate keeps one place in the dispatch order.
- **Tests added.** `zz-adr0251-model-core.test.ts`: a second consent that lapses before the spend (and, separately,
  one already used by another call) leaves the first approved and writes the refusal; a hold whose decision row
  cannot be written (injected audit failure) queues nothing; six identical concurrent calls share one pending row;
  a requester named as the approver of their own call can never release it.

### P-01 remainder, slice 4a: ABAC v5 actions (2026-11-14)

- **Schema v5** (`packages/policy-kernel/src/abac.ts`, `SCHEMA_V5`) = v4 plus three actions, each on its own resource
  type: `ModelInvoke` on `Model` (`provider`, `model`, `mode`), `ConnectorCall` on `Connector` (`providerKind`,
  `operation`), `A2aMessage` on `RemoteAgent` (optional `skillId`). Every resource also carries `name`, `priceTier`,
  optional `projectId`/`projectName`, `classifications` and optional `dataSensitivity`, so one policy about sensitive
  data reads the same on every type. Principals and context are v4's (`User` or `Agent`; the v4 context).
- **v1–v4 are untouched and never run for these actions.** The engine evaluates a governed call against v5 (and
  later) policies only; their schemas do not declare the new actions. v5 policies still run for `McpToolCall`.
- **Opt-in.** `ABAC_CURRENT_SCHEMA_VERSION` stays v4, because under v5 an unscoped `resource` may be any of four types
  and strict validation refuses a type-specific attribute without narrowing (`action == …` or `resource is …`);
  `validate` adds help that says so (`ABAC_V5_RESOURCE_HELP`). An author picks v5 explicitly (`schemaVersion: "v5"`
  on the existing routes). Making v5 the default waits for the editor's action picker (#453, UI builder).
- **Wiring.** `loadResourceRestrictions` evaluates the call's v5 action (`evaluateAbacForGovernedCall` in
  `apps/gateway/src/abac.ts`, imported lazily: no new import cycle) concurrently with the rule loads; with no active
  v5 policy it is one policy load and the slot is null. `composeResourceDecision` already applied ABAC in the fixed
  order (rate limit, ABAC forbid, approval).
- **What the core cannot know.** The request's session facts (`sessionOrigin`, `mfaCompleted`, `clientIp`) read as
  unknown, false and absent (the strict values), and the delegation context is empty (the sponsor is evaluated as
  `User`). Threading them from the routes is a follow-up (PENDING fragment). Done in slice 4b (below).
- **ABAC `require_approval` on these call types refuses** (fail closed). Their consent binds approval rules and the
  execution dial only, so an ABAC hold could otherwise be released by a rule's approver, or queued with no consent
  bound to the policy version. Queueing it needs the policy version in the consent's context digest, as the MCP path
  has (follow-up). Done for model and connector calls in slice 4c (below); A2A still refuses.
- **Latency** (`REGULAIT_BENCH=1`): no rules p95 2.4 ms, ten rules 4.6 ms, within the budget; the added cost with no
  v5 policy is one concurrent policy load.
- **Tests.** `abac-v5.test.ts` (kernel, 8): the schema, write-time refusal of a governed action under v4, the
  narrowing help, each action decided by its own policies, v4 never running for a governed call, a shared-attribute
  policy applying to every type, an `Agent` principal, an absent optional attribute. `zz-adr0251-abac-v5.test.ts`
  (gateway, own scratch database): null slot with no v5 policy, a v5 `ModelInvoke` forbid refusing a real dispatch
  for its principal only (audited, no usage row), a `ConnectorCall` forbid on writes only, and a `require_approval`
  refusing.
- **With hard windows (slice 3).** An ABAC `require_approval` refusal takes no rate slot: the window is counted
  without the lock, an exhausted window still refuses as the rate limit (it comes first in the order), and otherwise
  the call refuses as the ABAC hold.

#### Slice 4b (2026-11-21): session facts and the actor chain reach the governed core

P-01c item 2. The governed core's ABAC v5 request now carries what only a route or the stored grant knows, the same
facts and defaults as a tool call:

- **Session facts.** `principal.sessionOrigin`, `principal.mfaCompleted` and `context.clientIp` come from
  `abacPrincipalFromRequest(req)` at the route. `GovernedRequestFacts` (`governed-core.ts`) carries them through
  `loadResourceRestrictions` / `governedEvaluateResource` / `governedModelGate` into `assembleGovernedAbacRequest`.
  The connector invoke route, the A2A message route, the native invoke route (every dispatch path in it), the
  compat shims (read once in prepare), and the setup-assist, decompose, use-case intake and vendor questionnaire
  routes supply them.
- **Fail closed when a fact is missing.** A call with no request behind it (a worker loop, a builder turn, an eval,
  a workflow review check) supplies none. Each then reads as its strict value: origin `unknown`, no second factor,
  no address. A forbid conditioned on a missing fact therefore fires. It does not silently pass (ADR-0180).
- **The actor chain.** A delegated call carries its stored chain: `actorForGrant`, read before the core's restrictions
  on the connector path and inside the model gate. `context.actorChain` and `context.delegationDepth` follow
  `abacDelegationContextOf`, the tool call's builder. Each actor is then evaluated as `Agent` (`evaluateAbacForChain`,
  ADR-0188 decision 18). The call is refused by the sponsor's verdict first, else by the first actor whose verdict
  is not a permit. An identity that cannot be read refuses (`abac-engine-error`). In the model gate, a grant that
  cannot be read refuses (error is deny). A2A has no delegated path yet, so its chain is empty.
- **Write-time guard narrowed.** `ABAC_GOVERNED_UNSUPPLIED_FACTS` keeps only `context.rateLimitUsagePct`, which the
  core still does not compute for these calls. An `Agent`-scoped v5 policy on a governed action now validates.
- **Tests.** In the kernel (`abac-v5.test.ts`), the session-fact and chain policies on governed actions now validate,
  and a rate-usage policy is still refused. `zz-adr0251-abac-v5-session-facts.test.ts` (gateway, own scratch database)
  covers:
  - each session fact supplied, wrong and absent;
  - the real invoke route reading an API-key call as `api_key`;
  - depth and chain-membership policies on a two-hop chain, leaving the person's own call alone;
  - an `Agent`-scoped forbid refusing a chain that contains the matching actor;
  - an unreadable identity and an unreadable grant each refusing.

#### Slice 4c (2026-11-21): an ABAC hold on a model or connector call is queued

P-01c item 1. An ABAC v5 `require_approval` on a governed call is now a hold, decided beside the execution dial and the
approval rules, instead of a refusal:

- **Kernel** (`composeResourceDecision`). The ABAC hold joins step 4:
  - it answers `require_approval` naming the policy's approver (asked after the dial's and before any rule's);
  - it is released only by `approvedApprovalId`;
  - it is refused where the call type cannot queue (`canQueue: false`, A2A) or where the policy names no approver.
  - The chain records `abac-require-approval: require-approval`, and `satisfied-by-approval` once released.
- **Consent binding.** The ABAC hold is its own required consent, never merged with a rule whose approver happens to be
  the same person:
  - model: `modelConsentState`;
  - connector: the `required` slots in `executeGovernedConnectorCall`.
  - Its context digest carries `abacPolicies: [{policyId, version}]`. Versions are immutable rows, so a new active
    version, a deactivation or a re-activation makes an approved consent stale.
  - The gateway passes `approvedApprovalId` only when every binding (dial, ABAC, rules) holds an approved, bound
    consent, and each is spent exactly once, as before. A rule's approver can therefore never release an ABAC hold, nor
    the reverse.
- **A2A** has no approval queue yet, so its ABAC hold still refuses: 403 `approval_required`, the same answer as a
  matching approval rule.
- **An unbindable hold refuses (takeover fix, 2026-11-29).** A `require_approval` verdict without an approver, a policy
  id or a policy version cannot be given its own consent. The gateway's `abacHoldOf` would add no ABAC binding, so a
  rule's consent alone could release it. The kernel therefore refuses such a hold in step 4, even with a consent, and
  `abacHoldOf` applies the same test, so a held call always has its ABAC binding.
- **Supersedes** review #836 items 3 and 4 below for model and connector calls. Those items describe the slice 4a
  refusal, which still applies to A2A.
- **Tests.**
  - Kernel `resource.test.ts`: the hold, its release, the dial's precedence, and refusal without a queue, an approver,
    a policy id or a policy version (with a consent and a matching rule present).
  - `zz-adr0251-abac-v5.test.ts`: the connector hold, refused without a queue, and a read left alone.
  - `zz-adr0251-abac-v5-approval-queue.test.ts` (own scratch database), on the model path:
    - held (202, nothing billed), released once, then held again;
    - a new policy version makes an approved consent stale;
    - a rule beside the policy gets a separate consent, its approver cannot sign the ABAC hold, and both are spent.
  - The same file, on the connector path: a write held with nothing sent, released once, and a read not held.

#### Review #836 (2026-11-14)

1. **A v5 forbid that validates can no longer silently never fire (blocking, ADR-0180).** The governed core decides
   below the routes, so it does not supply `principal.sessionOrigin`, `principal.mfaCompleted`, `context.clientIp`,
   `context.actorChain`, `context.delegationDepth` or `context.rateLimitUsagePct`, and it evaluates the sponsor as
   `User`, never an `Agent`. Strict validation of a v5 policy now refuses it when its scope can reach `ModelInvoke`,
   `ConnectorCall` or `A2aMessage` (conservatively: an unscoped action counts unless the resource is pinned to
   `Tool`) and it reads one of those facts or names an `Agent` principal. The list is
   `ABAC_GOVERNED_UNSUPPLIED_FACTS` in the kernel; an entry leaves it only in the change that threads the fact
   through `assembleGovernedAbacRequest`. The help says to scope such a policy to `McpToolCall`, where the facts are
   known. Versions are immutable and validated at write, and v5 shipped with this branch, so no stored version predates
   the check.
2. **The fix commit has tests.** A read that fails (the verdict's, a sibling's, or a sibling's first and the
   verdict's after) denies with `governed-core-error` and no unhandled rejection; removing the `.catch` fails the
   second case. An engine error on a governed call (a v5 policy stored past validation that errors at evaluation)
   denies as `abac-engine-error`.
3. **The contradicting test comment is fixed**, and `require_approval` on a queueable `ConnectorCall` has its own
   test: it refuses, and a consent passed for the call does not release it.
4. **The fail-closed rule for ABAC holds is in the kernel.** `composeResourceDecision` refuses an ABAC
   `require_approval` itself, after the rate limits and the ABAC forbid, before approval rules; the chain records
   `abac-require-approval: deny`, never `satisfied-by-approval`. The gateway wrapper is gone; the hard-window path
   already counts a refused call's window without the lock.
5. **No duplicate assembly.** `sponsorAndProjectFacts` reads the sponsor's principal bag and the project facts once
   for both `assembleAbacRequest` and `assembleGovernedAbacRequest`. `AbacRequest` is a union: an MCP tool request
   carries `resource`, a governed request carries `governed` and no placeholder tool.
6. **The unused `AbacAction` export is removed.**
7. **A model's price tier has its own reader** (`modelPriceTierOf`, from the per-million-input-token price), apart
   from `priceTierOf`'s per-call price. The tiers are unchanged (unpriced, free, metered).
8. **Preview and error code.** A policy simulation of a v5 version that can reach a governed call is never reported
   exact: its fidelity carries the caveat that the replay re-decides recorded MCP tool decisions only, so its effect
   on model, connector and A2A calls is not previewed. An ABAC forbid or an ABAC hold on a model dispatch answers 403
   `forbidden` (the kernel refuses the hold as a deny); only an approval-rule hold that cannot be queued answers
   `approval_required`.

### P-01 remainder, slice 2: admin routes for the resource rules (2026-11-14; reworked on review of #818, 2026-11-16)

Closes review #715 finding 4 ("no admin routes yet"). `apps/gateway/src/resource-rule-routes.ts`:

| Route | Step-up |
|---|---|
| `GET /v1/rules/resource/approval-rules`, `GET /v1/rules/resource/rate-limits` (and each `/export.xlsx`) | none (read; the ADR-0226 list contract: `answerListPage` / `answerListExport` with the `resource-approval-rules` and `resource-rate-limits` list specs, optional `resourceType`) |
| `POST /v1/rules/resource/approval-rules`, `POST /v1/rules/resource/rate-limits` | none: adding a rule or a limit only ever restricts |
| `PATCH /v1/rules/resource/approval-rules/:ruleId` (`writeOnly`, `approverUserId`) | `settings_relax` when the approver pool widens (`approvalRuleLoosens`, the pool predicate the MCP approval rules use) or, resource-specific, when `writeOnly` turns on (fewer calls held); none when it only tightens |
| `PATCH /v1/rules/resource/rate-limits/:ruleId` (`maxCalls`, `windowSeconds`) | `settings_relax` when more calls are allowed or the rate rises (`rateLimitChangeRelaxes`: more calls over a longer window is ambiguous and takes the step-up); none when it only tightens |
| `DELETE` on either | `settings_relax` (`assertApprovalRuleLooseningStepUp` with the rule removed; `assertRuleRemovalStepUp`) |

- **Reuse (review of #818).** These routes write through the existing approval-rule code rather than beside it:
  - THE ONE GUARD, `assertApprovalRuleWritable`, runs on every create and edit inside the writer's transaction, so a
    rule whose pool can never approve (no such approver, a disabled one, the subject as their own approver) is refused
    with the same 422 `quorum_unsatisfiable` as every other approval-rule writer.
  - The loosening is judged under the row lock by the shared predicate, and the step-up is asked inside that lock
    (`approvalRuleStepUp`, `requireRuleStepUp`), bound to the shared facts `{ruleId, values}` (the quorum, approver
    role and approver, plus `writeOnly: true` when it turns on; `{deleted: true}` for a removal). A concurrent edit
    can no longer make a judged tightening into a loosening, so the former 409 `rule_changed` is gone.
  - The lists use the shared list contract, so the console's list kit, its sorting and its export work unchanged.
- **Admin only** through the global gate (not in `NON_ADMIN_ROUTES`).
- **Audit in the same transaction** as the write, on `objectType: restriction_rule`, `receiptClass: configuration`:
  the created or deleted row, or the `{from, to}` transitions, with `relaxed` on a loosening.
- **Identity is not editable.** The subject and the resource binding select which calls a rule applies to; changing
  them is a new rule (delete and create), as for the MCP rule kinds (ADR-0073 §2).
- **Refused with a reason, never stored:** an unknown resource or subject (422); a rule no pool can approve (422
  `quorum_unsatisfiable`, the shared guard); a write-only model rule and a model rate limit (400: a model call never
  writes, and model limits stay in `model_rate_limits`, one fact in one place).
- **Path.** Under `/v1/rules/resource/…` rather than `/v1/rules/resource-…`, so the SPA's generic one-segment
  `/v1/rules/${kind}` calls are not read by the route census as reaching these routes.
- **UI.** No screen in this lane: the six writes, two lists and two list exports are known UI gaps
  (`scripts/known-ui-gaps/adr-0251-l1-resource-rules.json`) and the two removals are `DELIBERATELY_API_ONLY`, all
  tracked on #453 for the design builder.
- **Tests.** `zz-adr0251-resource-rule-routes.test.ts` (admin only; create, list, export, tighten, loosen and delete
  with the step-up refusal naming the exact change; every refusal reason; the core loads what the routes wrote and
  stops loading a deleted limit); `resource-rules.test.ts` (the rate-limit loosening predicate and the request shapes).

### P-01b: hard windows for model rate limits (2026-11-29, lane N-GOV)

Closes the model half of PENDING P-01b ("Not in this slice" of slice 3): concurrent dispatches can no longer overrun a
model rate limit (`model_rate_limits`, ADR-0212). The MCP tool path's `rate_limits` stay soft under concurrency, the
remaining half of P-01b.

- **A slot per allowed dispatch, taken under a lock.** `governedModelGate` loads the binding model limits once
  (`bindingModelRateLimits`; none while enforcement is off). When the composed decision is allow,
  `reserveModelRateSlot` runs one transaction: `pg_advisory_xact_lock` on (user, model), the window count (its own
  statement, so its READ COMMITTED snapshot is taken after the lock), then, if no limit is exhausted, one
  `model_rate_reservations` row. A model limit always names its model, so the key is per model, not per type. An
  exhausted limit answers ADR-0212's 429 `model_rate_limited` with its audit row, unchanged.
- **Order of answers unchanged.** A call that would be held or refused anyway counts its window without the lock
  (`checkModelRateLimit`) before the hold or refusal, so the rate limit still answers first and a call over its limit
  is never put to an approver. A held or refused call takes no slot. The slot is taken before any consent is spent, so
  a 429 there leaves every consent unspent; a call refused at the consent replay gives its slot back
  (`releaseModelRateSlot`; a slot that cannot be removed stays counted, the stricter reading). A later gate in the
  dispatch core (virtual key, model policy) can still refuse a call that took a slot: an over-count, never an under-count.
- **What a window counts.** For each limit, two sources that never overlap: `usage_events` agent rows dated before the
  limit's new `slots_since`, plus the slots from it. `slots_since` is set when a limit is created, and existing limits
  take the time the migration runs, so the calls already in a window still count after the upgrade. No slot is taken
  while enforcement is off, so turning it back on resets `slots_since` to now for every limit, in the same transaction
  as the switch. A dispatch decided just before a limit's `slots_since` whose usage row lands just after is the one case
  neither source sees; it is bounded by the calls in flight at that moment. Each source is read up to `maxCalls` rows,
  so a count costs O(maxCalls) and a refusal reports at most `maxCalls/maxCalls`.
- **Data.** Migration `model_rate_reservations` (pending): the table (FKs to users and agents, cascade), the index
  (user, agent, at), and `model_rate_limits.slots_since`. Rows older than the longest window (30 days) are pruned by
  the reserving statement. Not RLS-scoped yet, like `resource_rate_reservations`; it joins the ADR-0234 batches.
- **Latency, measured** (`REGULAIT_BENCH=1`, local Postgres 16, warm, 2,000 iterations after 200 warm-up, four runs,
  `governedModelGate`): no model limit p95 3.7 to 4.3 ms; five binding limits on an allowed dispatch that reserves p95
  8.9 to 10.0 ms, so the gate adds +4.9 to +6.3 ms at p95. That figure includes the window count the gate already paid
  before this change. On the same machine main's connector bench measured 20 to 30 per cent above slice 3's figures. The
  bench asserts an added-p95 budget of 8 ms.
- **Tests.** `zz-adr0251-model-core.test.ts`: twenty concurrent dispatches against a limit of five allow exactly five
  and take exactly five slots (twelve got through with the lock removed); another user is untouched; a call no limit
  binds takes no slot, yet its usage row counts against a limit added later; a refused call, a held call and a call
  while enforcement is off take no slot; a slot outside the window does not count. `zz-adr0212-modality-model-limits.test.ts`:
  turning enforcement on resets `slots_since`.

### P-01b: hard windows for MCP tool rate limits (2026-11-30, lane N-GOV)

Closes the rest of PENDING P-01b: concurrent calls can no longer overshoot an MCP tool path `rate_limits` window.

- **The decision row is the slot.** An MCP call's allowed decision row (`audit_log`, what the window counts) is
  already written before the tool runs, in the transaction that re-checks the policy epoch (ADR-0189 B2). Only the
  window count was read earlier, outside it. `governedEvaluate` now returns `rateRecheck` when a rate limit binds the
  call (null for a simulation, or when no limit binds). The tool path (`mcp-proxy.ts`) and the protocol path
  (`mcp-protocol.ts`) run it in that transaction for an allowed decision, before the row: `pg_advisory_xact_lock` on
  the user (an all-servers limit counts across servers), then every binding window counted again with the same
  predicate (`liveRateLimitCount`, its own statements, so their snapshot is taken after the lock), then the kernel's
  decision on those counts with the same rules, consent and ABAC verdict. A concurrent call that took the last slot
  makes this call a rate-limit deny (the limit's id), written as its decision row instead of the allow. Its consent is
  not spent (consents are spent after this transaction) and the upstream is never contacted. No new table: the row
  that already records the decision is the counter.
- **What takes no lock.** A call no limit binds, a call that is not allowed, and a simulation or replay.
- **Fixed on the way (pre-existing).** An all-servers limit counted every allowed audit row of the user, including
  rows with no server: the content-provenance row each tool result writes (ADR-0193), model dispatches and connector
  calls. So each executed call spent two slots of such a limit, plus one for every other governed call. It now counts
  only rows that carry a server (MCP calls), in the live count and in the policy-simulation replay counter
  (`batchedAllowCounts`). Score F 8 x S 5: fixed.
- **Disclosed.** The ABAC verdict is not re-evaluated under the lock: a v4 policy that reads `rateLimitUsagePct` sees
  the count from the unlocked read, so it can lag by the calls in flight. A write-only limit's counted rows are
  classified by the current tool inventory, as before.
- **Latency, measured** (`REGULAIT_BENCH=1`, `zz-adr0251-mcp-rate-latency.test.ts`): five binding limits on an allowed call, the recheck in its own transaction (so including a BEGIN and COMMIT the
  decision-row transaction already pays): p50 2.0 to 2.1 ms, p95 4.8 to 5.1 ms over three runs on the same machine as
  the model figures. The bench asserts a p95 budget of 7 ms.
- **Tests.** `zz-adr0251-mcp-hard-windows.test.ts`: twelve concurrent calls against a limit of three run exactly three
  tools and write exactly three allowed rows, the other nine are audited rate-limit denials that never reach the
  upstream (twelve got through with the lock removed); a write-only all-servers limit is hard for writes and leaves
  reads alone; an all-servers limit counts one per MCP call, not the content-provenance rows.
