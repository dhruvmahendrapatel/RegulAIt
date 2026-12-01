# ADR-0224: Privacy operations and consent-based limits on what customer data AI may use (P13 c)

- **Status**: Accepted (first slice; follow-ups listed below)
- **Date**: 2026-10-30

## Context

The owner said yes to P13(c) on 2026-10-30 (#453, comment 6527069781) as one of four P13 lanes, with migration numbers
0245–0246 and this ADR number reserved in comment 6527158879 (the migrations were renumbered to 0251–0252 at merge, M-108). The common backlog rules (comment 6522850568) apply:
default-off org setting, admin-only with step-up for relaxations, each write audited in its transaction, open source
first, and a UI placement note before any UI.

RegulAIt already had the pieces privacy operations sit on, but no privacy operations of its own:

- The §8.3 compliance cascade turns a classification tag into a PII handling mode (`block`, `warn`, `log`), with the
  org default (`defaultPiiMode`) as the floor under it, enforced at the governed dispatch path (`dispatchAttempt`).
- `@regulait/shared`'s PII detector (`detectPII`) reports per-category counts, never the matched text, with an
  org-chosen list of national-identifier jurisdictions (ADR-0117).
- AI use cases link to projects (`ai_use_cases.project_id`), and every governed dispatch carries a project
  attribution (ADR-0080 B6b).
- The audit log is tamper-evident (hash-chained, ADR-0067) and pruned only by its retention rule.

What was missing: a record of why personal data is processed for each AI system, a way to track and answer a person's
access, erasure or objection request, and any limit on *which* personal data a project may send to a model. The PII
mode decides whether personal data may pass at all; it does not say that one project may process email addresses and
another may not.

## Decision

1. **Records of processing.** A new table, `processing_records` (migration 0251, hand-written), holds an AI system's
   purpose, lawful basis (the six GDPR Article 6(1) bases), data categories, retention in days and recipients, linked
   to a project, a use case, or both (never neither, by a CHECK). A record is `active` or `retired`. Routes under
   `/v1/privacy/processing-records` are admin-only (the default gate). A write that widens what the gateway permits — a
   new record, an added category, a retired record brought back — needs a `settings_relax` step-up and is audited with
   `relaxation: true`; narrowing or retiring needs none. Each write is audited in its transaction. A concurrent edit is
   refused 409 rather than slipping a widening past the step-up decision.

2. **Data categories are the detector's categories.** A record lists categories the PII detector reports (email,
   phone, payment card, US SSN and the ten national identifiers of ADR-0117). The limit is then an exact set comparison
   over what the detector found. A category the detector cannot see cannot be limited, so it is not offered.

3. **The processing limit at dispatch, behind a default-off setting.** `org_settings.privacy_ops_enabled` ships false
   (owner rule for new backlog features). When on, `privacyDispatchGate` runs on the governed dispatch path directly
   after the PII-mode rung and before any provider work:
   - an input with no personal data is untouched;
   - personal data whose category no active record for the dispatch's project permits is refused 409
     `processing_not_permitted`, audited (`processing-not-permitted`) with categories, counts and record ids only;
   - the permitting records are those linked to the project, or to a use case linked to it;
   - an unattributed dispatch has no record that could permit it, so personal data in one is refused (default-deny).
   The cascade still decides first: a project whose PII mode is `block` refuses before this rung runs. The rung reuses
   the detector and the jurisdiction list the PII mode uses, rather than a second classifier. Turning the setting off
   again is a relaxation (stored-value rule, ADR-0186 decision 27), so it needs the step-up and is named in the audit
   row.

4. **Data-subject requests hold no personal data.** `data_subject_requests` (migration 0252) stores the request type
   (access, erasure, objection), how the person is identified (email or phone), the admin's own reference, the status
   and the due date. The identifier itself is never stored or logged: the row keeps an HMAC-SHA256 of the normalised
   identifier under a key derived (HKDF) from the data key. Locating the person's data and completing an erasure each
   ask for the identifier again, check it against the digest (409 `identifier_mismatch` otherwise) and drop it. The due
   date is `received + org_settings.dsr_sla_days` (default 30, the one-month Article 12(3) default; shorter is
   stricter, longer is a relaxation).

5. **Locate returns counts per store.** The RegulAIt-held stores searched are user accounts (email only),
   conversations (messages and summaries), shared project context and the audit trail. The search is a parameterised,
   case-insensitive substring test, never a pattern built from input.

6. **Erasure never edits the audit trail.** Completing an erasure replaces the identifier with `[erased]` in
   conversation messages, conversation summaries and every revision of matching shared context items, in one
   transaction with the close and its audit row. The audit trail is tamper-evident, so its matching rows are kept until
   their retention rule prunes them; a row in `data_subject_tombstones` lists them (up to 5,000 ids, with an exact
   count) and the earliest date the composed retention floor lets them go, or says that no retention period is set.
   User accounts are reported, not deleted: deactivation is the existing audited user flow.

7. **UI.** A new Privacy group in the Compliance & infra suite, beside the compliance pages (placement note on #453,
   comment 6527284732): Records of processing and Data subject requests, one lazy-loaded chunk. The Organization
   settings page is unchanged in this slice; the switch is set through the existing audited settings route.

8. **Open source first (ADR-0176).** Searched on 2026-10-30 for an embeddable record-of-processing (RoPA) or DSR
   library for TypeScript. What exists is hosted DSAR products, a standalone MCP server that keeps its own inventory,
   and Fides (Apache-2.0), a Python privacy platform that runs as its own service with its own database and auth. None
   is a library that can run inside the gateway's transaction, audit and enforcement model, and running a second
   service would put personal-data handling outside the one audit trail. The workflow is therefore ours; detection is
   the existing detector; HMAC and HKDF are node's; validation is zod. No new dependency.

## Consequences

- An org that turns the limit on must write a record for each project that sends personal data, or those dispatches
  are refused. That is the intended default-deny posture, and the refusal sentence says where to add the record.
- Postgres row-level security is not added: RegulAIt is single-tenant per installation and no table in the schema uses
  RLS today. Object-level authorisation is admin-only on every route.
- The global request rate limit applies; locate scans the audit log without an index on its text and is admin-only.

### Honest limits and follow-ups

- The limit runs on the governed model-dispatch path only. Connector calls and MCP tool calls are not yet limited by
  records of processing; they still get the cascade's PII mode.
- There is no per-call declared purpose: purpose limitation is at project and use-case granularity.
- An upheld objection is recorded and closed, but not yet enforced per subject at dispatch (that needs a match on the
  subject's identifier in the input, which the detector deliberately does not return).
- Erasure replaces the identifier as typed; other details about the person in the same text are not found. Phone
  numbers are matched as typed, so a different formatting in stored text is missed.
- Erasure has no dedicated step-up kind; adding one is a migration of `step_up_actions` and every kind list.
- Rotating the data key changes the digest key, so open requests recorded before a rotation can no longer be matched.
- The Organization settings page has no control for `privacyOpsEnabled` or `dsrSlaDays` yet.

## Addendum, 2026-10-31: review fixes (#626)

1. **Locate and erasure match the subject at a boundary.** The first slice used a bare substring test, so erasing
   `ann@example.com` would also have rewritten `joann@example.com` and `ann@example.com.au`, and a phone number would
   have matched inside a longer digit run. One pattern (`subjectPattern` in `privacy-ops.ts`) is now used for the locate
   counts, the erasure `UPDATE ... WHERE` and the replacement. It is the escaped identifier anchored by lookarounds that
   Postgres AREs support, matched case-insensitively with `~*`:
   - an email is not preceded by a local-part character, and not followed by a domain character or a further `.label`;
   - a phone number is not preceded or followed by a digit.

   A Postgres test puts superstring neighbours in the same message and in a message of their own, and checks that they
   survive byte for byte and are not counted.
2. **The processing limit runs before the semantic-cache lookup.** It now also runs in the native invoke handler,
   directly after the hoisted PII input rung, and refuses before any cache work. The `dispatchAttempt` call stays for the
   orchestration and worker paths. At the reviewed head a cache hit was already served inside `dispatchAttempt`, after
   this rung (the cache test passes with or without the hoist). The hoist makes the order explicit and refuses before
   the lookup; the test pins the behaviour.
3. **The switch is on the Records of processing page.** Turning the limit off goes through the stepped-up settings
   write, as a relaxation.
4. **Locate says what it searched.** The response (`searchScope`) and the page both say that only the four RegulAIt-held
   stores are searched, for the identifier as typed.
5. **Erasure still has no step-up.** None of the existing kinds describes it truthfully: the dialog would tell the admin
   they were "loosening a security setting". A dedicated kind is still the follow-up.

Further honest limits:
- `conversation_messages.detail` (jsonb) is neither searched nor erased.
- Training-corpus ingest (`regulait-llm.ts`) sends scanned corpora to trainers without the processing limit, like the
  connector and MCP paths.
6. **Entry bundle (2026-10-31).** After main was merged, the entry chunk was 44 B over its 138.5 kB ceiling. The two
   privacy pages now ship in the existing Compliance & infra lazy chunk, not a chunk of their own, and Records of
   processing lives at `/admin/privacy` (the requests page stays at `/admin/privacy/requests`). Main's own entry is
   138.36 kB, so this lane fits with about 5 B to spare. The next lane that grows the entry will need the owner's
   ceiling decision.

## Addendum, 2026-11-20: the processing limit on connector and MCP calls, and the settings controls (lane E47)

Builder lane E47 (owner choice of lane, 2026-11-20). Two of the honest limits above are closed.

1. **One check path for every call type.** The limit's implementation is now `processingLimitGate` in
   `privacy-ops.ts`, keyed by a call target (model, connector or MCP tool). The ADR-0251 governed core exposes it as
   `governedProcessingLimit` (`governed-core.ts`), and every call path calls the core, not the implementation:
   - model dispatch (`dispatchAttempt` and the native invoke hoist), as before; `privacyDispatchGate` stays as the
     model-shaped wrapper;
   - connector calls (`connector-call.ts`), directly after the PII-mode input rung and before guardrails and
     `provider.invoke`, on the object and payload that would be sent (after any redaction);
   - MCP `tools/call` (`mcp-proxy.ts`), directly after the PII-mode argument rung, before the approval is consumed
     and before the upstream is contacted, on the arguments that would be sent (after any redaction);
   - the other MCP methods (`mcp-protocol.ts`: resources, prompts, completions), after their PII input scan.

   The rule is unchanged: off (as shipped) it is one settings read; on, personal data whose category no active record
   for the call's project permits is refused, and an unattributed call carrying personal data is refused. The cascade
   still decides first. A connector refusal is 409 `processing_not_permitted`, as on the model path. On the MCP paths
   it is a policy denial (`denied`, rule `processing-not-permitted`), so the MCP error, the trace span, the builder
   tools and orchestration workers all report it as one without a new outcome kind. The audit row carries the call
   type and categories only. Neither path stores the refused input in its trace span.

2. **Settings controls.** The Organization page has a "2b · Privacy operations" card (the shared `OrgSettingsCard`)
   for `privacyOpsEnabled` and `dsrSlaDays`, written through the existing audited `PUT /v1/org/settings`. The browser
   mirrors the gateway's strictness rules (`org-setting-strictness.ts`): the due date is 1 to 90 days with 30 the
   strict default, and a longer value, or one longer than what is stored, asks for the `settings_relax` step-up;
   turning the limit off once it is on asks for the step-up. The switch on Records of processing stays.

3. **Default not changed.** `privacy_ops_enabled` still ships false. ADR-0180 makes strict the default unless an ADR
   records the reason; this ADR records the owner's 2026-10-30 rule for new backlog features (default off), and the
   gateway's registry already treats "off" as the strict baseline for that reason. Turning it on by default would
   refuse personal data in every call of an install with no records yet. Whether to change that is an owner question,
   not part of this slice.

4. **Open source first (ADR-0176).** No new capability: the slice reuses the existing detector, the governed core and
   the settings card. No dependency added. No migration and no new route.

Tests: `adr0224-processing-limit-tools.test.ts` (connector and MCP tool calls each refused before the provider or
upstream, unattributed calls refused, one record permitting the same category on both paths, the settings audited);
`orgSettingSpecs.test.ts` (the two controls' step-up rules). The existing `privacy-ops.test.ts` is unchanged.

Still open: per-call declared purpose; per-subject objection enforcement; erasure step-up kind; A2A calls and
training-corpus ingest (`regulait-llm.ts`) are not yet limited by records of processing.

## Addendum, 2026-11-21: A2A calls and training-corpus ingest (lane E47, slice 2)

Builder lane E47, second slice (dispatched 2026-11-21). The two paths the 2026-11-20 addendum left open now go
through the same check, `governedProcessingLimit` in the ADR-0251 governed core:

1. **A2A calls** (`a2a.ts`, `executeGovernedA2aCall`). The limit runs as step 6a: after the PII-mode rung (the
   cascade decides first), before guardrails, egress and the credential. It checks the message text that would leave.
   A refusal is `denied`, 409 `processing_not_permitted`, rule `processing-not-permitted`. The gate's own row is the
   call's one audit row (object `a2a_agent`, the skill in `tool_name`), so the call writes no second row.
2. **Training-corpus ingest and append** (`regulait-llm.ts`, `POST /v1/llm/datasets` and
   `POST /v1/llm/datasets/:id/rows`). The limit runs after the ingest scan, when the scan has not already blocked,
   and before anything is stored. It checks each row's input and output. A refusal is 409 `processing_not_permitted`;
   no dataset or row is written. The gate writes one audit row (object `training_dataset`, `phase` `ingest` or
   `append`). Append is checked too, so a second upload is no way around the limit. An ingest by the bootstrap
   credential is audited under the module's existing no-identity sentinel, as its other ingest rows are.

The rule is unchanged: off as shipped (`privacy_ops_enabled`, still an owner question); on, personal data whose
category no active record for the project permits is refused, and unattributed calls or corpora carrying personal data
are refused. No migration, no new route, no new dependency (ADR-0176: the detector, the core and the existing audit
shape are reused).

Tests: `adr0224-processing-limit-a2a-ingest.test.ts` (off passes; on, A2A and ingest each refused before egress or
storage, unattributed refused, one record permitting the same category on both paths, append limited).

Still open: per-call declared purpose; per-subject objection enforcement; an erasure step-up kind.

### Review fixes to the 2026-11-21 addendum (#1161)

1. **Every corpus path, through one check** (security review S4 [1]). `POST /v1/llm/datasets/:id/versions` stored new
   rows, or a copy of the current version, without the limit. A new version was a way around it, and a corpus stored
   while the limit was off could be re-minted unchecked. `regulait-llm.ts` now has one enforcement function,
   `corpusProcessingRefusal`, and every path that writes corpus rows or sends a corpus to a trainer calls it:
   - dataset ingest (`phase: "ingest"`);
   - append (`phase: "append"`);
   - a new version, on supplied or copied rows (`phase: "version"`);
   - a training job, under the job's project, so a corpus stored before the limit was on cannot leave for a trainer
     unchecked (`phase: "train"`).

   Each refusal is 409 `processing_not_permitted` with one audit row, and nothing is stored or created. There is a
   test per route.
2. **A refusal always carries its audit id** (code review [2]). The gate throws if its refusal row was not written,
   and the result type makes `auditLogId` required, so the A2A path no longer needs a fallback.
3. **The shipped default is one constant** (code review [1]). `PRIVACY_OPS_ENABLED_DEFAULT` in `@regulait/shared`
   (still `false`; the value is the open owner question). The Drizzle schema reads it, and so does the gateway's
   strictness rule, which picks its rule from it. SQL and the browser cannot import it, so two tests hold them to it:
   the live column default, and the Organization page's mirror. To flip it, change the constant and add a migration
   in `pending/` that sets the column default and decides existing rows (ADR-0180). The two tests fail until both
   agree.

## Addendum, 2026-12-01: an erasure step-up kind (lane E47, slice 3)

One of the follow-ups listed above is closed: completing an erasure has its own step-up kind.

1. **The kind `data_erasure`** (`STEP_UP_ACTION_KINDS` in `@regulait/shared`, pending migration `data_erasure_step_up`).
   `POST /v1/privacy/requests/:id/close` with outcome `completed` on an erasure request needs a `data_erasure` grant.
   The grant's facts are `{ op: "data_subject_erasure", requestId }`, so the grant names the request and never the
   subject's identifier. A grant of any other kind never authorises an erasure, and a `data_erasure` grant authorises
   nothing else. The dialog says "erasing a person's data", not "loosening a security setting".
2. **Order.** The identifier is checked against the request's digest first, so a mistyped identifier is refused 409
   `identifier_mismatch` and does not spend the grant. The grant is spent before anything is located or erased.
   Rejecting an erasure request, or closing an access or objection request, erases nothing and needs no step-up.
3. **Secure by default (ADR-0180).** The migration adds the kind to the three kind CHECKs and to the
   `org_settings.step_up_actions` default, and appends it to the existing row (first load, no grandfathering). An admin
   may remove it from the step-up list on the Organization page; removing a kind is a relaxation, so it needs the
   `settings_relax` step-up and is audited (ADR-0186). An API key or a chat tap cannot step up, so neither can complete
   an erasure while the kind is required.
4. **Open source first (ADR-0176).** No new capability: the existing ADR-0186 step-up check, grant table and dialog are
   reused. No dependency added and no new route.

Tests: `zz-adr0224-erasure-step-up.test.ts` (a prompt naming `data_erasure` with nothing erased; a grant of another kind
or for another request refused and not spent; a mistyped identifier refused without spending the grant; the right grant
erases and is spent; a rejection needs no step-up; an API key refused; the shared default and the live column default
both carry the kind).

Still open: per-call declared purpose; per-subject objection enforcement.

## Addendum, 2026-12-01: upheld objections enforced per subject (lane E47, slice 4)

A second follow-up is closed: an upheld objection is now enforced at call time, for each person.

1. **What is enforced.** An objection request closed with outcome `completed` is an upheld objection. While the
   processing limit is on (`privacy_ops_enabled`), every governed call that goes through `processingLimitGate` is
   checked: model dispatch, connector calls, MCP calls, A2A calls and every training-corpus path. A call whose input
   names an objector by email or phone is refused 409 `processing_not_permitted`, with a sentence that names no one,
   before any provider, upstream or storage work. The check runs before the records of processing are consulted,
   because an objection is categorical: no record permits that person's data. An open or rejected objection refuses
   nothing.
2. **How a person is matched, without storing them.** The emails and phone numbers in the input are found by the
   detector's own email and phone matchers (`visitEmails`, `visitPhones`). Each is normalised as a request's
   identifier is, digested with the same HMAC key (HKDF from the data key), and compared with the digests of upheld
   objections. A phone number is also tried with and without the North American country code, since the request may
   have been recorded either way; a wider match can only refuse more. Every identifier in the input is checked, with
   no cap: a cap would let an objector named after it pass (review R9 [1], ADR-0180). The digests are looked up in
   the database in chunks of 500, through a partial index on upheld objections (pending migration
   `dsr_upheld_objection_digest_idx`), so the cost grows with the input, not with the number of requests. Nothing
   about the person is stored, logged or returned: the audit row carries `objectedSubjects` (a count) and the usual
   categories.
3. **Fail closed.** If upheld objections exist but no data key is configured to digest under, every email or phone in
   a call counts as an objector's, so such calls are refused.
4. **Secure by default (ADR-0180).** The enforcement has no switch of its own. It follows the processing limit, which
   still ships off under the owner's 2026-10-30 rule (the open owner question above).
5. **Open source first (ADR-0176).** No new capability: the detector's matchers, node's HMAC and HKDF, and the existing
   gate and audit shape are reused. No dependency added and no new route; one migration adds the lookup's index.

Honest limits: only emails and phone numbers are matched, because those are the identifiers a request records. A
person named only by other details is not found. Phone numbers are matched by the detector's North American pattern.

Tests: `zz-adr0224-objection-enforcement.test.ts`. They cover:
- a call that goes through before the objection is upheld, and is refused after it, case-insensitively;
- no subject in the response or the audit row;
- another person not refused;
- phone formatting with and without the country code;
- a rejected objection refusing nothing;
- the processing limit off refusing nothing;
- an objector named after 1,200 other addresses is still refused;
- the candidate extractor, with no cap.

Still open: per-call declared purpose.

## Addendum, 2026-12-01: purpose by binding (lane E47, slice 5; owner decision D-2026-12-01-03)

The question below was put to the owner on #1411. The master relayed the answer as D-2026-12-01-03: **option C,
purpose by binding**. A fixed purpose list (option A) may follow if customers ask for it. Built in the same PR:

1. **Where the purpose comes from.** A governed call already carries its project, and a model call also carries its
   agent. Under the strict binding (`org_settings.privacy_purpose_binding = 'use_case'`, the default):
   - a record of processing linked to the project itself permits every call in the project;
   - a record linked to a use case permits a call only while that use case is `approved`, and, for a model call, only
     when the use case names the call's agent among its `intended_agent_ids` (or names none);
   - connector, MCP, A2A and training-corpus calls have no RegulAIt agent, so for them an approved use case on the
     project is the binding.
   A call carrying personal data that no record permits under these rules is refused 409 `processing_not_permitted`
   and audited (`purposeBinding` in the row). The refusal sentence says why a use-case record did not count.
2. **The relaxation.** `privacy_purpose_binding = 'project'` restores the earlier rule: any record on the project, or on
   any use case linked to it, permits, whatever the use case's status or agents. Switching to it goes through the
   audited `PUT /v1/org/settings` with a `settings_relax` step-up (`notEqual("use_case")` in
   `org-setting-strictness.ts`). It is on the Organization page's Privacy card. Pending migration
   `privacy_purpose_binding` adds the column with the strict value for the existing row (ADR-0180, no grandfathering).
3. **What it does not do.** A call cannot name a purpose of its own, and one agent serving two purposes in one project
   is not told apart. Workflow templates are not yet a binding, because no record links to one. Both are the option A
   follow-up.
4. **Open source first (ADR-0176).** This is RegulAIt policy semantics over our own records and use cases. No library
   applies, and none was added.

Tests: `zz-adr0224-purpose-binding.test.ts`. They cover:
- an unapproved use case's record refusing, with the explanatory sentence and the audited binding;
- an approved use case with no agents permitting;
- a use case naming only other agents refusing;
- a use case naming this agent permitting;
- a project record permitting;
- the relaxation restoring the earlier rule and being audited;
- an unknown value refused.

## Open question, 2026-12-01: a declared purpose on each call (lane E47; answered above)

This is the last E47 follow-up, and it needs an owner decision before it is built. Today purpose limitation works at
project and use-case granularity: a call is allowed when an active record for its project allows the personal-data
categories it carries. A call cannot say *why* it processes personal data. A record's `purpose` is free text (up to
2,000 characters), so there is nothing a call could be checked against.

Options:
- **A. A fixed purpose vocabulary.** Records and calls use the same closed list (for example `support`, `billing`,
  `fraud_prevention`, `analytics`, `model_training`), stored as a join table on records. A call sends `purpose` (a
  header or body field), and the limit passes only when a record for the project lists both the category and the
  purpose. With the limit on, a call carrying personal data and no purpose is refused (secure by default). This needs a
  migration, a schema change on every governed call path and an admin UI for the list. The cost is that each
  organisation has to pick from our list, or edit it.
- **B. An org-defined vocabulary.** The same as A, but each organisation defines its own purpose list. It is more
  flexible and adds one more admin table.
- **C. Purpose by binding, not by declaration.** A call never names a purpose. The purpose comes from what the call is
  bound to (its use case, workflow template or agent). That needs no client change, but it is coarser: one agent
  serving two purposes cannot be told apart.
- **D. Keep project and use-case granularity.** Record that per-call purpose is out of scope, and close the follow-up.

Recommendation: **C now, A later if customers ask for it.** The use-case link already carries the purpose and already
exists on every governed call (ADR-0080 B6b), so C adds no new client contract. A can be built on top of it once there
is a real vocabulary to standardise.
