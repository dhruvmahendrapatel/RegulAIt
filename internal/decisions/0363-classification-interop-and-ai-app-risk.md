# ADR-0363: Classification interop (customer sensitivity labels, customer classifiers) and risk attributes for AI apps

- **Status**: Accepted (lane E44 brief, 2026-11-17: the confirmed direction; owner questions are listed at the end)
- **Date**: 2026-11-17
- **Index**: **Classification interop and an AI app risk catalogue (lane E44): Purview sensitivity labels read from files and Graph decide allow, redact or block at the gateway and feed the compliance cascade; customer regex, dictionary and hashed exact-data-match classifiers run inside the existing guardrail pipeline, versioned and approved before they publish; every AI app gets sourced, dated risk attributes and a score that shows its factors**
- **Backlog item**: `GAP_ANALYSIS_FORCEPOINT_2026-11.md` §3 gaps 3 and 4 (F×S 42 each), owner decision 2026-11-17
- **Built in**: lane E44, three PRs (1: this ADR and slice 1, labels; 2: customer classifiers; 3: AI app risk attributes)
- **Migration**: `sensitivity_labels` (slice 1); slices 2 and 3 add their own pending files
- **Related**: [ADR-0042](0042-guardrail-engine.md) (guardrail engine), [ADR-0140](0140-validated-pii-redaction-foundation.md) (shared PII detectors),
  [ADR-0176](0176-open-source-first.md), [ADR-0180](0180-continuous-assurance-strict-by-default.md), [ADR-0186](0186-batch4-approvals-receipts-detection.md) (vendored detection content on `re2js`),
  [ADR-0195](0195-shadow-ai-active-discovery.md) (discovery sources and credentials), [ADR-0158](0158-regulatory-intelligence-impact.md) (curated feed),
  [ADR-0208](0208-compliance-infra-library-lifecycle.md) (approve-before-effect), [ADR-0235](0235-wider-discovery-sources.md) (`idp_entra` scanner), ADR-0252 (merge-time numbering)

## Context

A buyer who already classifies data in Microsoft Purview expects an AI control point to honour those labels: a file
marked "Highly Confidential" should not reach an external model because a user attached it to a chat. Forcepoint sells
exactly that ("zero reclassification"). We had no label reader, no customer-defined classifier beyond the admin term
lists in `guardrail_configs.custom_terms`, no hashed exact-value matching, and an AI app catalogue
(`shadow-catalog-v3.ts`, `ai_endpoint_signatures`) that holds detection data only, not risk attributes.

What exists and is reused (repo search, 2026-11-17):

- **Files at the gateway.** Native dispatch attachments, Anthropic `document` blocks and OpenAI image parts all become
  neutral `image`/`document` content blocks (`ModelContentBlock`, base64) and every path funnels through
  `executeGovernedDispatch` → `dispatchAttempt`. One gate there covers all of them.
- **Graph.** The only Graph client is the `idp_entra` discovery scanner (ADR-0235), which already holds the credential
  (static or federated), the throttle, the guarded fetch (SSRF), the read-only write-scope refusal and the run audit.
  No E18 entitlement-graph code has merged, so the label read rides this scanner.
- **The cascade.** `complianceProfilesForTags` → `effectiveCompliancePolicy` (PII mode, guardrail floor) is the one
  funnel, versioned (ADR-0073). `resolveGuardrailPolicy` composes the floor from the project's tags.
- **Detectors.** `evaluateGuardrails` (shared) runs the detector registry with admin terms; `re2js` (RE2, linear time)
  is already pinned for vendored rules (ADR-0186). Presidio is **not** in the repo (the brief guessed it might be).
- **Approve-before-effect.** `config_versions` (ADR-0048) plus the compliance-profile lifecycle (ADR-0208): a draft
  version goes into the one approvals queue, self-approval is refused, activation happens inside the decide
  transaction.
- **Rotation-stable keyed hashing.** The discovery pseudonym key (`discovery_pseudonym_keys`, a random key stored
  under the data key, HMAC-SHA256) survives data-key rotation; `subjectDigest` does not.

## Open-source comparison (ADR-0176, owner rule of 2026-11-17)

| Need | Option | Licence | Fit | Verdict |
|---|---|---|---|---|
| Read Purview labels | Microsoft Information Protection SDK | Microsoft software licence (not MIT/Apache/BSD/ISC); native binaries; C++/.NET/Java | Full fidelity, also decrypts | **Rejected**: licence outside ADR-0176; no Node binding |
| | Parse the documented clear-text metadata (MS-OFFCRYPTO LabelInfo, `MSIP_Label_*` custom properties, `MSIP_Labels` header) with `fflate` 0.8.3 (MIT) and `fast-xml-parser` 5.12.1 (MIT) | MIT, both already pinned | Microsoft documents the metadata as clear text "so third-party apps can read it" | **Chosen**; no new package |
| Graph label definitions | `@microsoft/microsoft-graph-client` (MIT) | MIT | A client, but it would bypass our guarded fetch and token handling | **Rejected**: the `idp_entra` scanner already reads Graph through the guarded fetch |
| Custom classifiers | Microsoft Presidio (MIT) | MIT | Python service: regex `PatternRecognizer` and deny lists, no hashed exact-data-match; a second process and a second pipeline | **Rejected for slice 2**: not in the repo, and the brief forbids a second pipeline |
| | `re2js` 2.8.8 (MIT, pinned) for regex; `node:crypto` HMAC-SHA256 for exact-data-match; dictionary as a normalised token set | MIT / built in | Linear-time regex already used by ADR-0186; runs in the existing guardrail evaluator; air-gapped | **Chosen** |
| Google labels later | Drive Labels API (`drive.labels`) via the same guarded fetch | — | A second `LabelProvider` | Follow-up, interface ready |

## Decision

### Slice 1 — customer sensitivity labels (this PR)

1. **A vendor-neutral label provider.** `packages/shared/src/sensitivity-labels.ts` defines `LabelProvider` (an id, a
   reader of labels embedded in content, a reader of message headers) and `LabelDefinition`. Purview is the first
   provider. It reads `docMetadata/LabelInfo.xml` (authoritative when present), else `docProps/custom.xml`, the PDF
   info/XMP keys and the `MSIP_Labels` email header. Only enabled, not-removed labels count. An OLE compound file
   (an encrypted Office file) is `protected`. Legacy binary Office files (`.doc`, `.xls`, `.ppt`) are OLE compound
   files too, so they are also `protected` and decided by `protected_action` (block by default), labelled or not:
   safe, but an admin who sees them refused should know why. A corrupt zip or an oversized label part is
   `unreadable`. Bounds: only the two XML parts are inflated, each at most 1 MiB by declared size. The PDF scan reads
   the whole buffer (already in memory and bounded by the request body limit) with a literal search, not a regex over
   the content; head and tail windows alone failed open on a label written mid-file by an incremental save (review of
   #973). A PDF with compressed object streams (`/ObjStm`, PDF 1.5+) in which no label key is visible is `unreadable`
   (block by default), because a label inside a compressed stream cannot be seen by a literal scan.
   Relaxations (step-up, audited as relaxations) include removing a rule while `unmapped_action` is looser than it,
   and dropping or swapping a rule's compliance profile (review of #973).
2. **Definitions are read-only, through the `idp_entra` scan.** When the app's own token carries
   `InformationProtectionPolicy.Read.All`, the scan reads
   `GET /beta/security/informationProtection/sensitivityLabels` (the only Graph listing of labels; beta). It commits the complete
   list with the run, in the run's fenced transaction (`sensitivity_label_definitions`). Without the role the read is
   `skipped`, with a reason that says what to grant. A listing cut short is not kept, because a partial list would
   deactivate labels that were not read. A label the provider stops listing is marked inactive, never deleted. The
   credential stays where it is (encrypted in `discovery_credentials`, server side); no label route accepts or
   returns a secret.
3. **One decision, strict by default.** An admin maps a label to `allow | redact | block`, a data sensitivity
   (`public … restricted`) and optionally a compliance profile. The decision is the strictest action over every file
   and label. Defaults (ADR-0180): an **unmapped** label blocks; a label from a tenant we never synced is unmapped,
   because trusted tenants are exactly the synced ones; an **encrypted** file blocks; an **unreadable** file blocks. Each
   fallback can be relaxed only with a `settings_relax` step-up, and the relaxation is audited
   (`sensitivity-label-settings-relaxed`, `sensitivity-label-rule-relaxed`). Removing a mapping that falls to a looser
   fallback is a relaxation too.
4. **Where it applies.** `labelDispatchGate` runs in `dispatchAttempt` before the PII rung and before any provider
   work. It covers the native invoke, `/v1/messages`, `/v1/chat/completions`, `/v1/responses` and every fallback hop.
   A call without a file block reads nothing. `block` returns 403 `sensitivity_label_blocked`. `redact` replaces the
   file with a text marker, and drops any semantic-cache hit, because that answer was made from the unredacted file.
   One audit row is written per call that carried a label or an unreadable file. It holds label ids, actions and
   sources only, never content.
5. **Labels feed the compliance cascade.** A label mapped to a compliance profile pulls that profile into this call:
   its PII mode is composed with the project's mode (strictest wins, `stricterPiiMode`), and its guardrail floor is
   composed through `resolveGuardrailPolicy({ extraComplianceTags })`. Both go through the versioned
   `complianceProfilesForTags` funnel. A label can only add profiles, so it can only raise a floor. Example: "PHI"
   mapped to the `hipaa` profile makes a call carrying that file subject to `hipaa`'s `piiMode: block`, even in an
   untagged project.

### Slice 2 — customer classifiers (PR 2)

6. Kinds: **regex** (RE2 through `re2js`, compiled once, refused if RE2 cannot compile it, length-capped), **keyword**
   and **dictionary** (normalised, whole-word, case-folded), and **exact-data-match**: an uploaded column of values
   (employee ids, account numbers) is normalised and HMAC-SHA256'd under a rotation-stable random key stored under
   the data key (the pseudonym-key pattern). Only digests are stored. Plaintext values are never stored, logged or
   returned. At scan time, candidate tokens and n-grams of the text are hashed and looked up.
7. They run **inside the existing pipeline**: classifier findings are guardrail findings, evaluated by
   `evaluateGuardrails`, composed and audited by the engine's own modes and audit rows. Redaction uses the ADR-0140
   span-union redactor. There is no second pipeline and no second audit format.
8. Each classifier is **versioned**. *Amended as built:* versions live in their own table,
   `custom_classifier_versions`, not `config_versions`: an EDM version owns a digest set (a child table keyed by the
   version), which a `config_versions` document cannot hold under 3NF. The lifecycle is the declared ADR-0348 machine
   `CLASSIFIER_VERSION_MACHINE` (draft, pending_approval, published, rejected, superseded, retired); every status write
   is guarded by `whereFrom` and `.returning()`, so a lost race is a 409. A version takes effect only after an
   approval in the one approvals queue (the ADR-0208 pattern: no self-approval; activation inside the decide
   transaction; every step audited).
8a. **Loosening is a step-up** (ADR-0180, the ADR-0186 decision 29 precedent). Submitting a version looser than the
   published one (a weaker mode, a dropped phase, a changed pattern, a removed term or protected value, a weaker EDM
   normalisation, fewer EDM tokens, another kind) needs the author's `settings_relax` step-up, bound to both version
   ids. Retiring a published classifier needs one too.
8b. **Matching and cost bounds.** Text and values are tokenised by one function, and a token starts and ends with a
   letter or digit, so a value at the end of a sentence still matches. A dictionary word or EDM value the scan could
   never match (`O'Brien`, more tokens than `maxTokens`) is refused at save, by position only. Text past 1M characters,
   or an EDM scan past 20,000 tokens, is `unavailable` (a hit, fail closed). At most 50 classifiers, 5 of them EDM, are
   live (published or in review) at once.
8c. **Every guardrail site** runs the classifiers, including the training-corpus scan (whatever a classifier's phases:
   a corpus row is prompt and completion alike) and the cost-import text scan.

### Slice 3 — AI app risk attributes (PR 3)

9. A **curated dataset**, data not code, keyed by the catalogue's `provider`. It records data retention, training on
   customer data, hosting regions, certifications, SSO support and sub-processors. **Each value carries its source URL
   and the date it was checked**, the ADR-0158 rule. The dataset is deep-frozen and pinned by count and hash, the
   catalogue v2/v3 rule, so "scored against risk dataset v1" always means the same thing. A value we do not know is
   `unknown`, and `unknown` scores as risk (secure default).
10. **The score shows its factors**: one row per attribute with the points it added, so the score is never a bare
    number. It ranks the shadow-AI inventory and suggests site rules, and never applies one.
11. **Signing.** The compiled-in dataset's integrity is its hash pin and code review. Out-of-band updates use Codex
    lane C2's signed, offline-installable feed (proposed in #935, not built). Slice 3 defines the dataset as a feed
    payload that C2's loader can carry. It does not build a second signing path.

## Consequences

- Existing Purview labelling carries over to the gateway, with no reclassification, the moment the Entra app is
  granted one read-only permission.
- **Strict-default impact:** after this merges, any labelled, encrypted or unreadable attachment is refused until an
  admin maps labels. That is the ADR-0180 posture; text-only calls are unaffected and cost nothing.
- Labels on MCP results are read (amendment of 2026-11-29 below), and on files attached in the managed browser
  extension and on files a coding agent reads through the endpoint hook (amendments of 2026-12-01 below). The endpoint
  check takes effect once the gateway issues signed endpoint-enforcement policies (ADR-0298; follow-up in PENDING).
- Without lane E43 (text extraction) a label is read from metadata only. Its content is scanned only where it is text
  today.
- Four new admin routes are API-only. They are known UI gaps on #453.

## Amendment (2026-11-29, E44 follow-up): labels on MCP results

6. **MCP results carry files too, so the same gate reads them.** `apps/gateway/src/mcp-labels.ts` reads every base64
   payload an MCP result can hold a file in: `blob` on resource contents anywhere in the result (a `resources/read`
   answer, an embedded `resource` block) and `data` on an `image` or `audio` block. The bytes are sniffed by
   `readEmbeddedLabels`, never trusted by the declared `mimeType`, and decided by `decideLabels` with the same org
   policy (`loadLabelPolicy`), so one mapping governs attachments and MCP results. A result with no payload reads
   nothing and costs no database read.
7. **Where, and in what order.** The gate runs on the raw result, first, before the PII and guardrail output scans and
   before anything is released to the caller or fed to a model: on `tools/call` (`executeGovernedToolCallInner`), on
   every protocol method result (`resources/read`, `prompts/get`, … in `executeGovernedProtocolCall`) and on relayed
   notifications (`scanForRelay`). The later scans read the labelled value; billing still reads the raw result.
8. **Effects, strict by default.** `block` withholds the whole result (on `tools/call` it is bill-and-withhold, as the
   PII output rule, because the tool already ran; on a protocol method it is `output_withheld`; a notification is
   dropped). `redact` replaces each affected payload with a text marker (a content block becomes a `text` block, resource
   contents become `text/plain` contents with the same `uri`). A label mapped to a compliance profile raises the PII mode
   of that result's output scan (`stricterPiiMode`), never lowers it. The ADR-0180 fallbacks are unchanged: an unmapped
   label, an encrypted (OLE) file and an unreadable payload block. A payload that is not strict base64, or a result
   nested deeper than 64 levels, is unreadable. If the policy cannot be loaded, the result is withheld.
9. **Audit.** One row per result that carried a label or a protected or unreadable payload (`phase:
   "sensitivity_label"`, the server, the tool or protocol grant, the method), with label ids, actions and JSON paths
   only, never content. Relayed notifications write no row per message, the same as the relay's PII and guardrail drops.
10. **Not covered yet.** A label in an email's `MSIP_Labels` header inside a `message/rfc822` text resource is not read
    (only file payloads are); the compliance profile's guardrail floor is not applied to MCP results, because the MCP
    guardrail policy is resolved before the call (the PII floor is). Both stay on the PENDING fragment.

## Amendment (2026-12-01, E44 follow-up): labels on files attached in the browser

11. **Decided on the device, with the same reader and decision.** The managed browser extension (ADR-0334) holds every
    file a person attaches on a governed site (a file picker's `input`/`change`, a `drop`, a `paste` with files) in the
    capture phase, before the page's own handlers run. It reads the file in the page with the shared
    `readEmbeddedLabels` and decides it with the shared `decideLabels` (`agents/browser/src/upload.ts`, which bundles
    `packages/shared/src/sensitivity-labels.ts` from source). The file, its name and its label never leave the device for
    this check. An allowed file is handed back to the page by re-dispatching the event; a refused one is not, the
    picker is cleared, a notice says why, and a `label_blocked` breach event (code `sensitivity_label`, no rule ids) is
    recorded. In audit mode a refusal is recorded as `would_block` and the file goes.
12. **The policy travels signed.** The signed browser policy gains a required `labels` section (schema
    `regulait.browser-policy/2`): the trusted tenants, the mapped label ids with `allow` or `block`, and the three
    fallbacks. It is computed from the same `loadLabelPolicy` the gateway uses (`browserLabelPolicy`). A `redact`
    mapping or fallback travels as `block`, because a file the page uploads itself cannot be redacted. Only ids and
    actions travel, never a label name or compliance profile. An extension built before this change refuses a `/2`
    policy and so blocks every site (fail closed) until it is updated.
13. **Strict defaults (ADR-0180).** No valid policy, an unmapped label, an encrypted file, a file that cannot be read
    (including one over 32 MiB, which is not read in the page, so the largest allowed file does not exhaust the tab) and a file whose bytes cannot be fetched all block. A file
    that carries no label is allowed, as on the dispatch path.
14. **Honest limits.** A released file reaches the page through an untrusted, re-dispatched event; a page that insists
    on trusted events ignores it and the person attaches the file again. A file a page reads by script without one of
    the three events is not checked. A file input inside an open shadow root is held (the input is found on the event's
    composed path, and the non-composed `change` is held by a listener on that root); one inside a closed shadow root
    cannot be seen and is not checked. A released paste or drop keeps the text beside its files (`text/plain`,
    `text/html`). A native form submit is held back while a picked file in that form is still being decided. The
    compliance profile a label maps to has no browser effect (there is no PII or
    guardrail rung in the page).

## Amendment (2026-12-01, E44 follow-up): labels on files a coding agent reads (endpoint hook)

15. **Read on the device, in Go.** The endpoint agent's enforcement hook (ADR-0298, ADR-0330, ADR-0350) reads the
    label of every file a coding agent reads (a `Read`-style tool, a `beforeReadFile` hook, a shell input redirection
    the command parser already reports as a read) before the read is allowed, because what the agent reads goes to a
    model. The agent is Go, so `agents/endpoint/internal/labels` is the Go counterpart of the shared reader and
    decision: OLE compound file → protected; OOXML `docMetadata/LabelInfo.xml`, then `docProps/custom.xml`
    `MSIP_Label_*` properties, each part capped at 1 MiB; PDF literal `MSIP_Label_` scan, with an object stream →
    unreadable; GUIDs normalised to lower case; the same strictest-action decision with trusted tenants and the three
    fallbacks. It uses the standard library only (`archive/zip`, `encoding/xml` with DOCTYPE and directives refused and
    a depth cap of 32). Open source first (ADR-0176): no Go MIP reader exists; Microsoft's MIP SDK is C++/.NET under a
    licence outside ADR-0176; Graph `extractContentLabel` needs a network call, which an air-gapped device cannot make.
16. **The policy travels signed.** The enforcement policy becomes `regulait.endpoint-enforcement/3` with a required
    `labels` section of the same shape as the browser's (trusted tenant ids, label rules `allow`/`block`, the three
    fallbacks; `redact` is refused, since a file a coding agent reads cannot be redacted). A schema 2 policy is
    refused, so an agent built before this change denies under the existing fail-closed rule until it is updated.
17. **Strict defaults (ADR-0180) and how it composes.** A refused label, an unmapped label, an encrypted file, a file
    that cannot be read and a file over 32 MiB deny the read with rule `label.sensitivity`. A missing file, a file this
    user may not open (the hook runs as the agent's user, so the agent cannot read it either), a directory, a named pipe
    or device (never opened, so the hook cannot hang) and an unlabelled file carry no label; the file rules decide them. The label
    only tightens: a read the file rules already deny is never opened, and device exceptions do not relax it (they are
    the subject's entitlements; the label policy is the org's). In `audit` mode the would-deny is recorded and the read
    goes, as for every other rule. The decision record carries the rule id and the reason (which fallback or label id
    decided), never the file's content.
18. **Honest limits.** Writes are not label-checked (the content comes from the model, not from a labelled file). A
    file a shell command reads as an argument (`cat file`, `grep x file`) is not a read action the parser reports, so
    it is checked by the command rules alone, not by its label. The gateway does not issue endpoint-enforcement
    policies yet and the compiled keyring is empty until SD4 (ADR-0298), so the check runs only under a policy signed
    with a pinned device-policy key; until the gateway issues them, it is built and tested but not live.

## Owner questions (built with the secure default; recorded in the PR body)

1. Unmapped labels **block** by default. Would the owner rather default an unmapped label by its Purview rank (for
   example rank ≥ the tenant's "Confidential" blocks, below allows)? This needs a rank threshold per tenant.
2. Slice 3's signed update path waits for Codex lane C2. Should it be built in E44 if C2 slips?

## As built

- Slice 1: `packages/shared/src/sensitivity-labels.ts` (+ test), `apps/gateway/src/sensitivity-labels.ts` (gate,
  policy load, definition upsert, four admin routes), the `idp_entra` read in `discovery-wider-scanners.ts`, the
  commit in `discovery-worker.ts` (`inCommit`), `stricterPiiMode` in `projects.ts`, `extraComplianceTags` in
  `guardrails.ts`, migration `sensitivity_labels`. Tests: `sensitivity-labels.test.ts` (shared),
  `zz-adr0363-sensitivity-labels.test.ts`, and a case in `discovery-wider-scanners.test.ts`.
- Browser attachments (amendment 11-14): `agents/browser/src/upload.ts` and the hold in `content.ts`, the `labels`
  section of `browserPolicySchema` and the `label_blocked` event in `packages/shared/src/browser-governance/`,
  `browserLabelPolicy` in `apps/gateway/src/browser-governance.ts`, migration `browser_events_label_blocked`. Tests:
  `agents/browser/test/upload.test.ts`, cases in `browser-governance.test.ts` and `zz-adr0334-browser-governance.test.ts`.
- Endpoint reads (amendment 15-18): `agents/endpoint/internal/labels` (reader, decision, `ReadFile`), `withLabel` in
  `agents/endpoint/internal/enforce/command.go`, the `labels` section and schema `/3` in `enforce.go`. Tests:
  `internal/labels/*_test.go` (including a named pipe that must not be opened) and `internal/enforce/labels_test.go`.
- MCP results (amendment 6-10): `apps/gateway/src/mcp-labels.ts`, wired in `mcp-proxy.ts` (`tools/call`) and
  `mcp-protocol.ts` (protocol methods, relayed notifications). Test: `zz-adr0363-mcp-result-labels.test.ts`.
- Slice 2: `packages/shared/src/custom-classifiers.ts` (+ test), `CLASSIFIER_VERSION_MACHINE` in
  `packages/shared/src/state-machines.ts`, `apps/gateway/src/custom-classifiers.ts` (loader, six admin routes, the
  decide hooks), the `classifiers` argument at every `evaluateGuardrails` site (`guardrails.ts`, `regulait-llm.ts`,
  `cost-import.ts`), migration `custom_classifiers`. Tests: `custom-classifiers.test.ts` (shared),
  `zz-adr0363-custom-classifiers.test.ts`, and the CHECK equality in `adr0348-state-machines.test.ts`.
- Slice 3: `packages/shared/src/ai-app-risk.ts` (attributes, the factor score) and `ai-app-risk-data.ts` (the curated
  dataset v1, deep-frozen and pinned by count and hash), with `ai-app-risk.test.ts`; `apps/gateway/src/ai-app-risk.ts`
  (two read-only routes: the dataset, and the risk-ranked shadow-AI inventory with suggested, never applied, site
  rules). Test: `zz-adr0363-ai-app-risk.test.ts`. UI gaps: `scripts/known-ui-gaps/adr-0363-e44-ai-app-risk.json`.
