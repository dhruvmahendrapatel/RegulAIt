# Mockup 16 — Review a cost import and recover without counting it twice

**Design proposal, 2026-11-24.** Original source: main `2d57877b82fbb4c7d9969ffd88ee7ce7805f132e`.
Source rechecked 2026-11-29 against main `af331b705d7fa5b867ed41608bf6d8d106859b2a`.
Use the [shared rules](README.md) and [report/cost context](08-reports-and-costs.md).
This brief covers the existing **cost-file import** contract. It is not a new upload engine, an implemented screen,
a complete usability test or a proposal to combine cost import with onboarding/group-role provisioning.

## User task and reason

An administrator should know what format is expected, inspect how the file was interpreted, apply the intended
accepted rows, and find the same batch after an error. Imported reported figures stay separate from governed usage.
A person must not accidentally double count a file while trying to recover from a slow or uncertain response.

Reuse current adapter descriptions, dry-run parse, batch history, line-level results and the exact-byte duplicate
guard. Improve their sequence, wording and recovery links. Validation is not a promise of current access, provider
connectivity or a frozen future result: identity mappings and policy can change before an Apply request.

## Desktop wireframe — approximately 1440 px

```text
+--------------------------------------------------------------------------------+
| Costs / Cross-vendor consolidation / Import                                     |
| Import reported costs                       Import history                      |
| These figures come from your export. They are not metered calls or a verified bill.|
+--------------------------------------------------------------------------------+
| 1. Choose format and file                                                       |
| Adapter [supported adapter v]    Format [CSV v]                                  |
| What this adapter expects / cannot infer                                        |
| Amount: from file or operator assertion   Currency: from file or assumed          |
| [Choose file]       or paste an export                                          |
| Source label [                         ]  Stored with the batch record.          |
| [Advanced mapping and defaults v]                                               |
| [Preview import]                                                                |
| Preview records validation/history; it does not apply cost lines.                |
+--------------------------------------------------------------------------------+
| 2. Review this preview                                                          |
| File/source + adapter + format + preview time                                   |
| Parsed: 24    Accepted: 22    Refused: 2    Unattributed accepted: 3               |
| Currency/period/basis notes beside the reported amount                           |
|                                                                                |
| File line   Field     Why this row was refused                Next step          |
| 7           amount    A valid amount is required              Correct source row |
| 19          period    The date is ambiguous                   Use supported date |
|                                                                                |
| [Show permitted attribution details]  [View this preview in history]             |
| [Apply 22 accepted rows]   Back to file                                          |
| The 2 refused rows will not contribute. Apply checks the current configuration.  |
+--------------------------------------------------------------------------------+
```

Values are synthetic. One primary action belongs to the current step. Preview-first is a recommended presentation,
not a claim the server currently requires a preview token before Apply. The current `dry_run` response is not a
version-bound commit plan. Do not promise that later Apply uses exactly the same attribution or policy snapshot.

A changed file, adapter, format or mapping makes the old preview visibly out of date. Bind the displayed result to
its submitted input, not to whatever happens to be in the editor when a slow response arrives. Preserve suitable
same-task drafts without storing raw exports globally or in browser storage. Require a new review for the changed
input; show current attribution changes honestly rather than claiming client comparison supplies atomic consistency.

## Phone wireframe — 375/390 px

```text
+-----------------------------------+
| < Costs               Import     |
| [Choose adapter v]               |
| Format [CSV v]                   |
| [Choose file]                    |
| Expected fields and limitations  |
| Source label [                  ] |
| [Preview import]                 |
| No cost lines applied; preview   |
| history/audit is recorded.        |
+-----------------------------------+
| Review preview                   |
| Parsed 24 / Accepted 22          |
| Refused 2 / Unattributed 3        |
| Period / currency / amount basis |
|                                   |
| File line 7 / Amount             |
| A valid amount is required.      |
| File line 19 / Period            |
| The date is ambiguous.           |
|                                   |
| [Apply 22 accepted rows]         |
| Back to file                     |
+-----------------------------------+
```

Keep the refusal count and partial-import consequence next to Apply. Do not shrink the table until the row number
or error is unreadable; fold it into labelled records using current list patterns. A keyboard user can reach the
source error, correction field and final action without losing the submitted file context.

## State and outcome contract

These are presentation variants over existing batch statuses, not a new stored lifecycle.

| Condition | Copy and supported next action |
| --- | --- |
| Adapter metadata loading | `Loading supported formats…`; no guessed format, assumptions or enabled import. |
| Adapter metadata failed | `Import formats could not be loaded.` Retry; retain suitable input without submitting under an unknown adapter. |
| Local file read failed | `The file could not be read.` Choose the file again; do not leave an old file presented as the new selection. |
| Invalid adapter JSON | Link the inline JSON error to the configuration field; `Nothing was sent.` applies only to this local validation case. |
| Whole-file parse refusal | Explain the supported format/required header, distinguish it from row refusals and retain the submitted input. |
| Successful preview | `Preview complete. No cost lines applied; a preview record is kept.` Show actual accepted/refused/attribution facts. |
| Preview after inputs changed | `This preview is for the previous input.` Re-preview before the new input is presented as reviewed. |
| Apply pending | `Applying import…`; freeze submitted input/intent, use existing pending exclusion, prevent repeat Apply or misleading dismissal. |
| Applied with zero refusals | Name the recorded batch and applied count, period and currency basis; provide its stable history/detail link. |
| Applied with refused rows | `22 rows applied; 2 refused rows were not applied.` Preserve row-level reasons and exact file line numbers. |
| Accepted but unattributed | `Accepted, but not attributed to a person.` This is different from a refused row. Existing mapping/reconciliation paths retain their authority and audit. |
| Duplicate bytes, 409 | `These file bytes were already applied.` Link to the authorised existing batch supplied by `duplicateOf`; do not automatically modify the file or reapply. |
| Outcome uncertain / server error | `We could not confirm the complete import result.` Check batch history/detail before another write; do not imply rollback from an HTTP error alone. |
| Mixed currencies | `No single converted total.` Show returned currencies and notes; no invented exchange rate or merged billed total. |
| More refusals/lines than returned | State the actual limit and truncation; use existing batch/line list controls for their supported scope. Do not claim the first 200 refusal messages or first 500 detail rows are the entire file. |
| Forbidden history/detail | Use existing access/non-disclosure conventions. A copied batch reference never grants access. |

The current exact-content hash guard prevents re-applying a live applied batch's same bytes. It is not a universal
idempotency key for all imports, nor proof that different file bytes cannot repeat equivalent line items. Existing
reconciliation marks duplicate lines separately; do not quietly delete or merge records to make totals look clean.

## Preview persistence and failure recovery must be truthful

Current dry runs intentionally create a `planned` batch and audit record while writing no imported cost lines
(`cost-import.ts:599–625,657–662`; the existing integration test explicitly checks this). Therefore the current UI's
“Dry run (writes nothing)” and result “nothing was written” wording is too broad. The proposed wording says precisely
what does not change and which record remains; preserve the audit rather than removing it to fit the label.

A separate controlled database-fault probe found that Apply can currently leave a partial committed batch:
`cost-import.ts:599–654` inserts the applied batch before independent 500-line chunks. With a test-only failure in
the second chunk, the response is 500, stored accepted count is 501, only 500 lines remain, and exact retry is refused
as a duplicate. The UI must not promise an all-or-nothing import until the write contract is corrected.

**Backend prerequisite:** reuse the existing database transaction facility so batch status, every accepted line chunk
and the successful audit commit together, preserving concurrent duplicate protection and a truthful failure audit.
This is an atomicity fix, not a new workflow engine. Failure/timeout copy remains cautious even after that fix because
a lost response can follow a successful commit. Root review evidence names the final disposition and fixing slice.

Do not offer automatic revoke/re-import as generic retry. The existing authorised revoke operation withdraws applied
lines, can reinstate previously superseded lines, and retains the batch record; it is a consequential audited action
requiring deliberate review and a reason. There is no claimed general Undo or automatic reconstruction of a file.
This mockup performs no revoke, deletion or repair operation.

## Existing components, contracts and boundaries

- [CostConsolidationPage](../../../apps/web/src/views/admin/cost/CostConsolidationPage.tsx): adapter metadata, file read,
  pasted content, optional mapping JSON, preview/apply, per-row refusals and current result/attribution display.
- [CostImportsPages](../../../apps/web/src/views/admin/cost/CostImportsPages.tsx): bounded import history and a batch's
  full line-list route. Current destinations are `/admin/cost-consolidation`, `/admin/cost-consolidation/imports`
  and `/admin/cost-consolidation/imports/:importId`; preserve their actual query/list contracts.
- [CostImportDetail](../../../apps/web/src/views/admin/cost/CostImportDetail.tsx): recorded counts/basis, status, hash,
  source, reason and permitted line context. A revoked or dry-run batch has an explicit no-lines explanation.
- [cost-import.ts](../../../apps/gateway/src/cost-import.ts): existing parsing/ingest checks, content hash, persistence,
  authority and audit. Reuse the shared parser/schema/adapter registry in
  [shared cost-import](../../../packages/shared/src/cost-import.ts), not another CSV or date parser.
- Reuse `QueryGate`, `DataList`, current outcome/error/refusal components, linked `Field` errors, current mutation
  guard, same-filter list/export and focus/dialog conventions. Source data is text, never executable markup.

No new preview API is needed to show current dry-run counts/refusals. A frozen preview→apply guarantee, server-side
filter over stored refusal messages, download/correction-file facility or idempotency beyond the existing hash would
need its own explicit contract. Onboarding/group-role imports have different plan/grant/proof semantics: keep them
separate despite the shared word “import”. A cost export cannot create users, grant access or authorise a call.

## Claude acceptance

1. Read a small valid CSV, a whole-file wrong format and one with per-row amount/date refusal; preserve correct file line numbers.
2. Show no fabricated totals or adapter capability during failed/loading metadata. Choose A then B with delayed local file read; A cannot silently replace B.
3. Change content/adapter/config after preview; old result never masquerades as review of the new input. Apply revalidates current policy/mapping.
4. Preview stores the declared planned/audit record but no imported lines. Apply partial parse displays applied versus refused versus unattributed distinctly.
5. Fault-inject first/middle/last chunk and audit write: no partial applied batch/lines after the atomicity fix. Race identical apply requests and preserve duplicate refusal/authorised history recovery.
6. Lose the response after a successful commit; use history/detail and the existing duplicate result to reconcile before another write, without changing bytes to bypass duplicate protection.
7. Refuse an authorised corrective action and preserve its suitable reason/context; no silent revoke/re-import or promised global Undo.
8. Test long errors, truncated refusal lists, mixed currency and bounded history/line paging. Keep metadata and original raw account values within current authorised views.
9. Exercise 375/768/1440 px, light/dark, keyboard, focus/error links and zoom. Native screen reader/soft keyboard/real provider checks remain separate; user studies are deferred.

These are proposed acceptance checks. The isolated fault probe establishes one current failure path, not production
incidence, complete import/security coverage or a measured usability gain.

## Follow-up: roster preview copy (2026-11-29 source inspection)

Reuse the preview layout, but describe this consumer accurately:

```text
Roster preview complete
No account mappings or cost centres changed. An audit record was retained.
[Review proposed changes]  [Apply changes]  [Choose another file]
```

These buttons represent existing review/apply/file actions, not a new frozen-plan guarantee. The roster dry-run
route writes its planned audit entry; it does not create the cost-preview planned batch. Preserve that audit without
adding proof friction to preview. Apply keeps its existing authority and refusal checks. This is CST-008's shared
copy correction, not another integrity vulnerability.

## Fix-review checklist: do not confuse recorded with complete

- Preserve the existing applied-payload unique index and HTTP409 mapping. Exact-byte duplicate protection already
  exists; the early `duplicateOf` response is richer than a generic uniqueness conflict. Do not fabricate a batch link
  when the server has not returned an authorised identifier.
- Cover final success-audit failure as well as first/middle/last line chunk failure. Batch, accepted lines and success
  audit use one transaction handle. Existing transactional revoke is not evidence that Apply is atomic.
- Test a history read while Apply is paused between chunks, and an isolated authorised revoke interleaving if relevant.
  These are unexecuted acceptance cases for CST-007, not new reproduced race findings.
- Preserve the current initial500-lines limit disclosure and paginated lines route. Declared accepted counts, a partial
  list, or a row labelled applied cannot by themselves establish a large import completed before the atomicity fix.
- Keep reasoned corrective actions deliberate. Never automatically delete/revoke data to resolve an uncertain response.
