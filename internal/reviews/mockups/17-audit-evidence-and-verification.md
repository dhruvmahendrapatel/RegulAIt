# Mockup 17 — Find audit evidence and understand what was verified

Design proposal, 2026-11-29. Source: main `af331b705d7fa5b867ed41608bf6d8d106859b2a`.
Related: UXP-002/003/005/006, BRN-SEC-05/06 and [reports mockup 08](08-reports-and-costs.md).
Use the [shared rules](README.md). This brief adds no new exporter, evidence format or verification engine.

## Task and reason

An auditor needs to find the relevant records, understand the scope and limits of a verification, and obtain an
artifact they can check independently. An operator needs to distinguish a broken chain from an unavailable check,
unsigned receipts, an anchor mismatch and a limited unanchored window. One generic green health badge cannot explain
those different facts. Preserve the existing explicit limits instead of adding reassurance the server cannot support.

## Desktop wireframe — approximately 1440 px

```text
+--------------------------------------------------------------------------------+
| Audit log                                              [Download signed bundle] |
| Find recorded actions and inspect their evidence.          Download CSV          |
+--------------------------------------------------------------------------------+
| Chain verification                                                              |
| Last completed check: [scope and timestamp, only when supported]                 |
| Result: [actual chain result]      Rows checked: [actual count and bound]        |
| Anchor: [actual source]            Rows newer than anchor: [actual count]        |
| [Verify chain] / [Re-verify]                                                      |
| Verification checks the chain, not just the currently filtered table.            |
+--------------------------------------------------------------------------------+
| Entries                                                                         |
| User [All permitted v]     Deploy mode [Any mode v]     [Refresh]                 |
| Object scope: [actual linked object, when present]     Clear this object filter  |
| Showing [loaded range / server total or bounded total]                           |
| Time          Actor          Action / object       Outcome       Evidence       |
| [recorded]    [safe label]    [actual record]        Denied        [Inspect]      |
| ...                                                                             |
| [Previous]                                                   [Next]             |
+--------------------------------------------------------------------------------+
| Evidence status                                                                 |
| Receipts: [signing configured / unsigned / stalled / unavailable]   [Expand]     |
| Anchors: [actual timestamp/write/verification status]               [Expand]     |
| Retention: [actual floor / count or unavailable]                    [Expand]     |
+--------------------------------------------------------------------------------+
```

The example keeps one primary export action. Verification is deliberate work, never a new page-load side effect.
Keep all applicable warnings visible in folded summaries. A signing configuration is not evidence that every record
has a receipt or that an exported bundle has been independently verified.

## Phone wireframe — 375/390 px

```text
+-----------------------------------+
| Audit log                         |
| [Download signed bundle]          |
| Download CSV                      |
+-----------------------------------+
| Chain verification                |
| Result: [actual result]            |
| Scope: [checked range / bound]     |
| Anchor source / remaining window  |
| [Verify chain]                    |
+-----------------------------------+
| Entries                           |
| User [All permitted v]            |
| Deploy mode [Any v]               |
| Object: [actual filter] [Clear]   |
| [loaded range and count meaning]  |
| Recorded time                    |
| Actor / action / outcome         |
| Reason [Show more]     [Inspect]  |
| [Previous]                [Next] |
+-----------------------------------+
| Evidence warnings remain visible |
+-----------------------------------+
```

Use the current folded table and expanded reason controls; retain the complete reason through a deliberate
keyboard-accessible expansion. Do not shrink identifiers or put the only explanation in hover text.

## Four scopes that must remain distinct

| Scope | Explain |
| --- | --- |
| Visible rows | The loaded page under current permitted filters. A bounded total remains labelled as bounded. |
| Export | The existing export endpoint's supported filter/coverage contract; never imply the loaded page is the entire trail. |
| Chain check | The server's reported scanned range, legacy rows, first break and anchor/window limitations. Do not relabel it as a filtered-record check. |
| Receipt or timestamp | Its own signing/verification state. Successful chain recomputation does not imply external anchoring or timestamp verification. |

The current UI supports user/deploy-mode filters and validated row/object deep links. Reuse those contracts before
adding a general search, date picker or another filter store. The server still enforces the authority of each list,
count, export, receipt, BOM and detail request. A copied reference never confers access.

## Outcomes, recovery and provenance

| State | Copy and next action |
| --- | --- |
| Never verified | `Not verified yet.` No green result before a real completed check. |
| Verification pending | `Verifying…`; one check in flight. Keep context and focus; do not announce repeated renders. |
| Verification failed to run | `The verification could not complete.` Retry. This is distinct from a verified broken chain. |
| Previous success, latest attempt failed | `The latest check failed to complete. The result below is from the previous completed check.` Keep its actual scope; do not imply it describes the latest head. |
| Broken chain | Name the permitted first-break evidence and operator path; do not offer a cosmetic dismiss-as-healthy control. |
| Legacy or bounded range | Keep the returned disclosure and row count beside the result, not only in expanded technical detail. |
| Anchor mismatch / ahead of head | Preserve the server's distinct explanation; an ahead-of-head anchor is not automatically a hash mismatch. |
| Failed receipt/anchor read | `State not reported` or the existing explicit failure, not configured/off/zero. |
| Export refused/unavailable | Keep the current filters, give the actual safe refusal and recovery. No successful-download toast. |
| Download delivered | `Download prepared` if needed; do not say the recipient verified it. |

Current `ChainIntegrityCard` preserves an earlier report if a subsequent request fails. Make that retained report's
historical status explicit. A client completion time may say when the UI received it; a server-verified-at time or
head/range identity needs authoritative response fields. Never label a client clock as server evidence.
This is a design clarification, not a reproduced claim that a broken chain was accepted or that signatures failed.

## Retention is a separate destructive task

Keep the existing policy floor and actual eligible count visible. A missing retention response locks prune with an
explanation; it is not zero eligible rows. The review must name the actual consequence and use the existing server
floor/enforcement/audit. Counts are previews, not an atomic guarantee of the number later removed.

No prune or deletion is authorised by this mockup. Do not add a new purge endpoint, relaxed floor or automatic cleanup.
If its integration is changed, use the existing pending/uncertain-outcome guard; never replay a possibly committed
destructive action merely because its refresh failed. Any required proof follows the actual server policy.

## Existing components and boundaries

Reuse [AuditLogPage](../../../apps/web/src/views/admin/governance/AuditLogPage.tsx), `ChainIntegrityCard`, `ReasonCell`,
`EvidenceFold`, [auditEvidenceStatus](../../../apps/web/src/views/admin/governance/auditEvidenceStatus.ts), `DataList`,
`FoldTable`, receipt/BOM/anchor panels, current `downloadCsv` and `RecordError`/`RefusalNotice` conventions.
The current `/v1/audit`, CSV/signed export, chain verification, receipts and anchors remain the sources of truth.
No browser hash recomputation, format migration, external storage write or new cryptography library is proposed.

## Claude acceptance

1. Check never-run, successful, broken, empty, bounded, failed and previously-successful/latest-failed verification separately.
2. Use legacy rows, mismatched/ahead-of-head anchors and a nonzero residual window; keep every returned limitation visible.
3. Compare list/export filters, object/row deep links and bounded totals; an inaccessible object cannot leak through counts or exports.
4. Expand a long reason by keyboard and return to the same page/filter/position. Preserve data-cell relationships on phone.
5. Exercise receipt signing configured/off/no-key/stalled and anchor write/timestamp/verification failures independently.
6. Verify error, interrupted-body and successful download paths without claiming a signature was checked by downloading it.
7. Test pending/uncertain operator actions using mocks only; keep actual pruning outside this design review.
8. Check 375/768/1440 px, both themes, zoom and keyboard focus/status. Native screen-reader/offline-verifier checks must be reported separately.
9. User studies remain deferred; do not claim measured usability gains or blanket evidence assurance from this wireframe.

## 2026-11-29 verification follow-up

Five existing audit UI checks passed: initial unverified state, long-reason expansion, bounded paging, visible
folded evidence warnings and retention-read recovery. Two controlled recheck probes at 375/1440 confirm that an
earlier bounded successful report stays visible alongside a failed latest check, without a previous-result label.
This supports the historical-labelling proposal above; it does not establish broken-chain acceptance or actual
signature verification. See [iteration 14](../codexreviews.md#continuing-review--iteration-14-2026-11-29-keyboard-recovery-and-audit-provenance).

```text
Latest check could not complete
[Try check again]

Previous completed check — bounded result
Chain OK within the returned checked range
[Existing checked range and limitations]
```

This separates the latest attempt from the retained result. Render the actual returned range/limitations; bracketed
text is placement guidance, not a new response field. Use the existing verification action and pending guard. Do not
turn a failed attempt into an unqualified green current result or clear useful history. An optional client receipt
time is labelled as such, never as a server verification or signature timestamp.
