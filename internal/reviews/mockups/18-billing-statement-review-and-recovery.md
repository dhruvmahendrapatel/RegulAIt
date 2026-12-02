# Billing: resume the recorded statement

Proposed UI and interaction contract, 2026-11-29. Source baseline:
`af331b705d7fa5b867ed41608bf6d8d106859b2a`. Existing destination: `/admin/billing` under `/ui`.
Related feedback: CXR-BIL-001/002 and the shared explicit-lifecycle/result-context principles.
All example amounts, dates and labels below are synthetic. This is a proposal, not a shipped screen.

## The user task and current gap

An operator must be able to open a saved draft, inspect its exact recorded scope and pricing, and finish the
permitted action without cutting a different version merely to recover an Issue button. Currently Issue and
Re-derive appear only in the transient result of Cut. Reload loses that result; recorded statement detail is
read-only. Closing a period also returns a draft that the UI does not select. Successful Issue leaves the
transient Issue button available even though sequential repeat issuance is refused by the server.

The first slice joins existing stored-record detail and existing actions. It does not add billing automation,
provider credentials, a payment processor, another approval queue or a parallel state-machine helper.

## Desktop — one recorded subject, one honest next action

```text
Metering & billing
Internal usage statements and versioned rate cards.
Provider-invoice reconciliation: unavailable     Payment processor: not integrated

Existing Rate card / Period / Statement steps     [Full billing history]

Statement v2 — recorded draft
Period: synthetic monthly period          Scope: organisation, full scope
Derived through: recorded boundary        Rate card: synthetic rate v1
Rating basis: estimated usage statement

Usage subtotal          Seat subtotal       Total
$12.00                  $0.00               $12.00
Ledger list-price estimate: $0.20 — a different basis, not an additional charge
Unpriced events: 0      Existing stored disclaimer and derivation notes

Issue freezes this version. It does not charge a payment method or send an invoice.
[Issue this version]  [Re-derive & compare]  [Export CSV]  [Export JSON]
[Close detail and return to the same history position]
```

Use actual stored values, scope and boundary from the statement read, not today's overview. The existing detail
already exposes most of these facts; preserve its unpriced, partial-scope and list-price distinctions. Do not sum
the ledger estimate into the rated statement total. Currency stays consistent with the actual USD contract.

After Issue, refresh the same statement and replace the primary action with its actual issued status. A successful
mutation followed by a failed read says `Issue succeeded; refreshed details could not be loaded` when that success
is known. A lost response says the outcome is unconfirmed and offers a permitted current read. Neither case
offers a blind repeat or silently creates a new version.

## Phone — keep scope and consequence beside the action

```text
Statement v2
Draft — not issued
Synthetic monthly period
Organisation · full scope
Rate card: synthetic rate v1
Derived through: recorded boundary
Rating basis: estimated usage statement

Total                   $12.00
Usage $12.00 · Seats $0.00
Ledger estimate $0.20, separate basis
[Pricing and usage details]

Issue freezes this version; no payment is sent.
[Issue this version]
[Re-derive & compare]
[Export options]
[Back to history]
```

Keep the current responsive dialog or record presentation and focus conventions. A scrolling details panel must
not hide scope or the reason an action is unavailable. Do not add a second drawer, persistent floating overlay or
different mobile lifecycle. Export options must remain labelled, keyboard reachable and honest about draft status.

## Show server states without inventing transitions

This table maps existing backend states to proposed presentation; it is not a second executable transition table.
Reuse E29's server lifecycle convention for implementation, coordinating any missing declaration with that owner.

| Actual state or outcome | Presentation and recovery |
| --- | --- |
| Draft, full scope, authorised administrator | Offer the existing Issue action for this exact stored ID, with scope and freezing consequence visible. |
| Draft, partial scope | Explain that this version cannot be issued as the full period; retain permitted reading/export. Do not offer an override that bypasses the server's partial-scope refusal. |
| Issued | Show recorded issue facts and immutable values; no Issue button for this version. Re-derive compares against the ledger, not a provider invoice. |
| Superseded | Keep the historical version and its facts readable; do not issue it. A fresh cut is an explicit new derivation that may change which version is current. |
| Close succeeds | The returned statement is a draft, not issued or paid. Select its stored ID so the authorised operator can continue without another cut. |
| Existing record opened from history | Read that exact ID and offer its permitted current actions. Reload does not turn a saved draft into an actionless record. |
| Unknown/refused/missing read | Use current scoped refusal/error handling and Retry; no fabricated zero total or guessed status. |
| Action pending | Freeze the subject and intent; use the existing single-flight guard. Prevent repeated or opposing mutations and unsafe dismissal through the shared pending-dialog contract. |
| Action succeeds | Update the same selected record and history; retain the user's period/filter context. A toast alone must not leave an obsolete Issue control. |
| Outcome uncertain | Re-read the same authorised ID before another mutation. Do not automatically re-cut, issue again or remove historical data. |
| Export fails | Preserve the existing named refusal/network/body-read feedback and export context. The failure does not alter statement state. |

## Reduce friction while preserving financial authority

Reading a statement, inspecting history or downloading an already permitted export needs no new proof ceremony.
Keep actual backend authority: scoped callers may cut/read/reconcile/export their permitted scope; rate-card creation,
period open/close and Issue remain administrator actions. UI visibility is convenience, never the permission check.
Do not solve missing actions by making issuance available to every reader or weakening scope checks.

Use the existing action/reason contract for Issue. The screen already provides the review context; this proposal
does not add another generic confirmation, mandatory re-authentication or multi-step wizard for each button.
If an existing server protection requests proof, use the shared exact-action flow and preserve suitable context.
No option to disable immutable statement history, object authorisation or sensitive-change audit is proposed.

The [W3C error-prevention guidance for legal/financial/data submissions](https://www.w3.org/WAI/WCAG22/Understanding/error-prevention-legal-financial-data.html),
retrieved2026-11-29, includes an option to review, confirm and correct information before finalising. For this design,
show the exact stored version, scope, pricing basis and consequence before the deliberate Issue action. This is an
error-prevention recommendation, not a claim of conformance or a requirement to add MFA or stacked confirmation
modals. Identity proof follows the actual server policy; record review and audit durability solve different problems.

## Existing code to reuse and contract limits

- [BillingPage](../../../apps/web/src/views/admin/cost/BillingPage.tsx): current setup steps, overview, cut/close/issue,
  re-derive and overview exports. Replace dependence on transient `cut` for resumable record actions; preserve returned
  snapshot semantics and exact target identity.
- [BillingHistory](../../../apps/web/src/views/admin/cost/BillingHistory.tsx): ID-keyed statement detail, full history,
  period filtering and shared `DataList` export. Keep current filters, pagination and loaded-subject safeguards.
- [billingDetailModel](../../../apps/web/src/views/admin/cost/billingDetailModel.ts): defensive stored-payload reading,
  missing-field handling and UNPRICED semantics. Do not invent amounts absent from a historical payload.
- [Gateway billing](../../../apps/gateway/src/billing.ts): current statement reads, scoped authorisation, issue refusals,
  conditional draft update, close transaction/idempotent replay and stored-boundary ledger reconciliation.
- [Shared admin helpers](../../../apps/web/src/views/admin/adminKit.tsx), `DetailDialog`, the existing mutation guard,
  error/toast/proof components and E29 lifecycle conventions. No new library, state store or router is needed.

The overview holds only the newest25 records of each type. Keep full history as the destination for older work;
do not treat the overview's lack of an open period as proof that none exists anywhere. Older-period Cut/Close access
is a source-inspected follow-up acceptance concern, not another reproduced bug in this slice.

Export records describe the existing export operation, not proof of payment or acceptance by an external finance
system. Successful browser download initiation does not prove a human saved or read the file. Keep the current
export-only/air-gapped posture and existing scope-matched list/export queries.

## Claude acceptance

1. Open an existing draft from overview and full history, reload, then resume its exact permitted action without a new Cut.
2. Cut a draft and reload before Issue; the saved version remains the actionable subject. Do not bind actions to stale form state.
3. Close a period, select its returned draft and distinguish closed period from issued statement. Preserve idempotent Close replay.
4. Issue successfully, then refresh or fail that refresh: the UI cannot imply the successful version remains an issuable draft.
5. Exercise unknown, denied, partial-scope, issued and superseded responses. Repeated/concurrent stale intent stays server-refused.
6. Preserve immutable snapshots and explicit new-version semantics. A new Cut is not automatic recovery for missing UI context.
7. Compare re-derivation with the stored price, original boundary and recorded seats; never call this provider-invoice reconciliation.
8. Preserve named export refusal, offline/body failure, pending guard and download filename. A download cannot imply issuance or payment.
9. Use older-than-overview fixtures, period filtering and history return position. A metadata failure is not an empty period list.
10. Check375/768/1440, both themes, keyboard/focus and long content. Native screen-reader, real billing and financial/provider checks remain separate.

Research basis: the main review's established visibility-of-status, error recovery and shared navigation guidance.
Eight mocked lifecycle probes confirm the current UI gap; a separate existing export case passed. They do not
validate the entire billing subsystem, concurrent database behaviour or measured usability improvement.

## Issuance audit follow-up: server fix before trustworthy outcome copy

CXR-BIL-002 confirms a real local database fault where Issue returns500 but the statement is already issued and its
required issuance audit is missing. A client-only status fix cannot make this transition atomic. The server must
commit the conditional state update and required audit together, using the transaction handle for both.

```text
Issue could not be confirmed
The request failed. Refresh this recorded statement before deciding the next action.
[Refresh statement]  [Keep details open]
```

This is proposed recovery wording for an uncertain failure, not a claim that the current server supplies a typed
commit receipt or automatic repair API. After a permitted read, show the actual status; never imply missing audit
has been repaired by refreshing the screen. Known successful Issue followed by refresh failure needs different
wording. Do not automatically re-issue, re-cut, revoke or delete anything.

Add acceptance for normal transition+audit, required-audit write failure rolling back the transition, and stale
concurrent Issue intents. Preserve existing sequential non-draft/partial-scope refusals. Close's cut+close transaction
does not by itself prove its later audit shares that transaction; cover each affected caller separately.

The fault probe used a fresh retained local database, normal bootstrap-admin route authentication and zero usage.
It made no payment/provider call and establishes no native-device, RLS or production-boot assurance.

The final Close audit boundary has now been fault-tested separately: HTTP500 leaves a closed period, one draft
and its cut audit, but no final Close audit. A deliberate replay returns the same draft with `alreadyClosed`,
without creating a duplicate or repairing the audit. Keep this idempotence and the existing cut audit. The missing
final audit shares BIL-002's cause; it is not another finding count. Resume the returned stored draft through BIL-001's
UI fix, while fixing each server commit boundary. Other callers and concurrent intents still need their own checks.
