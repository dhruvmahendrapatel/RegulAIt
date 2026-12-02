# Mockup 14 — PM links, conflicting states and decision delivery

**Design proposal, 2026-11-24.** Source baseline: main `2d57877b82fbb4c7d9969ffd88ee7ce7805f132e`.
Related: **CXR-BRN-PRD-01**, UXP-002/003/005 and [run context mockup 13](13-run-progress-and-budget.md).
Use the [shared rules](README.md). This proposes a clearer presentation of existing linkage, drift and decision
contracts. It is not a new synchronisation engine, provider test, implemented screen or completed usability study.

Owner backlog: the general PM-sync UX proposal is tracked in #1243. This mockup is a pickup brief,
not permission to create another sync engine. The independently reproduced late-draft loss is a separate
correctness finding (CXR-PM-001), linked in the main review.

## User task, reason and smallest change

A contributor needs to know whether a linked work item disagrees with the current run, whether a remote read failed,
and whether a recorded decision reached the external tool. These are different questions. A single “Sync failed” or
“Connected” badge makes people repeat actions or assume the external tool controls the run.

Keep `PmLinksCard` and `DecisionLedgerCard` as the shared pair on run/workflow detail. Add explicit source, time and
outcome wording in those cards; reuse current PM connection policy and audit controls rather than build another queue.

## Desktop wireframe — approximately 1440 px

```text
+--------------------------------------------------------------------------------+
| Example run / PM work items                                                     |
| Linked work, source of truth and current evidence                                |
+--------------------------------------------------------------------------------+
| Example task → Work item [safe item reference]          Open external work item ↗ |
| Connection: [authorised connection label]                                        |
|                                                                                |
| Run task state                 Last PM-reported state                            |
| In review                      Done                                              |
| Mapped PM state: Review         Report received: [recorded inbound time]          |
|                                                                                |
| States differ. A PM state report does not complete or advance this run.           |
| Resolution policy: [only if supplied by the authorised current contract]          |
|                                                                                |
| [Read current PM state]         Sync linked work                                  |
| Last sync: [recorded time]      Live read: not requested                           |
+--------------------------------------------------------------------------------+
| Decision ledger                                                                 |
| Record what was decided. This entry does not itself approve a governed action.   |
| Decision [                                                                    ] |
| Rationale (optional) [                                                         ] |
| [Record decision]                                                               |
|                                                                                |
| Recorded decision            Local record              PM delivery              |
| Example decision             Recorded [recorded time]   Work item [reference] ↗   |
+--------------------------------------------------------------------------------+
```

The exact expected mapped PM state is computed in the gateway today, but the links response exposes only the
resulting `drift` boolean. A side-by-side mapped value therefore needs an additive safe projection or an already
authorised run/mapping read; do not reconstruct provider state mapping independently in the browser.
Until then show the loaded run state, last PM report and a safe explanation of the known disagreement without
inventing the expected external label. A connection-policy value is likewise not currently present on each link.

The optional external-item summary may show priority/description/acceptance criteria only from the explicit live
read with supported provider-field mapping. `live.fields` is currently generic; do not guess common field keys,
render an unbounded raw field dump, or make a local editable shadow copy. Until a safe mapped projection exists,
keep the existing authorised external-item link.

Only one task owns the primary action at a time. While inspecting a linked state, “Read current PM state” is the
primary read; the decision form is a separate deliberate task. A live read contacts the configured provider through
the existing gateway guards. It is not an automatic page-load health check.

## Phone wireframe — 375/390 px

```text
+-----------------------------------+
| < Example run     PM work items   |
| Example task                      |
| Work item [safe reference] ↗       |
+-----------------------------------+
| Run state: In review              |
| Last PM report: Done              |
| Received: [recorded time]          |
|                                   |
| States differ. The run has not    |
| been advanced by this PM report.  |
|                                   |
| [Read current PM state]           |
| Sync linked work                  |
| Last sync: [recorded time]         |
+-----------------------------------+
| Decisions                         |
| Example decision                  |
| Local record: Recorded            |
| PM delivery: [known outcome only] |
| [Record another decision]         |
+-----------------------------------+
```

Stack source/value/time rather than hide columns or shrink them. Long state labels and work-item references wrap.
Keep failure explanation available in text/`InfoButton`, never only a `title` tooltip. Preserve the existing graph,
workflow evidence and independent approval controls elsewhere on the parent page.

## State disagreements are not automatic permission to overwrite

| Existing condition/policy | Wording and behaviour |
| --- | --- |
| Manual connection policy, differing report | `States differ; no automatic resolution is configured.` Show recorded facts and the existing administrator configuration route. |
| `prefer_regulait`, successful resolution | Describe the server-confirmed push to the external item, only when its result/audit is available. Do not infer success from selected policy alone. |
| `prefer_regulait`, failed push | `The external update failed; the disagreement remains.` Keep the run state and previous report visible; use the existing permitted recovery. |
| `prefer_pm`, adopted external state | `This external state is adopted for the link. The run's task state is unchanged.` Adoption does not complete a running node or bypass a stage/approval. |
| Another external report after adoption | Compare the new report with its actual adopted/current mapping facts. An older adoption is not permanent permission to ignore future differences. |
| Orphaned item | Explain the recorded deletion/orphan result separately from a temporary failed read. Do not offer a fabricated restore action. |
| Fresh provider read differs from last webhook report | Label the sources separately. The live GET does not itself apply a webhook, adopt a state or mutate the run. |

The current adoption behaviour is a **per-connection administrator policy**, applied by the existing inbound handler.
There is no per-row “Adopt now” or “Overwrite PM now” endpoint established here. Do not add those buttons or simulate
resolution by changing a client badge. The existing PM connection edit uses guarded/audited PATCH and baseline
comparison; keep that scope/consequence explicit rather than silently changing policy from a run card.

## Sync and read are distinct operations

- `Read live from the tool` currently adds `live=true` to the scoped links GET. Explain that it makes a provider read.
  “Stop reading live” changes this view's read mode; it is not a server subscription cancellation guarantee.
- `Sync now` calls the existing parent-specific PM sync route and can create, verify, repair or orphan linked items.
  Name those effects before activation; it is not equivalent to refreshing the local card.
- The current first-sync button cannot choose a connection until an existing link supplies a connection name.
  Keep this limit honest. A future first-link form needs an authorised connection-selection contract and clear
  destination; do not promise the PM connections list already offers every parent-specific action.
- `lastSyncedAt`, last inbound report time and the current view's successful provider read answer different freshness
  questions. Use their real meanings. No server verification timestamp or “healthy” guarantee is invented.

## Decision record and mirror outcome

```text
Decision recorded locally.
PM delivery failed for this attempt. Your local decision is retained.
[View recorded decision]  [View permitted diagnostic evidence]
Do not record the decision again to retry delivery.
```

POST already distinguishes local-only, work-item mirror, comment mirror and failed mirror. Keep its known result
inline until the user dismisses/leaves it; the current transient toast is not a durable delivery record.

GET currently supplies only a linked work item or `null`. A null value can mean no configured mirror, a comment
mirror or a failed attempt; it must not be relabelled “Failed” or “Not sent” from that field alone. Use `Local record
retained; delivery detail not available in this view` until a safe authorised outcome projection exists. Persistent
attempt status, a retry route and idempotent delivery reconciliation are explicit backend gates, not UI-only features.
Do not resend `/v1/decisions` to repair a mirror: that creates another local decision.

Capture submitted decision/rationale as one intent. While its POST is pending, either lock editing or preserve any
later text independently and clear only the acknowledged submitted draft. A successful earlier request must not
erase a new draft. Known refusal retains suitable input; uncertain timeout requires current-record reconciliation
before another write. Do not infer exact request identity merely from identical decision text.

## Loading, partial, failed and concurrent states

| State | Required presentation |
| --- | --- |
| Initial links/history read | Announced loading; no fabricated “no links”/“no decisions” or zero sync counts. |
| Successful empty links | `No linked work items.` Explain configuration/first-link limits without enabling a known-invalid sync. |
| Local links read failed | Inline error and Retry for that read. Do not describe provider access as failed unless that operation ran. |
| One remote item unreadable | Keep other successful items and recorded local facts usable; label that item's read error. |
| Live-read failure after an earlier value | Name the earlier value/source as stale or unavailable. A prior response is not a successful current fetch. |
| Sync pending | Freeze parent/connection intent, show progress and exclude repeated/conflicting sync; safe reads need not become privileged writes. |
| Sync succeeded, refresh failed | Keep returned created/verified/repaired/orphaned outcome; offer read recovery, not blind sync replay. |
| Decision recorded, mirror failed | Preserve local success and the distinct delivery failure; no duplicate decision write. |
| Save/read result arrives after parent switch | Bind drafts, outcomes and refresh to the submitted parent identity; ignore stale cross-parent responses. |
| Forbidden/missing record | Existing non-disclosure/error conventions. A named pending approver's read access does not grant decision-record or sync authority. |

## Existing components, API and source trace

- [PmAndDecisions](../../../apps/web/src/views/pm/PmAndDecisions.tsx): the shared cards on both parent types;
  scoped reads, explicit live read, sync, per-link drift/orphan presentation and decision form/outcome.
- [types.ts](../../../apps/web/src/api/types.ts): `PmLink` and `DecisionRecord`; preserve recorded vs live vs POST
  outcome shapes instead of pretending they are the same status DTO.
- [pm.ts](../../../apps/gateway/src/pm.ts): parent-specific sync at 764/940; inbound drift policy at 1168–1237;
  local decision plus best-effort mirror at 1408–1537; history at 1540–1614; scoped/live links at 1621–1713.
- [IntegrationEditDialogs](../../../apps/web/src/views/admin/integrations/IntegrationEditDialogs.tsx): existing
  PM connection `driftResolution` choices and reviewed/protected edit path.
- [RunDetailPage](../../../apps/web/src/views/runs/RunDetailPage.tsx) and
  [WorkflowDetailPage](../../../apps/web/src/views/workflows/WorkflowDetailPage.tsx) reuse the same two cards.

Reuse existing `Table`, `RecordError`, `RefusalNotice`, busy guards, field/error/focus patterns, PM provider adapters
and declared lifecycle rules. No new sync scheduler, conflict-precedence engine or external notification service.
Changing field-source policy or runtime transitions requires the assigned backend/ADR work, not a layout decision.

## Claude acceptance

1. Show matching state, manual disagreement, policy-resolved disagreement, failed push, adopted link and later report.
2. Prove an external Done/adoption never advances a running node or supplies an independent approval.
3. Distinguish local refresh, provider GET and sync effects; one unreadable link does not erase successful siblings.
4. Record local-only, work-item, comment and failed mirror outcomes; reload never invents a status from `pmMirror:null`.
5. Hold decision POST, edit a later draft, then resolve success/refusal: later suitable input survives the earlier result.
6. Hold sync, change parent/connection, and release late results without wrong-parent state or blind repeat writes.
7. Check initiator/admin, named pending approver and denied reader using actual server authority; no UI-only privilege.
8. Use 375/768/1440 px, light/dark, keyboard and zoom. Keep source labels, outcome/error text and controls reachable.
9. Native screen-reader, real provider/webhook and external delivery tests remain separate; studies are deferred and
   no measured usability gain is claimed by these wireframes.

This design pass inspects source only. It performs no actual sync, mirror, adoption, external state transition or deletion.

## 2026-11-29 failure-explanation follow-up

CXR-PM-002 reproduces a current live-read failure whose reason exists only in a non-focusable title attribute at
375/1440. Use safe visible text or the existing keyboard-accessible `InfoButton`/`Badge info` for the permitted
explanation, preserving recorded versus live state and server visibility. Prefer a failure label over an unsupported
claim of network unreachability. No actual PM contact or native assistive-device result is claimed.

```text
Recorded PM state: In progress       Live read failed
The latest live state could not be read. Recorded state remains shown.
[Read live from the tool]  [Failure details]
```

Use the existing read action; do not relabel it Sync or promise it repairs a provider. Failure details must use an
existing accessible disclosure with a descriptive name, safe permitted content and return focus. The read action's
existing scope/pending behaviour still applies. Do not display a guessed cause, fabricated last-success time or
raw provider payload. Announce the completed failure once without moving keyboard focus.
