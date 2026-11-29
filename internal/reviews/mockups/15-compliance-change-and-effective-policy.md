# Mockup 15 — Review a classification change and its effective consequences

**Design proposal, 2026-11-24.** Original source: main `2d57877b82fbb4c7d9969ffd88ee7ce7805f132e`.
Source rechecked 2026-11-29 against main `af331b705d7fa5b867ed41608bf6d8d106859b2a`.
Related: CXR-BRN-PRD-05, CXR-BRN-UX-04 and [security-settings mockup 04](04-security-settings-and-exceptions.md).
Use the [shared rules](README.md). These are desktop/phone implementation briefs, not shipped screens,
a compliance certification, completed native-device testing or permission to change production policy.

Owner backlog: richer compliance consequence preview is tracked in #1245. The current project proposal-binding
problem (CXR-CMP-001) is a separate approval-integrity finding; fixing it must not be replaced by a cosmetic preview.

## User task and reason

An administrator changing a project's classifications should understand what applies now, what is proposed,
who reviews it and what happens to work already in flight. A reviewer must decide the exact proposal shown,
not a newer mutable draft for the same project. A person who only inspects policy should see its actual scope
and enforcement limitations without acquiring authority to change it.

The existing profile editor already has an old/new review, tightening/loosening labels, affected carriers and
independent reviewer selection. Reuse that pattern for the project task; do not create another policy engine.
Keep policy creation, profile-version approval and project reclassification distinct.

## Desktop wireframe — approximately 1440 px

```text
+--------------------------------------------------------------------------------+
| Projects / Example project / Classifications                                    |
| Example project                     Your access: [actual permitted role]        |
| Current classifications: Framework A                                            |
+-------------------------------------------------------+------------------------+
| Proposed change                                       | Current effective policy|
| Project: Example project                              | Workflow requirements   |
| Tags [Framework A ×] [Framework B ×]                   | PII mode / scope        |
|                                                       | Retention / infra floors|
| Applying tags does not certify legal compliance.      | Source profiles/version |
|                                                       | Enforcement limitations |
| [Review classification change]                        | [View current cascade]  |
+-------------------------------------------------------+------------------------+
| Current / proposed / pending are different states                                |
| Existing pending request: [only if authoritative request identity is supplied]   |
| Current policy stays in force until the applicable change is approved.           |
+--------------------------------------------------------------------------------+

Review the intended change:
+--------------------------------------------------------------------------------+
| Review classifications for Example project                                 [X] |
| Current tags: Framework A        Proposed tags: Framework A, Framework B          |
|                                                                                |
| Dimension              Current                   Proposed                       |
| Required workflows     Example approval          Example approval + check       |
| PII mode               Block                     Block                          |
| MCP default            Read only                 Read only                      |
| Audit retention        90 days                   180 days                       |
| Backup retention       30 days                   60 days                        |
| Patch cadence          At most 14 days           At most 7 days                 |
|                                                                                |
| Existing work: [actual additive/manual reapply consequence, or not evaluated]    |
| Reviewer [eligible existing reviewer v]                                         |
| [Back to edit]                               [Send this proposal for review]   |
+--------------------------------------------------------------------------------+
```

Values and framework labels are synthetic. Only show a Proposed effective value after the server evaluates the
candidate at the authorised subject/snapshot. The current GET supplies current policy, not a hypothetical preview.
Until a pre-submit contract exists, review the exact tag/reviewer intent and name the limit; do not simulate an
assured old/new policy by borrowing another project's result or calculating a different browser merge.

The current reclassification POST returns the cascade diff **after** it creates the pending request. Show that
recorded diff as the submitted proposal, with its identity. Never label it an unsent preview or a policy already applied.
For the first classification the server applies directly; its final action must say `Apply first classification`
and explain immediate audited effect instead of promising review that will not occur.

## Phone wireframe — 375/390 px

```text
+-----------------------------------+
| < Example project                 |
| Classification change             |
| Current: Framework A              |
| Proposed: Framework A, Framework B |
+-----------------------------------+
| PII handling                      |
| Current: Block                    |
| Proposed: Block                   |
| Applies to: [supported scope]      |
+-----------------------------------+
| Audit retention                   |
| Current: 90 days                  |
| Proposed: 180 days                 |
| Source: [actual profile/version]   |
+-----------------------------------+
| Other consequences v              |
| Required warnings stay visible    |
| Reviewer [choose eligible v]      |
| Existing work: [known consequence] |
+-----------------------------------+
| [Send this proposal for review]   |
+-----------------------------------+
```

Stack each dimension's old/new/source values instead of shrinking columns. Keep project identity, immediate versus
pending effect, required restrictions and final action visible. Use existing responsive modal/detail controls and
reachable pinned actions where applicable. Do not hide a relaxation warning or missing preview behind a tooltip.

## Effective policy is a set of dimensions, not a security score

| Dimension | Existing composition / presentation |
| --- | --- |
| Required workflow templates | Union of requirements. Show template names and retained required/retired context rather than only an unexplained count. |
| MCP default | `read_only` wins over `read_write`; explain the returned attributed-call scope and known limitations. |
| PII handling | Block wins over warn over log; show the actual input/output enforcement scope, including withheld output where applicable. |
| Audit retention | Longest floor wins. Explain that global pruning may retain data longer; this is not a per-project deletion promise. |
| Backup retention / patch cadence | Longest backup floor / shortest patch ceiling; keep the infra consumer/scope visible. |
| Budget, guardrail, red-team, isolation and memory effects | Reuse server-derived effective fields and version/carrier facts. Extend the narrow web DTO safely before showing richer dimensions; never infer complete runtime coverage from a stored profile. |

The current cascade response provides per-dimension enforcement labels. Keep them truthful and readable, rather than
promising one universal `Enforced everywhere` badge. The separately acknowledged runtime inherited-governance-policy
gap belongs to L1; do not describe all existing compliance cascade enforcement as absent because those systems share
policy terminology.

ADR-0357's hierarchy remains tighten-only; a child cannot silently override a stricter parent. The owner-approved
new administrative exception is a separate gated row-kind/expiry/proof/audit/reversion contract. This screen must
not reuse the red-team assurance window, offer a global “less secure” slider or create an unapproved child exception.

## Loaded identity and proposal integrity

- Label the **loaded project** and profile/version basis explicitly. Changing the picker clears the result or keeps
  it visibly labelled as the old project and read-only. A failed/delayed second read cannot make A's policy look like B's.
- Bind tag/reviewer drafts, pending commands, outcome and late responses to one project/principal. Do not carry an
  applied/pending outcome under a newly selected project without its submitted identity.
- Every approval needs a fixed proposal snapshot/digest or version tied to that approval identity and its base state.
  Approving an older request must apply its exact reviewed tags or refuse as stale; denying it cannot discard a newer
  request. The current project pending-tags slot is not by itself that guarantee.
- Pre-submit impact preview needs authorised candidate evaluation and a version/base binding. A client re-read is not
  atomic conflict detection. Do not show a fictitious lock, exact affected count or “cannot change while reviewing”.
- Reuse the profile-version lifecycle's existing stale-base pattern and the shared server transition conventions when
  implementing proposal binding; no parallel approval queue or browser-only status engine.

## States, wording and recovery

| State | Expected experience |
| --- | --- |
| Current read loading/failed | Announced skeleton or inline Retry. Never show no classifications or zero floors as a failed-read result. |
| Different selected project | Show loading for the new subject or label the old result; do not let old outcomes imply a new submission. |
| Current plus pending | `Current classifications remain in force. A change is awaiting review.` Show the exact supported pending facts, not an invented approval ID. |
| No hypothetical preview contract | `The current policy is shown. The proposed cascade has not been evaluated before submission.` |
| First classification | Explain immediate audited application and in-flight reapplication facts; no false independent-review promise. |
| Reclassification submitted | `Proposal sent for review. Current policy remains in force.` Preserve submitted tags/diff/request identity. |
| Profile version proposed | `Profile version sent for review.` It is not active merely because submission succeeded. |
| Proof required/cancelled | Existing action-bound wrapper; keep suitable non-secret draft and confirm no retry when cancelled before mutation. |
| Save pending | Freeze target/intent, guard repeat/opposing mutation and dismissal; use current single-flight/modal contracts. |
| Saved, refresh failed / timeout uncertain | Distinguish known committed proposal from an unconfirmed outcome. Recover through supported reads; do not blindly create another approval. |
| Concurrent proposal or stale base | Explain the actual server refusal/current request and require deliberate fresh review. No silent replacement of reviewed facts. |
| Retired/in-use profile | Preserve existing retired read-only and carrier refusal. Do not delete a profile or erase its floors/history. |

## Existing source and implementation gates

- [ComplianceProfilesPage](../../../apps/web/src/views/admin/compliance/ComplianceProfilesPage.tsx): active/retired
  profiles, carriers, current cascade GET and project classification submission; keep those task meanings distinct.
- [ProfileEditModal](../../../apps/web/src/views/admin/compliance/ProfileEditModal.tsx): existing old/new review,
  affected carriers, required reviewer/reason and conditional proof; add existing busy/dirty modal integration at its caller.
- [projects.ts](../../../apps/gateway/src/projects.ts): `effectiveCompliancePolicy` and per-dimension consumers;
  `/v1/projects/:projectId/compliance`; project classifications POST and `applyProjectApprovalDecision`.
- [compliance-profile-lifecycle](../../../apps/gateway/src/compliance-profile-lifecycle.ts): reviewed profile versions,
  active-base stale handling, carrier-aware retirement and retained version evidence.
- [adminTypes.ts](../../../apps/web/src/api/adminTypes.ts): current narrow `ProjectCompliance` DTO. Missing new
  preview/version/outcome fields require explicit server/DTO work rather than casts or invented UI facts.

Existing routes are `/admin/compliance`, project detail and permitted `/inbox`/admin approvals. The current GET is
read-only current state; POST classifications may apply or create a review. There is no claimed pre-submit hypothetical
project cascade endpoint or atomic project-classification compare-and-set in this design.

## Claude acceptance

1. Compare multiple profiles, conflicting dimensions, retired required templates, current profile versions and enforcement limitations.
2. Switch project A→B during a slow/failed read; old policy/drafts/outcomes never become B's without an explicit loaded label.
3. Propose A then B for one project: deciding A must apply A or refuse stale; it must not apply B or clear B's distinct request.
4. Review first classification versus a change: action wording, immediate/pending outcome and in-flight consequences agree with the server.
5. Change a profile/base after preview; no claim of atomic protection until a server version check enforces it.
6. Exercise proof cancellation, refusal, pending double activation/dismissal, committed proposal with failed refresh and uncertain timeout.
7. Use keyboard-only, phone/tablet/desktop, both themes and zoom; readable names/units, linked errors and focus return remain intact.
8. Treat user studies as deferred and native screen reader/IME/device checks as untested unless separately recorded. No legal-compliance or usability-gain claim.

Research basis: the main review's existing GOV.UK error/disclosure, WCAG focus/authentication and OWASP authorisation
principles, plus the accepted compliance/profile and hierarchy ADR semantics. No new dependency, library code, rule
engine, lifecycle, actual policy relaxation or external service call is introduced by these Markdown sketches.
