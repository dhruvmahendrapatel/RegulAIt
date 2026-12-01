/**
 * ADR-0045 — the GATEWAY half of the MODEL RISK MANAGEMENT registry.
 *
 *   `packages/shared/src/mrm.ts`  the effective-status computation, the
 *                                 completeness assessment, and the gate
 *                                 decision. Pure — no db, no clock, no provider.
 *   THIS FILE                     persistence, the admin API, the sign-off that
 *                                 rides the ONE Approvals Queue, the expiry
 *                                 sweep, the evidence links, and the audit rows.
 *   `agents-connectors.ts`        calls `mrmDispatchGate` inside
 *                                 `executeGovernedDispatch`, after entitlement
 *                                 and before any provider work.
 *
 * TWO PROPERTIES THIS FILE EXISTS TO GUARANTEE
 *
 *  1. THERE IS NO SECOND APPROVALS QUEUE. A sign-off request INSERTs into the
 *     one `approvals` table with `objectType: 'model_card'`, and the decision
 *     comes back through the one `POST /v1/approvals/:id/decide` endpoint —
 *     with its separation-of-duties guards, its delegation window, its admin
 *     override, and its audit rows — via `applyModelCardApprovalDecision`
 *     below. Nothing here decides anything on its own.
 *
 *  2. EXPIRY IS ENFORCED, NOT DECORATIVE. `mrmDispatchGate` recomputes
 *     `validUntil < now` on every call. The `expired` STATUS in the database is
 *     a cache the sweep refreshes for display and for the queue; the gate never
 *     reads it. So a deployment that never runs the sweep still stops
 *     dispatching under a lapsed risk acceptance. ADR-0064 later added an
 *     in-process scheduler that CAN drive the sweep — and this property is
 *     precisely what makes that addition safe: turning the scheduler on buys
 *     timeliness of the displayed status, never the enforcement itself, and
 *     turning it off cannot un-enforce anything.
 *
 * WHAT THIS FILE DOES NOT DO — stated here because a governance product that
 * overstates itself is worse than one that ships less: it does not MEASURE bias
 * or fairness. It records declared assessments, tracks their absence, and links
 * evidence (an ADR-0044 eval run, or an external report). No code path here
 * evaluates a model for fairness, and none should be read as if it did.
 * (ADR-0222 adds measured fairness testing in `fairness.ts`, off by default: group metrics on a labelled
 * dataset an admin uploads. This file only reads its hold, at sign-off and at dispatch.)
 */
import { z } from "zod";
import type { FastifyInstance } from "fastify";
import {
  filterParams,
  parseListExport,
  parseListPage,
  runListPage,
  sendListError,
  sendListExport,
  wantsListContract,
  type ListReader,
  type ListSpec,
} from "./list-contract.js";
import { CHANGED_CONCURRENTLY, relaxedAgainst, requireRelaxStepUp } from "./step-up.js";

/** ADR-0181 strict values of the MRM toggles (the column defaults) */
const MRM_STRICT = { mrmEnforced: true, mrmStalenessRecertEnabled: true, mrmStalenessRecertThreshold: 1 } as const;
import {
  sql,
  type SQL,
  agents,
  and,
  approvals,
  artifactScans,
  asc,
  auditLog,
  customModelProviders,
  desc,
  eq,
  evalResults,
  evalRuns,
  inArray,
  lte,
  modelCardApprovals,
  modelCardEvidence,
  modelCards,
  ne,
  orgSettings,
  users,
  type Db,
  type ModelCardApprovalRow,
  type ModelCardRow,
} from "@regulait/db";
import { scanView } from "./model-artifacts.js";
import { supplyChainDispatchGate, supplyChainSignOffGate } from "./model-supply-chain.js";
import {
  ARTIFACT_SCAN_CHIP,
  SCORING_SEMANTICS_VERSION,
  assessCardCompleteness,
  attachModelCardEvidenceSchema,
  cardState,
  createModelCardSchema,
  daysUntilExpiry,
  effectiveApprovalStatus,
  evaluateMrmGate,
  mrmPosture,
  requestModelCardSignOffSchema,
  revokeModelCardApprovalSchema,
  scoringSemanticsSummary,
  updateModelCardSchema,
  type BiasFairnessEntryInput,
  type MrmGateCard,
  type MrmGateDecision,
} from "@regulait/shared";
import { MRM_AUTO_RETEST_NOTE, attachRetestsToRequest, retestsForCard } from "./mrm-retest-store.js";
import { loadOrgSettings } from "./org-settings.js";
import { projectMrmRequiredBy } from "./projects.js";
import { fairnessCardDeleteBlock } from "./fairness-evaluation.js";
import { FAIRNESS_RULE_IDS, fairnessHold } from "./fairness.js";
import { FAIRNESS_BREACH_RULE_IDS, FAIRNESS_GATE_DETAIL, fairnessPromotionGate } from "./fairness-breach.js";
import { modelCardSignoffSubjects, prepareAiBomSignoff, runAiBomSignoffs, type AiBomSignoff } from "./ai-bom-signoff.js";
import { settingTransitions } from "./setting-transitions.js";
import { summarizeGroundedness } from "./evals.js";
import { containsAuditScrubMarker, pinnedVersionProblem } from "@regulait/shared";

/**
 * ADR-0175 review fix — a card's pinned version must be an exact version of
 * the model its agent binding is configured for (the binding's expected
 * served model when one is set), never a floating alias: a pin decides what
 * `served_model_drift` reports at HIGH severity, and an open high alert holds
 * the deploy gate. null = acceptable, else the 422 body.
 */
async function pinRefusal(
  db: Db,
  agentId: string | null,
  pin: string | null | undefined,
): Promise<{ error: string; detail: string } | null> {
  if (pin === undefined || pin === null) return null;
  if (!agentId) {
    return {
      error: "pinned_version_needs_agent",
      detail: "a pinned model version applies to a card on an agent binding; this card has none to compare it with",
    };
  }
  const [a] = await db
    .select({ model: agents.model, expected: agents.expectedServedModel })
    .from(agents)
    .where(eq(agents.id, agentId));
  const problem = pinnedVersionProblem(pin, a?.expected ?? a?.model ?? null);
  return problem ? { error: "pinned_version_invalid", detail: problem } : null;
}
import { installPresentationScrub } from "./conversation-presentation.js";
import {
  computeCardAutofill,
  computeCardStaleness,
  summarizeAutofillForSnapshot,
} from "./mrm-autofill.js";

const ORG_SETTINGS_ID = "singleton";
/** the audit row's actor when the caller is the identity-less bootstrap token —
 * the same sentinel org-settings.ts uses, so "who did this" stays one idiom */
const NO_IDENTITY = "00000000-0000-0000-0000-000000000000";

// ---------------------------------------------------------------------------
// Loading a model's cards
// ---------------------------------------------------------------------------

/** every card + sign-off chain for ONE model subject, newest sign-off first */
export async function loadCardsForSubject(
  db: Db,
  subject: { agentId?: string | null; customProviderId?: string | null },
): Promise<MrmGateCard[]> {
  const where = subject.agentId
    ? eq(modelCards.agentId, subject.agentId)
    : subject.customProviderId
      ? eq(modelCards.customProviderId, subject.customProviderId)
      : null;
  if (!where) return [];
  const cards = await db.select().from(modelCards).where(where);
  if (cards.length === 0) return [];
  const chain = await db
    .select()
    .from(modelCardApprovals)
    .where(
      inArray(
        modelCardApprovals.cardId,
        cards.map((c) => c.id),
      ),
    )
    .orderBy(desc(modelCardApprovals.requestedAt));
  return cards.map((c) => ({
    id: c.id,
    intendedUse: c.intendedUse,
    approvals: chain
      .filter((a) => a.cardId === c.id)
      .map((a) => ({ id: a.id, status: a.status, validUntil: a.validUntil })),
  }));
}

// ---------------------------------------------------------------------------
// THE DISPATCH GATE
// ---------------------------------------------------------------------------

export interface MrmGateContext {
  userId: string;
  agentId: string;
  agentName: string;
  model: string | null;
  customProviderId: string | null;
  projectId?: string | null;
  /**
   * ADR-0181: the dispatch EVALUATES this agent — an eval-suite case or a
   * red-team probe sent to the agent UNDER TEST (set by the server-side eval
   * runners through `executeGovernedDispatch`'s `evaluationSubject`; no HTTP
   * caller can set it). Staleness-forces-recertification does not refuse
   * these: a drifted card can only be recertified on fresh evidence, which is
   * exactly what they produce. A JUDGE is not the subject of the evaluation
   * (review finding 8): it is an ordinary dispatch of its own model and goes
   * through the full gate, staleness included. The base gate (an approved,
   * unexpired card) applies to every dispatch in full.
   */
  evaluation?: boolean;
}

/**
 * The rung `executeGovernedDispatch` gains. Returns null when the dispatch may
 * proceed; a refusal object (already audited) when it may not.
 *
 * The org toggle is read FIRST and short-circuits: with `mrmEnforced` false
 * (an audited admin relaxation; ADR-0181 made true the default) this costs
 * one settings read and nothing else changes.
 */
export async function mrmDispatchGate(
  db: Db,
  ctx: MrmGateContext,
  now: Date = new Date(),
): Promise<{ status: number; error: string; detail: string } | null> {
  // ADR-0216: the supply-chain rung comes first and does not depend on the MRM toggle (secure by default): a model
  // built from a file that is unsigned, unscanned or in an unsafe format is refused unless an admin relaxed that file
  const supplyChain = await supplyChainDispatchGate(db, ctx, now);
  if (supplyChain) return supplyChain;
  const org = await loadOrgSettings(db);
  // ADR-0045 §4, last sentence (amendment 2026-11-14): where the project's compliance classification requires model risk
  // management, the cascade enforces this gate for that project's dispatches even though an admin relaxed the
  // org-wide toggle. The org setting can only widen enforcement, never relax it below what a classification demands
  // (the ADR-0021 ceiling). With the org toggle on, the cascade adds nothing and is not read.
  const cascadeTags = org.mrmEnforced ? [] : await projectMrmRequiredBy(db, ctx.projectId);
  if (!org.mrmEnforced && cascadeTags.length === 0) return null;
  /** audit detail naming why a relaxed org still enforced (absent when the org toggle did it) */
  const enforcedBy = cascadeTags.length > 0 ? { enforcedBy: "compliance_cascade", mrmRequiredBy: cascadeTags } : {};

  const cards = await loadCardsForSubject(db, {
    agentId: ctx.agentId,
    customProviderId: null,
  });
  // A custom-provider-backed agent is governed by EITHER a card on the agent or
  // a card on the endpoint — the same model reached two ways is one risk
  // position if the operator chose to record it at the endpoint level.
  const providerCards = ctx.customProviderId
    ? await loadCardsForSubject(db, { customProviderId: ctx.customProviderId })
    : [];
  const decision = evaluateMrmGate({
    enforced: true,
    cards: [...cards, ...providerCards],
    now,
  });
  if (decision.allowed) {
    // ADR-0222 (P13(a)): with fairness testing and blocking on, a card whose latest fairness run failed, was
    // inconclusive or is stale (another model version) holds dispatch on the same 409 path. An evaluation of the agent is not held: a new test needs
    // fresh evidence, which is what it produces.
    if (decision.cardId && !ctx.evaluation) {
      const hold = await fairnessHold(db, decision.cardId, org);
      if (hold) {
        await db.insert(auditLog).values({
          userId: ctx.userId,
          objectType: "model_card",
          objectId: decision.cardId,
          detail: {
            phase: "dispatch",
            agentId: ctx.agentId,
            agentName: ctx.agentName,
            model: ctx.model,
            customProviderId: ctx.customProviderId,
            mrmReason: "fairness_hold",
            modelCardId: decision.cardId,
            fairnessRunId: hold.runId,
            fairnessOutcome: hold.outcome,
            fairnessStale: hold.stale,
            ...(ctx.projectId ? { projectId: ctx.projectId } : {}),
            ...enforcedBy,
          },
          effect: "deny",
          ruleId: FAIRNESS_RULE_IDS.dispatchHeld,
          ruleChain: [],
          reason: hold.detail,
        });
        return { status: 409, error: "mrm_approval_required", detail: hold.detail };
      }
    }
    // ADR-0086 §3's named follow-up (batch B3) — STALENESS FORCES
    // RECERTIFICATION, as an org opt-in DEEPENING this same gate rather than
    // forking a second one. On by default (ADR-0181); off = ADR-0086 as first
    // shipped (staleness informs, gates nothing), and the knob is meaningful only
    // here, inside the mrmEnforced gate — with enforcement off there is no
    // gate to deepen. When armed: the live card's ledger drift since its
    // last granting decision (computeCardStaleness — the ONE staleness
    // computation, never re-derived) reaching the threshold refuses on the
    // SAME 409 path expiry uses, with the staleness evidence named, and a
    // recertification (new superseding sign-off) resets the clock.
    if (!org.mrmStalenessRecertEnabled || decision.reason !== "approved" || !decision.cardId) {
      return null;
    }
    const [liveCard] = await db.select().from(modelCards).where(eq(modelCards.id, decision.cardId));
    if (!liveCard) return null;
    const chain = await db
      .select()
      .from(modelCardApprovals)
      .where(eq(modelCardApprovals.cardId, liveCard.id));
    const staleness = await computeCardStaleness(db, liveCard, chain, now);
    if (!staleness.certified || !staleness.drifted || !staleness.driftSinceCertification) {
      return null;
    }
    // ADR-0181 (review finding 1): the threshold counts DRIFT EVENTS only —
    // regressions, risk changes, guardrail relaxations, configuration changes
    // and card edits (`StalenessDrift`). Routine evidence (passing runs,
    // grants) is not drift, so no entitled user can stale a model for everyone
    // by running a test.
    const totalChanges = staleness.driftEvents;
    if (totalChanges < org.mrmStalenessRecertThreshold) return null;
    if (ctx.evaluation) {
      // ADR-0181: recorded, not refused — see `MrmGateContext.evaluation`
      await db.insert(auditLog).values({
        userId: ctx.userId,
        objectType: "model_card",
        objectId: liveCard.id,
        detail: {
          phase: "dispatch",
          agentId: ctx.agentId,
          agentName: ctx.agentName,
          mrmReason: "staleness_evaluation_allowed",
          modelCardId: liveCard.id,
          stalenessThreshold: org.mrmStalenessRecertThreshold,
          staleness: { lastCertifiedAt: staleness.lastCertifiedAt, totalChanges, summary: staleness.summary },
          ...(ctx.projectId ? { projectId: ctx.projectId } : {}),
          ...enforcedBy,
        },
        effect: "allow",
        ruleId: "mrm-staleness-evaluation-allowed",
        ruleChain: [],
        reason:
          `model card '${liveCard.intendedUse}' is STALE (${totalChanges} drift event(s) since certification) — ` +
          "this evaluation dispatch was allowed so the evidence a recertification needs can be gathered; " +
          "production dispatch stays refused until the card is recertified",
      });
      return null;
    }
    const detail =
      `the risk sign-off on model card '${liveCard.intendedUse}' is live but STALE: ` +
      `${staleness.summary} (${totalChanges} drift event(s) since certification on ` +
      `${staleness.lastCertifiedAt}, threshold ${org.mrmStalenessRecertThreshold}). ` +
      `Staleness-forces-recertification is enabled — recertify (a new sign-off superseding ` +
      `the current one) to restore dispatch`;
    await db.insert(auditLog).values({
      userId: ctx.userId,
      objectType: "model_card",
      objectId: liveCard.id,
      detail: {
        phase: "dispatch",
        agentId: ctx.agentId,
        agentName: ctx.agentName,
        model: ctx.model,
        customProviderId: ctx.customProviderId,
        mrmReason: "staleness_recert_required",
        modelCardId: liveCard.id,
        modelCardApprovalId: decision.approvalId,
        stalenessThreshold: org.mrmStalenessRecertThreshold,
        staleness: {
          lastCertifiedAt: staleness.lastCertifiedAt,
          changesSinceCertification: staleness.changesSinceCertification,
          driftSinceCertification: staleness.driftSinceCertification,
          totalChanges,
          summary: staleness.summary,
        },
        ...(ctx.projectId ? { projectId: ctx.projectId } : {}),
        ...enforcedBy,
      },
      effect: "deny",
      ruleId: "mrm-staleness-recert-required",
      ruleChain: [],
      reason: detail,
    });
    return {
      status: 409,
      // the SAME stable caller-facing code every MRM refusal carries — the
      // remediation is the same family ("recertify"); the audit ruleId is
      // where this case is distinguishable (the ADR-0045 deviation-1 rule)
      error: "mrm_approval_required",
      detail,
    };
  }

  await db.insert(auditLog).values({
    userId: ctx.userId,
    objectType: "model_card",
    objectId: decision.cardId,
    detail: {
      phase: "dispatch",
      agentId: ctx.agentId,
      agentName: ctx.agentName,
      model: ctx.model,
      customProviderId: ctx.customProviderId,
      mrmReason: decision.reason,
      modelCardId: decision.cardId,
      modelCardApprovalId: decision.approvalId,
      validUntil: decision.validUntil,
      ...(ctx.projectId ? { projectId: ctx.projectId } : {}),
      ...enforcedBy,
    },
    effect: "deny",
    ruleId: decision.ruleId,
    ruleChain: [],
    reason: decision.detail,
  });
  return {
    status: 409,
    // ONE stable error code for every MRM refusal — the caller's remediation is
    // the same ("get this model reviewed / recertified"); the audit trail's
    // ruleId is where the three cases are distinguishable.
    error: "mrm_approval_required",
    detail: decision.detail,
  };
}

// ---------------------------------------------------------------------------
// The decide hook — called from the ONE approvals decide path
// ---------------------------------------------------------------------------

/**
 * ADR-0045 §3: the sign-off decision arrives through
 * `POST /v1/approvals/:approvalId/decide`, which has already applied every
 * separation-of-duties guard the queue applies to anything else. This function
 * only translates that decision onto the MRM chain.
 *
 * On APPROVE: the record becomes `approved` and (if it was a recertification)
 * the record it supersedes becomes `superseded` — the previous risk acceptance
 * is never deleted or rewritten, so the chain stays readable.
 * On DENY: the record becomes `denied`. It does NOT become `revoked`: a refused
 * request and a withdrawn acceptance are different facts.
 */
export async function applyModelCardApprovalDecision(
  tx: Db,
  approvalRow: { id: string; decisionReason: string | null },
  decision: "approved" | "denied",
  deciderUserId: string,
  /** ADR-0189 R25: an approval pushes the AI BOM sign-off it owes; the decide path runs it after commit */
  aiBomSignoffs: AiBomSignoff[],
): Promise<void> {
  // ADR-0109 (migration 0108): `model_card_approvals_approval_uq` UNIQUE
  // (approval_id) WHERE approval_id IS NOT NULL makes this single-row. ADR-0107
  // deferred it here rather than ordering it, because a second sign-off request
  // on one queue row is a bug, not a tie to break.
  const [record] = await tx
    .select()
    .from(modelCardApprovals)
    .where(eq(modelCardApprovals.approvalId, approvalRow.id));
  if (!record || record.status !== "pending") return;

  const [updated] = await tx
    .update(modelCardApprovals)
    .set({
      status: decision === "approved" ? "approved" : "denied",
      decidedBy: deciderUserId,
      decidedAt: new Date(),
      decisionReason: approvalRow.decisionReason ?? null,
    })
    .where(and(eq(modelCardApprovals.id, record.id), eq(modelCardApprovals.status, "pending")))
    .returning();
  if (!updated) return;

  // ADR-0086 — THE ONE HONEST WRITE OF THE AUTOFILL LAYER. The card's
  // ledger-computed block is recomputed HERE, inside the decision's own
  // transaction, and its compact form is frozen into this decision's audit
  // detail — the ADR-0081 acceptance-freeze pattern: the record shows what
  // the decider saw, and later ledger movement never rewrites it. It lives in
  // `audit_log.detail` jsonb, deliberately NOT in a card column — no
  // migration, and nothing an author or admin could edit afterwards.
  const [cardRow] = await tx.select().from(modelCards).where(eq(modelCards.id, updated.cardId));
  const autofillSnapshot = cardRow
    ? summarizeAutofillForSnapshot(
        // `tx` is ONE pg client — the autofill's reads run sequentially on it
        await computeCardAutofill(tx, cardRow, new Date(), { inTransaction: true }),
      )
    : null;

  if (decision === "approved" && updated.supersedesId) {
    await tx
      .update(modelCardApprovals)
      .set({ status: "superseded" })
      .where(
        and(
          eq(modelCardApprovals.id, updated.supersedesId),
          eq(modelCardApprovals.status, "approved"),
        ),
      );
  }

  // ADR-0189 R25: the approved branch owes a snapshot of the card's agent (or
  // every agent on its custom provider), the use cases that list them and the
  // builder agents that run on them. With no signing key under the strict
  // default this throws 409 and the whole decision rolls back.
  const prepared =
    decision === "approved" && cardRow
      ? await prepareAiBomSignoff(tx, {
          trigger: "model_card_approval",
          triggeringObjectId: updated.cardId,
          actorUserId: deciderUserId,
          subjects: await modelCardSignoffSubjects(tx, cardRow),
        })
      : null;
  if (prepared?.signoff) aiBomSignoffs.push(prepared.signoff);

  await tx.insert(auditLog).values({
    userId: deciderUserId,
    objectType: "model_card",
    objectId: updated.cardId,
    detail: {
      ...(prepared?.auditDetail ?? {}),
      phase: "sign_off",
      modelCardApprovalId: updated.id,
      approvalId: approvalRow.id,
      decision,
      validUntil: updated.validUntil?.toISOString() ?? null,
      supersedesId: updated.supersedesId,
      autofillSnapshot,
    },
    effect: decision === "approved" ? "allow" : "deny",
    ruleId: decision === "approved" ? "mrm-sign-off-approved" : "mrm-sign-off-denied",
    ruleChain: [],
    reason:
      decision === "approved"
        ? `model-card risk sign-off accepted${updated.validUntil ? `, valid until ${updated.validUntil.toISOString()}` : " with NO expiry (explicitly acknowledged)"}`
        : "model-card risk sign-off refused",
  });
}

// ---------------------------------------------------------------------------
// The expiry sweep
// ---------------------------------------------------------------------------

export const MRM_EXPIRY_SWEEP_NOTE =
  "This refreshes the STORED status of lapsed sign-offs. It is a display/consistency job, not a " +
  "control: dispatch enforcement recomputes expiry from validUntil on every call, so a lapse blocks " +
  "whether or not this has run. ADR-0064's scheduler drives it when switched on (REGULAIT_SCHEDULER=on); " +
  "this endpoint calls exactly the same function on demand.";

/**
 * Flip every lapsed `approved` record to `expired` and audit each flip.
 *
 * READ THIS BEFORE TRUSTING IT: ENFORCEMENT DOES NOT DEPEND ON THIS FUNCTION.
 * `mrmDispatchGate` recomputes expiry from `validUntil` on every dispatch, so a
 * lapse blocks whether or not this has ever run. That split is deliberate and
 * did not change when ADR-0064 gave the sweep a real driver: the sweep is a
 * display/consistency job, the gate is the control.
 *
 * Two things call this, and they call THIS, not a copy: the ADR-0064
 * `mrm-expiry-sweep` job (when REGULAIT_SCHEDULER=on, which is OFF by default)
 * and `POST /v1/mrm/expiry-sweep`, which remains the manual/cron door.
 */
export async function runMrmExpirySweep(
  db: Db,
  opts: { actorUserId: string | null; now?: Date } = { actorUserId: null },
): Promise<{ expired: number; ids: string[] }> {
  const now = opts.now ?? new Date();
  const lapsed = await db
    .select()
    .from(modelCardApprovals)
    .where(
      and(
        eq(modelCardApprovals.status, "approved"),
        lte(modelCardApprovals.validUntil, now),
      ),
    );
  const ids: string[] = [];
  for (const row of lapsed) {
    const [flipped] = await db
      .update(modelCardApprovals)
      .set({ status: "expired" })
      .where(and(eq(modelCardApprovals.id, row.id), eq(modelCardApprovals.status, "approved")))
      .returning();
    if (!flipped) continue;
    ids.push(flipped.id);
    await db.insert(auditLog).values({
      userId: opts.actorUserId ?? flipped.approverUserId,
      objectType: "model_card",
      objectId: flipped.cardId,
      detail: {
        phase: "expiry_sweep",
        modelCardApprovalId: flipped.id,
        validUntil: flipped.validUntil?.toISOString() ?? null,
        sweptBy: opts.actorUserId,
      },
      effect: "deny",
      ruleId: "mrm-approval-expired-swept",
      ruleChain: [],
      reason: `model-card risk sign-off lapsed at ${flipped.validUntil?.toISOString() ?? "an unset date"} and was marked expired`,
    });
  }
  return { expired: ids.length, ids };
}

// ---------------------------------------------------------------------------
// Admin API
// ---------------------------------------------------------------------------

const idParam = z.object({ id: z.string().uuid() });
const evidenceParam = z.object({ id: z.string().uuid(), evidenceId: z.string().uuid() });

/** ADR-0226: the model card's subject name, as the list shows it (an agent's or a custom provider's) */
const CARD_SUBJECT = sql<string | null>`coalesce((select ${agents.name} from ${agents} where ${agents.id} = ${modelCards.agentId}), (select ${customModelProviders.name} from ${customModelProviders} where ${customModelProviders.id} = ${modelCards.customProviderId}))`;
/** the newest sign-off record's expiry: what "Expires" counts down to */
const CARD_EXPIRY = sql`(select ${modelCardApprovals.validUntil} from ${modelCardApprovals} where ${modelCardApprovals.cardId} = ${modelCards.id} order by ${modelCardApprovals.requestedAt} desc limit 1)`;
const CARD_EVIDENCE = sql`(select count(*) from ${modelCardEvidence} where ${modelCardEvidence.cardId} = ${modelCards.id})`;
type CardListRow = Awaited<ReturnType<typeof cardView>> & { subjectKind: string; subjectName: string | null; subjectModel: string | null };
export const MODEL_CARDS_LIST: ListSpec<CardListRow> = {
  id: "model-cards",
  sorts: {
    subject: { expr: sql`lower(${CARD_SUBJECT})` },
    use: { expr: sql`lower(${modelCards.intendedUse})` },
    evidence: { expr: CARD_EVIDENCE },
    expiry: { expr: CARD_EXPIRY },
    created: { expr: modelCards.createdAt, keysetAt: modelCards.createdAt },
    updated: { expr: modelCards.updatedAt, keysetAt: modelCards.updatedAt },
  },
  columns: {
    subject: { label: "Model", value: (r) => r.subjectName ?? r.agentId ?? r.customProviderId },
    use: { label: "Intended use", value: (r) => r.intendedUse },
    state: { label: "State", value: (r) => r.state },
    complete: { label: "Card", value: (r) => (r.completeness.complete ? "complete" : `missing ${r.completeness.missing.length}`) },
    evidence: { label: "Evidence", value: (r) => r.evidence.length },
    expiry: { label: "Expires", value: (r) => (r.daysUntilExpiry === null ? null : `${r.daysUntilExpiry}d`) },
    created: { label: "Created", value: (r) => r.createdAt },
    updated: { label: "Updated", value: (r) => r.updatedAt },
  },
  filters: [],
  defaultSort: { col: "created", dir: "desc" },
  idCol: modelCards.id,
};
type ExpiringListRow = ModelCardApprovalRow & { effectiveStatus: string; daysUntilExpiry: number | null; intendedUse: string | null };
export const MRM_EXPIRING_LIST: ListSpec<ExpiringListRow> = {
  id: "model-card-expiring",
  sorts: {
    use: { expr: sql`lower(${modelCards.intendedUse})` },
    state: { expr: sql`(${modelCardApprovals.status} = 'expired' or ${modelCardApprovals.validUntil} <= now())` },
    until: { expr: modelCardApprovals.validUntil },
    days: { expr: modelCardApprovals.validUntil },
    requested: { expr: modelCardApprovals.requestedAt, keysetAt: modelCardApprovals.requestedAt },
  },
  columns: {
    use: { label: "Intended use", value: (r) => r.intendedUse ?? r.cardId },
    state: { label: "State", value: (r) => r.effectiveStatus },
    until: { label: "Valid until", value: (r) => r.validUntil },
    days: { label: "Days", value: (r) => r.daysUntilExpiry },
    requested: { label: "Requested", value: (r) => r.requestedAt },
  },
  filters: [],
  defaultSort: { col: "until", dir: "asc" },
  idCol: modelCardApprovals.id,
};
/** a lapsed sign-off, or one that lapses inside the warn window (what `/v1/mrm/expiring` lists) */
const expiringWhere = (warnDays: number): SQL =>
  sql`(${modelCardApprovals.status} = 'expired' or (${modelCardApprovals.status} = 'approved' and ${modelCardApprovals.validUntil} is not null and ${modelCardApprovals.validUntil} < now() + make_interval(days => ${warnDays + 1})))`;

async function cardView(db: Db, card: ModelCardRow, now: Date, warnDays: number) {
  const chain = await db
    .select()
    .from(modelCardApprovals)
    .where(eq(modelCardApprovals.cardId, card.id))
    .orderBy(desc(modelCardApprovals.requestedAt));
  const evidenceRows = await db
    .select()
    .from(modelCardEvidence)
    .where(eq(modelCardEvidence.cardId, card.id))
    .orderBy(asc(modelCardEvidence.attachedAt));
  // ADR-0067 — A MODEL CARD THAT CITES AN EVAL RUN NOW CARRIES ITS
  // GROUNDEDNESS FIGURES. "Hallucination rate" is the number a regulated
  // reviewer looks for on a model card, and before this it was measurable but
  // not readable from the artifact the sign-off actually rests on. The
  // `method` field on every metric says whether a MODEL judged it or a lexical
  // method estimated it — a card must never let those two be confused.
  //
  // ADR-0072 — A CITED RUN ALSO CARRIES THE SEMANTICS THAT PRODUCED IT. A model
  // card is the artifact a sign-off rests on, and ADR-0072 changed what an eval
  // number MEANS without changing its shape. A card citing a pre-correction run
  // must say so on its face; otherwise the one place a reviewer looks is the
  // one place the change is invisible.
  const evidence = await Promise.all(
    evidenceRows.map(async (e) => {
      if (e.artifactScanId) {
        // ADR-0187 B5-M: an engine-scan citation carries the scan's verdict and its chip (never "safe")
        const [s] = await db.select().from(artifactScans).where(eq(artifactScans.id, e.artifactScanId));
        return { ...e, groundedness: null, scoringSemantics: null, artifactScan: s ? scanView(s) : null };
      }
      if (!e.evalRunId) return { ...e, groundedness: null, scoringSemantics: null };
      const results = await db
        .select()
        .from(evalResults)
        .where(eq(evalResults.runId, e.evalRunId));
      const [run] = await db
        .select({ v: evalRuns.scoringSemantics })
        .from(evalRuns)
        .where(eq(evalRuns.id, e.evalRunId));
      const version = run?.v ?? null;
      return {
        ...e,
        groundedness: summarizeGroundedness(results),
        scoringSemantics:
          version === null
            ? null
            : {
                version,
                current: SCORING_SEMANTICS_VERSION,
                comparableToCurrent: version === SCORING_SEMANTICS_VERSION,
                summary: scoringSemanticsSummary(version),
                ...(version === SCORING_SEMANTICS_VERSION
                  ? {}
                  : {
                      note:
                        "This evidence predates ADR-0072's scoring-semantics correction. The figures are " +
                        "exactly what was measured at the time and have not been altered — but they are not " +
                        "comparable to a run scored under the current semantics, and must not be presented " +
                        "as though they were.",
                    }),
              },
      };
    }),
  );
  const state = cardState(chain, now, warnDays);
  // ADR-0217: the automatic re-tests, shown on the request they are evidence for
  const retests = await retestsForCard(db, card.id, chain.map((a) => a.id));
  return {
    ...card,
    approvals: chain.map((a) => ({
      ...a,
      effectiveStatus: effectiveApprovalStatus(a, now),
      daysUntilExpiry: daysUntilExpiry(a, now),
      retests: retests.byApproval.get(a.id) ?? [],
    })),
    retestsAwaitingRequest: retests.unattached,
    evidence,
    state: state.state,
    daysUntilExpiry: state.daysLeft,
    completeness: assessCardCompleteness({
      intendedUse: card.intendedUse,
      limitations: card.limitations,
      dataClaims: card.dataClaims,
      biasFairness: (card.biasFairness ?? []) as BiasFairnessEntryInput[],
      standardRefs: card.standardRefs,
      evidenceCount: evidence.length,
    }),
  };
}

/**
 * ADR-0115: the card reads and the create/edit echoes pass through the presentation scrub, which replaces
 * secret-looking text with `[redacted:<rule>:<length>:<fingerprint>]`. A write that sends such a marker back
 * (an edit of a field that came back masked, or text copied from a masked card into a new one) would store the
 * mask over the original, so both card writers refuse it: 400 `redacted_text_refused`, naming the fields.
 * Every string is checked, object keys included, through an explicit stack (no recursion depth to exhaust).
 */
export const REDACTED_TEXT_REFUSED = "redacted_text_refused";
export function cardFieldsWithScrubMarker(body: Record<string, unknown>): string[] {
  const out = new Set<string>();
  const stack: Array<{ v: unknown; field: string }> = Object.entries(body).map(([k, v]) => ({ v, field: k }));
  while (stack.length > 0 && out.size < 20) {
    const { v, field } = stack.pop()!;
    if (typeof v === "string") {
      if (containsAuditScrubMarker(v)) out.add(field);
    } else if (Array.isArray(v)) {
      for (const x of v) stack.push({ v: x, field });
    } else if (v !== null && typeof v === "object") {
      for (const [k, x] of Object.entries(v)) {
        if (containsAuditScrubMarker(k)) out.add(field);
        stack.push({ v: x, field });
      }
    }
  }
  return [...out].sort();
}
function redactedTextRefusal(fields: string[]) {
  return {
    error: REDACTED_TEXT_REFUSED,
    fields,
    detail:
      `${fields.join(", ")} contain${fields.length === 1 ? "s" : ""} a redaction marker ([redacted:…]) from a scrubbed view; ` +
      "saving it would replace the stored text with its mask. Replace the whole field, or leave it out of the edit to keep the stored value",
  };
}

export function registerMrmRoutes(app: FastifyInstance, db: Db) {
  /** the posture + the counts an admin screen leads with. The `posture` field
   * is computed, never stored — the UI must not be able to claim an assurance
   * the toggle does not back (ADR-0024's honesty rule, reused). */
  app.get("/v1/mrm/status", async () => {
    const org = await loadOrgSettings(db);
    const now = new Date();
    const cards = await db.select().from(modelCards);
    const chain = await db.select().from(modelCardApprovals);
    const byCard = new Map<string, ModelCardApprovalRow[]>();
    for (const a of chain) byCard.set(a.cardId, [...(byCard.get(a.cardId) ?? []), a]);
    const states = cards.map((c) => cardState(byCard.get(c.id) ?? [], now, org.mrmExpiryWarnDays));
    const count = (s: string) => states.filter((x) => x.state === s).length;
    const approvedCount = count("approved") + count("expiring");
    return {
      enforced: org.mrmEnforced,
      warnDays: org.mrmExpiryWarnDays,
      /** ADR-0086 §3's follow-up (batch B3): ON by default (ADR-0181); deepens the
       * dispatch gate (mrmEnforced) — with enforcement off it gates nothing */
      stalenessRecertEnabled: org.mrmStalenessRecertEnabled,
      stalenessRecertThreshold: org.mrmStalenessRecertThreshold,
      /** ADR-0222 (P13(a)): measured fairness testing, off by default */
      fairness: { enabled: org.fairnessTestingEnabled, blockOnFail: org.fairnessBlockOnFail },
      /** ADR-0217: off by default; written through PUT /v1/org/settings (a stepped-up relaxation) */
      autoRetestEnabled: org.mrmAutoRetestEnabled,
      autoRetestNote: MRM_AUTO_RETEST_NOTE,
      ...mrmPosture({ enforced: org.mrmEnforced, cardCount: cards.length, approvedCount }),
      cards: cards.length,
      approved: count("approved"),
      expiring: count("expiring"),
      expired: count("expired"),
      pending: count("pending"),
      unsigned: count("unsigned"),
      revoked: count("revoked"),
      note:
        (org.fairnessTestingEnabled
          ? "Bias/fairness on a card is a RECORDED DECLARATION; fairness testing is on, so group metrics measured on an " +
            "uploaded labelled dataset (the predictions in the file) can sit beside it. "
          : "Bias/fairness here is a RECORDED DECLARATION, not a measurement — RegulAIt does not run " +
            "fairness tests. ") +
        "Expiry is ENFORCED AT DISPATCH by recomputing validUntil, never by a " +
        "background job. ADR-0064's scheduler keeps the STORED statuses truthful when it is switched " +
        "on, and POST /v1/mrm/expiry-sweep does the same on demand; a deployment running neither " +
        "still refuses a lapsed card at dispatch.",
    };
  });

  /**
   * ADR-0115 — THE MODEL-CARD PRESENTATION SCOPE.
   *
   * `cardView` re-derives `groundedness.unsupportedClaims[].claim` from
   * `eval_results.detail` for every cited eval run, so a credential the judge
   * quoted into a per-claim verdict travels out on the card as well as on the
   * eval run. Measured, not inferred: the S22 probe attached a run whose judge
   * claims named `AKIAIOSFODNN7EXAMPLE` and found it on BOTH `GET /v1/mrm/
   * cards/:id` and the `GET /v1/mrm/cards` list.
   *
   * All four `cardView` callers are inside this scope — the two reads and the
   * create/edit routes that echo a freshly-built view back — because a guard
   * that covers some of a value's producers and not the rest passes while the
   * rest stay open (M-035). `POST /v1/mrm/cards/:id/sign-off`, `revoke`, the
   * evidence routes and the sweeps are outside: none of them calls `cardView`
   * or reads `eval_results`.
   */
  const cardsReader = (warnDays: number): ListReader<CardListRow> => ({
    fetch: async (q) => {
      const rows = await db
        .select({ c: modelCards, subjectName: CARD_SUBJECT, subjectModel: sql<string | null>`(select ${agents.model} from ${agents} where ${agents.id} = ${modelCards.agentId})`, _cursorAt: q.cursorAt })
        .from(modelCards)
        .where(q.where)
        .orderBy(...q.orderBy)
        .limit(q.limit)
        .offset(q.offset);
      const now = new Date();
      const out = [];
      for (const r of rows) {
        const view = await cardView(db, r.c, now, warnDays);
        out.push({ ...view, subjectKind: r.c.agentId ? "agent" : "custom_provider", subjectName: r.subjectName, subjectModel: r.subjectModel, _cursorAt: r._cursorAt });
      }
      return out;
    },
    countable: (where) => db.select({ one: sql`1` }).from(modelCards).where(where),
    idOf: (r) => r.id,
  });
  // ADR-0226: the Excel export sits outside the presentation scope below: that scope rewrites a non-JSON body as
  // text, which would break a binary file, and no exported column carries an eval run's quoted claims
  app.get("/v1/mrm/cards/export.xlsx", async (req, reply) => {
    try {
      const q = req.query as Record<string, unknown>;
      z.object({}).strict().parse(filterParams(q));
      const ex = parseListExport(MODEL_CARDS_LIST, q);
      const org = await loadOrgSettings(db);
      await sendListExport(db, req, reply, MODEL_CARDS_LIST, cardsReader(org.mrmExpiryWarnDays), undefined, ex, {});
      return reply;
    } catch (e) {
      return sendListError(reply, e);
    }
  });

  app.register(async (scope) => {
    installPresentationScrub(scope);


    scope.get("/v1/mrm/cards", async (req, reply) => {
      // ADR-0226: with any of sort/dir/cursor/offset/count, one page under the shared list contract
      if (wantsListContract(req.query)) {
        try {
          const q = req.query as Record<string, unknown>;
          z.object({}).strict().parse(filterParams(q));
          const page = parseListPage(MODEL_CARDS_LIST, q);
          const org = await loadOrgSettings(db);
          return { ...(await runListPage(db, MODEL_CARDS_LIST, cardsReader(org.mrmExpiryWarnDays), undefined, page)), enforced: org.mrmEnforced };
        } catch (e) {
          return sendListError(reply, e);
        }
      }
      const org = await loadOrgSettings(db);
      const now = new Date();
      const rows = await db.select().from(modelCards).orderBy(desc(modelCards.createdAt));
      const agentRows = await db.select({ id: agents.id, name: agents.name, model: agents.model }).from(agents);
      const providerRows = await db
        .select({ id: customModelProviders.id, name: customModelProviders.name })
        .from(customModelProviders);
      const agentName = new Map(agentRows.map((a) => [a.id, a.name]));
      const agentModel = new Map(agentRows.map((a) => [a.id, a.model]));
      const providerName = new Map(providerRows.map((p) => [p.id, p.name]));
      const cards = [];
      for (const row of rows) {
        const view = await cardView(db, row, now, org.mrmExpiryWarnDays);
        cards.push({
          ...view,
          subjectKind: row.agentId ? "agent" : "custom_provider",
          subjectName: row.agentId
            ? (agentName.get(row.agentId) ?? null)
            : (providerName.get(row.customProviderId ?? "") ?? null),
          subjectModel: row.agentId ? (agentModel.get(row.agentId) ?? null) : null,
        });
      }
      return { cards, enforced: org.mrmEnforced };
    });

    /**
     * THE DETAIL READ — and, since ADR-0086, the WINDOW. The card's
     * evidence-shaped sections arrive filled from the ledgers at request time
     * (`autofill`), visibly apart from the manually attached `evidence`, plus a
     * `staleness` block saying what has moved since the last certification.
     * Read-time only, deliberately: nothing here writes a card row, an audit
     * row, or a cache — the one write is the decide-path snapshot (see
     * `applyModelCardApprovalDecision`).
     */
    scope.get("/v1/mrm/cards/:id", async (req, reply) => {
      const { id } = idParam.parse(req.params);
      const org = await loadOrgSettings(db);
      const [row] = await db.select().from(modelCards).where(eq(modelCards.id, id));
      if (!row) return reply.status(404).send({ error: "unknown_model_card" });
      const now = new Date();
      const view = await cardView(db, row, now, org.mrmExpiryWarnDays);
      const [autofill, staleness] = await Promise.all([
        computeCardAutofill(db, row, now),
        computeCardStaleness(db, row, view.approvals, now),
      ]);
      return { card: { ...view, autofill, staleness } };
    });

    scope.post("/v1/mrm/cards", async (req, reply) => {
      const body = createModelCardSchema.parse(req.body);
      const masked = cardFieldsWithScrubMarker(body);
      if (masked.length > 0) return reply.status(400).send(redactedTextRefusal(masked));
      if (body.agentId) {
        const [a] = await db.select({ id: agents.id }).from(agents).where(eq(agents.id, body.agentId));
        if (!a) return reply.status(404).send({ error: "unknown_agent" });
      } else if (body.customProviderId) {
        const [p] = await db
          .select({ id: customModelProviders.id })
          .from(customModelProviders)
          .where(eq(customModelProviders.id, body.customProviderId));
        if (!p) return reply.status(404).send({ error: "unknown_custom_provider" });
      }
      const badPin = await pinRefusal(db, body.agentId ?? null, body.pinnedModelVersion);
      if (badPin) return reply.status(422).send(badPin);
      const [existing] = await db
        .select({ id: modelCards.id })
        .from(modelCards)
        .where(
          and(
            body.agentId ? eq(modelCards.agentId, body.agentId) : eq(modelCards.customProviderId, body.customProviderId!),
            eq(modelCards.intendedUse, body.intendedUse),
          ),
        );
      if (existing) {
        return reply.status(409).send({
          error: "model_card_exists",
          detail:
            "a card already records a risk position on this model for this intended use — edit it, or " +
            "author a card for a DIFFERENT intended use",
        });
      }
      const [row] = await db
        .insert(modelCards)
        .values({
          agentId: body.agentId ?? null,
          customProviderId: body.customProviderId ?? null,
          intendedUse: body.intendedUse,
          dataClaims: body.dataClaims,
          limitations: body.limitations ?? null,
          biasFairness: body.biasFairness,
          standardRefs: body.standardRefs,
          note: body.note ?? null,
          pinnedModelVersion: body.pinnedModelVersion ?? null,
          createdByUserId: req.authCtx.userId ?? null,
        })
        .returning();
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? NO_IDENTITY,
        objectType: "model_card",
        objectId: row!.id,
        detail: {
          phase: "authoring",
          action: "create",
          agentId: row!.agentId,
          customProviderId: row!.customProviderId,
          intendedUse: row!.intendedUse,
          standardRefs: row!.standardRefs,
        },
        effect: "allow",
        ruleId: "mrm-card-created",
        ruleChain: [],
        reason: `model card authored for intended use '${row!.intendedUse}' — a card enforces NOTHING until it carries an approved sign-off`,
      });
      const org = await loadOrgSettings(db);
      return reply.status(201).send({ card: await cardView(db, row!, new Date(), org.mrmExpiryWarnDays) });
    });

    scope.patch("/v1/mrm/cards/:id", async (req, reply) => {
      const { id } = idParam.parse(req.params);
      const body = updateModelCardSchema.parse(req.body);
      const masked = cardFieldsWithScrubMarker(body);
      if (masked.length > 0) return reply.status(400).send(redactedTextRefusal(masked));
      const [row] = await db.select().from(modelCards).where(eq(modelCards.id, id));
      if (!row) return reply.status(404).send({ error: "unknown_model_card" });
      const badPin = await pinRefusal(db, row.agentId, body.pinnedModelVersion);
      if (badPin) return reply.status(422).send(badPin);
      // the same one-position-per-(model, intended use) rule the create route
      // enforces, as a named refusal rather than the unique index's 500
      if (body.intendedUse !== undefined && body.intendedUse !== row.intendedUse) {
        const [clash] = await db
          .select({ id: modelCards.id })
          .from(modelCards)
          .where(
            and(
              row.agentId ? eq(modelCards.agentId, row.agentId) : eq(modelCards.customProviderId, row.customProviderId!),
              eq(modelCards.intendedUse, body.intendedUse),
              ne(modelCards.id, id),
            ),
          );
        if (clash) {
          return reply.status(409).send({
            error: "model_card_exists",
            detail:
              "another card already records a risk position on this model for that intended use — edit that card, or " +
              "choose a different intended use",
          });
        }
      }
      const [updated] = await db
        .update(modelCards)
        .set({
          ...(body.intendedUse !== undefined ? { intendedUse: body.intendedUse } : {}),
          ...(body.dataClaims !== undefined ? { dataClaims: body.dataClaims } : {}),
          ...(body.limitations !== undefined ? { limitations: body.limitations ?? null } : {}),
          ...(body.biasFairness !== undefined ? { biasFairness: body.biasFairness } : {}),
          ...(body.standardRefs !== undefined ? { standardRefs: body.standardRefs } : {}),
          ...(body.note !== undefined ? { note: body.note ?? null } : {}),
          ...(body.pinnedModelVersion !== undefined ? { pinnedModelVersion: body.pinnedModelVersion ?? null } : {}),
          updatedAt: new Date(),
        })
        .where(eq(modelCards.id, id))
        .returning();
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? NO_IDENTITY,
        objectType: "model_card",
        objectId: id,
        detail: {
          phase: "authoring",
          action: "update",
          fields: Object.keys(body),
          // ADR-0175 A4: the pin decides what the monitor calls drift, so its
          // change is recorded with both values
          ...(body.pinnedModelVersion !== undefined
            ? { pinnedModelVersion: { from: row.pinnedModelVersion, to: body.pinnedModelVersion ?? null } }
            : {}),
        },
        effect: "allow",
        ruleId: "mrm-card-updated",
        ruleChain: [],
        reason: "model card edited",
      });
      const org = await loadOrgSettings(db);
      return { card: await cardView(db, updated!, new Date(), org.mrmExpiryWarnDays) };
    });
  });


  app.delete("/v1/mrm/cards/:id", async (req, reply) => {
    const { id } = idParam.parse(req.params);
    const [row] = await db.select().from(modelCards).where(eq(modelCards.id, id));
    if (!row) return reply.status(404).send({ error: "unknown_model_card" });
    // ADR-0346: a card's signed fairness evidence, and its evaluations' runs, are kept: the card cannot be deleted
    const block = await fairnessCardDeleteBlock(db, id);
    if (block) {
      return reply.status(409).send({
        error: "model_card_has_fairness_evidence",
        detail: block === "signed_fairness_evidence"
          ? "this card holds signed fairness evidence, which is kept for the audit trail; retire the card's approval instead of deleting it"
          : "this card has fairness evaluations that ran; their record is kept, so the card cannot be deleted",
      });
    }
    await db.delete(modelCards).where(eq(modelCards.id, id));
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? NO_IDENTITY,
      objectType: "model_card",
      objectId: id,
      detail: { phase: "authoring", action: "delete", intendedUse: row.intendedUse },
      effect: "deny",
      ruleId: "mrm-card-deleted",
      ruleChain: [],
      reason: "model card deleted — with mrmEnforced on, this model becomes undispatchable unless another card covers it",
    });
    return { deleted: true };
  });

  /**
   * THE SIGN-OFF REQUEST. It creates a row in the ONE `approvals` table, and
   * NOTHING here decides it — the decision comes back through
   * `POST /v1/approvals/:approvalId/decide` like every other approval in the
   * product. If this endpoint ever grows a decide path, the "exactly one
   * approvals inbox" invariant is broken.
   *
   * A request while an approved sign-off is live is a RECERTIFICATION: it
   * records `supersedesId`, and the old acceptance is superseded only when the
   * new one is granted — so there is never a window with no risk position.
   */
  app.post("/v1/mrm/cards/:id/sign-off", async (req, reply) => {
    const { id } = idParam.parse(req.params);
    const body = requestModelCardSignOffSchema.parse(req.body);
    const [card] = await db.select().from(modelCards).where(eq(modelCards.id, id));
    if (!card) return reply.status(404).send({ error: "unknown_model_card" });
    const [approver] = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.id, body.approverUserId));
    if (!approver) return reply.status(404).send({ error: "unknown_approver" });
    // ADR-0216: a card citing a file that fails the supply-chain check is not signed off (audited, risk opened)
    const supplyChain = await supplyChainSignOffGate(db, card, req.authCtx.userId ?? NO_IDENTITY);
    if (supplyChain) return reply.status(supplyChain.status).send(supplyChain);

    const now = new Date();
    const chain = await db
      .select()
      .from(modelCardApprovals)
      .where(eq(modelCardApprovals.cardId, id))
      .orderBy(desc(modelCardApprovals.requestedAt));
    if (chain.some((a) => a.status === "pending")) {
      return reply.status(409).send({
        error: "sign_off_already_pending",
        detail: "this card already has a live sign-off request in the Approvals Queue",
      });
    }
    const validUntil = body.validUntil ? new Date(body.validUntil) : null;
    if (validUntil && validUntil.getTime() <= now.getTime()) {
      return reply.status(422).send({
        error: "valid_until_in_past",
        detail: "a recertification date in the past would create an already-lapsed sign-off",
      });
    }
    const superseding = chain.find((a) => a.status === "approved") ?? null;
    // ADR-0222 (P13(a)): a failing or inconclusive latest fairness test holds the sign-off request (refused, audited)
    const hold = await fairnessHold(db, id);
    if (hold) {
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? NO_IDENTITY,
        objectType: "model_card",
        objectId: id,
        detail: { phase: "sign_off", fairnessRunId: hold.runId, fairnessOutcome: hold.outcome, fairnessStale: hold.stale },
        effect: "deny",
        ruleId: FAIRNESS_RULE_IDS.signOffHeld,
        ruleChain: [],
        reason: hold.detail,
      });
      return reply
        .status(409)
        .send({ error: "fairness_test_failed", detail: hold.detail, fairnessRunId: hold.runId, outcome: hold.outcome, stale: hold.stale });
    }
    // ADR-0346 decision 9: the promotion gate (a requiring compliance tag, a forcing risk tier or the org setting)
    const gate = await fairnessPromotionGate(db, id);
    if (gate && !gate.verdict.allowed) {
      const why = gate.verdict.reason;
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? NO_IDENTITY,
        objectType: "model_card",
        objectId: id,
        detail: { phase: "sign_off", gate: "fairness_promotion", reasons: gate.reasons, tier: gate.tier, requiredByTags: gate.requiredByTags, verdict: why, fairnessRunId: gate.latestRunId },
        effect: "deny",
        ruleId: FAIRNESS_BREACH_RULE_IDS.gateHeld,
        ruleChain: [],
        reason: FAIRNESS_GATE_DETAIL[why],
      });
      return reply.status(409).send({
        error: "fairness_gate_not_met",
        reason: why,
        detail: FAIRNESS_GATE_DETAIL[why],
        gate: { reasons: gate.reasons, tier: gate.tier, requiredByTags: gate.requiredByTags, fairnessRunId: gate.latestRunId },
      });
    }

    const created = await db.transaction(async (tx) => {
      const [queued] = await tx
        .insert(approvals)
        .values({
          // `approvals.userId` is "who the decision is about" and carries an FK
          // to users, so the NO_IDENTITY sentinel is NOT usable here. A
          // bootstrap-token request records the approver as the subject —
          // truthful (there is no other identity in play) and referentially
          // valid, which the sentinel would not be.
          userId: req.authCtx.userId ?? body.approverUserId,
          objectType: "model_card",
          approverUserId: body.approverUserId,
          // the queue's generic linking columns: `stageId` carries the card id
          // so the inbox can label the row without a new column on `approvals`
          stageId: `__model_card__:${card.id}`,
          status: "pending",
        })
        .returning();
      const [record] = await tx
        .insert(modelCardApprovals)
        .values({
          cardId: card.id,
          status: "pending",
          approverUserId: body.approverUserId,
          requestedByUserId: req.authCtx.userId ?? null,
          approvalId: queued!.id,
          validUntil,
          supersedesId: superseding?.id ?? null,
        })
        .returning();
      // ADR-0217: automatic re-tests run since the last request become this request's evidence
      const retestsAttached = await attachRetestsToRequest(tx, card.id, record!.id);
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NO_IDENTITY,
        objectType: "model_card",
        objectId: card.id,
        detail: {
          phase: "sign_off",
          action: "requested",
          modelCardApprovalId: record!.id,
          approvalId: queued!.id,
          approverUserId: body.approverUserId,
          validUntil: validUntil?.toISOString() ?? null,
          recertificationOf: superseding?.id ?? null,
          retestsAttached,
        },
        effect: "allow",
        ruleId: "mrm-sign-off-requested",
        ruleChain: [],
        reason:
          (superseding ? "recertification" : "initial") +
          ` risk sign-off requested for model card '${card.intendedUse}'` +
          (body.reason ? `: ${body.reason}` : ""),
      });
      return { queued: queued!, record: record! };
    });

    return reply.status(201).send({
      signOff: created.record,
      approvalId: created.queued.id,
      note: "queued in the ONE Approvals Queue — decide it at POST /v1/approvals/:approvalId/decide",
    });
  });

  /** withdraw a granted acceptance. Distinct from a DENIED request: this is an
   * acceptance that existed and was taken back, and with mrmEnforced on it
   * stops dispatch immediately. */
  app.post("/v1/mrm/cards/:id/revoke", async (req, reply) => {
    const { id } = idParam.parse(req.params);
    const body = revokeModelCardApprovalSchema.parse(req.body);
    const [card] = await db.select().from(modelCards).where(eq(modelCards.id, id));
    if (!card) return reply.status(404).send({ error: "unknown_model_card" });
    const rows = await db
      .update(modelCardApprovals)
      .set({
        status: "revoked",
        decidedBy: req.authCtx.userId ?? null,
        decidedAt: new Date(),
        decisionReason: body.reason,
      })
      .where(and(eq(modelCardApprovals.cardId, id), eq(modelCardApprovals.status, "approved")))
      .returning();
    if (rows.length === 0) {
      return reply.status(409).send({ error: "no_approved_sign_off", detail: "this card carries no live sign-off to revoke" });
    }
    for (const row of rows) {
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? NO_IDENTITY,
        objectType: "model_card",
        objectId: id,
        detail: { phase: "sign_off", action: "revoked", modelCardApprovalId: row.id },
        effect: "deny",
        ruleId: "mrm-sign-off-revoked",
        ruleChain: [],
        reason: `model-card risk sign-off revoked: ${body.reason}`,
      });
    }
    return { revoked: rows.length };
  });

  /** ADR-0045 §5 — attach the MEASURED evidence (an ADR-0044 eval run) or an
   * external report. The eval-run FK is RESTRICT, so cited evidence cannot be
   * deleted out from under the decision that rests on it. */
  app.post("/v1/mrm/cards/:id/evidence", async (req, reply) => {
    const { id } = idParam.parse(req.params);
    const body = attachModelCardEvidenceSchema.parse(req.body);
    const [card] = await db.select().from(modelCards).where(eq(modelCards.id, id));
    if (!card) return reply.status(404).send({ error: "unknown_model_card" });
    // ADR-0187 B5-M: a model-artifact scan cited as evidence. The citation records the verdict the
    // gateway derived; an executable format is never `clean`, and the chip never says "safe".
    let scan: typeof artifactScans.$inferSelect | undefined;
    if (body.kind === "engine_scan") {
      [scan] = await db.select().from(artifactScans).where(eq(artifactScans.id, body.artifactScanId!));
      if (!scan) return reply.status(404).send({ error: "unknown_artifact_scan" });
      const [dupe] = await db
        .select({ id: modelCardEvidence.id })
        .from(modelCardEvidence)
        .where(and(eq(modelCardEvidence.cardId, id), eq(modelCardEvidence.artifactScanId, scan.id)));
      if (dupe) return reply.status(409).send({ error: "evidence_already_attached" });
    }
    if (body.kind === "eval_run") {
      const [run] = await db.select().from(evalRuns).where(eq(evalRuns.id, body.evalRunId!));
      if (!run) return reply.status(404).send({ error: "unknown_eval_run" });
      const [dupe] = await db
        .select({ id: modelCardEvidence.id })
        .from(modelCardEvidence)
        .where(and(eq(modelCardEvidence.cardId, id), eq(modelCardEvidence.evalRunId, body.evalRunId!)));
      if (dupe) return reply.status(409).send({ error: "evidence_already_attached" });
    }
    // ADR-0189 R25: the attach, its audit row and the AI BOM sign-off it owes
    // (every evidence kind counts, item 3) commit together. With no signing key
    // under the strict default the attach is refused (409) and nothing is saved.
    const attached = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      // PR #212 review [4234946093]: the read above is a fast path; the unique index decides a race.
      // A savepoint, so a lost race leaves the transaction usable.
      const inserted = await tx
        .transaction((sp) =>
          sp
            .insert(modelCardEvidence)
            .values({
              cardId: id,
              kind: body.kind,
              evalRunId: body.kind === "eval_run" ? body.evalRunId! : null,
              externalRef: body.kind === "external" ? body.externalRef! : null,
              artifactScanId: body.kind === "engine_scan" ? body.artifactScanId! : null,
              label: body.label ?? null,
              note: body.note ?? null,
              attachedByUserId: req.authCtx.userId ?? null,
            })
            .returning(),
        )
        .then(
          (rows) => rows,
          (e: { code?: string; constraint?: string; cause?: { code?: string; constraint?: string } }) => {
            const code = e?.code ?? e?.cause?.code;
            const name = e?.constraint ?? e?.cause?.constraint;
            if (code === "23505" && name === "model_card_evidence_card_scan_unique") return null;
            throw e;
          },
        );
      if (inserted === null) return null;
      const [row] = inserted;
      const prepared = await prepareAiBomSignoff(tx, {
        trigger: "evidence_attached",
        triggeringObjectId: id,
        actorUserId: req.authCtx.userId ?? null,
        subjects: await modelCardSignoffSubjects(tx, card),
      });
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NO_IDENTITY,
        objectType: "model_card",
        objectId: id,
        detail: {
          ...prepared.auditDetail,
          phase: "evidence",
          action: "attached",
          evidenceId: row!.id,
          kind: row!.kind,
          evalRunId: row!.evalRunId,
          externalRef: row!.externalRef,
          artifactScanId: row!.artifactScanId,
          ...(scan ? { artifactScanVerdict: scan.verdict, artifactSha256: scan.artifactSha256 } : {}),
        },
        effect: "allow",
        ruleId: "mrm-evidence-attached",
        ruleChain: [],
        reason:
          row!.kind === "eval_run"
            ? "an ADR-0044 eval run was attached as measured evidence behind this risk position"
            : row!.kind === "engine_scan"
              ? `a model-artifact scan was attached as evidence behind this risk position (${scan ? ARTIFACT_SCAN_CHIP[scan.verdict as keyof typeof ARTIFACT_SCAN_CHIP] : "scan"})`
              : "an external report was referenced as evidence behind this risk position",
      });
      return { row: row!, signoff: prepared.signoff };
    });
    if (attached === null) return reply.status(409).send({ error: "evidence_already_attached" });
    const aiBomSnapshotWarning = await runAiBomSignoffs(db, [attached.signoff], req.log);
    return reply.status(201).send({ evidence: attached.row, ...(aiBomSnapshotWarning ? { aiBomSnapshotWarning } : {}) });
  });

  app.delete("/v1/mrm/cards/:id/evidence/:evidenceId", async (req, reply) => {
    const { id, evidenceId } = evidenceParam.parse(req.params);
    const [row] = await db
      .select()
      .from(modelCardEvidence)
      .where(and(eq(modelCardEvidence.id, evidenceId), eq(modelCardEvidence.cardId, id)));
    if (!row) return reply.status(404).send({ error: "unknown_evidence" });
    await db.delete(modelCardEvidence).where(eq(modelCardEvidence.id, evidenceId));
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? NO_IDENTITY,
      objectType: "model_card",
      objectId: id,
      detail: { phase: "evidence", action: "detached", evidenceId, evalRunId: row.evalRunId, artifactScanId: row.artifactScanId },
      effect: "deny",
      ruleId: "mrm-evidence-detached",
      ruleChain: [],
      reason: "evidence detached from a model card",
    });
    return { deleted: true };
  });

  /**
   * The sweep, as an ENDPOINT. ADR-0064's scheduler drives the SAME function
   * when it is switched on; this stays the manual/on-demand door. Enforcement
   * does not depend on either having run.
   */
  app.post("/v1/mrm/expiry-sweep", async (req) => {
    const result = await runMrmExpirySweep(db, { actorUserId: req.authCtx.userId ?? null });
    return {
      ...result,
      note: MRM_EXPIRY_SWEEP_NOTE,
    };
  });

  /** the expiring/lapsed worklist — what ADR-0045 wants surfaced as WORK ahead
   * of the outage, rather than discovered at the moment of the refusal */
  const expiringReader: ListReader<ExpiringListRow> = {
    fetch: async (q) => {
      const rows = await db
        .select({ a: modelCardApprovals, intendedUse: modelCards.intendedUse, _cursorAt: q.cursorAt })
        .from(modelCardApprovals)
        .leftJoin(modelCards, eq(modelCards.id, modelCardApprovals.cardId))
        .where(q.where)
        .orderBy(...q.orderBy)
        .limit(q.limit)
        .offset(q.offset);
      const now = new Date();
      return rows.map((r) => ({
        ...r.a,
        effectiveStatus: effectiveApprovalStatus(r.a, now),
        daysUntilExpiry: daysUntilExpiry(r.a, now),
        intendedUse: r.intendedUse ?? null,
        _cursorAt: r._cursorAt,
      }));
    },
    countable: (where) => db.select({ one: sql`1` }).from(modelCardApprovals).leftJoin(modelCards, eq(modelCards.id, modelCardApprovals.cardId)).where(where),
    idOf: (r) => r.id,
  };
  app.get("/v1/mrm/expiring/export.xlsx", async (req, reply) => {
    try {
      const q = req.query as Record<string, unknown>;
      z.object({}).strict().parse(filterParams(q));
      const ex = parseListExport(MRM_EXPIRING_LIST, q);
      const org = await loadOrgSettings(db);
      await sendListExport(db, req, reply, MRM_EXPIRING_LIST, expiringReader, expiringWhere(org.mrmExpiryWarnDays), ex, {});
      return reply;
    } catch (e) {
      return sendListError(reply, e);
    }
  });
  app.get("/v1/mrm/expiring", async (req, reply) => {
    // ADR-0226: with any of sort/dir/cursor/offset/count, one page under the shared list contract
    if (wantsListContract(req.query)) {
      try {
        const q = req.query as Record<string, unknown>;
        z.object({}).strict().parse(filterParams(q));
        const page = parseListPage(MRM_EXPIRING_LIST, q);
        const org = await loadOrgSettings(db);
        return { ...(await runListPage(db, MRM_EXPIRING_LIST, expiringReader, expiringWhere(org.mrmExpiryWarnDays), page)), warnDays: org.mrmExpiryWarnDays };
      } catch (e) {
        return sendListError(reply, e);
      }
    }
    const org = await loadOrgSettings(db);
    const now = new Date();
    const rows = await db
      .select()
      .from(modelCardApprovals)
      .where(
        and(
          inArray(modelCardApprovals.status, ["approved", "expired"]),
          ne(modelCardApprovals.status, "revoked"),
        ),
      )
      .orderBy(asc(modelCardApprovals.validUntil));
    const cards = await db.select().from(modelCards);
    const cardById = new Map(cards.map((c) => [c.id, c]));
    const items = rows
      .map((r) => ({
        ...r,
        effectiveStatus: effectiveApprovalStatus(r, now),
        daysUntilExpiry: daysUntilExpiry(r, now),
        intendedUse: cardById.get(r.cardId)?.intendedUse ?? null,
      }))
      .filter(
        (r) =>
          r.effectiveStatus === "expired" ||
          (r.daysUntilExpiry !== null && r.daysUntilExpiry <= org.mrmExpiryWarnDays),
      );
    return { warnDays: org.mrmExpiryWarnDays, items };
  });

  /** the toggle. Its own endpoint rather than a field on the big org-settings
   * PUT, because turning it on can hard-stop production and the act deserves
   * its own audit row. */
  app.post("/v1/mrm/enforcement", async (req, reply) => {
    const body = z
      .object({
        enforced: z.boolean(),
        warnDays: z.number().int().min(0).max(3650).optional(),
        /** ADR-0086 §3's follow-up (batch B3): staleness-forces-
         * recertification. Per-org, default ON (ADR-0181), meaningful only while
         * `enforced` is on (it deepens this gate; it creates none). */
        stalenessRecertEnabled: z.boolean().optional(),
        stalenessRecertThreshold: z.number().int().min(1).max(100000).optional(),
      })
      .parse(req.body);
    const org = await loadOrgSettings(db);
    // ADR-0186 A: turning enforcement or staleness re-certification off, or a
    // higher staleness threshold, is a relaxation: a settings_relax step-up
    const relaxed = relaxedAgainst(
      {
        mrmEnforced: body.enforced,
        mrmStalenessRecertEnabled: body.stalenessRecertEnabled,
        mrmStalenessRecertThreshold:
          body.stalenessRecertThreshold !== undefined && body.stalenessRecertThreshold > MRM_STRICT.mrmStalenessRecertThreshold
            ? body.stalenessRecertThreshold
            : undefined,
      },
      org as unknown as Record<string, unknown>,
      MRM_STRICT,
    );
    if (!(await requireRelaxStepUp(db, req, reply, relaxed))) return reply;
    const patch = {
      mrmEnforced: body.enforced,
      ...(body.warnDays !== undefined ? { mrmExpiryWarnDays: body.warnDays } : {}),
      ...(body.stalenessRecertEnabled !== undefined
        ? { mrmStalenessRecertEnabled: body.stalenessRecertEnabled }
        : {}),
      ...(body.stalenessRecertThreshold !== undefined
        ? { mrmStalenessRecertThreshold: body.stalenessRecertThreshold }
        : {}),
    };
    const [updated] = await db
      .update(orgSettings)
      .set({
        ...patch,
        updatedBy: req.authCtx.userId ?? null,
        updatedAt: new Date(),
      })
      // ADR-0186 A (Class A): compare-and-set on the dials the step-up was decided on
      .where(
        and(
          eq(orgSettings.id, ORG_SETTINGS_ID),
          eq(orgSettings.mrmEnforced, org.mrmEnforced),
          eq(orgSettings.mrmStalenessRecertEnabled, org.mrmStalenessRecertEnabled),
          eq(orgSettings.mrmStalenessRecertThreshold, org.mrmStalenessRecertThreshold),
        ),
      )
      .returning();
    if (!updated) return reply.status(CHANGED_CONCURRENTLY.status).send(CHANGED_CONCURRENTLY.body);
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? NO_IDENTITY,
      objectType: "org_settings",
      objectId: null,
      detail: {
        phase: "mrm",
        // ADR-0181: the unified old -> new shape every strict-default write
        // carries (org-settings column names, changed keys only)
        transitions: settingTransitions(org, patch),
        from: org.mrmEnforced,
        to: body.enforced,
        warnDays: updated!.mrmExpiryWarnDays,
        ...(body.stalenessRecertEnabled !== undefined || body.stalenessRecertThreshold !== undefined
          ? {
              stalenessRecert: {
                from: {
                  enabled: org.mrmStalenessRecertEnabled,
                  threshold: org.mrmStalenessRecertThreshold,
                },
                to: {
                  enabled: updated!.mrmStalenessRecertEnabled,
                  threshold: updated!.mrmStalenessRecertThreshold,
                },
              },
            }
          : {}),
      },
      effect: body.enforced ? "deny" : "allow",
      ruleId: body.enforced ? "mrm-enforcement-enabled" : "mrm-enforcement-disabled",
      ruleChain: [],
      reason: body.enforced
        ? "mrmEnforced ON — dispatch of a model with no unexpired approved card is now REFUSED" +
          (updated!.mrmStalenessRecertEnabled
            ? `; staleness-forces-recertification armed (threshold ${updated!.mrmStalenessRecertThreshold} drift event(s) since certification)`
            : "")
        : "mrmEnforced OFF — model cards are recorded but no dispatch is refused",
    });
    if (!updated) return reply.status(500).send({ error: "org_settings_missing" });
    return {
      enforced: updated.mrmEnforced,
      warnDays: updated.mrmExpiryWarnDays,
      stalenessRecertEnabled: updated.mrmStalenessRecertEnabled,
      stalenessRecertThreshold: updated.mrmStalenessRecertThreshold,
    };
  });
}

export type { MrmGateDecision };
