/**
 * ADR-0346 slice 3b — BREACH APPROVALS AND THE PROMOTION GATE.
 *
 *  1. A BREACH OPENS ONE ITEM IN THE ONE APPROVALS QUEUE (decision 8). A run whose outcome is `fail` or `flag` and that
 *     carries signed evidence opens an `approvals` row of kind `fairness_breach` and a `fairness_breach_reviews` row
 *     in the transaction that records the run. The review is bound to the run (one per run, unique), and the run has
 *     exactly one append-only evidence row, so the decision is bound to that evidence's sha256 (named in the audit
 *     row). A run with no signed evidence opens nothing: there is nothing signed to accept, and the hold stands.
 *     `inconclusive` opens nothing either: there is a test to fix, not a risk to accept.
 *  2. A LATER RUN ON THE CARD SUPERSEDES every open or accepted review of an earlier run (the hold and the gate read
 *     the latest run only, so the earlier decision no longer decides anything); a pending queue item is marked
 *     `superseded` so it can no longer be decided.
 *  3. THE DECISION COMES THROUGH `POST /v1/approvals/:approvalId/decide` like every other approval, so it inherits
 *     every separation-of-duties guard there (named approver, delegation, admin-override reason, self-review reason).
 *     Approving is a risk acceptance: it needs a written reason (at least 10 characters), and it lasts until the
 *     sooner of the ADR's 90-day ceiling and the org's `fairness_run_max_age_days` (a run older than that no longer
 *     counts for the gate anyway), on the database clock. Denying keeps the hold.
 *  4. THE PROMOTION GATE (decision 9 as amended) applies to a card's sign-off when a compliance tag on a project of a
 *     use case intending the card's agent requires it, when the card's effective risk tier forces it, or when the org
 *     setting is on. Then the card's LATEST run must be on its current model version, no older than the max age, and
 *     pass or carry an acceptance in force (`evaluateFairnessGate`).
 *
 * The ADR-0348 machine (`FAIRNESS_BREACH_REVIEW_MACHINE`) decides every status write.
 */
import {
  aiUseCaseJurisdictions,
  aiUseCases,
  and,
  approvals,
  auditLog,
  desc,
  eq,
  fairnessBreachReviews,
  fairnessRunEvidence,
  fairnessRuns,
  inArray,
  jurisdictionObligations,
  jurisdictions,
  modelCards,
  ne,
  notInArray,
  sql,
  type Db,
  type FairnessRunRow,
} from "@regulait/db";
import {
  EU_AI_ACT_TIER_RANK,
  FAIRNESS_BREACH_REVIEW_MACHINE,
  FAIRNESS_EVALUATION_LIMITS,
  effectiveRiskTier,
  evaluateFairnessGate,
  fairnessGateRequirement,
  fairnessGateTiersOf,
  fairnessOutcomeIsBreach,
  resolveGeography,
  type EuAiActTier,
  type FairnessBreachReviewStatus,
  type FairnessGateReason,
  type FairnessGateVerdict,
  type FairnessOutcome,
  type JurisdictionObligationRow,
} from "@regulait/shared";
import { oldestActiveAdmin } from "./system-attribution.js";
import { projectFairnessGateRequiredBy } from "./projects.js";
import { loadOrgSettings } from "./org-settings.js";
import { databaseWallNow } from "./db-clock.js";

/** the audit actor when there is no identity (the bootstrap token, the engine's run end) */
const NO_IDENTITY = "00000000-0000-0000-0000-000000000000";
/** `approvals.stage_id` carries the run id under this prefix (the queue's generic linking slot, as model cards do) */
export const FAIRNESS_BREACH_PREFIX = "__fairness_breach__:";
/** the shortest reason an acceptance needs (acceptFairnessBreachSchema's minimum) */
export const FAIRNESS_BREACH_MIN_REASON = 10;

export const FAIRNESS_BREACH_RULE_IDS = {
  opened: "fairness-breach-opened",
  superseded: "fairness-breach-superseded",
  accepted: "fairness-breach-accepted",
  rejected: "fairness-breach-rejected",
  gateHeld: "fairness-promotion-gate-held",
} as const;

// ---------------------------------------------------------------------------
// 1–2. Opening and superseding
// ---------------------------------------------------------------------------

/**
 * In the transaction that recorded `run` (after its evidence was signed): supersede the reviews of earlier runs on the
 * card, then open this run's item when it breached and is signed. `requesterUserId` is who the run is about (its
 * creator; null for the bootstrap token).
 */
export async function recordFairnessBreachTx(
  tx: Db,
  run: Pick<FairnessRunRow, "id" | "cardId" | "outcome">,
  requesterUserId: string | null,
): Promise<{ opened: string | null; superseded: number }> {
  const superseded = await supersedeEarlierBreachesTx(tx, run.cardId, run.id);
  if (!fairnessOutcomeIsBreach(run.outcome as FairnessOutcome)) return { opened: null, superseded };
  const [evidence] = await tx.select({ sha: fairnessRunEvidence.bodySha256 }).from(fairnessRunEvidence).where(eq(fairnessRunEvidence.runId, run.id));
  if (!evidence) return { opened: null, superseded };
  // the queue's usual routing for a system-raised item: another active admin than the requester, else the requester
  // (a self-review, which the decide path admits only with a written reason)
  const approverUserId = (await oldestActiveAdmin(tx, requesterUserId)) ?? requesterUserId;
  if (!approverUserId) return { opened: null, superseded };
  const [card] = await tx.select({ intendedUse: modelCards.intendedUse }).from(modelCards).where(eq(modelCards.id, run.cardId));
  const [queued] = await tx
    .insert(approvals)
    .values({
      userId: requesterUserId ?? approverUserId,
      objectType: "fairness_breach",
      approverUserId,
      stageId: `${FAIRNESS_BREACH_PREFIX}${run.id}`,
      status: "pending",
    })
    .returning({ id: approvals.id });
  const [review] = await tx.insert(fairnessBreachReviews).values({ runId: run.id, approvalId: queued!.id }).returning({ id: fairnessBreachReviews.id });
  await tx.insert(auditLog).values({
    userId: requesterUserId ?? NO_IDENTITY,
    objectType: "model_card",
    objectId: run.cardId,
    detail: { phase: "fairness", action: "breach_opened", fairnessRunId: run.id, outcome: run.outcome, evidenceSha256: evidence.sha, approvalId: queued!.id, breachReviewId: review!.id, approverUserId },
    effect: "allow",
    ruleId: FAIRNESS_BREACH_RULE_IDS.opened,
    ruleChain: [],
    reason: `a fairness run on model card '${card?.intendedUse ?? run.cardId}' breached a threshold (${run.outcome}); an approver may accept the risk for a bounded time or refuse it`,
  });
  return { opened: review!.id, superseded };
}

async function supersedeEarlierBreachesTx(tx: Db, cardId: string, exceptRunId: string): Promise<number> {
  const sources = [...FAIRNESS_BREACH_REVIEW_MACHINE.sourcesOf("supersede")] as FairnessBreachReviewStatus[];
  const open = await tx
    .select({ id: fairnessBreachReviews.id, approvalId: fairnessBreachReviews.approvalId, runId: fairnessBreachReviews.runId, status: fairnessBreachReviews.status })
    .from(fairnessBreachReviews)
    .innerJoin(fairnessRuns, eq(fairnessRuns.id, fairnessBreachReviews.runId))
    .where(and(eq(fairnessRuns.cardId, cardId), ne(fairnessRuns.id, exceptRunId), inArray(fairnessBreachReviews.status, sources)))
    .for("update", { of: fairnessBreachReviews });
  if (open.length === 0) return 0;
  const ids = open.map((r) => r.id);
  await tx
    .update(fairnessBreachReviews)
    .set({ status: "superseded", decidedAt: sql`coalesce(${fairnessBreachReviews.decidedAt}, now())` as unknown as Date })
    .where(and(inArray(fairnessBreachReviews.id, ids), inArray(fairnessBreachReviews.status, sources)));
  // a pending queue item can no longer be decided (the decide path answers 409 for a superseded row)
  await tx
    .update(approvals)
    .set({ status: "superseded" })
    .where(and(inArray(approvals.id, open.map((r) => r.approvalId)), eq(approvals.status, "pending")));
  await tx.insert(auditLog).values({
    userId: NO_IDENTITY,
    objectType: "model_card",
    objectId: cardId,
    detail: { phase: "fairness", action: "breach_superseded", byRunId: exceptRunId, reviews: open.map((r) => ({ id: r.id, runId: r.runId, from: r.status, approvalId: r.approvalId })) },
    effect: "allow",
    ruleId: FAIRNESS_BREACH_RULE_IDS.superseded,
    ruleChain: [],
    reason: `a later fairness run on the model card superseded ${open.length} earlier breach review${open.length === 1 ? "" : "s"}`,
  });
  return open.length;
}

// ---------------------------------------------------------------------------
// 3. The decision (called from the one decide path in app.ts)
// ---------------------------------------------------------------------------

/** refused BY NAME before anything is written: an acceptance needs a written reason */
export function precheckFairnessBreachDecision(decision: "approved" | "denied", reason: string | null | undefined): { status: number; body: Record<string, unknown> } | null {
  if (decision === "approved" && (reason ?? "").trim().length < FAIRNESS_BREACH_MIN_REASON) {
    return {
      status: 422,
      body: {
        error: "fairness_breach_reason_required",
        detail: `accepting a fairness breach is a risk acceptance: give the reason (at least ${FAIRNESS_BREACH_MIN_REASON} characters)`,
      },
    };
  }
  return null;
}

/** inside the decide transaction, after the approvals row moved out of `pending` */
export async function applyFairnessBreachDecision(
  tx: Db,
  approvalRow: { id: string; decisionReason: string | null },
  decision: "approved" | "denied",
  deciderUserId: string,
): Promise<void> {
  const [review] = await tx.select().from(fairnessBreachReviews).where(eq(fairnessBreachReviews.approvalId, approvalRow.id)).for("update");
  if (!review) return;
  const event = decision === "approved" ? "accept" : "reject";
  if (!FAIRNESS_BREACH_REVIEW_MACHINE.can(review.status, event)) return;
  const [run] = await tx.select({ cardId: fairnessRuns.cardId, outcome: fairnessRuns.outcome }).from(fairnessRuns).where(eq(fairnessRuns.id, review.runId));
  const org = await loadOrgSettings(tx);
  const days = Math.min(FAIRNESS_EVALUATION_LIMITS.maxAcceptanceDays, org.fairnessRunMaxAgeDays);
  const [after] = await tx
    .update(fairnessBreachReviews)
    .set(
      decision === "approved"
        ? { status: "accepted", decidedAt: sql`now()` as unknown as Date, acceptedUntil: sql`now() + make_interval(days => ${days}::int)` as unknown as Date }
        : { status: "rejected", decidedAt: sql`now()` as unknown as Date },
    )
    .where(and(eq(fairnessBreachReviews.id, review.id), eq(fairnessBreachReviews.status, review.status)))
    .returning();
  if (!after) return;
  await tx.insert(auditLog).values({
    userId: deciderUserId,
    objectType: "model_card",
    objectId: run?.cardId ?? null,
    detail: {
      phase: "fairness",
      action: decision === "approved" ? "breach_accepted" : "breach_rejected",
      fairnessRunId: review.runId,
      outcome: run?.outcome ?? null,
      approvalId: approvalRow.id,
      breachReviewId: review.id,
      acceptedUntil: after.acceptedUntil?.toISOString() ?? null,
      acceptanceDays: decision === "approved" ? days : null,
    },
    effect: decision === "approved" ? "allow" : "deny",
    ruleId: decision === "approved" ? FAIRNESS_BREACH_RULE_IDS.accepted : FAIRNESS_BREACH_RULE_IDS.rejected,
    ruleChain: [],
    reason:
      decision === "approved"
        ? `fairness breach accepted until ${after.acceptedUntil?.toISOString()}: ${approvalRow.decisionReason ?? ""}`
        : `fairness breach not accepted; the run keeps holding the model card${approvalRow.decisionReason ? `: ${approvalRow.decisionReason}` : ""}`,
  });
}

// ---------------------------------------------------------------------------
// 4. The promotion gate
// ---------------------------------------------------------------------------

/**
 * The card's effective ADR-0085 tier: the strictest, over the live use cases that intend its agent, of each one's
 * screened tier raised to its jurisdiction floor (`effectiveRiskTier`). "unscreened" when none is screened; the
 * projects of those use cases are where the card's compliance tags come from.
 */
export async function cardRiskContext(db: Db, agentId: string | null): Promise<{ tier: EuAiActTier | "unscreened"; projectIds: string[] }> {
  if (!agentId) return { tier: "unscreened", projectIds: [] };
  const cases = await db
    .select({ id: aiUseCases.id, tier: aiUseCases.euAiActTier, projectId: aiUseCases.projectId })
    .from(aiUseCases)
    .where(and(notInArray(aiUseCases.status, ["rejected", "retired"]), sql`${aiUseCases.intendedAgentIds} @> ${JSON.stringify([agentId])}::jsonb`));
  if (cases.length === 0) return { tier: "unscreened", projectIds: [] };
  const [declared, allJurisdictions, obligations] = await Promise.all([
    db.select({ useCaseId: aiUseCaseJurisdictions.useCaseId, code: aiUseCaseJurisdictions.jurisdictionCode }).from(aiUseCaseJurisdictions).where(inArray(aiUseCaseJurisdictions.useCaseId, cases.map((c) => c.id))),
    db.select({ code: jurisdictions.code, parentCode: jurisdictions.parentCode, global: jurisdictions.global }).from(jurisdictions),
    db
      .select({ jurisdictionCode: jurisdictionObligations.jurisdictionCode, regulatoryUpdateKey: jurisdictionObligations.regulatoryUpdateKey, agentRiskKey: jurisdictionObligations.agentRiskKey, tierFloor: jurisdictionObligations.tierFloor })
      .from(jurisdictionObligations),
  ]);
  let tier: EuAiActTier | "unscreened" = "unscreened";
  for (const c of cases) {
    const floor = resolveGeography(
      declared.filter((d) => d.useCaseId === c.id).map((d) => d.code),
      allJurisdictions,
      obligations as unknown as JurisdictionObligationRow[],
    ).tierFloor;
    const t = effectiveRiskTier((c.tier as EuAiActTier | null) ?? "unscreened", floor);
    if (t !== "unscreened" && (tier === "unscreened" || EU_AI_ACT_TIER_RANK[t] > EU_AI_ACT_TIER_RANK[tier])) tier = t;
  }
  return { tier, projectIds: [...new Set(cases.flatMap((c) => (c.projectId ? [c.projectId] : [])))] };
}

export interface FairnessGateDecision {
  required: boolean;
  reasons: FairnessGateReason[];
  tier: EuAiActTier | "unscreened";
  requiredByTags: string[];
  verdict: FairnessGateVerdict;
  latestRunId: string | null;
}

/** the gate's whole decision for one card (read-only; the sign-off route refuses on `verdict.allowed === false`) */
export async function fairnessPromotionGate(db: Db, cardId: string): Promise<FairnessGateDecision | null> {
  const [card] = await db.select({ id: modelCards.id, agentId: modelCards.agentId, version: modelCards.pinnedModelVersion }).from(modelCards).where(eq(modelCards.id, cardId));
  if (!card) return null;
  const org = await loadOrgSettings(db);
  const ctx = await cardRiskContext(db, card.agentId);
  const requiredByTags = [...new Set((await Promise.all(ctx.projectIds.map((p) => projectFairnessGateRequiredBy(db, p)))).flat())].sort();
  const requirement = fairnessGateRequirement({
    orgGate: org.fairnessPromotionGate,
    tagRequires: requiredByTags.length > 0,
    tier: ctx.tier,
    tierGates: fairnessGateTiersOf(org),
  });
  // the latest run (an older pass never outvotes a newer failure), its review, and the database clock (M-075)
  const [latest] = await db
    .select({
      id: fairnessRuns.id,
      outcome: fairnessRuns.outcome,
      createdAt: fairnessRuns.createdAt,
      cardModelVersion: fairnessRuns.cardModelVersion,
      reviewStatus: fairnessBreachReviews.status,
      acceptedUntil: fairnessBreachReviews.acceptedUntil,
    })
    .from(fairnessRuns)
    .leftJoin(fairnessBreachReviews, eq(fairnessBreachReviews.runId, fairnessRuns.id))
    .where(eq(fairnessRuns.cardId, cardId))
    .orderBy(desc(fairnessRuns.createdAt), desc(fairnessRuns.id))
    .limit(1);
  const verdict = evaluateFairnessGate({
    applies: requirement.required,
    latest: latest
      ? {
          outcome: latest.outcome as FairnessOutcome,
          createdAt: latest.createdAt,
          cardModelVersion: latest.cardModelVersion,
          review: latest.reviewStatus ? { status: latest.reviewStatus as FairnessBreachReviewStatus, acceptedUntil: latest.acceptedUntil } : null,
        }
      : null,
    cardModelVersion: card.version ?? null,
    maxAgeDays: org.fairnessRunMaxAgeDays,
    now: await databaseWallNow(db),
  });
  return { required: requirement.required, reasons: requirement.reasons, tier: ctx.tier, requiredByTags, verdict, latestRunId: latest?.id ?? null };
}

/** the sign-off refusal's detail, per verdict reason */
export const FAIRNESS_GATE_DETAIL: Record<Extract<FairnessGateVerdict, { allowed: false }>["reason"], string> = {
  no_run: "the fairness promotion gate applies to this model card and it has no fairness run; run an evaluation first",
  stale_version: "the latest fairness run was made on a different model version than the card now names; run one on the current version",
  too_old: "the latest fairness run is older than the organisation accepts for promotion; run a fresh one",
  breach_not_accepted: "the latest fairness run breached a threshold and the breach has not been accepted (or the acceptance lapsed); decide its item in the Approvals Queue, or run a passing test",
  inconclusive: "the latest fairness run was inconclusive; fix the test and run it again",
};
