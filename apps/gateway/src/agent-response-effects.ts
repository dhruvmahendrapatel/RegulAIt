/**
 * ADR-0354 §7 (slice 2) — the side effects of the two graduated responses that do more than refuse:
 *
 *  - `disable` quarantines the acting agent through the existing halts (ADR-0124's `haltAgentInTx` for a registry agent,
 *    ADR-0366's `haltBuilderAgentInTx` for a builder agent). It runs INSIDE the transaction that writes the decision row,
 *    so the refusal and the halt commit together or not at all. It can set a halt, never lift one (lifting stays on the
 *    execution-control and containment routes with their own step-ups), so it is narrowing by construction and applies
 *    under every kill-switch dial (lane E19's `killSwitchNarrowingOnly`, which never refuses a narrowing change).
 *  - `block_session` (and `disable`, whose table row also ends the session) ends the narrowest session the call belongs
 *    to: the orchestration run of a delegated worker. The run is read from STORED state only, the call's delegation
 *    grant (or its root grant), never from caller-supplied context, and it must belong to the call's sponsor. The run is
 *    aborted AFTER the decision row commits, in its own transaction (the run's own `run-event:abort` audit row), so the
 *    decision transaction never holds a run lock. A call with no session (a person's own call, an API key's single
 *    request) is refused as a plain deny and recorded with `endSession: true, sessionEnded: false`.
 *
 * The call is already refused (both responses map onto a deny), so a side effect that cannot be applied never widens
 * anything: it is recorded on the decision row (`responseEffects`) and, for a failed session end, in its own audit row.
 */
import { and, auditLog, delegationGrants, eq, workloadIdentities, type Db } from "@regulait/db";
import { agentResponseBody, type AgentResponse, type GovernedActor } from "@regulait/policy-kernel";
import { errMessage } from "./err-serializer.js";
import { haltAgentInTx } from "./execution-control.js";
import { haltBuilderAgentInTx } from "./rogue-containment.js";

const NO_IDENTITY = "00000000-0000-0000-0000-000000000000";

/** what the decision row records about the side effects of its response */
export interface AgentResponseEffectFacts {
  endSession: boolean;
  /** the run the session end applies to, read from the call's stored grant; null = the call has no session */
  sessionRunId: string | null;
  /** false while the run is still to be aborted (after commit), or when the call has no session */
  sessionEnded: false;
  quarantineAgent: boolean;
  /** the agent the halt was applied to, and whether this call set it (false = it was already halted) */
  quarantined: { kind: "agent" | "builder_agent"; id: string; changed: boolean } | null;
  /** why nothing was quarantined, when the response asked for it */
  quarantineSkipped?: "no_delegated_agent" | "agent_kind_not_haltable" | "unknown_agent";
}

export interface AgentResponseEffects {
  facts: AgentResponseEffectFacts;
  /**
   * run after the decision transaction has committed: ends the session (aborts the run). Never throws. Resolves true
   * when the run is no longer running afterwards (ended now, or already ended), false when it could not be ended.
   */
  afterCommit: ((db: Db) => Promise<boolean>) | null;
}

/**
 * Apply `disable`'s halt inside the decision transaction and resolve the session to end. Returns null when the
 * decision's response asks for neither (every decision that is not `block_session` or `disable`): nothing is read or
 * written. Throws on a database error, so the caller's transaction rolls back and the call is refused (error is deny).
 */
export async function applyAgentResponseEffectsInTx(
  tx: Db,
  input: {
    response: AgentResponse | undefined;
    userId: string;
    actor: GovernedActor | null;
    decisionAuditId: string;
    surface: "mcp_tool" | "mcp_protocol" | "model" | "connector" | "a2a";
  },
): Promise<AgentResponseEffects | null> {
  const r = input.response;
  if (!r || (!r.endSession && !r.quarantineAgent)) return null;
  const leaf = input.actor?.chain.actors.at(-1) ?? null;
  const detail = { decisionAuditId: input.decisionAuditId, policyId: r.policyId, response: r.kind, surface: input.surface };
  const reason = `ABAC policy ${r.policyId ?? "(unknown)"} answered '${r.kind}' (ADR-0354)`;

  const facts: AgentResponseEffectFacts = {
    endSession: r.endSession,
    sessionRunId: null,
    sessionEnded: false,
    quarantineAgent: r.quarantineAgent,
    quarantined: null,
  };

  if (r.quarantineAgent) {
    if (!leaf) facts.quarantineSkipped = "no_delegated_agent";
    else {
      const [wi] = await tx
        .select({ agentId: workloadIdentities.agentId, builderAgentId: workloadIdentities.builderAgentId })
        .from(workloadIdentities)
        .where(eq(workloadIdentities.id, leaf.identityId));
      const halter = { userId: null, via: "abac-response", detail };
      if (wi?.agentId) {
        const h = await haltAgentInTx(tx, wi.agentId, reason, halter);
        if (h) facts.quarantined = { kind: "agent", id: wi.agentId, changed: h.changed };
        else facts.quarantineSkipped = "unknown_agent";
      } else if (wi?.builderAgentId) {
        const h = await haltBuilderAgentInTx(tx, wi.builderAgentId, reason, halter);
        if (h) facts.quarantined = { kind: "builder_agent", id: wi.builderAgentId, changed: h.changed };
        else facts.quarantineSkipped = "unknown_agent";
      } else {
        facts.quarantineSkipped = wi ? "agent_kind_not_haltable" : "unknown_agent";
      }
    }
  }

  if (r.endSession && input.actor) facts.sessionRunId = await runOfGrant(tx, input.actor.chain.delegationGrantId, input.userId);

  const runId = facts.sessionRunId;
  const afterCommit = runId
    ? async (db: Db) => {
        try {
          // loaded lazily: orchestration imports the MCP proxy, which imports this module
          const { endRunForAgentResponse } = await import("./orchestration.js");
          await endRunForAgentResponse(db, runId, input.userId);
          return true;
        } catch (err) {
          // the call is already refused; record that the session could not be ended, never throw into the caller
          await db
            .insert(auditLog)
            .values({
              userId: input.userId ?? NO_IDENTITY,
              objectType: "run",
              objectId: runId,
              detail: { ...detail, receiptClass: "decision" },
              effect: "deny",
              ruleId: "response-block-session-failed",
              ruleChain: [],
              reason: `${reason}: the run could not be ended (${errMessage(err)})`,
            })
            .catch(() => undefined);
          return false;
        }
      }
    : null;
  return { facts, afterCommit };
}

/**
 * Finish a decision's response effects after its row committed, and return what the agent is told: the response's
 * structured body (`agentResponseBody`), with `sessionEnded` only when a session was in fact ended. A call with no
 * session, or whose run could not be ended, is never told its session ended. Null when the decision has no graduated
 * response. Never throws.
 */
export async function finishAgentResponse(
  db: Db,
  response: AgentResponse | undefined,
  effects: AgentResponseEffects | null,
): Promise<ReturnType<typeof agentResponseBody> | null> {
  const ended = effects?.afterCommit ? await effects.afterCommit(db) : false;
  if (!response) return null;
  const { sessionEnded: _claimed, ...body } = agentResponseBody(response);
  return ended ? { ...body, sessionEnded: true as const } : body;
}

/**
 * The orchestration run a delegated call belongs to, from the STORED grant: the leaf grant's `run_id`, else its root
 * grant's. Only a run started for this sponsor is returned (the grant's sponsor must be the call's user), so a call
 * can never end another person's run.
 */
async function runOfGrant(tx: Db, grantId: string, sponsorUserId: string): Promise<string | null> {
  const [g] = await tx
    .select({ runId: delegationGrants.runId, rootGrantId: delegationGrants.rootGrantId })
    .from(delegationGrants)
    .where(and(eq(delegationGrants.id, grantId), eq(delegationGrants.sponsorUserId, sponsorUserId)));
  if (!g) return null;
  if (g.runId) return g.runId;
  if (!g.rootGrantId || g.rootGrantId === grantId) return null;
  const [root] = await tx
    .select({ runId: delegationGrants.runId })
    .from(delegationGrants)
    .where(and(eq(delegationGrants.id, g.rootGrantId), eq(delegationGrants.sponsorUserId, sponsorUserId)));
  return root?.runId ?? null;
}
