import {
  configVersions,
  and,
  approvalRules,
  mcpTools,
  asc,
  approvals,
  auditLog,
  count,
  dataScopeRules,
  deployTargets,
  eq,
  gte,
  isNotNull,
  governancePolicyEpoch,
  inArray,
  mcpServers,
  or,
  orgSettings,
  ORG_SETTINGS_ID,
  rateLimits,
  users,
  workflowInstances,
  type Db,
  type PgColumn,
  type SQL,
  sql,
} from "@regulait/db";
import { sapEffectiveToolKind, serverSystemClass, writeOnlyCountsSql } from "./sap-tool-kind.js";
import { evaluate, matchingApprovalRulesWith, withAgentResponse, type Decision, type GovernedActor, type ToolRef } from "@regulait/policy-kernel";
// ADR-0239 slice 2: approval rules are matched on Cedar, here and in the kernel call below, so the gateway's reads of
// the matched rules (consent scope, quorum) and the kernel's decision come from ONE engine and cannot disagree
import { cedarApprovalRuleEvaluator } from "@regulait/policy-kernel/approval-rule-cedar";
import { evaluateAbac } from "@regulait/policy-kernel/abac";
import { GOVERNANCE_POLICY_RULE_ID, effectivePolicyForCall, policyCallRefusal, policyRefusalDecision } from "./governance-policy-enforcement.js";
import { EVALUATION_ONLY_EXECUTION, killSwitchState, resolveExecutionPosture } from "./execution-posture.js";
// ADR-0185 G5 — the decision counter (a no-op seam until the meter lands)
import { recordDecision } from "./metrics.js";
import { activeRateLimitEvaluator } from "./rate-limit-evaluator.js";
import {
  BATCH4_STRICT_DEFAULTS,
  MCP_PROTOCOL_METHOD_GRANTS,
  NOT_ADVISORY_SQL,
  approvalArgumentsDigest,
  approvalContextDigest,
  effectiveApprovalScope,
  type ApprovalScope,
  type ApprovalTargetRef,
  type ConsentRetirementReason,
  type PreparedPiiApproval,
  WORKFLOW_TERMINAL_STATUSES,
} from "@regulait/shared";
import { loadEntitlements, loadScopeMemberships } from "./entitlements.js";
import {
  abacDelegationContextOf,
  assembleAbacRequest,
  evaluateAbacForChain,
  loadActiveAbacPolicies,
  type AbacPrincipalContext,
} from "./abac.js";
import { withLiteracyPosture, type GovernedCallOrigin } from "./ai-literacy.js";
import {
  applyRuleVersions,
  loadVersionsForArtifacts,
  recordCanaryFailure,
  recordCanaryObservations,
  type CandidateNote,
} from "./rule-versions.js";
import { errLine } from "./err-serializer.js";

/**
 * PILLAR 1 rule scoping: the SQL pre-filter that widens a rule load from the
 * old exact (userId, serverId) match to every scope this user matches, exactly
 * mirroring how roleToolGrants is already pre-filtered. The kernel then stays
 * subject-free — it re-checks only the user-scope id it must never widen.
 *
 * Subject: fleet always, user rules for THIS user, role rules for the user's
 * assigned roles, team rules for the user's teams. Server: all-servers rules
 * plus this-server rules. Empty roleIds/teamIds simply drop their OR arm, so
 * an `IN ()` is never emitted.
 */
function scopedRuleWhere(
  cols: {
    scope: PgColumn;
    serverScope: PgColumn;
    userId: PgColumn;
    roleId: PgColumn;
    teamId: PgColumn;
    serverId: PgColumn;
  },
  userId: string,
  serverId: string,
  roleIds: string[],
  teamIds: string[],
): SQL {
  const subject: SQL[] = [
    eq(cols.scope, "fleet"),
    and(eq(cols.scope, "user"), eq(cols.userId, userId))!,
  ];
  if (roleIds.length) subject.push(and(eq(cols.scope, "role"), inArray(cols.roleId, roleIds))!);
  if (teamIds.length) subject.push(and(eq(cols.scope, "team"), inArray(cols.teamId, teamIds))!);
  return and(or(...subject)!, or(eq(cols.serverScope, "all"), eq(cols.serverId, serverId))!)!;
}

export interface GovernedEvaluation {
  decision: Decision;
  /**
   * ADR-0251 P-01b HARD WINDOWS. Present when a rate limit binds this call and it is not a simulation; null otherwise.
   * The caller runs it inside the transaction that writes an ALLOWED decision row, before that row: it takes the
   * per-user rate lock (`pg_advisory_xact_lock`, held to commit), counts every binding window again, and returns the
   * decision the kernel makes on those counts (the served decision when nothing moved, a rate-limit deny when a
   * concurrent call took the last slot). The decision row is the slot: it is written before the tool runs, under the
   * lock, so two calls of one subject decided at the same moment are counted one after the other.
   */
  rateRecheck: ((tx: Db) => Promise<Decision>) | null;
  /** the approved Approvals-Queue row this evaluation relied on, if any */
  approvedApprovalId: string | null;
  /**
   * ADR-0104: the consent fingerprint of THIS call — sha256 over the canonical
   * `{projectId, arguments}`. Computed here, once, so the queue writer, the
   * audit writer and this matcher can never hash different bytes. Returned
   * unconditionally (it is recorded on the audit row whatever the scope, which
   * is the forensic half of ADR-0104 and independent of the consent half).
   */
  argumentsDigest: string;
  /**
   * ADR-0104: the STRICTEST `approval_scope` across the approval rules that
   * actually matched this call — 'action' when any of them binds consent to the
   * payload, 'tool' only when every matching rule opts out. With no matching
   * approval rule it is the default, 'action'. The caller uses it to decide
   * whether the pending-entry dedup must also key on the digest.
   */
  approvalScope: ApprovalScope;
  /**
   * ADR-0105: the CONSENT-CONTEXT fingerprint of this call — sha256 over the
   * matched approval rules paired with their active `config_versions` ids, the
   * required approver, and the approval scope. Computed here, once, for the
   * same reason `argumentsDigest` is: the queue writer, the audit writer and
   * the consumption predicate must all be looking at the same bytes. Returned
   * unconditionally, including on a refusal — it is a fact about the policy
   * that governed the call, and the audit row is owed it either way.
   */
  contextDigest: string;
  /** DB policy generation read before the evaluation's policy snapshot. */
  policyEpoch: number;
  /** ADR-0189 B2: the kill-switch state this call was decided under (`killSwitchState` of the resolved posture);
   * null on the indeterminate-config refusal, which is decided before the posture is resolved (not recorded) */
  killSwitch: "off" | "engaged" | null;
  /**
   * ADR-0186 A — the ids of the approval rules that MATCHED this call (the
   * kernel's own predicate, the same set `approvalScope` and `contextDigest`
   * are computed over). The queue writer snapshots the required quorum as the
   * max of these rules' quorums. Absent on the indeterminate-config refusal.
   */
  matchedApprovalRuleIds?: string[];
  /**
   * ADR-0105: approved rows that WOULD have satisfied this call on ADR-0104's
   * payload test but were refused on the new ones — an expired consent, or one
   * granted under a policy context that has since moved. Returned as DATA, not
   * acted on: `governedEvaluate` is also the engine behind `/v1/evaluate`,
   * which must never create, consume or retire a queue entry. The ACTING path
   * (`mcp-proxy.ts`) is what supersedes them and re-queues, so a preview stays
   * a preview.
   */
  retiredApprovals: RetiredApproval[];
  /**
   * ADR-0120 — the CANDIDATE's decision for this same call, present only when
   * the caller passed `simulate`. It is what a named rule version WOULD have
   * decided, computed by the same `evaluateWith` the served decision came from,
   * so a preview can never drift from the gate. Absent on the enforcement path,
   * where a shadow is recorded rather than returned.
   */
  candidateDecision?: Decision;
  /**
   * AER-014 — present only on a REPLAY (`simulate.replay`), when a rate limit
   * that binds this call needs history the audit trail no longer holds. The
   * candidate decision is then withheld (absent), never guessed: an undercount
   * would read as "allowed" and an assumed-full window as "denied", and both
   * would be invented. The string says which limit and why.
   */
  replayIndeterminate?: string;
}

/**
 * AER-014 — THE REPLAY CLOCK. A dry run re-decides a RECORDED call, so a rate
 * limit must count what had happened BEFORE that call, not what has happened
 * before now. Absent, nothing changes: the enforcement path and `/v1/evaluate`
 * keep counting from `Date.now()` exactly as they always have.
 */
export interface ReplayClock {
  /** the recorded call's instant. A limit counts allowed calls in
   * `[asOf - window, asOf)` — strictly before, so the call never counts itself. */
  asOf: Date;
  /** the newest audit-retention prune cutoff, or null when the trail has never
   * been pruned. Rows older than it may be gone, so a window that reaches back
   * past it is TRUNCATED and the replay is indeterminate. */
  lookbackHorizon: Date | null;
  /**
   * THE ONE COUNTER A REPLAY USES. Required: a replay never falls back to the
   * live path's query. That fallback used to compare against `asOf`, a JS Date
   * truncated to the millisecond, while the batched counter compares the
   * stored microsecond timestamps, so two calls in the same millisecond
   * counted differently depending on which path ran (ADR-0179 review, finding
   * 8). `policy-simulation.ts` supplies it (`replayCounterFor` for one row,
   * `batchedAllowCounts` for a group); both run the same SQL.
   */
  countAllowed: (q: ReplayCountQuery) => Promise<number>;
}

/** the question a rate limit asks of the audit trail, in replay */
export interface ReplayCountQuery {
  /** the rate-limit row asking: the served row, or a simulated version of it */
  limitId: string;
  userId: string;
  /** null = an all-servers limit, counted across every server */
  serverId: string | null;
  toolName: string | null;
  windowSeconds: number;
  /** ADR-0230 A2: a write-only limit counts write calls only, in replay as live (`writeOnlyCountsSql`) */
  writeOnly: boolean;
  /** the asking row's ceiling. The kernel only ever compares a count against
   * the ceiling of the limit it belongs to, and ABAC's usage percentage caps
   * at 100, so a batch caller may treat every count at or above the highest
   * ceiling that reads it as one value when deduplicating evaluations. */
  maxCalls: number;
  from: Date;
  to: Date;
}

/** one stored consent this call refused to spend, and why */
export interface RetiredApproval {
  id: string;
  reason: ConsentRetirementReason;
}

/** the workflow statuses under which attributed work is still "landing on" its
 * deploy targets — terminal instances no longer bind a mode context */
const TERMINAL_INSTANCE_STATUSES: readonly string[] = WORKFLOW_TERMINAL_STATUSES;

/**
 * A4 (ADR-0027): derive the SERVER-SIDE deploy context of an attributed call —
 * the set of deploy-target modes the project's in-flight workflow instances'
 * deployment/rollback stages name. This is "the deploy target the change lands
 * on" from ADR-0019's A4 assessment, made concrete: never client-asserted, a
 * SET because one project can be in flight toward targets of different modes
 * at once. An unattributed call, a project with no in-flight instances, or
 * instances whose stages name no (existing) deploy target all derive [] — and
 * a mode-scoped rule then simply does not match (the kernel's documented
 * fail-closed-for-restrictions-bound-to-a-known-context precedence).
 * Exported for tests.
 */
export async function deriveDeployContext(db: Db, projectId: string): Promise<string[]> {
  const instances = await db
    .select({ definition: workflowInstances.definition, status: workflowInstances.status })
    .from(workflowInstances)
    .where(eq(workflowInstances.projectId, projectId));
  const connections = new Set<string>();
  for (const inst of instances) {
    if (TERMINAL_INSTANCE_STATUSES.includes(inst.status)) continue;
    const stages = (inst.definition as { stages?: Array<{ type?: string; connection?: string }> })
      ?.stages;
    for (const stage of stages ?? []) {
      if ((stage.type === "deployment" || stage.type === "rollback") && stage.connection) {
        connections.add(stage.connection);
      }
    }
  }
  if (connections.size === 0) return [];
  const targets = await db
    .select({ mode: deployTargets.mode })
    .from(deployTargets)
    .where(inArray(deployTargets.name, [...connections]));
  return [...new Set(targets.map((t) => t.mode))];
}

/**
 * ADR-0229 amendment (review of #662): the approval rules that would match this call if it were evaluated NOW, as
 * served to the caller, with their quorums — the same scoping (`scopedRuleWhere`), version resolution and kernel
 * match `governedEvaluate` uses. The execution recheck (`requiredQuorumNow`) takes the highest quorum over these, so
 * raising the quorum of ANY matching rule after the call was queued retires consents given under the old one, not
 * only a raise on the rule that names the approver. null when the tool is gone and the name is no MCP protocol grant
 * (nothing to recompute against; the recheck fails closed).
 */
export async function approvalRuleQuorumsMatchingNow(
  db: Db,
  call: { userId: string; serverId: string; toolName: string; projectId: string | null },
): Promise<Array<{ id: string; quorum: number }> | null> {
  const [tool] = await db
    .select({ kind: mcpTools.kind })
    .from(mcpTools)
    .where(and(eq(mcpTools.serverId, call.serverId), eq(mcpTools.name, call.toolName)));
  // an MCP protocol method (ADR-0185 G3) is governed under its grant name and has no inventory row: its kind comes
  // from the method table (the strictest kind any method under that grant carries)
  const protocolKinds = Object.values(MCP_PROTOCOL_METHOD_GRANTS)
    .filter((m) => m.grant === call.toolName)
    .map((m) => m.kind);
  const storedKind = tool?.kind ?? (protocolKinds.length ? (protocolKinds.includes("write") ? "write" : "read") : null);
  if (!storedKind) return null;
  // security review #798 (3bf47251): on an SAP business server every tool is a write, exactly as the proxy decides,
  // so a write-only rule's raised quorum still binds the execution re-check of a tool the upstream calls read-only
  const kind = await sapEffectiveToolKind(db, call.serverId, call.toolName, await serverSystemClass(db, call.serverId), storedKind);
  const { roleIds, teamIds } = await loadScopeMemberships(db, call.userId);
  const rows = await db
    .select()
    .from(approvalRules)
    .where(
      scopedRuleWhere(
        {
          scope: approvalRules.scope,
          serverScope: approvalRules.serverScope,
          userId: approvalRules.userId,
          roleId: approvalRules.roleId,
          teamId: approvalRules.teamId,
          serverId: approvalRules.serverId,
        },
        call.userId,
        call.serverId,
        roleIds,
        teamIds,
      ),
    )
    .orderBy(approvalRules.id);
  const versionMap = await loadVersionsForArtifacts(db, ["approval_rule"], rows.map((r) => r.id));
  const served = applyRuleVersions("approval_rule", rows, versionMap, call.userId).served;
  const deployContext =
    served.some((r) => r.deployMode != null) && call.projectId ? await deriveDeployContext(db, call.projectId) : null;
  const verdict = matchingApprovalRulesWith(cedarApprovalRuleEvaluator, served, {
    userId: call.userId,
    serverId: call.serverId,
    tool: { serverId: call.serverId, name: call.toolName, kind: kind as ToolRef["kind"] },
    deployContext,
  });
  // fail closed: an engine error is never "no rule binds this call" (the kernel refuses the same call on the same error)
  if (verdict.kind === "error") throw new Error(`approval-rule evaluation failed: ${verdict.message}`);
  return verdict.rules.map((r) => ({ id: r.id, quorum: (r as { quorum?: number }).quorum ?? 1 }));
}

/**
 * Full §3 evaluation: grants + rate limits (usage counted from audit-log
 * allow rows inside each limit's window) + approval rules, including any
 * already-approved queue entry for exactly this user/server/tool. Pure
 * decision only — callers own auditing, queue writes, and consumption.
 */
/**
 * ADR-0189 B2 (review round 2) — THE DECISION-COMMIT RE-CHECK of the MCP tool and MCP protocol paths.
 *
 * `governedEvaluate` reads the policy epoch before it evaluates and the kill-switch posture after it, and the
 * decision row is written later still, so a policy write or a halt in between would pair an old epoch with a
 * new kill-switch state. So, as the connector path does, the decision transaction locks the epoch row
 * `FOR SHARE` and re-reads the kill-switch state in that same transaction: the decision is written only when
 * both still equal what it was decided under, and the facts record exactly those values. Every kill-switch
 * source of these paths (`org_settings`, `mcp_tools.halted_at`) advances the epoch (migration 0120), so the held
 * lock also keeps the posture from changing until the decision commits; the posture re-read is the second check.
 * Otherwise the caller refuses with `policyChangedDecision()` and writes nothing (the connector path's
 * `connector_policy_changed` behaviour); a re-submitted call is decided afresh. A refusal decided before the
 * posture was read (`killSwitch: null`) re-checks the epoch only.
 */
export const GOVERNANCE_POLICY_CHANGED_RULE_ID = "governance-policy-changed";
export function policyChangedDecision(): Decision {
  return {
    effect: "deny",
    ruleId: GOVERNANCE_POLICY_CHANGED_RULE_ID,
    ruleChain: [],
    reason: "governance policy or the kill switch changed while this call was being decided; nothing ran. Re-submit the call to have it decided under the current policy.",
  };
}
/**
 * The refusal's own audit row (review follow-up, 2026-10-10): the refused decision transaction wrote nothing, so
 * the refusal is recorded here, on the caller's connection AFTER that transaction ended, as every other governed
 * refusal is: a `receiptClass: "decision"` deny row through the chained writer, so it gets its capture-status
 * marker and facts like any decision. It deliberately does NOT carry `policyEpoch`/`killSwitch`: the refusal was
 * not decided under the stale epoch, so its facts have `policy: null` (not captured by this path) and the stale
 * generation is kept only as `decidedPolicyEpoch` for the investigator.
 */
export async function auditPolicyChangedRefusal(
  db: Db,
  row: {
    userId: string;
    serverId?: string;
    toolName?: string;
    objectType?: "connector";
    objectId?: string;
    decidedPolicyEpoch: number | null;
    detail: Record<string, unknown>;
  },
): Promise<Decision> {
  const decision = policyChangedDecision();
  await db.insert(auditLog).values({
    userId: row.userId,
    ...(row.serverId ? { serverId: row.serverId } : {}),
    ...(row.toolName ? { toolName: row.toolName } : {}),
    objectType: row.objectType,
    objectId: row.objectId,
    detail: { ...row.detail, phase: "decision-commit", decidedPolicyEpoch: row.decidedPolicyEpoch, receiptClass: "decision" },
    effect: decision.effect,
    ruleId: decision.ruleId,
    ruleChain: decision.ruleChain,
    reason: decision.reason,
  });
  return decision;
}
let decisionRecheckHookForTest: (() => Promise<void>) | null = null;
/** TEST ONLY: run `fn` at the start of the next re-checks (between evaluation and the decision's commit); null clears it */
export function setDecisionRecheckHookForTest(fn: (() => Promise<void>) | null): void {
  decisionRecheckHookForTest = fn;
}
/** the connector path's decision commit runs the same test hook (its re-check is inline in connector-call.ts) */
export async function runDecisionRecheckHookForTest(): Promise<void> {
  if (decisionRecheckHookForTest) await decisionRecheckHookForTest();
}
export async function decisionPolicyStillCurrent(
  tx: Db,
  decided: { policyEpoch: number; killSwitch: "off" | "engaged" | null },
  subject: { serverId: string; toolName: string },
): Promise<boolean> {
  if (decisionRecheckHookForTest) await decisionRecheckHookForTest();
  const [current] = await tx.select({ epoch: governancePolicyEpoch.epoch }).from(governancePolicyEpoch).for("share");
  if (!current || current.epoch !== decided.policyEpoch) return false;
  if (decided.killSwitch === null) return true;
  return killSwitchState(await resolveExecutionPosture(tx, subject)) === decided.killSwitch;
}

/**
 * The live window count of one MCP rate limit: this user's allowed, non-advisory decision rows inside the window, on
 * the database clock (M-075). Module level so the decision-row transaction can count again under the rate lock
 * (ADR-0251 P-01b, `rateRecheck`) with exactly the predicate the evaluation counted with.
 */
async function liveRateLimitCount(
  q: Pick<Db, "select">,
  userId: string,
  serverId: string,
  l: { serverScope: string; toolName: string | null; windowSeconds: number; writeOnly?: boolean },
): Promise<number> {
  const conditions = [
    eq(auditLog.userId, userId),
    eq(auditLog.effect, "allow"),
    // M-075: `audit_log.at` is stamped on the database clock (audit-chain.ts), so the live window is
    // measured on that clock too, never this replica's (a replay counts with its own recorded instant instead)
    gte(auditLog.at, sql`now() - make_interval(secs => ${l.windowSeconds})`),
    // ADR-0127 — count EXECUTIONS, not questions. `/v1/evaluate` and the G9
    // authorization callout answer "what would you decide" and run nothing,
    // but they wrote an `allow` row like any other, so a preview spent the
    // subject's budget on traffic that never happened and a preview followed
    // by the real call counted twice. See audit-advisory.ts for why the
    // marker lives in `detail` (it is inside the content hash) and why the
    // predicate is `IS DISTINCT FROM` (NULL detail must still count).
    sql.raw(NOT_ADVISORY_SQL),
  ];
  // an all-servers limit counts MCP calls on every server, never the user's other allowed rows (a model dispatch, a
  // connector call, the content-provenance row each tool result writes), which carry no server (ADR-0251 P-01b)
  conditions.push(l.serverScope !== "all" ? eq(auditLog.serverId, serverId) : isNotNull(auditLog.serverId));
  if (l.toolName) conditions.push(eq(auditLog.toolName, l.toolName));
  // ADR-0230 A2: a write-only limit counts write calls only. A row counts unless its tool is known to be a READ
  // tool on that server: a tool missing from the inventory counts, the conservative reading (an unannotated tool
  // is a write, mcp-proxy.ts `toolKind`), and so does every tool of an SAP business server.
  if (l.writeOnly) {
    // ADR-0230 (review #798): a tool on an SAP business server is a write whatever its row says, as at call time,
    // unless an admin confirmed it on the server's read allow-list; the replay counter shares this predicate
    conditions.push(writeOnlyCountsSql(sql`${auditLog.serverId}`, sql`${auditLog.toolName}`));
  }
  const [row] = await q
    .select({ value: count() })
    .from(auditLog)
    .where(and(...conditions));
  return Number(row?.value ?? 0);
}

export async function governedEvaluate(
  db: Db,
  userId: string,
  serverId: string,
  tool: ToolRef,
  args: Record<string, unknown> | undefined,
  /** §5.1 Team-Lead ceiling: the tool NAMES this worker's lead chain permits.
   * null/undefined = no lead constraint. Only ever narrows a granted call. */
  ceilingTools: readonly string[] | null | undefined,
  /** A4: pillar-5 attribution of this call, used ONLY to derive the deploy
   * context for mode-scoped rules — and only lazily, when a loaded rule
   * actually carries a deployMode, so the default path costs nothing. */
  projectId: string | null | undefined,
  /** ADR-0040: the session facts the ABAC principal bag needs (origin,
   * authentication strength). Supplied by the route, because a session is a
   * property of the REQUEST, not of the user. Absent = the honest 'unknown'
   * defaults, never a silently-strong claim. */
  principal: AbacPrincipalContext | undefined,
  /**
   * ADR-0120 — DRY-RUN MODE. Names ONE `config_versions` row to force as the
   * candidate, regardless of its status or canary bucket, and returns its
   * decision as `candidateDecision`.
   *
   * It also SUPPRESSES the canary write. That suppression is the point: this
   * function is not otherwise side-effect free — `recordCanaryObservations`
   * inserts a row whenever a candidate exists — so a replay that called it once
   * per recorded decision would write one observation per transcript row and
   * corrupt the very canary measurements an operator is relying on. A preview
   * must execute nothing.
   */
  simulate: { versionId: string; replay?: ReplayClock } | undefined,
  preparedPii: PreparedPiiApproval | undefined,
  /**
   * AER-039 — the upstream this call will execute against, from the SAME
   * server row the caller connects with (the proxy passes it, so the consent
   * is bound to exactly the destination that receives the bytes). Omitted =
   * derived from the current server row, for callers that never execute.
   */
  target: ApprovalTargetRef | null | undefined,
  /**
   * ADR-0182 A14 — who originated this call, for the AI literacy gate. Absent = `human` (the strict reading):
   * a person's own call, or an agent or automation they run or own, evaluated AS them, which therefore inherits
   * their literacy status. `evaluation` (an evaluation or red-team dispatch) and `platform` (a platform sweep)
   * are exempt.
   *
   * ADR-0188 S2 — `actor` is REQUIRED (so `opts` is too), for the reason `execution` is required on the kernel
   * input: the compiler, not a reviewer, finds every caller. `null` = a person acting directly, and the decision
   * is byte-identical to the pre-ADR-0188 one. A `GovernedActor` (built by S3/S4 from the stored grant path,
   * never from the request) is decided as the kernel's intersection, and each actor is also evaluated by Cedar
   * as `Agent` against the active v4 policies — lazily, only when one is active.
   */
  /** ADR-0230 A3: `bindArguments` = the consent binds the exact arguments whatever the matched rules' scope (an SAP
   * business write, whose arguments carry its idempotency key: one approval authorises exactly one order). */
  opts: { origin?: GovernedCallOrigin; actor: GovernedActor | null; bindArguments?: boolean },
): Promise<GovernedEvaluation> {
  if (preparedPii && preparedPii.originalArgumentsDigest !== approvalArgumentsDigest({ projectId, arguments: args })) {
    throw new Error("Prepared PII action does not match the original arguments");
  }
  const [policyGeneration] = await db.select({ epoch: governancePolicyEpoch.epoch }).from(governancePolicyEpoch);
  if (!policyGeneration) throw new Error("governance policy epoch is unavailable");
  const policyEpoch = policyGeneration.epoch;
  // PILLAR 1 rule scoping: resolve the user's role/team memberships first, then
  // widen every rule load from the exact (userId, serverId) match to every
  // scope this user matches. The kernel receives a pre-filtered set and stays
  // subject-free — it re-checks only the user-scope id it must never widen.
  const { roleIds, teamIds } = await loadScopeMemberships(db, userId);
  // ADR-0357 §4: the effective org → business unit → project policy, read beside the rule batch below. A failed read
  // is kept as a failure and refuses the call (error is deny); `catch` here only stops it surfacing unhandled.
  const policyRead = effectivePolicyForCall(db, projectId ?? null).then(
    (rules) => ({ ok: true as const, rules }),
    (err: unknown) => ({ ok: false as const, err }),
  );
  const [entitlements, aRules, loadedLimits, scopeRules, approvedRows, serverRows] = await Promise.all([
    loadEntitlements(db, userId, serverId),
    db
      .select()
      .from(approvalRules)
      .where(
        scopedRuleWhere(
          {
            scope: approvalRules.scope,
            serverScope: approvalRules.serverScope,
            userId: approvalRules.userId,
            roleId: approvalRules.roleId,
            teamId: approvalRules.teamId,
            serverId: approvalRules.serverId,
          },
          userId,
          serverId,
          roleIds,
          teamIds,
        ),
      )
      // ADR-0229: defence in depth only. The kernel sorts matched rules by
      // precedence itself (so the context digest, built from the matched
      // rules, follows precedence order, which is total); a stable load order
      // keeps any reader of the unsorted list deterministic too.
      .orderBy(approvalRules.id),
    db
      .select()
      .from(rateLimits)
      .where(
        scopedRuleWhere(
          {
            scope: rateLimits.scope,
            serverScope: rateLimits.serverScope,
            userId: rateLimits.userId,
            roleId: rateLimits.roleId,
            teamId: rateLimits.teamId,
            serverId: rateLimits.serverId,
          },
          userId,
          serverId,
          roleIds,
          teamIds,
        ),
      ),
    db
      .select()
      .from(dataScopeRules)
      .where(
        scopedRuleWhere(
          {
            scope: dataScopeRules.scope,
            serverScope: dataScopeRules.serverScope,
            userId: dataScopeRules.userId,
            roleId: dataScopeRules.roleId,
            teamId: dataScopeRules.teamId,
            serverId: dataScopeRules.serverId,
          },
          userId,
          serverId,
          roleIds,
          teamIds,
        ),
      ),
    // ADR-0104 — the CANDIDATE approved rows, not "the" approved row.
    //
    // This used to be a `.limit(1)` with no ORDER BY, which under Postgres is
    // an arbitrary row. It now loads the candidates and lets the payload-
    // binding rules below pick, because which row satisfies depends on the
    // governing rules' `approval_scope` — and those are loaded in this same
    // batch, so the choice cannot be made in SQL here without a second round
    // trip. `requestedAt` ASC makes the pick deterministic (oldest consent
    // first, FIFO) instead of storage-order-dependent. The cap is a safety
    // bound on a queue that in practice holds a handful of approved,
    // unconsumed rows per user/server/tool — consumption is single-use, so
    // they do not accumulate.
    db
      .select({
        id: approvals.id,
        argumentsDigest: approvals.argumentsDigest,
        // ADR-0105 — the two new consent facts, loaded with the candidates so
        // the freshness test happens in the same pass as the payload test and
        // cannot be forgotten by one of them.
        contextDigest: approvals.contextDigest,
        expiresAt: approvals.expiresAt,
      })
      .from(approvals)
      .where(
        and(
          eq(approvals.userId, userId),
          eq(approvals.serverId, serverId),
          eq(approvals.toolName, tool.name),
          eq(approvals.status, "approved"),
        ),
      )
      .orderBy(asc(approvals.requestedAt))
      .limit(50),
    db
      .select({
        name: mcpServers.name,
        url: mcpServers.url,
        allowPrivateRanges: mcpServers.allowPrivateRanges,
        admissionManifestDigest: mcpServers.admissionManifestDigest,
      })
      .from(mcpServers)
      .where(eq(mcpServers.id, serverId)),
  ]);

  // ADR-0230 A2: a write-only rate limit applies to write-kind tools only (the same read/write classification a
  // write-only approval rule uses), so for a read tool it is not loaded at all. `write_only` is not a versioned field,
  // so filtering on the table row before version resolution is exact.
  const limits = loadedLimits.filter((l) => !l.writeOnly || tool.kind === "write");

  // Display names for the decision's reason prose — the ids in ruleId /
  // ruleChain / stored audit fields stay authoritative, but the sentence a
  // human reads (simulation verdicts, proxy denials) names things by name.
  // ---------------------------------------------------------------------
  // ADR-0073 — RESOLVE EACH RULE THROUGH `config_versions`.
  //
  // ONE query for all three rule types (not one per rule, and not one per
  // type). A rule with no version rows resolves to its own table row, which is
  // byte-identical pre-ADR-0073 behaviour; a rule with an ACTIVE version is
  // governed by that version's body, which is what makes activating and rolling
  // back genuinely change evaluation; a rule with version rows but NO active
  // version is UNRESOLVABLE and denies below, because skipping a restriction is
  // a widening.
  //
  // `stableKey` = the calling user: a tool-call evaluation has no run or
  // conversation, and per-user stickiness is what makes a shadow sample a
  // coherent picture of one person's day rather than a scatter.
  // ---------------------------------------------------------------------
  const ruleIds = [...aRules.map((r) => r.id), ...limits.map((l) => l.id), ...scopeRules.map((r) => r.id)];
  const versionMap = await loadVersionsForArtifacts(
    db,
    ["approval_rule", "rate_limit", "data_scope_rule"],
    ruleIds,
  );
  const aResolved = applyRuleVersions("approval_rule", aRules, versionMap, userId);
  const limitsResolved = applyRuleVersions("rate_limit", limits, versionMap, userId);
  const scopeResolved = applyRuleVersions("data_scope_rule", scopeRules, versionMap, userId);
  const unresolvable = [
    ...aResolved.unresolvable.map((u) => ({ ...u, artifactType: "approval_rule" as const })),
    ...limitsResolved.unresolvable.map((u) => ({ ...u, artifactType: "rate_limit" as const })),
    ...scopeResolved.unresolvable.map((u) => ({ ...u, artifactType: "data_scope_rule" as const })),
  ];

  // A refusal decided before the rules are evaluated (an indeterminate configuration, the effective policy).
  const refuseUnevaluated = (decision: Decision): GovernedEvaluation => {
    // ADR-0185 G5: a served decision is counted; a dry-run replay is not.
    // G3: a protocol method is counted once, as `mcp_protocol`, by its caller
    // (mcp-protocol.ts), which also decides the refusals made before this runs.
    if (!simulate && tool.surface !== "protocol") recordDecision({ surface: "mcp_tool", effect: "deny" });
    return {
      rateRecheck: null,
      decision,
      approvedApprovalId: null,
      killSwitch: null,
      // ADR-0104: the fingerprint is a fact about the CALL, not about the
      // decision, so it is still reported on a refusal — the audit row for a
      // deny decided before evaluation records which payload was attempted.
      argumentsDigest: approvalArgumentsDigest({
        projectId: projectId ?? null,
        arguments: args,
      }),
      approvalScope: "action",
      // ADR-0105: no rule was evaluated, so there IS no governing rule
      // identity to report. The empty context is the honest answer and is
      // never stored — this branch denies before anything is queued.
      contextDigest: approvalContextDigest({
        ruleVersions: [],
        requiredApproverUserId: null,
        approvalScope: "action",
      }),
      policyEpoch,
      retiredApprovals: [],
    };
  };

  // ADR-0357 §4: the effective policy refuses before anything else is evaluated, so no consent is queued for a call it
  // forbids. An unreadable policy is indeterminate governance, refused like an unresolvable rule version.
  const policy = await policyRead;
  if (!policy.ok) {
    return refuseUnevaluated({
      effect: "deny",
      ruleId: GOVERNANCE_POLICY_RULE_ID,
      ruleChain: [{ rule: GOVERNANCE_POLICY_RULE_ID, outcome: "deny" }],
      reason: `the effective governance policy could not be read and the call is refused rather than evaluated without it (${policy.err instanceof Error ? policy.err.message : "error"})`,
    });
  }
  const policyRefusal = policyCallRefusal(policy.rules, {
    type: "mcp",
    serverName: serverRows[0]?.name ?? null,
    toolName: tool.name,
    surface: tool.surface ?? "tool",
  });
  if (policyRefusal) return refuseUnevaluated(policyRefusalDecision(policyRefusal));

  // DEFAULT-DENY SURVIVES VERSION RESOLUTION. There is no branch anywhere above
  // or below on which "I could not find the active version" ends in an allow.
  if (unresolvable.length > 0) {
    const first = unresolvable[0]!;
    return refuseUnevaluated({
      effect: "deny",
      ruleId: "config-version-unresolvable",
      ruleChain: [{ rule: "default-deny", outcome: "deny", grantId: first.artifactId }],
      reason:
        `governance configuration is in an indeterminate state and the call is refused rather than ` +
        `evaluated without it: ${first.reason}` +
        (unresolvable.length > 1 ? ` (and ${unresolvable.length - 1} more)` : ""),
    });
  }

  const servedARules = aResolved.served;
  const servedLimits = limitsResolved.served;
  const servedScopeRules = scopeResolved.served;

  // Display names for the decision's reason prose — the ids in ruleId /
  // ruleChain / stored audit fields stay authoritative, but the sentence a
  // human reads (simulation verdicts, proxy denials) names things by name.
  // The CANDIDATE's approvers are looked up too, so a shadow observation's
  // stored reason reads the same way the served one would.
  const nameIds = [
    ...new Set([
      userId,
      ...servedARules.map((r) => r.approverUserId),
      ...(aResolved.candidate ?? []).map((r) => r.approverUserId),
    ]),
  ];
  const nameRows = nameIds.length
    ? await db
        .select({ id: users.id, displayName: users.displayName, email: users.email })
        .from(users)
        .where(inArray(users.id, nameIds))
    : [];
  const nameOf = new Map(nameRows.map((u) => [u.id, u.displayName || u.email]));

  // Each widened limit keeps its OWN per-subject count/window (no summing).
  // The count is always this user's allowed calls in the window; an
  // all-servers limit counts across every server, a server-scoped one stays
  // pinned to this server (identical to the legacy behaviour).
  //
  // AER-014: on a REPLAY the window ends at the recorded call's instant and
  // counts only what came STRICTLY BEFORE it, answered by the replay's own
  // counter against the stored timestamps (never by the query below). Without
  // a replay clock the window starts at the DATABASE's `now() - window` (M-075:
  // `audit_log.at` is stamped on that clock) and has no upper bound.
  const replay = simulate?.replay;
  const countFor = async (l: {
    id: string;
    serverScope: string;
    toolName: string | null;
    windowSeconds: number;
    maxCalls: number;
    writeOnly?: boolean;
  }) => {
    // ADR-0230 A2: a write-only limit is only ever loaded for a write call (above). In a REPLAY it counts the write
    // calls in its window only, with the same predicate as the live count (`liveRateLimitCount`, `writeOnlyCountsSql`)
    if (replay) {
      const windowStart = new Date(replay.asOf.getTime() - l.windowSeconds * 1000);
      if (typeof replay.countAllowed !== "function") {
        throw new Error("a replay clock must carry its countAllowed counter; there is no direct replay count");
      }
      return replay.countAllowed({
        limitId: l.id,
        userId,
        serverId: l.serverScope === "all" ? null : serverId,
        toolName: l.toolName,
        windowSeconds: l.windowSeconds,
        writeOnly: l.writeOnly === true,
        maxCalls: l.maxCalls,
        from: windowStart,
        to: replay.asOf,
      });
    }
    return liveRateLimitCount(db, userId, serverId, l);
  };

  const limitsWithCounts = await Promise.all(
    servedLimits.map(async (l) => ({ ...l, currentCount: await countFor(l) })),
  );

  // ---------------------------------------------------------------------
  // ADR-0104 — APPROVAL PAYLOAD BINDING.
  //
  // The fingerprint of the call being evaluated, computed ONCE here from the
  // RAW arguments (pre-scrub) and the pillar-5 attribution. Everything
  // downstream — the queue row, the audit row, this match — uses this exact
  // string, so the writer and the matcher cannot hash different bytes.
  const argumentsDigest = preparedPii?.argumentsDigest ?? approvalArgumentsDigest({
    projectId: projectId ?? null,
    arguments: args,
  });

  // A4: derive the deploy context ONLY when some loaded rule is mode-scoped —
  // zero extra queries on the default path (no mode-scoped rules = today).
  // The CANDIDATE rows are consulted too: a candidate that ADDS a deploy-mode
  // scope must be shadowed against a real deploy context, not against null.
  const modeScopedIn = (rows: Array<{ deployMode: string | null }>) =>
    rows.some((r) => r.deployMode != null);
  const anyModeScoped =
    modeScopedIn(servedARules) ||
    modeScopedIn(servedLimits) ||
    modeScopedIn(servedScopeRules) ||
    modeScopedIn(aResolved.candidate ?? []) ||
    modeScopedIn(limitsResolved.candidate ?? []) ||
    modeScopedIn(scopeResolved.candidate ?? []);
  const deployContext =
    anyModeScoped && projectId ? await deriveDeployContext(db, projectId) : null;

  // ADR-0104 — STRICTEST-WINS over the rules that actually MATCHED this call,
  // using the kernel's own match predicate (not a second copy of it). Any
  // matching action-scoped rule makes the whole consent action-scoped; no
  // matching approval rule at all -> the default, 'action'. This is sited AFTER
  // `deployContext` deliberately: a mode-scoped approval rule must be judged
  // against the real derived context, exactly as the kernel judges it, or a
  // rule that does bind this call could be skipped when reading its scope.
  const matchedVerdict = matchingApprovalRulesWith(cedarApprovalRuleEvaluator, servedARules, {
    userId,
    serverId,
    tool,
    deployContext,
  });
  // On an engine error the kernel call below refuses this call (`approval-rule-engine-error`, same engine, same
  // rules), so no consent is ever bound or spent on it; the strict default scope is read meanwhile.
  const matchedARules = matchedVerdict.kind === "matched" ? matchedVerdict.rules : [];
  const approvalScope = preparedPii || opts.bindArguments ? "action" : effectiveApprovalScope(matchedARules);

  // ADR-0040 ABAC. The policy-set load is ONE indexed query, and an install
  // with no active policies stops there: `abacDecision` stays null, the kernel
  // receives an ABSENT input, and the decision is byte-identical to the
  // pre-ADR-0040 behaviour. Only when a policy is actually active do we pay for
  // assembling the attribute bags — the same lazy discipline A4's deploy
  // context already follows above.
  //
  // The attributes are assembled HERE, never inside the kernel: the kernel
  // stays a pure function of its inputs, which is what lets the simulation
  // surface reproduce a decision exactly.
  const abacPolicies = await loadActiveAbacPolicies(db);
  // ADR-0188 S2 — the sponsor is still evaluated as `User` against every version (decision 18); a v4 group also
  // sees the chain in its context. Then, only when an actor is present AND a v4 policy is active, each actor is
  // evaluated as `Agent` (v4 only) and its verdict rides on its link into the kernel's `abac-forbid` term.
  let abacDecision = null as ReturnType<typeof evaluateAbac>;
  let actor: GovernedActor | null = opts.actor;
  if (abacPolicies.length) {
    const sponsorRequest = await assembleAbacRequest(db, {
      userId,
      serverId,
      toolName: tool.name,
      toolKind: tool.kind,
      projectId: projectId ?? null,
      // the rate signal already computed at this call site — highest
      // consumption across the limits that bind this call
      rateLimitUsagePct: limitsWithCounts.reduce((max, l) => {
        const pct = l.maxCalls > 0 ? Math.floor((l.currentCount * 100) / l.maxCalls) : 0;
        return Math.max(max, Math.min(100, pct));
      }, 0),
      ...(principal ? { principal } : {}),
      delegation: abacDelegationContextOf(opts.actor),
    });
    abacDecision = evaluateAbac(abacPolicies, sponsorRequest);
    if (actor) actor = await evaluateAbacForChain(db, actor, sponsorRequest, abacPolicies);
  }

  /** the kernel call, parameterised ONLY by the three rule sets — so the served
   * pass and the shadow pass differ in the rule bodies and in NOTHING ELSE.
   * Anything else varying between them would make a divergence unattributable
   * to the version change it is supposed to measure. */
  // Resolved once per governed call: org dial + this tool's own halt.
  const resolvedPosture = await resolveExecutionPosture(db, {
    serverId,
    toolName: tool.name,
  });
  // ADR-0182 A14 — THE LITERACY SLOT. Filled only on the enforcement path (a simulation evaluates under
  // EVALUATION_ONLY_EXECUTION below and never reads it), and only when something published applies to this
  // person; otherwise the posture is exactly the one above, so a fresh install decides as before.
  const executionPosture = simulate
    ? resolvedPosture
    : await withLiteracyPosture(db, resolvedPosture, userId, { origin: opts.origin, principal });

  const evaluateWith = (
    rules: typeof servedARules,
    limitRows: typeof limitsWithCounts,
    scopes: typeof servedScopeRules,
    /** ADR-0105: the consent this pass is holding. Explicit, because the
     * evaluation is run TWICE on the consent path — once holding nothing, to
     * learn who policy CURRENTLY requires as approver, and once holding the
     * row that satisfied. Defaulted so the shadow pass below is unchanged. */
    heldApprovalId: string | null = null,
  ) => {
    const evaluateArguments = (evaluatedArgs: Record<string, unknown> | undefined) => evaluate({
      userId,
      serverId,
      /**
       * ADR-0124 — the kill switch, resolved ONCE above for this call and
       * reused by both passes.
       *
       * A SIMULATION IS NOT AN EXECUTION. ADR-0120's dry run replays recorded
       * traffic through this same function to answer "what would this rule
       * do?"; reporting "denied — the deployment is halted" would answer a
       * question nobody asked and make every preview useless during the one
       * period an operator most needs to reason about policy.
       */
      execution: simulate ? EVALUATION_ONLY_EXECUTION : executionPosture,
      userName: nameOf.get(userId) ?? null,
      serverName: serverRows[0]?.name ?? null,
      tool,
      ...entitlements,
      approvalRules: rules.map((r) => ({
        ...r,
        approverName: nameOf.get(r.approverUserId) ?? null,
      })),
      rateLimits: limitRows,
      // ADR-0239: Cedar is the only rate-limit engine (decision 4 removed the hand-written one)
      rateLimitEvaluator: activeRateLimitEvaluator(),
      approvalRuleEvaluator: cedarApprovalRuleEvaluator,
      dataScopeRules: scopes,
      args: evaluatedArgs,
      approvedApprovalId: heldApprovalId,
      ceilingTools: ceilingTools ?? null,
      deployContext,
      abacDecision,
      actor,
    });
    const original = evaluateArguments(args);
    if (!preparedPii) return original;
    const effective = evaluateArguments(preparedPii.effectiveArguments);
    const decision = original.effect === "deny" ? original : effective.effect === "deny" ? effective : original;
    // The kernel's data-scope explanation quotes the rejected raw value.
    return decision.ruleChain.some((entry) => entry.rule === "data-scope" && entry.outcome === "deny")
      ? { ...decision, reason: "Original or effective arguments are outside the allowed data scope" }
      : decision;
  };

  // ---------------------------------------------------------------------
  // ADR-0105 — WHO POLICY CURRENTLY REQUIRES, and the consent-context digest.
  //
  // The evaluation is run FIRST holding NO consent. That pass answers exactly
  // the question ADR-0105's finding says nobody was asking: "if this call
  // arrived right now with nothing signed, who would have to sign it?" Asking
  // the kernel is the only honest way to get that answer — an approval rule is
  // not the only thing that can demand an approver (ADR-0040's ABAC layer can
  // too), and re-deriving the kernel's own selection order here would be the
  // second implementation this codebase keeps refusing to write.
  //
  // It is also what breaks the circularity: the digest depends on the required
  // approver, the row selection depends on the digest, and the final decision
  // depends on the selected row. Evaluating with no consent first orders those
  // three without any of them guessing at the others.
  const pendingDecision = evaluateWith(
    servedARules,
    limitsWithCounts,
    servedScopeRules,
    null,
  );

  // The POLICY fingerprint of this call, computed ONCE. Only the rules that
  // actually MATCHED are in it, each paired with the `config_versions` row that
  // resolved it (ADR-0073) — that pairing IS the compatibility rule ADR-0105
  // states: activate a new version of a rule that binds this call and the
  // consent granted under the old one stops satisfying it; edit a rule that
  // does not bind this call and nothing moves.
  const servedById = new Map(servedARules.map((r) => [r.id, r]));
  // read straight off the singleton (governed-evaluate sits under org-settings in the import graph);
  // a missing row is the strict default, as on a first load
  const [dualControlRow] = await db
    .select({ approvalSignatureMode: orgSettings.approvalSignatureMode, toolApprovalSensitiveQuorum: orgSettings.toolApprovalSensitiveQuorum })
    .from(orgSettings)
    .where(eq(orgSettings.id, ORG_SETTINGS_ID));
  const dualControlOrg = dualControlRow ?? {
    approvalSignatureMode: BATCH4_STRICT_DEFAULTS.approvalSignatureMode,
    toolApprovalSensitiveQuorum: BATCH4_STRICT_DEFAULTS.toolApprovalSensitiveQuorum,
  };
  const contextDigest = approvalContextDigest({
    ruleVersions: matchedARules.map((r) => {
      const activeVersionId = aResolved.activeVersionByArtifact.get(r.id) ?? null;
      const served = servedById.get(r.id);
      return {
        ruleId: r.id,
        activeVersionId,
        // ADR-0186 A: an unversioned rule's dual control is part of the context
        ...(activeVersionId === null && served
          ? { dualControl: { quorum: served.quorum, approverRoleId: served.approverRoleId ?? null } }
          : {}),
      };
    }),
    abacPolicies: abacPolicies.map((p) => ({
      policyId: p.id,
      version: p.version ?? null,
      source: p.source,
    })),
    requiredApproverUserId: pendingDecision.approverUserId ?? null,
    approvalScope,
    // AER-039: the consent names WHERE the bytes go, not only what they are
    target: target ?? approvalTargetForServer(serverId, serverRows[0]),
    // ADR-0186 A: tightening the org's signing or sensitive quorum retires consents given under the looser one
    orgDualControl: {
      signatureMode: dualControlOrg.approvalSignatureMode,
      sensitiveQuorum: dualControlOrg.toolApprovalSensitiveQuorum,
    },
  });

  // WHICH approved row satisfies this call.
  //
  // ADR-0104 — THE PAYLOAD TEST:
  //   * an exact fingerprint match always satisfies, under either scope;
  //   * under 'tool' scope any approved row satisfies, including one carrying a
  //     different payload's digest (that IS the escape hatch) and including a
  //     legacy row with no digest at all;
  //   * under 'action' scope nothing else satisfies. A row for different
  //     arguments is a different consent, and a legacy row (NULL digest,
  //     queued before migration 0106) is a consent that was never bound to a
  //     payload — neither can stand in. The call re-queues instead, and the
  //     re-queued row is born with a digest, so the gap closes itself. This is
  //     fail-closed, and it is a real upgrade-day behaviour change; ADR-0104
  //     states it rather than hiding it.
  //
  // ADR-0105 — THE FRESHNESS TEST, applied on top of it:
  //   * a stored `context_digest` that differs from the one just computed means
  //     the governing policy moved after the signature — the consent does not
  //     satisfy;
  //   * a NULL stored context is a legacy row and cannot authorize execution;
  //   * a stored `expires_at` in the past does not satisfy. NULL never expires
  //     — a legacy row, or an org that set the dial to NULL on purpose.
  //
  // The rows that pass the payload test and FAIL the freshness test are
  // reported as `retiredApprovals` rather than silently skipped, because
  // leaving a dead consent sitting in the queue marked `approved` is how it
  // gets found again.
  const now = Date.now();
  const satisfiesPayload = (r: (typeof approvedRows)[number]) =>
    r.argumentsDigest === argumentsDigest || approvalScope === "tool";
  const expired = (r: (typeof approvedRows)[number]) =>
    r.expiresAt != null && r.expiresAt.getTime() <= now;
  const contextStale = (r: (typeof approvedRows)[number]) =>
    r.contextDigest !== contextDigest;
  const fresh = (r: (typeof approvedRows)[number]) => !expired(r) && !contextStale(r);

  const usable = approvedRows.filter((r) => satisfiesPayload(r) && fresh(r));
  // an exact payload match still wins over a tool-scoped stand-in, exactly as
  // it did before — the freshness test narrows the candidate set, it does not
  // reorder it.
  const approvedApprovalId =
    usable.find((r) => r.argumentsDigest === argumentsDigest)?.id ?? usable[0]?.id ?? null;
  const retiredApprovals: RetiredApproval[] = approvedRows
    .filter((r) => satisfiesPayload(r) && !fresh(r))
    .map((r) => ({ id: r.id, reason: expired(r) ? "expired" : "context_changed" }));

  // THE SERVED DECISION. Computed to completion, from the ACTIVE bodies alone,
  // BEFORE any shadow work starts. Everything after this point is measurement.
  // With no consent held it IS `pendingDecision` — the same pure function of
  // the same inputs — so the second call is made only when a row satisfied.
  // ADR-0354: the served decision carries the governing policy's graduated response (advise, correct,
  // block_session, disable) when that policy produced it; the effect is never changed by it.
  const decision = withAgentResponse(
    approvedApprovalId
      ? evaluateWith(servedARules, limitsWithCounts, servedScopeRules, approvedApprovalId)
      : pendingDecision,
    abacDecision?.response,
  );

  // ---------------------------------------------------------------------
  // ADR-0073 §2 — THE SHADOW PASS.
  //
  // The candidate is evaluated in parallel and recorded. It cannot reach the
  // return value: `decision` is already bound, and the whole block is wrapped
  // so that a candidate which THROWS produces a recorded failure and a
  // completely unchanged answer. A canary that can break production is worse
  // than no canary.
  // ---------------------------------------------------------------------
  // ADR-0120 — DRY RUN. A named version is forced as the candidate for its own
  // artifact type; the other two sets stay as served, so a flip is attributable
  // to the rule under test and to nothing else. The shadow is RETURNED and the
  // canary write below is skipped entirely.
  let candidateDecision: Decision | undefined;
  /** the limit rows the candidate pass was decided against (AER-014) */
  let candidateLimitRows: readonly { id: string; toolName: string | null; windowSeconds: number }[] =
    limitsWithCounts;
  if (simulate) {
    const [ver] = await db
      .select()
      .from(configVersions)
      .where(eq(configVersions.id, simulate.versionId));
    if (ver) {
      const swap = <T extends { id: string }>(rows: readonly T[]): T[] =>
        rows.map((r) => (r.id === ver.artifactId ? ({ ...r, ...(ver.body as object) } as T) : r));
      if (ver.artifactType === "approval_rule") {
        candidateDecision = evaluateWith(
          swap(servedARules),
          limitsWithCounts,
          servedScopeRules,
          approvedApprovalId,
        );
      } else if (ver.artifactType === "rate_limit") {
        // a candidate limit may move the WINDOW or the TOOL it counts, so its
        // count is recomputed rather than inherited — the same reasoning the
        // canary path uses, for the same reason: inheriting it would make a
        // window change look like no change at all.
        const swapped = swap(servedLimits);
        const candidateLimits = await Promise.all(
          swapped.map(async (l) => {
            const twin = limitsWithCounts.find((t) => t.id === l.id);
            const same =
              twin != null && twin.windowSeconds === l.windowSeconds && twin.toolName === l.toolName;
            return { ...l, currentCount: same ? twin.currentCount : await countFor(l) };
          }),
        );
        candidateDecision = evaluateWith(
          servedARules,
          candidateLimits,
          servedScopeRules,
          approvedApprovalId,
        );
        candidateLimitRows = candidateLimits;
      }
      // `data_scope_rule` is deliberately absent — see ADR-0120. Evaluating one
      // needs the call's ARGUMENTS, and the recorded transcript stores counts
      // only (§8.4), so a replayed answer would be a guess wearing a number.
    }
  }

  // AER-014 — A TRUNCATED LOOKBACK IS INDETERMINATE, NEVER ALLOW OR DENY. A
  // limit that binds this call (its tool, or every tool) and whose window
  // reaches back past the newest audit-retention prune may be missing calls
  // that really happened, so its count is a floor, not a count. The candidate
  // decision is withheld rather than reported on a number we know may be low.
  let replayIndeterminate: string | undefined;
  if (replay && candidateDecision && replay.lookbackHorizon) {
    const horizonMs = replay.lookbackHorizon.getTime();
    const truncated = candidateLimitRows.find(
      (l) =>
        (l.toolName == null || l.toolName === tool.name) &&
        replay.asOf.getTime() - l.windowSeconds * 1000 < horizonMs,
    );
    if (truncated) {
      candidateDecision = undefined;
      replayIndeterminate =
        `rate limit ${truncated.id} counts the ${truncated.windowSeconds}s before ` +
        `${replay.asOf.toISOString()}, but audit history older than ` +
        `${replay.lookbackHorizon.toISOString()} has been pruned, so the count cannot be reconstructed`;
    }
  }

  const notes: CandidateNote[] = [
    ...aResolved.notes,
    ...limitsResolved.notes,
    ...scopeResolved.notes,
  ];
  if (!simulate && notes.length > 0) {
    const ctx = {
      userId,
      serverId,
      toolName: tool.name,
      projectId: projectId ?? null,
      detail: { toolKind: tool.kind },
    };
    try {
      // a candidate limit may move the WINDOW or the TOOL it counts, so its
      // count is recomputed rather than inherited — inheriting it would make a
      // window change look like no change at all.
      const candidateLimits = await Promise.all(
        (limitsResolved.candidate ?? servedLimits).map(async (l) => {
          const twin = limitsWithCounts.find((s) => s.id === l.id);
          const same =
            twin != null && twin.windowSeconds === l.windowSeconds && twin.toolName === l.toolName;
          return { ...l, currentCount: same ? twin.currentCount : await countFor(l) };
        }),
      );
      const shadow = evaluateWith(
        aResolved.candidate ?? servedARules,
        candidateLimits,
        scopeResolved.candidate ?? servedScopeRules,
        approvedApprovalId,
      );
      await recordCanaryObservations(
        db,
        notes,
        {
          servedEffect: decision.effect,
          servedRuleId: decision.ruleId,
          servedReason: decision.reason,
          candidateEffect: shadow.effect,
          candidateRuleId: shadow.ruleId,
          candidateReason: shadow.reason,
        },
        ctx,
      );
    } catch (err) {
      // deliberately broad: ANY failure of the measurement must leave the
      // served decision alone. Recording the failure is best-effort too — if
      // even that write fails there is nothing safe left to do, and the served
      // decision is still correct.
      try {
        await recordCanaryFailure(
          db,
          notes,
          errLine(err),
          ctx,
          { effect: decision.effect, ruleId: decision.ruleId, reason: decision.reason },
        );
      } catch {
        /* the served decision is unaffected either way */
      }
    }
  }

  // ADR-0185 G5: a served decision is counted; a dry-run replay is not (G3:
  // a protocol method is counted by mcp-protocol.ts, see above)
  if (!simulate && tool.surface !== "protocol") recordDecision({ surface: "mcp_tool", effect: decision.effect });
  const rateRecheck =
    simulate || limitsWithCounts.length === 0
      ? null
      : async (tx: Db): Promise<Decision> => {
          // a statement of its own, so the counts below take their snapshot after the lock is held (READ COMMITTED);
          // the key is per user because an all-servers limit counts across servers
          await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`regulait.mcp-rate:${userId}`}, 0))`);
          const recounted = [];
          for (const l of limitsWithCounts) recounted.push({ ...l, currentCount: await liveRateLimitCount(tx, userId, serverId, l) });
          return withAgentResponse(evaluateWith(servedARules, recounted, servedScopeRules, approvedApprovalId), abacDecision?.response);
        };
  return {
    decision,
    rateRecheck,
    approvedApprovalId,
    argumentsDigest,
    approvalScope,
    contextDigest,
    policyEpoch,
    killSwitch: killSwitchState(resolvedPosture),
    retiredApprovals,
    matchedApprovalRuleIds: matchedARules.map((r) => r.id),
    ...(candidateDecision ? { candidateDecision } : {}),
    ...(replayIndeterminate ? { replayIndeterminate } : {}),
  };
}

/** AER-039 — the execution-relevant identity of an MCP upstream, from its row */
export function approvalTargetForServer(
  serverId: string,
  row: { url: string; allowPrivateRanges: boolean | null; admissionManifestDigest: string | null } | undefined,
): ApprovalTargetRef | null {
  if (!row) return null;
  return {
    kind: "mcp_server",
    serverId,
    url: row.url,
    allowPrivateRanges: row.allowPrivateRanges ?? null,
    admissionManifestDigest: row.admissionManifestDigest ?? null,
  };
}
