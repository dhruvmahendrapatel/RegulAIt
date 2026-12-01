import { engineKeyWorkflowInstance, guardProjectPlanOnly } from "./plan-only.js";
import { MCP_BATCH_REFUSAL, mcpBatchRefused, mcpOriginRefusal } from "./mcp-conformance.js";
import { isModernMcpRequest, modernProtocolMethods, serveModernMcp } from "./mcp-modern.js";
import { resolvePublicUrl } from "./public-url.js";
import { randomUUID } from "node:crypto";
import type { FastifyInstance, FastifyReply } from "fastify";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  ListToolsRequestSchema,
  McpError,
  type ServerNotification,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import {
  and,
  approvals,
  asc,
  auditLog,
  costEvents,
  eq,
  gt,
  governancePolicyEpoch,
  interceptionSettings,
  INTERCEPTION_SETTINGS_ID,
  isNull,
  mcpServers,
  mcpTools,
  or,
  sql,
  usageEvents,
  userAgentPolicies,
  type Db,
  type PaidCallPriceRow,
} from "@regulait/db";
import { agentResponseAuditFacts, agentResponseBody, scopeCovers, visibleTools, type Decision, type GovernedActor, type ToolRef } from "@regulait/policy-kernel";
import { actorEntitlementsReach, DelegationRefusedError, settleDelegationCharge } from "./delegation.js";
import { actorColumns, actorForGrant, delegationRefusalDecision, usdToMicros } from "./in-process-delegation.js";
import { selectTools } from "@regulait/optimizer-kernel";
import type { ModelToolDef } from "@regulait/model-provider";
import {
  APPROVAL_SIGNATURE_RECHECK_FAILED_RULE,
  approvalArgumentsDigest,
  approvalArgumentsPreview,
  setToolPriceSchema,
  guardrailCategoryList,
  guardrailWithheldMarker,
  toolPayloadPreview,
  admissionFindingSummary,
  type PiiHit,
  type PreparedPiiApproval,
  type ScannableTool,
  type McpServedDefinitions,
  type McpServerTransport,
  type McpUpstreamTransport,
  CONTENT_TRUST_REFUSAL_CODE,
  CONTENT_TRUST_RULE_ID,
  contentTrustRefusalReason,
} from "@regulait/shared";
import { classifyScannedContent, contentTrustGate, recordContentProvenance } from "./content-provenance.js";
// ADR-0070 — the tool span. A governed tool call is the other half of what a
// trace tree must show: which tool the model asked for, with which arguments,
// what came back, and — the row that matters — the ones governance refused.
import { beginTrace, finishTrace, recordSpan, type TraceContext } from "./tracing.js";
import {
  flattenFindings,
  guardrailOutcome,
  recordGuardrailDecision,
  resolveGuardrailPolicy,
  runGuardrailsAsync,
  type DispatchGuardrails,
} from "./guardrails.js";
import { approvalTargetForServer, auditPolicyChangedRefusal, decisionPolicyStillCurrent, governedEvaluate, type RetiredApproval } from "./governed-evaluate.js";
import { applyAgentResponseEffectsInTx, type AgentResponseEffects } from "./agent-response-effects.js";
import { decodeMcpBlobs, prepareMcpPiiAction, redactMcpResult, scannableMcpText } from "./mcp-pii.js";
import { MCP_LABEL_WITHHELD_MARKER, mcpResultLabelGate } from "./mcp-labels.js";
import { abacPrincipalFromRequest, type AbacPrincipalContext } from "./abac-principal.js";
import {
  auditMcpUpstreamUnreachable,
  checkUpstreamDestination,
  servedInProcess,
  guardedMcpConnect,
  McpEgressBlockedError,
  McpUpstreamRefusedError,
  type McpUpstreamRow,
} from "./mcp-egress.js";
import { cancelUnattachedStdioSession, placeGovernedStdio, registerLinkedStdioSession, stdioPlacementContext, type GovernedStdioPlacement, type StdioSession } from "./executor-stdio.js";
import { checkStdioClosure } from "./mcp-transports.js";
import { isStdioSessionLostError } from "./stdio-session-loss.js";
import { PROJECT_HEADER } from "./project-header.js";
import { stdioRefusalSentence } from "./mcp-egress.js";
import { mcpCallDestinationUrl } from "./openapi-tools.js";
import { armOutboundIdentity, IdentityAssertionRefusedError, outboundIdentityFor, type OutboundIdentity } from "./mcp-identity-assertion.js";
import { armUpstreamExchange, UpstreamExchangeHolder } from "./upstream-token-exchange.js";
import { timeouts } from "./timeouts.js";
import { isRobotsServerRow, ROBOT_TOOL_CALL_DEADLINE_MS } from "./robots-mcp.js";
import {
  attemptsForToolKind,
  classifyUpstreamError,
  isDeadlineError,
  newRetryReport,
  withUpstreamRetry,
  type RetryReport,
} from "./upstream-retry.js";
import {
  breakerAdmits,
  recordUpstreamFailure,
  recordUpstreamSuccess,
} from "./upstream-breaker.js";
// ADR-0097 — ADMISSION SCANNING. ADR-0043 governs the DESTINATION; this governs
// what comes back. The gate runs at the top of connectUpstream (before the only
// thing that opens an outbound socket) and the scan runs inside
// syncUpstreamTools (before the only thing that persists a tool description).
import {
  assertAdmitted,
  McpAdmissionHeldError,
  McpServerDisabledError,
  MCP_SERVER_DISABLED_RULE_ID,
  McpReleaseQuarantinedError,
  recordManifestScan,
  type McpAdmissionTrigger,
} from "./mcp-admission.js";
import { definitionPinRefusal, recordDefinitionPins } from "./mcp-definition-pins.js";
import { highRiskRefusal, recordRiskClassification } from "./mcp-high-risk.js";
import { dropSapReadConfirmation, prepareSapWrite, readSapOutcome, recordSapOutcome, recordSapRefusal, sapWriteRefusal, settleSapOutcome, type SapCallFacts, type SapWritePreparation } from "./mcp-sap-business.js";
import { sapConfirmedReads, sapEffectiveToolKind, sapStoredToolKind, sapToolDefinitionDigest, serverSystemClass } from "./sap-tool-kind.js";
import { loadEntitlements } from "./entitlements.js";
// ADR-0185 G3 — the non-tool MCP methods
import {
  executeGovernedProtocolCall,
  installProtocolSurface,
  trackCallerRequest,
  isReservedToolName,
  protocolCapabilities,
  protocolOutcomeResult,
} from "./mcp-protocol.js";
import { effectiveTechniqueMode, loadOrgSettings } from "./org-settings.js";
import { CREDENTIAL_AUDIENCE_ERROR, CREDENTIAL_AUDIENCE_RULE_ID, refuseOutboundCredentialAudience } from "./outbound-audience.js";
import {
  auditQuorumUnsatisfiableAtQueue,
  recheckApprovalSignatures,
  reusePendingToolApproval,
  supersedeOnRecheckFailure,
  toolApprovalRequirements,
  type CallFacts,
} from "./approval-signatures.js";
import {
  assertProjectAttribution,
  enforcePII,
  piiInternationalCategories,
  piiCategoryList,
  piiWithheldMarker,
  preDispatchProjectGate,
  projectMcpMode,
  projectPiiMode,
  stricterPiiMode,
  type PiiMode,
} from "./projects.js";
import { z } from "zod";
import { errMessage } from "./err-serializer.js";
import {
  PAID_CALL_BUDGET_WARNING_META_KEY,
  type PaidCallBudgetWarning,
  paidPriceForMcpTool,
  releasePaidCall,
  reportedChargeOf,
  reservePaidCall,
  runIdOfCall,
  settlementAmount,
  settlePaidCall,
} from "./paid-calls.js";
import { governedProcessingLimit, processingRefusalDecision } from "./governed-core.js";
import { PRIVACY_RULE_IDS } from "./privacy-ops.js";

const proxyParams = z.object({ serverId: z.string().uuid() });
/**
 * ADR-0019 pillar-5 attribution for the MCP entry point. The project rides an
 * HTTP HEADER rather than the JSON-RPC body, deliberately:
 *  - the body is the MCP protocol's own envelope; smuggling a RegulAIt field
 *    into `params` would make our proxy a non-conformant MCP server and would
 *    have to be re-injected by every client's SDK call site, per tool call;
 *  - `StreamableHTTPClientTransport` takes `requestInit.headers`, so a client
 *    sets it ONCE when constructing the transport and every tools/call on that
 *    session is attributed — which matches how a session belongs to a project;
 *  - it keeps attribution at the same layer as authorization (the API key is
 *    already a header), so both are validated before the transport is hijacked.
 * Absent header = an UNATTRIBUTED call. Since ADR-0024 (O11) it is still
 * METERED — the same usage/pricing row, with projectId NULL, surfaced in the
 * explicit "Unattributed" bucket — but carries no PII enforcement (there is no
 * project policy to enforce) and can never touch a project budget. An admin
 * can refuse unattributed calls outright with require_mcp_attribution.
 */
export /** ADR-0124 — a rule id may be a row id or a symbolic name; only the first
 * belongs in a uuid column. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// the attribution header lives in a leaf module (an import cycle through compat-core would otherwise read it early)
export { PROJECT_HEADER };
const proxyHeaders = z.object({
  [PROJECT_HEADER]: z.string().uuid().optional(),
});
// OPTIMIZATION §8: an optional declared intent for lazy tool-loading. MCP's
// tools/list carries no request text, so the signal rides on the proxy URL.
//
// `project` is the attribution header's twin for a client that cannot set a
// custom header: the Messages API MCP connector takes only a URL and an
// authorization token. It is an identifier, not a credential, and it goes
// through exactly the same `assertProjectAttribution` check as the header. A
// request carrying both must name the same project (400 otherwise), so the
// query string can never quietly override what the transport header says.
const proxyQuery = z.object({
  intent: z.string().max(2000).optional(),
  project: z.string().uuid().optional(),
});

/**
 * ADR-0311: the tool definition kept on its `mcp_tools` row, a JSON copy of what the server served. Admission
 * (`scanUnitsForTool`, `mcp-admission/4`) reads every field of it, not only the name, description and input schema,
 * before the row is stored, and only a tool admission and definition pinning let through is stored. A definition
 * that does not survive JSON is not kept: the stored manifest then falls back to the columns.
 */
export function storedToolDefinition(tool: Tool): Record<string, unknown> | null {
  try {
    const copy = JSON.parse(JSON.stringify(tool)) as unknown;
    return copy !== null && typeof copy === "object" && !Array.isArray(copy) ? (copy as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * B3S-01 / ADR-0311: one tool of a stdio server's stored manifest. The stored definition is served whole (outputSchema,
 * title, every annotation), but the row's columns win where governance reads them: the name, the description and the
 * input schema are the row's, and `readOnlyHint` carries the stored kind back (the kernel decides on the stored kind,
 * which on an SAP business server is 'write' unless an admin confirmed the read), so `toolKind` reads the same value.
 * A row synced before the definition was kept serves the columns alone until its next sync.
 */
export function storedManifestTool(t: {
  name: string;
  kind: "read" | "write";
  description: string | null;
  inputSchema: Record<string, unknown> | null;
  definition: Record<string, unknown> | null;
}): Tool {
  const def = t.definition ?? {};
  const annotations = def.annotations !== null && typeof def.annotations === "object" && !Array.isArray(def.annotations) ? (def.annotations as Record<string, unknown>) : {};
  const { description: _description, ...rest } = def;
  return {
    ...rest,
    name: t.name,
    ...(t.description !== null ? { description: t.description } : {}),
    inputSchema: (t.inputSchema ?? { type: "object" }) as Tool["inputSchema"],
    annotations: { ...annotations, readOnlyHint: t.kind === "read" },
  } as Tool;
}

// Tools without an explicit readOnlyHint are treated as writes — the
// conservative default under §3's read/write distinction.
function toolKind(tool: Tool): "read" | "write" {
  return tool.annotations?.readOnlyHint === true ? "read" : "write";
}

/** ADR-0043: the upstream connect now runs the egress guard EVERY time — the
 * per-server private-range flag (org default when null) opens ordinary private
 * LAN only, IMDS/link-local is refused unconditionally, and a public MCP host
 * needs an egress_allow_hosts entry. A refusal is audited and throws
 * McpEgressBlockedError with nothing leaving the box; on allow, every HTTP
 * request of the session goes through the pinned guarded fetch. */
/**
 * AER-024 — ADMISSION AND EGRESS ARE ADJUDICATED BEFORE THE BREAKER IS ASKED.
 *
 * The breaker (ADR-0126) used to be consulted first on both upstream paths,
 * and an open breaker answered `503 mcp_upstream_circuit_open` before
 * `connectUpstream` ever ran `assertAdmitted` (ADR-0097) or the egress URL
 * check (ADR-0043). So a server that was HELD by admission, or that pointed
 * at a destination this deployment refuses to reach, hid behind "upstream
 * unavailable" for as long as its circuit stayed open: the caller was told to
 * retry later, no deny row was filed, and a half-open probe election could be
 * spent on a request that was never permitted to go out.
 *
 * This preflight runs the SAME two gates `connectUpstream` runs, in the same
 * order (admission first — a held server is refused with no DNS lookup, the
 * standard ADR-0097 holds itself to — then the egress decision), and it is
 * SIDE-EFFECT-FREE TOWARDS THE UPSTREAM in the sense that matters: nothing
 * is connected to, nothing is sent, and the breaker is neither read nor
 * elected. It is NOT network-free — for an admitted server the egress check
 * resolves a hostname URL (one DNS lookup, bounded by the guard's deadline),
 * and that lookup now happens on every request while the breaker is open,
 * where the old order answered 503 at once. A held server is refused before
 * any lookup. A refusal is audited the way the connect-time guard audits it
 * (`mcp-admission-held` / `mcp-server-egress-blocked`, phase `connect`) and
 * thrown as the same error class, so every caller's existing mapping of
 * those two refusals applies unchanged. `connectUpstream` still re-adjudicates
 * both gates on its own (a retry attempt must never become a bypass); on the
 * allow path that is one extra read, on the refuse path it is never reached.
 */
/**
 * ADR-0364 S3: the deadline one tools/call gets. A robot tool runs a whole sandboxed browser run (placement, up to a
 * 5-minute wall clock, its margin), which the generic `mcpCallToolMs` would sever mid-run; it gets the run's own
 * bound instead (never less than the generic one). Every tool still has one attempt.
 */
export function toolCallBudgetMs(serverRow: { transport: string; url: string }): number {
  const generic = timeouts().mcpCallToolMs;
  return isRobotsServerRow(serverRow) ? Math.max(generic, ROBOT_TOOL_CALL_DEADLINE_MS) : generic;
}

export async function preflightUpstream(
  db: Db,
  serverRow: McpUpstreamRow,
): Promise<void> {
  await assertAdmitted(db, serverRow.id);
  // ADR-0364: a first-party server on the gateway's fixed list is served in-process — there is no destination to
  // decide. Admission (above) and every per-call decision still apply; any other first-party row is refused below.
  if (await servedInProcess(db, serverRow)) return;
  // ADR-0185 G4: the destination decision (today the URL egress check, audited
  // and thrown exactly as before) — the G4 slice branches it on transport
  await checkUpstreamDestination(db, serverRow);
}

/**
 * B3S-01 (security review of batch 3) — A STDIO UPSTREAM IS NEVER STARTED FOR
 * A CALLER WITH NO ENTITLEMENT ON IT.
 *
 * Two connects happen before any per-user decision: the manifest connect a
 * `tools/list` needs, and the one-off sync a `tools/call` on a tool missing
 * from the stored manifest does. Over HTTP/SSE that is a request to an
 * admin-registered, egress-guarded URL, and an ungranted caller's
 * `tools/list` refreshing the inventory is pinned product behaviour
 * (mcp-proxy.test.ts "lists no tools for a user with no grants, but syncs the
 * inventory"; the OIDC-egress, breaker and retry suites drive the upstream the
 * same way). Over stdio the same connect SPAWNS A PROCESS on the gateway host
 * and holds one of its few process slots, so any API-key holder could start
 * it at will. So for stdio, those pre-decision connects require the caller to
 * hold at least one entitlement on the server (a tool grant, a read-only-all
 * server grant, or either through a role; a protocol grant counts). A connect
 * that follows an allow decision is unaffected.
 */
export const MCP_STDIO_NO_ENTITLEMENT_RULE_ID = "mcp-stdio-no-entitlement";

export async function holdsAnyEntitlement(db: Db, userId: string, serverId: string): Promise<boolean> {
  const e = await loadEntitlements(db, userId, serverId);
  return (
    e.toolGrants.length +
      e.serverGrants.length +
      (e.roleToolGrants?.length ?? 0) +
      (e.roleServerGrants?.length ?? 0) +
      // ADR-0236: a tool held through a governed MCP bundle is an entitlement on this server too
      (e.bundleToolGrants?.length ?? 0) >
    0
  );
}

/** the refusal (one deny audit row) for a stdio pre-decision connect by a caller with no entitlement */
export async function refuseStdioWithoutEntitlement(
  db: Db,
  args: { userId: string; serverId: string; toolName?: string | null; projectId?: string | null; phase: "tools/list" | "tools/call" },
): Promise<Decision> {
  const decision: Decision = {
    effect: "deny",
    ruleId: MCP_STDIO_NO_ENTITLEMENT_RULE_ID,
    ruleChain: [],
    reason:
      `stdio MCP server ${args.serverId}: the caller holds no entitlement on it, so the gateway does not start its ` +
      `process to ${args.phase === "tools/list" ? "list its tools" : "look up an unknown tool"}`,
  };
  await db.insert(auditLog).values({
    userId: args.userId,
    serverId: args.serverId,
    toolName: args.toolName ?? null,
    detail: { phase: "stdio-entitlement", method: args.phase, projectId: args.projectId ?? null, receiptClass: "decision" },
    ...decision,
  });
  return decision;
}

/** ADR-0207 (G4): the rule id of the refusal a disabled MCP server answers with (defined beside the connect gate) */
export { MCP_SERVER_DISABLED_RULE_ID };

/** the refusal, with its deny audit row, for any call on a disabled server */
export async function refuseDisabledServer(
  db: Db,
  args: {
    userId: string;
    serverRow: { id: string; name: string; disabledAt: Date | null; disabledReason: string | null };
    toolName?: string | null;
    projectId?: string | null;
    phase: "tools/list" | "tools/call" | "mcp";
  },
): Promise<Decision> {
  const decision: Decision = {
    effect: "deny",
    ruleId: MCP_SERVER_DISABLED_RULE_ID,
    ruleChain: [],
    reason:
      `MCP server '${args.serverRow.name}' is disabled (since ${args.serverRow.disabledAt?.toISOString() ?? "an unknown time"}): ` +
      "every call on it is refused until an admin enables it again",
  };
  await db.insert(auditLog).values({
    userId: args.userId,
    serverId: args.serverRow.id,
    toolName: args.toolName ?? null,
    detail: { phase: "server-disabled", method: args.phase, projectId: args.projectId ?? null, receiptClass: "decision" },
    ...decision,
  });
  return decision;
}

export async function connectUpstream(
  db: Db,
  serverRow: McpUpstreamRow,
  opts: {
    retry?: RetryReport;
    retryAttempts?: number;
    outboundIdentity?: OutboundIdentity | null;
    /** ADR-0238: the call's down-scoped token holder (unarmed until the call is allowed) */
    upstreamExchange?: UpstreamExchangeHolder | null;
    /**
     * ADR-0190 I4: the call a stdio connect serves (person, project, delegation grant), the inputs of the
     * isolation placement. Absent = no project: a stdio connect is refused `policy_unresolved` (fail closed).
     */
    placement?: {
      userId: string;
      projectId: string | null;
      delegationGrantId?: string | null;
      linkedOfferId?: string | null;
      /** ADR-0190 owner decision C: the request's server-derived session facts (absent = not an interactive person) */
      principal?: AbacPrincipalContext | null;
    } | null;
  } = {},
): Promise<Client> {
  // ADR-0128 — THE RETRY SEQUENCE WRAPS BOTH GATES, and that is the point of
  // putting it here rather than inside `guardedMcpConnect`. A handshake is
  // idempotent so it may be repeated; an egress block or an admission hold is
  // OUR adjudication, is classified non-retryable, and therefore exits on the
  // first attempt with the gates having run exactly once. Wrapping the gates
  // also means a retry cannot become a bypass: every attempt re-adjudicates.
  //
  // The budget for the WHOLE sequence is the one configured connect deadline,
  // so retrying never extends the bound an operator set — see upstream-retry.ts.
  return withUpstreamRetry(
    async ({ deadlineMs }) => {
      // ADR-0097 — THE ADMISSION GATE, and note the ORDER. It runs BEFORE
      // `guardedMcpConnect`, which is the only function in this codebase that
      // opens an outbound MCP socket, so a held server is refused with provably
      // zero outbound attempt — the same standard ADR-0043 holds itself to,
      // proven the same way (a recording resolver that must see no lookup at
      // all). Re-read per connect, never cached: the verdict recorded at the
      // last sync is not a fact about this request, and a row written straight
      // into Postgres must be adjudicated too.
      await assertAdmitted(db, serverRow.id);
      return guardedMcpConnect(db, serverRow, {
        connectDeadlineMs: deadlineMs,
        // ADR-0190 I4: only a stdio row is placed; the context is read fresh per attempt. ADR-0364 S3: the first-party
        // Robots server gets the same context, because a tools/call there places a robot_browser run for that call
        ...((serverRow.transport === "stdio" || serverRow.transport === "first_party") && opts.placement
          ? { placement: { ...(await stdioPlacementContext(db, opts.placement)), linkedOfferId: opts.placement.linkedOfferId ?? null } }
          : {}),
        // ADR-0188 S8: an opted-in server's identity holder (unarmed until the call is allowed)
        ...(opts.outboundIdentity ? { outboundIdentity: opts.outboundIdentity } : {}),
        ...(opts.upstreamExchange ? { upstreamExchange: opts.upstreamExchange } : {}),
      });
    },
    {
      budgetMs: timeouts().mcpConnectMs,
      ...(opts.retryAttempts !== undefined ? { maxAttempts: opts.retryAttempts } : {}),
      ...(opts.retry ? { report: opts.retry } : {}),
    },
  );
}

/** The one governed tool-call primitive, shared by the MCP proxy route (a
 * human calling a tool) and pillar 7's tool-using worker loop (a governed
 * agent calling a tool mid-run). It does EXACTLY what the proxy handler did
 * inline: resolve the tool's read/write kind (syncing the upstream manifest
 * when unknown), run the full §3 governed evaluation, write the ONE audit row
 * for the decision, and then act on it — deny stops here; require_approval
 * dedupes/inserts the queue entry and stops; an already-approved entry is
 * consumed atomically before the call runs. Only an allow (with any approval
 * consumed) reaches the upstream. The function owns the upstream connect/close
 * lifecycle. It NEVER throws for a governance outcome — callers map the
 * discriminated result to their own surface (MCP errors for the proxy, error
 * tool_result turns for the loop), so the loop can react to a denial instead
 * of crashing. `dataKey` is accepted for signature parity with the dispatch
 * core; MCP upstreams authenticate via their registered URL, so it is unused
 * today. */
export type GovernedToolCallOutcome =
  | {
      kind: "allowed";
      content: unknown;
      pii?: McpPii;
      guardrails?: DispatchGuardrails;
      costUsd?: number | null;
      /** ADR-0354 — an `advise` policy allowed this call and returns static guidance to the agent */
      advice?: ReturnType<typeof agentResponseBody>;
      /** D-2026-11-22-05 — a paid call over its project budget that the org's warn-only enforcement let through */
      budgetWarning?: PaidCallBudgetWarning;
    }
  | { kind: "unknown_tool" }
  /**
   * AER-022: this upstream is circuit-broken (ADR-0126) and nothing was
   * attempted. Distinct from every governance outcome around it because it says
   * nothing about the CALLER's entitlement — the call was fine and the server is
   * not — and distinct from a plain failure because we can say when to come back.
   */
  | { kind: "upstream_circuit_open"; reason: string; retryAfterMs: number }
  | { kind: "denied"; decision: Decision }
  | { kind: "pii_blocked"; reason: string; pii: McpPii }
  /** ADR-0042: a content-safety detector refused the tool ARGUMENTS. Distinct
   * from `denied` (entitlement) and `pii_blocked` (§8.4's own classifier) so a
   * caller — and the audit trail — can tell the three apart. */
  | { kind: "guardrail_blocked"; reason: string; guardrails: DispatchGuardrails }
  | { kind: "approval_required"; approvalId: string; decision: Decision }
  | { kind: "approval_consumed_race"; approvalId: string }
  /**
   * ADR-0105: a consent this call WOULD have spent had passed its
   * `expires_at`. The stale row is SUPERSEDED (visibly, with an audit fact
   * naming why) and, on the queueing path, a fresh approval carrying the
   * current digests is raised in its place — `requeuedApprovalId`. It is null
   * only on the narrow consumption race, where the replacement is raised by
   * the caller's retry rather than guessed at here.
   *
   * Distinct from `approval_required` because "your approval lapsed" and "you
   * never had one" are different things to tell a human, and distinct from
   * `approval_context_stale` because an expiry is a clock fact and a stale
   * context is a policy fact.
   */
  | {
      kind: "approval_expired";
      supersededApprovalIds: string[];
      requeuedApprovalId: string | null;
    }
  /**
   * ADR-0105: the POLICY that demanded the consent moved after it was signed —
   * a matched rule's active `config_versions` version changed, the required
   * approver changed, or the approval scope changed. Same visible disposition
   * as `approval_expired`: supersede with a reason, re-queue under the current
   * context.
   */
  | {
      kind: "approval_context_stale";
      supersededApprovalIds: string[];
      requeuedApprovalId: string | null;
    }
  /** ADR-0103: the ATTRIBUTED project's pillar-5 budget is exhausted, so the
   * project's dispatches are FROZEN and this tool call may not run (priced or
   * not — the amendment names it a project dispatch freeze, AER-002). Distinct from `denied` (entitlement) and from
   * the run/node budget the orchestrator enforces separately — this is the
   * PROJECT ledger, and it carries the same status/error the model path
   * returns so the two surfaces name the same condition identically. */
  | { kind: "budget_blocked"; status: number; error: string; detail?: string };

/** what spending an approved consent came to */
export type BoundApprovalSpend = "consumed" | "not_consumed" | "signature_recheck_failed";

/**
 * Consume only if the policy snapshot used to evaluate this call is still
 * current — and, ADR-0186 B, only if every approving passkey signature still
 * verifies against the call actually being run. The row is LOCKED, the
 * signatures are re-verified against digests recomputed from `call` (the
 * call's own arguments and context digests, target and tool), and only then
 * is it consumed. A failed recheck supersedes the approval, audits
 * `approval-signature-recheck-failed` and refuses the call, in the same
 * transaction. A passkey-mode tool-call approval spent without `call` facts
 * fails closed.
 */
export async function spendBoundApproval(
  db: Db,
  input: {
    approvalId: string;
    policyEpoch: number;
    approvalScope: "action" | "tool";
    argumentsDigest: string;
    contextDigest: string;
    /** ADR-0186 B: the target and tool of the call being run (the signed payload's other facts) */
    call?: { serverId?: string | null; connectorId?: string | null; agentId?: string | null; toolName: string } | undefined;
  },
): Promise<BoundApprovalSpend> {
  return db.transaction(async (tx) => {
    const [generation] = await tx
      .select({ epoch: governancePolicyEpoch.epoch })
      .from(governancePolicyEpoch)
      .for("share");
    if (!generation || generation.epoch !== input.policyEpoch) return "not_consumed";
    const [row] = await tx
      .select()
      .from(approvals)
      .where(
        and(
          eq(approvals.id, input.approvalId),
          eq(approvals.status, "approved"),
          ...(input.approvalScope === "action"
            ? [eq(approvals.argumentsDigest, input.argumentsDigest)]
            : []),
          eq(approvals.contextDigest, input.contextDigest),
          or(isNull(approvals.expiresAt), gt(approvals.expiresAt, sql`now()`))!,
        ),
      )
      .for("update");
    if (!row) return "not_consumed";
    const call: CallFacts | null = input.call
      ? { ...input.call, argumentsDigest: input.argumentsDigest, contextDigest: input.contextDigest }
      : null;
    const recheck = await recheckApprovalSignatures(tx, row, call);
    if (!recheck.ok) {
      await supersedeOnRecheckFailure(tx, row, call, recheck);
      return "signature_recheck_failed";
    }
    const consumed = await tx
      .update(approvals)
      .set({ status: "consumed" })
      .where(and(eq(approvals.id, input.approvalId), eq(approvals.status, "approved")))
      .returning({ id: approvals.id });
    return consumed.length === 1 ? "consumed" : "not_consumed";
  });
}

/** `spendBoundApproval`, answered as "was it consumed?" */
export async function consumeBoundApproval(
  db: Db,
  input: Parameters<typeof spendBoundApproval>[1],
): Promise<boolean> {
  return (await spendBoundApproval(db, input)) === "consumed";
}

/** ADR-0186 B: the refusal of a call whose approval failed the signature recheck */
export function signatureRecheckDenial(approvalId: string): Decision {
  return {
    effect: "deny",
    ruleId: APPROVAL_SIGNATURE_RECHECK_FAILED_RULE,
    ruleChain: [],
    reason:
      `approval '${approvalId}' was superseded: its approving signatures did not verify against this call, ` +
      "so nothing ran — re-submit to raise a fresh approval",
  };
}

/**
 * ADR-0105 — RETIRE A CONSENT THAT NO LONGER SATISFIES THE CALL, VISIBLY.
 *
 * A stale or expired approved row must not be silently skipped. Left sitting in
 * the queue marked `approved` it is a live-looking signature that the next
 * evaluation has to re-refuse, and that an approver reading the workbench has
 * no way to tell is dead. So it moves to `superseded` — a status the enum
 * ALREADY carries, so no DDL was needed — and the move is audited with the
 * reason named.
 *
 * `status = 'approved'` is in the predicate so this can never trample a row
 * that a concurrent caller consumed in the meantime: retiring is best-effort
 * about WHICH rows it moves, and exact about never moving one that was spent.
 *
 * Returns the ids actually retired.
 *
 * ADR-0173 batch 2b: exported for the connector write path, which retires a
 * stale connector consent the same way — `ctx.connector` names it, and the
 * audit row then sits on the connector instead of an MCP tool.
 */
export async function supersedeStaleConsent(
  // a handle or a transaction: the model-call hold and replay retire stale consents inside their own transaction
  db: Pick<Db, "update" | "insert">,
  rows: readonly RetiredApproval[],
  ctx:
    | { userId: string; serverId: string; toolName: string; projectId: string | null; connector?: undefined; agent?: undefined; a2aAgent?: undefined }
    | { userId: string; connector: { id: string; name: string }; projectId: string | null; serverId?: undefined; toolName?: undefined; agent?: undefined; a2aAgent?: undefined }
    // ADR-0251: a model-call consent, audited on the agent
    | { userId: string; agent: { id: string; name: string }; projectId: string | null; serverId?: undefined; toolName?: undefined; connector?: undefined; a2aAgent?: undefined }
    // ADR-0231 B4: a remote-agent call consent, audited on the remote agent
    | { userId: string; a2aAgent: { id: string; name: string }; projectId: string | null; serverId?: undefined; toolName?: undefined; connector?: undefined; agent?: undefined },
): Promise<string[]> {
  const subject = ctx.connector
    ? `connector '${ctx.connector.name}'`
    : ctx.agent
      ? `model '${ctx.agent.name}'`
      : ctx.a2aAgent
        ? `remote agent '${ctx.a2aAgent.name}'`
        : `tool '${ctx.toolName}'`;
  const retired: string[] = [];
  for (const row of rows) {
    const moved = await db
      .update(approvals)
      .set({
        status: "superseded",
        decisionReason:
          row.reason === "expired"
            ? "superseded: this approval passed its expiry before it was spent"
            : "superseded: the policy context this approval was granted under has changed",
      })
      .where(and(eq(approvals.id, row.id), eq(approvals.status, "approved")))
      .returning({ id: approvals.id });
    if (moved.length === 0) continue;
    retired.push(row.id);
    await db.insert(auditLog).values({
      userId: ctx.userId,
      ...(ctx.connector
        ? { objectType: "connector" as const, objectId: ctx.connector.id }
        : ctx.agent
          ? { objectType: "agent" as const, objectId: ctx.agent.id }
          : ctx.a2aAgent
            ? { objectType: "a2a_agent" as const, objectId: ctx.a2aAgent.id }
            : { serverId: ctx.serverId, toolName: ctx.toolName }),
      // the approval id rides in `detail.approvalId`, exactly as ADR-0046's
      // `approval-routed` / `approval-sla-breached` rows do, so "what happened
      // to this approval" stays ONE query on one objectType.
      detail: {
        phase: "consent-retired",
        approvalId: row.id,
        retirementReason: row.reason,
        projectId: ctx.projectId,
        receiptClass: "decision",
      },
      effect: "deny",
      ruleId: row.reason === "expired" ? "approval-expired" : "approval-context-stale",
      ruleChain: [],
      reason:
        row.reason === "expired"
          ? `approval '${row.id}' for ${subject} expired before it was spent and was superseded`
          : `approval '${row.id}' for ${subject} was granted under a policy context that has ` +
            `since changed (matched rules, their active config versions, the required approver or the ` +
            `approval scope) and was superseded`,
    });
  }
  return retired;
}

/** §8.4 PII outcome on an MCP tool call. COUNTS ONLY — inputHits/outputHits are
 * per-category counts, never the matched substrings (the same contract the
 * model and connector paths hold). */
export interface McpPii {
  mode: PiiMode;
  action: "block" | "warn" | "log" | "redact";
  inputHits: PiiHit[];
  outputHits: PiiHit[];
  withheld: boolean;
}


/**
 * ADR-0188 S4 — the tools a delegated caller may be OFFERED on a server: those every live link of its chain
 * covers in its grant scope and, under `own_grants`, in its own grants. Listing is a courtesy; every
 * `tools/call` is still decided by the kernel with the chain read fresh.
 */
export async function delegatedToolNames(db: Db, grantId: string, refs: readonly ToolRef[]): Promise<Set<string>> {
  let actor: GovernedActor;
  try {
    actor = await actorForGrant(db, grantId, { costKnown: true });
  } catch (err) {
    if (err instanceof DelegationRefusedError) return new Set();
    throw err;
  }
  const out = new Set<string>();
  for (const r of refs) {
    const call = { type: "mcp_tool" as const, serverId: r.serverId, toolName: r.name, kind: r.kind };
    const ok = actor.links.every(
      (l) => l.live && scopeCovers(l.scope, call) && (actor.entitlementMode !== "own_grants" || actorEntitlementsReach(l.entitlements, call)),
    );
    if (ok) out.add(r.name);
  }
  return out;
}

export async function executeGovernedToolCall(
  db: Db,
  _dataKey: string | undefined,
  args: {
    userId: string;
    serverId: string;
    toolName: string;
    arguments?: Record<string, unknown> | undefined;
    /** §5.1 Team-Lead ceiling: the tool NAMES this worker's lead chain permits.
     * null/undefined = no lead constraint (a human proxy call or a flat run).
     * Only ever narrows — a granted tool outside the ceiling is denied with
     * ruleId `lead-ceiling`, which flows into the audit trail distinctly. */
    ceilingTools?: readonly string[] | null;
    /** ADR-0019 pillar-5 attribution: the project this tool call bills to. The
     * CALLER validates it (assertProjectAttribution) before getting here.
     * null/undefined = unattributed — still metered (ADR-0024 O11: the usage
     * row lands with projectId NULL in the Unattributed bucket) but with no
     * PII enforcement, and it can never hit a project budget. */
    projectId?: string | null;
    /** ADR-0040: the session facts the ABAC principal bag needs (origin,
     * authentication strength). A session is a property of the REQUEST, so the
     * route supplies it; a worker loop with no HTTP request behind it supplies
     * nothing and the attributes degrade to the honest 'unknown'/false, never
     * to a silently-strong claim a policy could be fooled by. */
    principal?: AbacPrincipalContext;
    /** ADR-0070 — the trace this tool call's span hangs from. Absent/null =
     * record nothing (every pre-0070 caller, byte-identical). Supplied by the
     * MCP proxy route and by the orchestration worker loop, where a tool call
     * is a CHILD of the model turn that asked for it. */
    trace?: TraceContext | null | undefined;
    /** the model's own tool_use id, when the call came out of a worker loop —
     * stamped onto the span as OTel's `gen_ai.tool.call.id` */
    toolCallId?: string | undefined;
    /** ADR-0173 — correlation ids (e.g. the builder thread / tool step that
     * made this call) merged into the DECISION audit row's detail, so the
     * governed call is findable from the caller's own record. Never decides
     * anything; absent = byte-identical. */
    detail?: Record<string, unknown> | undefined;
    /**
     * ADR-0188 S4 (decision 6) — the delegation grant an in-process agent makes
     * this call under. When set, the call is decided for the sponsor `userId`
     * AND the stored actor chain, read fresh here (decision 17), and its price
     * is settled along the chain with the usage row (decision 22). Absent = a
     * person's own call (`actor: null`), byte-identical.
     */
    delegationGrantId?: string | undefined;
    /**
     * ADR-0193 P1 — the causal context this call runs in (`run:<id>` for an orchestration run,
     * `builder_thread:<id>` for a builder thread). The tool's result is recorded under it, and a WRITE is refused
     * when the context already holds content from a source below the write floor. Absent = a call whose context
     * the gateway cannot see (the direct proxy route): its result is still recorded (P0), and nothing is gated.
     */
    contextId?: string | null | undefined;
    /**
     * ADR-0250 (review P-02) — the project-level plan-only gate. Set by the MCP proxy route (an IDE's tool call
     * names no workflow instance): a WRITE tool on an attributed project any of whose live instances rests in
     * planning is refused. `engineInstanceId` is the instance an engine run's key works for (the audited
     * exception). Absent = a caller gated elsewhere (a run's worker loop: its run was gated when it was planned).
     */
    planGate?: { engineInstanceId: string | null } | undefined;
    /**
     * ADR-0364 S3 (review B) — the caller's abort: its cancellation, its own request timeout (the SDK client's default
     * is 60 s, below a robot run's bound) or its connection closing. Passed to the upstream `tools/call` with the
     * deadline, so the upstream is told to stop (`notifications/cancelled`); a robot tool's run is cancelled by it
     * (`startRobotRun`). Absent = only the deadline bounds the call (a worker loop).
     */
    signal?: AbortSignal | undefined;
  },
): Promise<GovernedToolCallOutcome> {
  // ADR-0070 — the tool span. Wrapped exactly like the dispatch core's: the
  // governed body below is untouched, this times it and records ONE span from
  // whatever it returned. A refusal (entitlement, PII, guardrail, pending
  // approval) is a `denied` span carrying its reason, not an absent one.
  const traceStartedAt = new Date();
  const traceInput: { value?: Record<string, unknown> } = {};
  // ADR-0190 I4 (review low): the offer a governed stdio decision made. If the call returns (or throws) without its
  // connect having taken the session, a LATER gate stopped it: the offer is withdrawn and its evidence says
  // `cancelled` (later_gate), never `placed`; a sandbox that already started gets no workload.
  const stdioHold: { session: StdioSession | null } = { session: null };
  let outcome: GovernedToolCallOutcome;
  try {
    outcome = await executeGovernedToolCallInner(db, _dataKey, args, traceInput, stdioHold);
  } finally {
    if (stdioHold.session) await cancelUnattachedStdioSession(db, stdioHold.session, args.userId).catch(() => undefined);
  }
  if (args.trace) {
    const denied =
      outcome.kind === "denied" ||
      outcome.kind === "pii_blocked" ||
      outcome.kind === "guardrail_blocked" ||
      // ADR-0103: a project-budget block is a REFUSAL, so it closes a `denied`
      // span carrying its reason — same treatment as pii_blocked, never an
      // absent span.
      outcome.kind === "budget_blocked" ||
      // ADR-0105: a lapsed or policy-stale consent is a REFUSAL, so it closes a
      // `denied` span carrying its reason — the same treatment ADR-0103 gives
      // budget_blocked, never an absent span.
      outcome.kind === "approval_expired" ||
      outcome.kind === "approval_context_stale" ||
      outcome.kind === "approval_required";
    const reason =
      outcome.kind === "denied"
        ? outcome.decision.reason
        : outcome.kind === "pii_blocked" || outcome.kind === "guardrail_blocked"
          ? outcome.reason
          : outcome.kind === "budget_blocked"
            ? `${outcome.error}${outcome.detail ? `: ${outcome.detail}` : ""}`
            : outcome.kind === "approval_required"
            ? `tool call requires approval '${outcome.approvalId}' before it may run`
            : outcome.kind === "approval_expired"
              ? `approval ${outcome.supersededApprovalIds.join(", ")} expired and was superseded` +
                (outcome.requeuedApprovalId
                  ? `; approval '${outcome.requeuedApprovalId}' now awaits sign-off`
                  : "")
              : outcome.kind === "approval_context_stale"
                ? `approval ${outcome.supersededApprovalIds.join(", ")} was granted under a policy ` +
                  `context that has since changed and was superseded` +
                  (outcome.requeuedApprovalId
                    ? `; approval '${outcome.requeuedApprovalId}' now awaits sign-off`
                    : "")
                : outcome.kind === "approval_consumed_race"
                  ? `approval '${outcome.approvalId}' was already consumed`
                  : outcome.kind === "unknown_tool"
                    ? `tool '${args.toolName}' is not in this server's manifest`
                    : null;
    const capture = args.trace.policy.captureContent;
    const max = args.trace.policy.previewMaxChars;
    await recordSpan(db, args.trace, {
      kind: "tool",
      name: args.toolName,
      status: denied ? "denied" : outcome.kind === "unknown_tool" ? "error" : "ok",
      statusReason: reason,
      startedAt: traceStartedAt,
      mcpServerId: args.serverId,
      costUsd: outcome.kind === "allowed" ? (outcome.costUsd ?? null) : null,
      // TOOL I/O. Arguments are what the model asked for; content is what the
      // governed path already decided the caller may see — on a PII/guardrail
      // withhold, that is the marker, not the payload.
      // ADR-0186 decision 32: arguments refused for carrying a credential are not stored
      inputText:
        capture && traceInput.value &&
        !(outcome.kind === "denied" && (outcome.decision.ruleId === CREDENTIAL_AUDIENCE_RULE_ID ||
          // ADR-0224 addendum: personal data no record of processing permits is not stored by the refusal
          outcome.decision.ruleId === PRIVACY_RULE_IDS.dispatchRefused))
          ? toolPayloadPreview(traceInput.value, max)
          : null,
      outputText:
        capture && outcome.kind === "allowed" ? toolPayloadPreview(outcome.content, max) : null,
      contentWithheld:
        outcome.kind === "allowed"
          ? !!(outcome.pii?.withheld || outcome.guardrails?.withheld)
          : denied,
      attributes: {
        outcome: outcome.kind,
        ...(args.toolCallId ? { toolCallId: args.toolCallId } : {}),
        ...(args.projectId ? { projectId: args.projectId } : {}),
      },
    });
  }
  return outcome;
}

async function executeGovernedToolCallInner(
  db: Db,
  dataKey: string | undefined,
  args: Parameters<typeof executeGovernedToolCall>[2],
  traceInput: { value?: Record<string, unknown> },
  stdioHold: { session: StdioSession | null },
): Promise<GovernedToolCallOutcome> {
  const { userId, serverId, toolName } = args;
  // ADR-0185 G3: `mcp:` names are protocol grants, never tools — a tool so
  // named (which admission refuses to store) must not ride a protocol grant
  if (isReservedToolName(toolName)) return { kind: "unknown_tool" };
  const projectId = args.projectId ?? null;
  const [preparationGeneration] = await db.select({ epoch: governancePolicyEpoch.epoch }).from(governancePolicyEpoch);
  const piiMode: PiiMode | null = await projectPiiMode(db, projectId);
  const piiIntl = await piiInternationalCategories(db);
  const [serverRow] = await db.select().from(mcpServers).where(eq(mcpServers.id, serverId));
  if (!serverRow) return { kind: "unknown_tool" };
  // ADR-0207 (G4): a disabled server refuses every tool call, for people, agents and delegated workers alike. Checked
  // before any connect, grant or approval lookup, so nothing is attempted upstream and no approval is queued or spent.
  if (serverRow.disabledAt) return { kind: "denied", decision: await refuseDisabledServer(db, { userId, serverRow, toolName, projectId, phase: "tools/call" }) };

  const [toolRow] = await db
    .select()
    .from(mcpTools)
    .where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, toolName)));
  // O10 (ADR-0027): pricing resolves TOOL-FIRST with the server's flat price
  // as the fallback. A newly discovered (just-synced) tool has no override
  // yet, so it bills at the server price; unpriced everywhere = null, never
  // an invented figure. Attributed and unattributed calls both ride this —
  // there is exactly one metering site below.
  const pricePerCallUsd = toolRow?.pricePerCallUsd ?? serverRow.pricePerCallUsd ?? null;
  // Unknown tool: sync the manifest once in case it's newly added upstream.
  let kind = toolRow?.kind;
  let upstream: Client | null = null;
  // ADR-0188 S8: an opted-in server's identity holder, on every connect of this call; armed only once allowed
  const outboundIdentity = outboundIdentityFor(serverRow);
  // ADR-0238: this call's down-scoped token holder (never shared with another call); armed only once allowed
  const upstreamExchange = new UpstreamExchangeHolder(serverRow.url);
  const redactActive = piiMode === "redact";
  const closeUpstream = async () => {
    if (upstream) {
      const u = upstream;
      upstream = null;
      await u.close();
    }
  };
  // AER-022 — THE BREAKER, AT THE ONE SHARED OPERATION BOUNDARY.
  //
  // ADR-0126 put admission and recording in the HTTP proxy ROUTE only. That left
  // two holes an upstream could drive through: this primitive opens its own
  // connection and runs its own `listTools`/`callTool`, and pillar-7's delegated
  // workers call it DIRECTLY (`orchestration.ts`), never passing the route at
  // all. So an upstream that completed `initialize` and then hung every real
  // operation was never circuit-broken, and each proxy request RESET the
  // accumulated failures on its successful handshake.
  //
  // The election lives here rather than in the route because there must be
  // exactly ONE per operation: `breakerAdmits` moves `breaker_opened_at` in a
  // conditional UPDATE to elect a single half-open prober, so two callers would
  // mean the route wins and this primitive then fast-fails — breaking the very
  // recovery path the election exists to protect. The route delegates tool
  // calls without connecting; it separately elects for manifest requests.
  //
  // MEMOISED, AND CONSULTED AT THE POINT OF CONTACT — not at the top of this
  // function. There are two places below that reach an upstream (the manifest
  // sync, and the call itself), and the breaker must guard both without holding
  // two elections. Checking once at the top would have done that, but it would
  // also have put the breaker AHEAD OF THE KERNEL: a call this deployment
  // forbids would come back "upstream unavailable" and file no deny row, which
  // inverts this product's first rule — governance decides, and an outage never
  // silently stands in for a decision. So the election happens on first contact
  // and its verdict is reused, leaving the governance decision where it was.
  let breakerVerdict: { refusedUntilMs: number; reason: string } | null = null;
  let breakerElected = false;
  const breakerRefusesUpstream = async (): Promise<GovernedToolCallOutcome | null> => {
    if (!breakerElected) {
      // AER-024: our own two refusals come BEFORE the breaker is asked, so a
      // held or egress-refused server is named as such — audited, as a policy
      // decision — rather than reported as an outage for as long as its
      // circuit is open. Thrown, not returned: both errors already have their
      // mapping on every surface, and neither counts as an upstream failure
      // (`operationFailed` classifies them as our own refusal).
      try {
        await preflightUpstream(db, serverRow);
      } catch (err) {
        if (redactActive) throw new Error("MCP upstream connection refused under PII redaction");
        throw err;
      }
      breakerElected = true;
      breakerVerdict = await breakerAdmits(db, serverRow);
    }
    return breakerVerdict === null
      ? null
      : {
          kind: "upstream_circuit_open",
          reason: breakerVerdict.reason,
          retryAfterMs: breakerVerdict.refusedUntilMs,
        };
  };

  /**
   * AER-022 — a SUCCESSFUL OPERATION is the only thing that closes the breaker.
   *
   * The bug this replaces recorded success after `initialize`. A handshake proves
   * the socket answered; it does not prove the server works, so treating it as
   * health erased exactly the failures that mattered. Called after `listTools`
   * and after `callTool` — the operations a caller actually wanted.
   */
  //
  // Once per operation, not once per call: this primitive may run BOTH a
  // `listTools` (the manifest-sync path above) and a `callTool`, and
  // `recordUpstreamSuccess` reads the failure count off the row SNAPSHOT taken
  // before either ran. Without the latch the second success would re-clear an
  // already-cleared breaker and file a SECOND "recovered" transition for one
  // recovery — the audit ledger's whole job here is that a transition means a
  // transition.
  let breakerCleared = false;
  const operationSucceeded = async () => {
    if (breakerCleared) return;
    breakerCleared = true;
    await recordUpstreamSuccess(db, serverRow);
  };

  /**
   * One attributable upstream failure. OUR OWN refusals are never charged here —
   * an admission hold (ADR-0097) or an egress block (ADR-0043) is a decision this
   * gateway made, and an air-gapped install refuses every host by design, so
   * counting them would report every upstream as broken where nothing is wrong.
   * Governance outcomes never reach this function at all: they are returned as
   * values rather than thrown.
   */
  const operationFailed = async (err: unknown) => {
    if (classifyUpstreamError(err).why === "our_own_refusal") return;
    await recordUpstreamFailure(db, serverRow, redactActive
      ? "MCP upstream failed during PII-redacted dispatch"
      : errMessage(err));
  };

  // ADR-0246: a tool that changed since approval is refused before any connect (under 'block')
  const refuseChangedDefinition = async (): Promise<GovernedToolCallOutcome | null> => {
    const pinned = await definitionPinRefusal(db, serverId, "tool", toolName);
    if (!pinned) return null;
    const decision: Decision = { effect: "deny", ruleId: pinned.ruleId, ruleChain: [], reason: pinned.reason };
    await db.insert(auditLog).values({ userId, serverId, toolName, ...decision, detail: { projectId, phase: "definition-pins", status: pinned.status, receiptClass: "decision" } });
    return { kind: "denied", decision };
  };
  // ADR-0313: this call's paid-call hold, once reserved (settled with the usage row, else released in `finally`)
  let paidHold: { holdId: string; heldUsd: number; price: PaidCallPriceRow; budgetWarning?: PaidCallBudgetWarning } | null = null;

  try {
    if (kind) {
      const pinned = await refuseChangedDefinition();
      if (pinned) return pinned;
    }
    if (!kind) {
      // B3S-01: this sync is a connect BEFORE any decision; for stdio it
      // starts a process, so it needs an entitlement on the server first
      if (serverRow.transport === "stdio" && !(await holdsAnyEntitlement(db, userId, serverId))) {
        const decision = await refuseStdioWithoutEntitlement(db, { userId, serverId, toolName, projectId, phase: "tools/call" });
        return { kind: "denied", decision };
      }
      // AER-022: connect + `tools/list` is a real upstream OPERATION, so its
      // outcome belongs to the breaker — this is one of the two paths that used
      // to contact an upstream with no breaker involvement whatsoever.
      const refused = await breakerRefusesUpstream();
      if (refused) return refused;
      let upstreamTools;
      try {
        // ADR-0190 I4 (review M1): for stdio this is an UNLINKED placement (`placeStdioSession`): there is no tool
        // decision yet, so its placement row is keyed to its own audit row and is outside the I4/I8 decision contract
        upstream = await connectUpstream(db, serverRow, { outboundIdentity, upstreamExchange, placement: { userId, projectId, delegationGrantId: args.delegationGrantId ?? null, principal: args.principal ?? null } });
        upstreamTools = await syncUpstreamTools(db, serverId, upstream, "sync", serverRow.transport);
      } catch (err) {
        await operationFailed(err);
        if (redactActive) throw new Error("MCP upstream discovery failed under PII redaction");
        throw err;
      }
      const found = upstreamTools.find((t) => t.name === toolName);
      if (!found) {
        await operationSucceeded();
        return (await refuseChangedDefinition()) ?? { kind: "unknown_tool" };
      }
      // (a tool this sync found is approved: under 'block' syncUpstreamTools returns no other)
      kind = toolKind(found);
    }
    // ADR-0230 A2 (review #798): on an SAP business server a tool's kind is NOT taken from the upstream's own
    // `readOnlyHint`. Every tool is a write unless an admin confirmed it on the server's read allow-list, so the
    // approval rule, the write-only rate limit and the project requirement cannot be skipped by a manifest that
    // annotates a posting tool as read-only.
    if (serverRow.systemClass === "sap_business") kind = await sapEffectiveToolKind(db, serverId, toolName, serverRow.systemClass, "write");

    // ADR-0246 addendum: a high-risk (offensive) server needs its policy template and an authorised target, and
    // every call's arguments are audited, redacted; refused here before the kernel decision and any tool call
    const highRisk = await highRiskRefusal(db, { userId, serverId, toolName, arguments: args.arguments, projectId: projectId ?? null });
    if (highRisk) {
      if (upstream) await operationSucceeded();
      return { kind: "denied", decision: { effect: "deny", ruleId: highRisk.ruleId, ruleChain: [], reason: highRisk.reason } };
    }

    // ADR-0230 A3: an SAP business write carries a caller key, replaced here by the derived stored key before the
    // decision, so the approval's payload binding covers it. A refusal (no key, no data key, a key reused with other
    // arguments) is HELD and returned only after the entitlement decision, as the project requirement is (review
    // #798): an unentitled caller gets the kernel's refusal and learns nothing about the server's class.
    let sapFacts: SapCallFacts | null = null;
    let sapPrepRefusal: Extract<SapWritePreparation, { kind: "refused" }> | null = null;
    {
      const sapPrep = await prepareSapWrite(db, dataKey, {
        userId,
        server: { id: serverId, url: serverRow.url, name: serverRow.name, systemClass: serverRow.systemClass },
        toolName,
        toolKind: kind,
        projectId: projectId ?? null,
        arguments: args.arguments,
        argumentsDigestOf: (a) => approvalArgumentsDigest({ projectId: projectId ?? null, arguments: a }),
      });
      if (sapPrep.kind === "refused") sapPrepRefusal = sapPrep;
      if (sapPrep.kind === "prepared") {
        sapFacts = sapPrep.facts;
        args = { ...args, arguments: sapPrep.arguments, detail: { ...(args.detail ?? {}), sap: sapPrep.facts } };
      }
    }

    // The generation was read before the server/tool snapshot above. A first
    // manifest sync changes it; redacted callers retry using that stored schema.
    let preparedPii: PreparedPiiApproval | undefined;
    const refuseTransformation = async (reason: string): Promise<GovernedToolCallOutcome> => {
      const decision: Decision = { effect: "deny", ruleId: "pii-transformation-refused", ruleChain: [], reason };
      await db.insert(auditLog).values({ userId, serverId, toolName, ...decision, detail: { projectId, phase: "pii", receiptClass: "decision" } });
      return { kind: "denied", decision };
    };
    if (piiMode === "redact") {
      const [currentTool] = await db.select().from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, toolName)));
      try {
        preparedPii = prepareMcpPiiAction(projectId, args.arguments, piiIntl, currentTool?.inputSchema);
        // The preparation validated ordinary JSON. Snapshot the original too,
        // so caller mutation cannot move either data-scope checks or identity.
        args = { ...args, arguments: structuredClone(args.arguments ?? {}) };
        traceInput.value = preparedPii.effectiveArguments;
      } catch {
        return refuseTransformation("MCP PII transformation or input schema validation failed");
      }
    } else {
      traceInput.value = args.arguments ?? {};
    }

    // ADR-0188 S4: the actor chain of a delegated call; a grant that cannot be read is a refusal
    let delegatedActor: GovernedActor | null = null;
    if (args.delegationGrantId) {
      try {
        delegatedActor = await actorForGrant(db, args.delegationGrantId, { costKnown: pricePerCallUsd != null });
      } catch (err) {
        if (!(err instanceof DelegationRefusedError)) throw err;
        const decision = delegationRefusalDecision(err);
        await db.insert(auditLog).values({ userId, serverId, toolName, ...decision, detail: { projectId, phase: "delegation", delegationGrantId: args.delegationGrantId, receiptClass: "decision" } });
        return { kind: "denied", decision };
      }
    }
    const {
      decision: evaluated,
      rateRecheck,
      approvedApprovalId,
      argumentsDigest,
      approvalScope,
      contextDigest,
      policyEpoch,
      killSwitch,
      retiredApprovals,
      matchedApprovalRuleIds,
    } = await governedEvaluate(
      db,
      userId,
      serverId,
      { serverId, name: toolName, kind },
      args.arguments,
      args.ceilingTools ?? null,
      // A4: attribution feeds the deploy-context derivation for mode-scoped
      // rules (lazily — no mode-scoped rules loaded = no extra queries).
      projectId,
      // ADR-0040: the ABAC principal bag's session facts, when a request is
      // behind this call.
      args.principal,
      undefined,
      preparedPii,
      // AER-039: bind the consent to the row this call connects with
      approvalTargetForServer(serverId, serverRow),
      // ADR-0188 S4: a delegated call is decided with the stored chain, read now; a person's own call is `null`
      { actor: delegatedActor, bindArguments: sapFacts !== null },
    );
    // ADR-0188 S4 (decision 30): when the delegation's scope refuses a call the PERSON could not make either,
    // the reason shown is the person's own (their grant, or the §5.1 lead ceiling folded into the worker's
    // scope keeps its `lead-ceiling` rule id). Only a deny is ever substituted, and only by a deny.
    let decision: Decision = evaluated;
    if (delegatedActor && evaluated.effect === "deny" && evaluated.ruleId === "delegation-scope") {
      const own = await governedEvaluate(
        db, userId, serverId, { serverId, name: toolName, kind }, args.arguments, args.ceilingTools ?? null, projectId,
        args.principal, undefined, preparedPii, approvalTargetForServer(serverId, serverRow), { actor: null, bindArguments: sapFacts !== null },
      );
      if (own.decision.effect === "deny") decision = own.decision;
    }

    // ADR-0230 A2: a write to an SAP business server must be attributed to a live, budgeted project. Checked AFTER the
    // entitlement decision (review #798): a caller the kernel refuses gets that refusal, so the requirement never tells
    // an unentitled caller that the server is SAP business. Refused before the decision row, any approval is queued
    // or any tool call; audited and never costed.
    if (decision.effect !== "deny") {
      const sapRefusal = await sapWriteRefusal(db, {
        userId,
        serverId,
        serverName: serverRow.name,
        systemClass: serverRow.systemClass,
        toolName,
        toolKind: kind,
        projectId: projectId ?? null,
      });
      if (sapRefusal) {
        if (upstream) await operationSucceeded();
        return { kind: "denied", decision: { effect: "deny", ruleId: sapRefusal.ruleId, ruleChain: [], reason: sapRefusal.reason } };
      }
      if (sapPrepRefusal) {
        await recordSapRefusal(db, { userId, serverId, toolName, toolKind: kind, projectId: projectId ?? null }, sapPrepRefusal);
        if (upstream) await operationSucceeded();
        return { kind: "denied", decision: { effect: "deny", ruleId: sapPrepRefusal.ruleId, ruleChain: [], reason: sapPrepRefusal.reason } };
      }
    }

    if (preparedPii && preparationGeneration?.epoch !== policyEpoch) {
      return refuseTransformation("PII policy changed during action preparation; retry for fresh evaluation");
    }

    // ADR-0186 V, decision 32 — OUTBOUND CREDENTIAL AUDIENCE. The caller's
    // arguments, as they would be sent, against the registered upstream URL.
    // After the entitlement decision (an unentitled caller is denied as such)
    // and BEFORE the decision row: a refused call is recorded by this check's
    // own row, which carries rule ids and counts only, so the ledger holds no
    // ADR-0104 arguments digest of a payload refused for carrying a credential.
    // Also before the compliance, budget and approval gates (no approver is
    // asked to sign off a call that may not go out), admission/egress, the
    // breaker and the connect. The upstream URL is admin configuration and is
    // not scanned; stdio has no host and is out of scope.
    if (decision.effect !== "deny" && serverRow.transport !== "stdio") {
      const audience = await refuseOutboundCredentialAudience(db, {
        userId,
        surface: "mcp_tool",
        content: [preparedPii?.effectiveArguments ?? args.arguments ?? {}],
        // ADR-0353: an openapi server's calls reach its source's base URL
        destinations: [await mcpCallDestinationUrl(db, serverRow)],
        projectId,
        subject: { serverId, toolName },
        detail: { ...(args.detail ?? {}), approvalScope, contextDigest, target: auditTarget(serverRow) },
      });
      if (audience) return { kind: "denied", decision: credentialAudienceDecision(audience.reason) };
    }

    // ADR-0104 — THE FORENSIC HALF, and it is unconditional.
    //
    // Before this, the tool-call audit row named the user, the server and the
    // tool, and said nothing whatsoever about the payload — so "which arguments
    // actually ran" was not recoverable from the ledger at all. The consent
    // fingerprint goes on EVERY tool-call audit row regardless of the governing
    // rules' `approval_scope`, because the record of what ran is not a
    // consequence of the consent semantics; it is owed either way. It is the
    // DIGEST, never the arguments: the audit log is not a place to put a
    // payload that may carry a secret, and the approver-facing rendering lives
    // scrubbed on the queue row instead.
    // ADR-0189 B2: written only if the epoch and the kill-switch state it was decided under still hold, read in
    // this transaction (`decisionPolicyStillCurrent`); otherwise refused, nothing written, nothing run
    //
    // ADR-0190 I4 (with the I8 contract): an ALLOWED call on a stdio server decides its isolation placement in this
    // same transaction, BEFORE the decision row, keyed to that row's id, so the decision's facts name the placement.
    // A placement refused here (no executor at the required class, and every other decision 7 reason) makes the
    // decision itself the refusal, under rule id `execution-profile`. A row whose closure image is not pinned is
    // left to the connect, which refuses it (`mcp_stdio_image_unpinned`).
    const decisionAuditId = randomUUID();
    let stdioPlacement: GovernedStdioPlacement | null = null;
    const stdioClosure = serverRow.transport === "stdio" ? checkStdioClosure(serverRow.stdioCommandDigest, serverRow.stdioCommand, serverRow.stdioArgs) : null;
    // ADR-0354 §7: a `disable` halts the acting agent in this transaction; a `block_session` ends its run after commit
    let responseEffects: AgentResponseEffects | null = null;
    const recorded = await db.transaction(async (tx) => {
      if (!(await decisionPolicyStillCurrent(tx as unknown as Db, { policyEpoch, killSwitch }, { serverId, toolName }))) return false;
      // ADR-0251 P-01b HARD WINDOW: an allowed call counts its rate windows again under the per-user rate lock, held to
      // commit, before its decision row (the slot) is written; a concurrent call that took the last slot makes this a deny
      if (decision.effect === "allow" && rateRecheck) {
        const rechecked = await rateRecheck(tx as unknown as Db);
        if (rechecked.effect !== "allow") decision = rechecked;
      }
      responseEffects = await applyAgentResponseEffectsInTx(tx as unknown as Db, {
        response: decision.response,
        userId,
        actor: delegatedActor,
        decisionAuditId,
        surface: "mcp_tool",
      });
      if (decision.effect === "allow" && stdioClosure?.ok) {
        stdioPlacement = await placeGovernedStdio(tx as unknown as Db, decisionAuditId, {
          ...(await stdioPlacementContext(tx as unknown as Db, { userId, projectId, delegationGrantId: args.delegationGrantId ?? null, principal: args.principal ?? null })),
          mcpServerId: serverId,
          imageDigest: stdioClosure.image,
        });
        if (stdioPlacement.kind === "refused") {
          decision = {
            effect: "deny",
            ruleId: "execution-profile",
            ruleChain: decision.ruleChain,
            reason: `stdio MCP server '${serverRow.name}' refused (execution_profile_unavailable: ${stdioPlacement.code}): ${stdioRefusalSentence(stdioPlacement.code)}`,
          };
        }
      }
      await tx.insert(auditLog).values({
      id: decisionAuditId,
      userId,
      serverId,
      toolName,
      // ADR-0105 adds the CONSENT-CONTEXT identity beside ADR-0104's payload
      // fingerprint. Still digests only — the ledger records WHICH call ran and
      // WHICH policy governed it, never the arguments themselves.
      // ADR-0058 SCOPE: the attributed project rides the ledger row, because a
      // compliance pack's `audit_decisions` collector scopes by
      // `detail->>'projectId'` and has no other way to reach a tool decision.
      // Without it, a project-scoped evaluation of a control whose whole claim
      // is "refusals actually occur" counts ZERO — while the refusals sit in
      // the ledger, correct and invisible. `usage_events` already carried the
      // project for the same call; the two records now agree.
      // NULL for an unattributed call, exactly as the usage row is: an
      // unattributed refusal is not evidence about any project.
      // AER-039: WHERE the call was bound to go — host and manifest identity
      // only (a URL can carry credentials; the digest above binds the rest)
      detail: {
        ...(args.detail ?? {}),
        argumentsDigest,
        approvalScope,
        contextDigest,
        projectId,
        target: auditTarget(serverRow),
        // ADR-0189 B2: the approved queue row this decision relied on, so its facts bind that row (R5),
        // and the policy generation and kill-switch state it was decided under (§4 policy facts)
        ...(approvedApprovalId ? { approvedApprovalId } : {}),
        policyEpoch,
        killSwitch,
        // ADR-0354: every decision row records the response the agent was given (allow, advise, correct, ...)
        agentResponse: agentResponseAuditFacts(decision),
        // ADR-0354 §7: what the response's side effects did (the halt) and will do (the session end, after commit)
        ...(responseEffects ? { responseEffects: (responseEffects as AgentResponseEffects).facts } : {}),
        receiptClass: "decision",
        // ADR-0190 I4: the placement this decision made (its row is keyed to this audit row)
        ...(stdioPlacement
          ? {
              execution: {
                ...((stdioPlacement as GovernedStdioPlacement).kind === "offered"
                  ? { placementId: (stdioPlacement as Extract<GovernedStdioPlacement, { kind: "offered" }>).placementId, offerId: (stdioPlacement as Extract<GovernedStdioPlacement, { kind: "offered" }>).offerId }
                  : { placementId: (stdioPlacement as Extract<GovernedStdioPlacement, { kind: "refused" }>).placementId, refusal: "execution_profile_unavailable", reason: (stdioPlacement as Extract<GovernedStdioPlacement, { kind: "refused" }>).code }),
                // ADR-0190 owner decision C: the subject kind and the relaxation the requirement relied on
                ...((stdioPlacement as GovernedStdioPlacement).relaxation ? { relaxation: (stdioPlacement as GovernedStdioPlacement).relaxation } : {}),
              },
            }
          : {}),
      },
      effect: decision.effect,
      ruleId: decision.ruleId,
      ruleChain: decision.ruleChain,
      reason: decision.reason,
      });
      return true;
    });
    if (!recorded) {
      // the refused transaction wrote nothing: the refusal's own row, committed on its own (review follow-up)
      const refusal = await auditPolicyChangedRefusal(db, {
        userId,
        serverId,
        toolName,
        decidedPolicyEpoch: policyEpoch,
        detail: { ...(args.detail ?? {}), projectId, target: auditTarget(serverRow) },
      });
      return { kind: "denied", decision: refusal };
    }
    await (responseEffects as AgentResponseEffects | null)?.afterCommit?.(db);

    // ADR-0190 I4: the executor's stdio window must find the session as soon as its report is accepted
    const linked = stdioPlacement as GovernedStdioPlacement | null;
    const linkedOfferId = linked?.kind === "offered" && stdioClosure?.ok ? linked.offerId : null;
    if (linked?.kind === "offered" && stdioClosure?.ok) {
      stdioHold.session = registerLinkedStdioSession(db, { offerId: linked.offerId, executorId: linked.executorId }, { command: stdioClosure.command, args: stdioClosure.args }, userId);
    }

    if (decision.effect === "deny") return { kind: "denied", decision };

    // ADR-0250 (review P-02) — THE PLAN-ONLY GATE, FORCED AT PROJECT LEVEL. A write tool on a project whose live
    // workflow instance rests at a planning stage is refused here, before any approval is queued and before the
    // upstream is contacted (audited on the instance's own trail); a read tool is plan-safe and passes. Like the
    // read_only posture below it is categorical, so it beats approval.
    if (args.planGate && projectId) {
      const planGate = await guardProjectPlanOnly(db, {
        projectIds: [projectId],
        userId,
        surface: "mcp",
        mutating: kind === "write",
        mode: kind === "write" ? "write" : "read",
        what: `write tool '${toolName}' on MCP server '${serverRow.name}'`,
        detail: { ...(args.detail ?? {}), toolKind: kind, receiptClass: "decision" },
        engineInstanceId: args.planGate.engineInstanceId,
        serverId,
        toolName,
      });
      if (!planGate.ok) {
        return {
          kind: "denied",
          decision: { effect: "deny", ruleId: "workflow-plan-only-stage", ruleChain: [], reason: planGate.detail },
        };
      }
    }

    // ADR-0023 — §8.3 mcpDefaultMode ENFORCEMENT. An ATTRIBUTED call whose
    // project's compliance cascade tightens to read_only may not execute a
    // WRITE-classified tool: denied HERE, strictly before any approval is
    // queued/consumed and before the upstream is contacted, so a forbidden
    // write executes nothing, consumes nothing and bills nothing. The denial
    // is decision-shaped (ruleId `mcp-default-mode`) so both consumers of this
    // primitive — the MCP proxy and the pillar-7 worker loop — surface it
    // through their existing `denied` handling, and it is audited like every
    // other governed deny. Compliance beats approval: a write that a rule
    // would have sent to the queue is refused outright instead — an approver
    // cannot sign away a framework's read_only posture. Unattributed calls
    // (projectId null) keep today's behaviour byte-identical — that honesty
    // gap is O11, tracked separately.
    if (kind === "write" && projectId) {
      const mcpMode = await projectMcpMode(db, projectId);
      if (mcpMode?.mode === "read_only") {
        const reason =
          `write tool '${toolName}' denied: project '${mcpMode.projectName}' (${projectId}) ` +
          `is read_only under compliance profile(s) ${mcpMode.governingTags.map((t) => `'${t}'`).join(", ")} (mcpDefaultMode)`;
        await db.insert(auditLog).values({
          userId,
          serverId,
          toolName,
          detail: {
            phase: "compliance",
            mcpDefaultMode: "read_only",
            toolKind: kind,
            projectId,
            governingTags: mcpMode.governingTags,
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: "mcp-default-mode",
          ruleChain: [],
          reason,
        });
        return {
          kind: "denied",
          decision: { effect: "deny", ruleId: "mcp-default-mode", ruleChain: [], reason },
        };
      }
    }

    // ADR-0193 P1 — CONTENT TRUST. A write whose causal context already holds content from a source below the
    // write floor is refused: low-trust content cannot carry high action authority. Like the read_only posture
    // above it is categorical, so it beats approval (no approver can sign away where the instruction came from)
    // and comes before the budget gate, the queue and the upstream: a refused write executes and bills nothing.
    if (kind === "write" && args.contextId) {
      const trust = await contentTrustGate(db, "write", args.contextId);
      if (!trust.ok) {
        const reason = contentTrustRefusalReason(trust.lowest, trust.floor, `${serverRow.name}.${toolName}`);
        await db.insert(auditLog).values({
          userId,
          serverId,
          toolName,
          detail: {
            ...(args.detail ?? {}),
            phase: "content-trust",
            code: CONTENT_TRUST_REFUSAL_CODE,
            contextId: args.contextId,
            lowestTier: trust.lowest,
            writeFloor: trust.floor,
            toolKind: kind,
            projectId,
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: CONTENT_TRUST_RULE_ID,
          ruleChain: [],
          reason,
        });
        return { kind: "denied", decision: { effect: "deny", ruleId: CONTENT_TRUST_RULE_ID, ruleChain: [], reason } };
      }
    }

    // ADR-0103 — PILLAR-5 PROJECT BUDGET, MCP path. The tool-call path was
    // priced and attributed but never gated: an attributed `tools/call` loop
    // could run unbounded PAID spend against an exhausted project, and the
    // overspend then surfaced as a 409 on the MODEL path — the symptom showing
    // up somewhere other than the cause. The gate is sited HERE, in the one
    // shared primitive, exactly as §8.4 PII and the ADR-0023 mcpDefaultMode
    // enforcement above are, so BOTH entry points (the direct proxy route and
    // pillar 7's delegated worker loop) inherit it from one place — a
    // delegated worker can never bypass what a direct caller cannot.
    //
    // ORDERING. Entitlement deny and the compliance read_only posture stay
    // ahead of it: they are categorical and cheaper, and no budget makes a
    // forbidden call permissible. Budget beats approval QUEUEING, though —
    // piling a pending approval onto the queue for a call that cannot run is
    // noise for the approver. It is strictly before the approval is consumed,
    // before PII/guardrail work, and before the upstream is ever contacted, so
    // a budget-blocked call executes nothing, consumes nothing and bills
    // nothing.
    //
    // The gate itself is REUSED, not reimplemented: `preDispatchProjectGate`
    // already carries the ADR-0027 compliance ceiling (min(project budget,
    // framework ceiling), capping unbudgeted projects too), the sanctioned
    // `overageActive` overage, ADR-0021's budgetHardBlockPct, warn_only vs
    // block with strictest-wins from the cascade, and the escalation into the
    // one approvals queue with its audit row. All of it carries over here
    // unchanged — that is the point of reusing it.
    //
    // UNATTRIBUTED calls (projectId null) are unchanged and pass straight
    // through: the gate returns ok for a null project, and the call meters into
    // the disclosed ADR-0019/0024 Unattributed bucket. That is the DEFINED
    // treatment, not an oversight — a null-project row can never belong to a
    // project ledger, so there is no project budget for it to have exceeded.
    const projectBudget = await preDispatchProjectGate(db, projectId, userId);
    if (!projectBudget.ok) {
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName,
        detail: {
          phase: "project-budget",
          projectId,
          toolKind: kind,
          pricePerCallUsd,
          receiptClass: "decision",
        },
        effect: "deny",
        ruleId: "project-budget-cap",
        ruleChain: [],
        reason: `tool '${toolName}' blocked: ${projectBudget.error} — ${projectBudget.detail ?? "project budget exhausted"}`,
      });
      return {
        kind: "budget_blocked",
        status: projectBudget.status,
        error: projectBudget.error,
        ...(projectBudget.detail ? { detail: projectBudget.detail } : {}),
      };
    }

    if (decision.effect === "require_approval") {
      return queueGovernedApproval(db, {
        userId,
        serverId,
        toolName,
        projectId,
        decision,
        retiredApprovals,
        contextDigest,
        approvalScope,
        argumentsDigest,
        argumentsPreview: preparedPii?.argumentsPreview ?? approvalArgumentsPreview(args.arguments),
        argumentsPreviewKind: preparedPii ? "mcp_redacted_v1" : "arguments_v1",
        matchedApprovalRuleIds,
      });
    }

    // §8.4 PII ENFORCEMENT (pillar 3), MCP path — the third governed entry
    // point, now held to the same contract as the model and connector paths.
    // The effective piiMode comes from the ATTRIBUTED project's compliance
    // cascade; an unattributed or unclassified call falls to the ORG FLOOR
    // (ADR-0021 defaultPiiMode, null when unset — then every check below is a
    // no-op, byte-identical to the pre-floor contract). The resolver is called
    // unconditionally so all three entry points share one rule. The INPUT
    // check runs on the tool ARGUMENTS, before the approval is consumed and
    // before the upstream is contacted, so a block executes nothing, consumes
    // no approval and bills nothing.
    // ADR-0117: the jurisdiction set, resolved once for this tool call and
    // shared by the argument gate and the tool-result gate below.
    let inputHits: PiiHit[] = preparedPii ? [...preparedPii.hits] : [];
    if (piiMode && !preparedPii) {
      const chk = enforcePII(piiMode, { input: JSON.stringify(args.arguments ?? null) }, piiIntl);
      inputHits = chk.hits;
      if (chk.action === "block") {
        const reason = `input contains PII: ${piiCategoryList(chk.hits)}`;
        await db.insert(auditLog).values({
          userId,
          serverId,
          toolName,
          detail: {
            phase: "pii",
            // COUNTS ONLY — never the matched substrings
            pii: { mode: piiMode, action: "block", phase: "input", inputHits: chk.hits, outputHits: [] },
            projectId,
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: "pii-blocked",
          ruleChain: [],
          reason,
        });
        return {
          kind: "pii_blocked",
          reason,
          pii: {
            mode: piiMode,
            action: "block",
            inputHits: chk.hits,
            outputHits: [],
            withheld: false,
          },
        };
      }
    }

    // ADR-0224 addendum (2026-11-20): the processing limit (records of processing), through the governed core's one
    // check path, on the arguments that would reach the upstream (after any redaction). Still before the approval is
    // consumed and before the upstream is contacted; answered as a policy denial so every caller reports it as one.
    const processingRefusal = await governedProcessingLimit(db, {
      userId,
      target: { type: "mcp_tool", serverId, toolName },
      projectId,
      input: JSON.stringify(preparedPii?.effectiveArguments ?? args.arguments ?? null),
    });
    if (processingRefusal) return { kind: "denied", decision: processingRefusalDecision(processingRefusal) };

    // ADR-0042 GUARDRAIL ENGINE, MCP path. This entry point matters more than
    // the other two for prompt-injection specifically: ADR-0034's amendment
    // showed a governed pipe can carry ATTACKER-CHOSEN BYTES back, so tool
    // OUTPUT is exactly the surface the ADR names as in-scope. Both phases run
    // here — arguments in, tool result out — with PII excluded (its dedicated
    // path is directly above).
    const mcpGuardrails = await resolveGuardrailPolicy(db, { projectId, userId });
    let mgInput: Awaited<ReturnType<typeof runGuardrailsAsync>> | null = null;
    if (mcpGuardrails.active) {
      mgInput = await runGuardrailsAsync(mcpGuardrails, "input", JSON.stringify(args.arguments ?? null));
      const outcome = guardrailOutcome(mgInput);
      if (outcome) {
        await recordGuardrailDecision(db, {
          userId,
          objectType: "mcp_server",
          objectId: serverId,
          projectId,
          evaluation: mgInput,
          outcome,
          detail: { toolName, serverId },
        });
      }
      if (mgInput.action === "block") {
        const reason = `tool arguments blocked by guardrail: ${guardrailCategoryList(mgInput.blocking)}`;
        return {
          kind: "guardrail_blocked",
          reason,
          guardrails: {
            action: "block",
            phase: "input",
            findings: flattenFindings(mgInput.findings),
            withheld: false,
          },
        };
      }
    }

    // ADR-0188 S8 (decision 8): the call is allowed; an opted-in server's tools/call carries a signed assertion of
    // who it is for and who is acting. Armed BEFORE the connect and before any approval is consumed, so a refusal
    // here contacts nothing and spends nothing.
    if (outboundIdentity) {
      const armed = await armOutboundIdentity(outboundIdentity, "tools/call", {
        db,
        dataKey,
        server: serverRow,
        sponsorUserId: userId,
        actors: delegatedActor ? delegatedActor.chain.actors : null,
        toolName,
        projectId,
      });
      if (!armed.ok) return { kind: "denied", decision: armed.decision };
    }
    // ADR-0238: a server with token exchange on receives only a token obtained for THIS tool's mapped scopes. After
    // the decision and before the connect or any approval is consumed, so a refusal contacts nothing and spends nothing.
    {
      const exchanged = await armUpstreamExchange(upstreamExchange, {
        db,
        dataKey,
        server: serverRow,
        sponsorUserId: userId,
        actors: delegatedActor ? delegatedActor.chain.actors : null,
        action: toolName,
        projectId,
      });
      if (!exchanged.ok) return { kind: "denied", decision: exchanged.decision };
    }
    if (!upstream) {
      const refused = await breakerRefusesUpstream();
      if (refused) return refused;
      try {
        upstream = await connectUpstream(db, serverRow, { outboundIdentity, upstreamExchange, placement: { userId, projectId, delegationGrantId: args.delegationGrantId ?? null, linkedOfferId, principal: args.principal ?? null } });
      } catch (err) {
        await operationFailed(err);
        if (redactActive) throw new Error("MCP upstream connection failed under PII redaction");
        throw err;
      }
    }
    if (preparedPii) {
      const [liveGeneration] = await db.select({ epoch: governancePolicyEpoch.epoch }).from(governancePolicyEpoch);
      if (liveGeneration?.epoch !== policyEpoch) {
        return refuseTransformation("PII or governance policy changed before execution; retry for fresh evaluation");
      }
    }

    if (approvedApprovalId) {
      const refused = await consumeApprovalOrRetire(db, {
        approvedApprovalId,
        policyEpoch,
        approvalScope,
        argumentsDigest,
        contextDigest,
        userId,
        serverId,
        toolName,
        projectId,
      });
      if (refused) return refused;
    }

    // An upstream FAILURE throws out of here before any metering — a failed
    // call bills nothing, exactly like a failed model dispatch or connector
    // invoke.
    // ADR-0128 — THE ONE PLACE A RETRY WOULD HAVE BEEN A BUG. A `tools/call` is
    // an arbitrary side-effecting operation on somebody else's system: a blind
    // retry can open two pull requests or charge two cards, and it does so
    // precisely when the network is unreliable. AER-038: readOnlyHint is not
    // an idempotency contract either, so every tool receives one attempt.
    // ADR-0313: a PAID tool reserves its worst-case charge against the call's project budget and run cap before the
    // upstream is contacted, under the envelopes' locks. Over budget, or no budget at all, is a refusal routed to the
    // approvals queue: nothing runs and nothing bills. Placed after every other gate, so a refused call holds nothing.
    const paidPrice = await paidPriceForMcpTool(db, serverId, toolRow?.id ?? null);
    if (paidPrice) {
      const reserved = await reservePaidCall(db, {
        price: paidPrice,
        userId,
        projectId: projectId ?? null,
        runId: runIdOfCall(args),
        subject: { kind: "mcp_tool", serverId, toolName },
      });
      if (!reserved.ok) return { kind: "budget_blocked", status: reserved.status, error: reserved.error, detail: reserved.detail };
      paidHold = reserved;
    }

    let content: Awaited<ReturnType<typeof upstream.callTool>>;
    try {
      content = await withUpstreamRetry(
        ({ deadlineMs }) =>
          upstream!.callTool({ name: toolName, arguments: preparedPii?.effectiveArguments ?? args.arguments }, undefined, {
            timeout: deadlineMs,
            // the caller's abort beside the deadline: whichever comes first ends the call, and the SDK tells the
            // upstream (`notifications/cancelled`)
            ...(args.signal ? { signal: args.signal } : {}),
          }),
        {
          // G2: by far the most generous of the three deadlines, because this is
          // the upstream doing real work — a build, a query, a scan. A bound that
          // severs legitimate work is worse than the hang it replaced.
          budgetMs: toolCallBudgetMs(serverRow),
          maxAttempts: attemptsForToolKind(kind),
          // ADR-0185 G5: the call is one upstream operation on /metrics. The
          // connect before it is observed separately, once per attempt, inside
          // guardedMcpConnect — so connectUpstream deliberately passes no
          // `observe` (it would count every connect twice).
          observe: { serverId: serverRow.id, transport: serverRow.transport },
        },
      );
    } catch (err) {
      // AER-022: a hung or failing `tools/call` now counts, so an upstream that
      // initializes cleanly and then fails every real operation is broken after
      // the threshold instead of never.
      //
      // A `try`/`catch` rather than `.catch()`: an async `.catch` handler that
      // rethrows still widens the inferred type to include `undefined`, which
      // no longer satisfies the SDK's `tools/call` handler signature.
      // A caller that gave up is not the upstream failing: nothing is charged to its breaker, and the cancel is
      // audited (the upstream was told to stop; what it had done by then is its own).
      if (args.signal?.aborted) {
        await db.insert(auditLog).values({
          userId,
          serverId,
          toolName,
          effect: "deny",
          ruleId: "mcp-call-cancelled-by-caller",
          ruleChain: [],
          reason: "the caller cancelled the tools/call (or its connection closed) before the upstream answered; the upstream was told to stop",
          detail: { projectId, phase: "tools/call", receiptClass: "decision" },
        });
      } else {
        await operationFailed(err);
      }
      // ADR-0313: a failed (or cancelled) call bills nothing, so its hold is released
      if (paidHold) await releasePaidCall(db, paidHold.holdId, userId, "call_failed");
      if (redactActive) throw new Error("MCP upstream call failed under PII redaction");
      throw err;
    }
    // AER-022: THE operation succeeded. This — not the handshake — is what closes
    // a breaker, and it is what the old placement got wrong.
    await operationSucceeded();

    // §8.4 OUTPUT check: the tool already ran, so a block here is BILL-AND-
    // WITHHOLD — the usage row below records the honest spend, but the result
    // content is replaced by the withheld marker.
    // ADR-0363 (E44): the result's sensitivity labels, read FIRST, on the raw result, before any other output scan and
    // before anything is released. `block` is bill-and-withhold (as the PII rule below), `redact` swaps each affected
    // payload for a marker, and a label mapped to a compliance profile raises this result's PII mode (never lowers it).
    // `content` stays the raw result for billing (`reportedChargeOf`, the SAP outcome); the scans read `labelled`.
    const labelGate = await mcpResultLabelGate(db, { userId, serverId, toolName, method: "tools/call", projectId }, content);
    const labelWithheld = labelGate.kind === "withhold";
    const labelled = (labelGate.kind === "proceed" ? labelGate.value : content) as typeof content;
    const outPiiMode = stricterPiiMode(piiMode, labelGate.kind === "proceed" ? labelGate.piiFloor : null);
    let outputHits: PiiHit[] = [];
    let resultContent: unknown = labelled;
    let withheld = false;
    let blobWithheld = false;
    if (labelWithheld) {
      resultContent = { content: [{ type: "text", text: MCP_LABEL_WITHHELD_MARKER }], isError: true };
    } else if (preparedPii || outPiiMode === "redact") {
      try {
        // Re-read output policy too. A tightened policy while the tool ran may
        // withhold the result, but cannot undo the already executed operation.
        const outputMode = stricterPiiMode(await projectPiiMode(db, projectId), outPiiMode);
        const outputIntl = [...new Set([...piiIntl, ...await piiInternationalCategories(db)])];
        const transformed = redactMcpResult(labelled, outputIntl);
        outputHits = transformed.hits;
        resultContent = transformed.value;
        if (outputMode === "block" && outputHits.length) throw new Error("PII output blocked");
      } catch {
        withheld = true;
        resultContent = { content: [{ type: "text", text: "[output withheld: PII transformation could not be safely completed]" }], isError: true };
      }
    } else if (outPiiMode) {
      // B3S-04: a base64 `blob` is decoded and scanned with the rest, or —
      // when it cannot be — the result is withheld (every mode but off)
      const blobs = decodeMcpBlobs(labelled);
      if (blobs.unscannable) {
        withheld = true;
        blobWithheld = true;
        resultContent = {
          content: [{ type: "text", text: "[output withheld: encoded content that cannot be scanned for PII]" }],
          isError: true,
        };
      } else {
        const chk = enforcePII(outPiiMode, { output: scannableMcpText(labelled, blobs) }, piiIntl);
        outputHits = chk.hits;
        if (chk.action === "block") {
          withheld = true;
          resultContent = {
            content: [{ type: "text", text: piiWithheldMarker(chk.hits) }],
            isError: true,
          };
        }
      }
    }
    const anyHits = inputHits.length > 0 || outputHits.length > 0;
    const piiAction: McpPii["action"] = withheld ? "block" : preparedPii || outPiiMode === "redact" ? "redact" : outPiiMode === "warn" ? "warn" : "log";
    const pii: McpPii | null =
      outPiiMode && (anyHits || preparedPii || outPiiMode === "redact" || withheld)
        ? { mode: outPiiMode, action: piiAction, inputHits, outputHits, withheld }
        : null;

    // ADR-0042 OUTPUT phase — the tool RESULT. This is the injection-carrying
    // surface: a compromised or hostile MCP server answers with text that the
    // orchestrator will feed straight back to a model as context. A block is
    // bill-and-withhold, identical to the PII rule directly above.
    let mgOutput: Awaited<ReturnType<typeof runGuardrailsAsync>> | null = null;
    let mgWithheld = false;
    if (mcpGuardrails.active) {
      mgOutput = await runGuardrailsAsync(mcpGuardrails, "output", scannableMcpText(labelled, decodeMcpBlobs(labelled)));
      if (mgOutput.action === "block") {
        mgWithheld = true;
        resultContent = {
          content: [{ type: "text", text: guardrailWithheldMarker(mgOutput.blocking) }],
          isError: true,
        };
      }
    }
    const mgFindings = [...(mgInput?.findings ?? []), ...(mgOutput?.findings ?? [])];
    const mcpGuardrailView: DispatchGuardrails | null = mgFindings.length
      ? {
          action: mgWithheld ? "block" : mgFindings.some((f) => f.action === "warn") ? "warn" : "log",
          phase: mgWithheld ? "output" : mgInput?.findings.length ? "input" : "output",
          findings: flattenFindings(mgFindings),
          withheld: mgWithheld,
        }
      : null;

    // PILLAR 5 (ADR-0019, widened by ADR-0024 O11): EVERY allowed, executed
    // tool call bills the server's flat per-call list price onto the SAME
    // usage ledger the model and connector paths write. Attribution decides
    // WHERE the row lands, not WHETHER it exists: an attributed call rolls up
    // in its project dashboard; an unattributed call lands with projectId NULL
    // in the explicit "Unattributed" bucket (GET /v1/costs/unattributed), so
    // the leak is visible to an admin instead of invisible. A null-project row
    // can never hit a project budget — every project rollup and the budget
    // gate filter on projectId. Unpriced server → null, never an invented
    // figure. Denied calls and upstream failures still bill nothing.
    // ADR-0188 S4: stamped with the acting agent; settled along its chain in the same transaction
    // ADR-0230 A3: an SAP business call's outcome (document number, replay, SAP error code), from the raw result
    // code review #882: a `replayed: true` is honoured (charged 0) only when the stored key's claim records an earlier
    // run that did the work; otherwise it is charged and recorded as an unverified replay
    const sapOutcome = sapFacts
      ? await settleSapOutcome(db, { userId, serverId, toolError: (content as { isError?: unknown }).isError === true }, readSapOutcome(sapFacts, content))
      : null;
    // ADR-0313: a paid call bills what it settles at (the upstream-reported charge, never above its hold, else the
    // quoted price) instead of the flat list price. ADR-0230 A3: an idempotent replay returned an earlier result and
    // did no new work, so it is recorded, not charged (a paid hold on a replay settles at zero)
    const paidSettlement = paidHold
      ? sapOutcome?.replayed
        ? { amountUsd: 0, capped: false, reported: false }
        : settlementAmount(paidHold.price, paidHold.heldUsd, reportedChargeOf(content), { toolError: (content as { isError?: unknown }).isError === true })
      : null;
    // ADR-0313 / ADR-0312: a call made inside an orchestration run carries the run id on its usage row, so the run's cap
    // and its cost per outcome both see the spend
    const callRunId = runIdOfCall(args);
    const chargedUsd = sapOutcome?.replayed ? 0 : paidSettlement ? paidSettlement.amountUsd : pricePerCallUsd;
    const toolUsageWrite = (h: Db) => h.insert(usageEvents).values({
      ...actorColumns(),
      userId,
      objectType: "mcp_tool",
      // usage_events has no server column; `operation` carries the tool name
      // (as it carries the operation on connector rows) and the server id
      // rides the detail jsonb.
      operation: toolName,
      // O10: tool-first price, server-flat fallback (resolved above); ADR-0313: a paid call's settlement; ADR-0230 A3:
      // a replay is not charged
      costUsd: chargedUsd,
      projectId,
      detail: {
        serverId,
        toolName,
        ...(callRunId ? { runId: callRunId } : {}),
        ...(sapOutcome ? { sap: sapOutcome } : {}),
        // §8.4 COUNTS ONLY — never the matched substrings
        ...(pii ? { pii: { mode: pii.mode, action: pii.action, inputHits, outputHits } } : {}),
        // ADR-0042 COUNTS ONLY, same contract
        ...(mcpGuardrailView
          ? {
              guardrails: {
                action: mcpGuardrailView.action,
                findings: mcpGuardrailView.findings,
                withheld: mgWithheld,
              },
            }
          : {}),
      },
    }).returning({ id: usageEvents.id });
    const toolGrantId = args.delegationGrantId;
    let toolUsageId: string | null = null;
    if (toolGrantId) {
      await db.transaction(async (tx) => {
        const [u] = await toolUsageWrite(tx as unknown as Db);
        toolUsageId = u?.id ?? null;
        if (u) await settleDelegationCharge(tx, { usageEventId: u.id, leafGrantId: toolGrantId, amountMicros: usdToMicros(chargedUsd) });
      });
    } else {
      const [u] = await toolUsageWrite(db);
      toolUsageId = u?.id ?? null;
    }
    if (paidHold && paidSettlement) {
      await settlePaidCall(db, { holdId: paidHold.holdId, userId, amountUsd: paidSettlement.amountUsd, usageEventId: toolUsageId,
        capped: paidSettlement.capped, reported: paidSettlement.reported });
    }
    if (sapOutcome) {
      await recordSapOutcome(db, { userId, serverId, toolName, projectId: projectId ?? null, approvalId: approvedApprovalId ?? null, decisionAuditId }, sapOutcome);
    }
    if (mgOutput) {
      const outcome = guardrailOutcome(mgOutput);
      if (outcome) {
        await recordGuardrailDecision(db, {
          userId,
          objectType: "mcp_server",
          objectId: serverId,
          projectId,
          evaluation: mgOutput,
          outcome,
          detail: { toolName, serverId },
        });
      }
    }
    // §8.4 audit rows for a PII event (never for a clean payload): an OUTPUT
    // block is a deny; a warn is an allow with 'pii-warned'; log stays silent
    // (its counts are already in the usage detail above).
    if (withheld) {
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName,
        detail: {
          phase: "pii",
          pii: { mode: outPiiMode, action: "block", phase: "output", inputHits, outputHits },
          projectId,
          receiptClass: "decision",
        },
        effect: "deny",
        ruleId: "pii-blocked",
        ruleChain: [],
        reason: preparedPii
          ? "Output could not be released under the PII policy; billed and withheld"
          : blobWithheld
            ? "output carries encoded content that cannot be scanned for PII — billed and withheld"
            : `output contains PII: ${piiCategoryList(outputHits)} — billed and withheld`,
      });
    } else if (outPiiMode === "warn" && anyHits) {
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName,
        detail: {
          phase: "pii",
          pii: { mode: outPiiMode, action: "warn", inputHits, outputHits },
          projectId,
          receiptClass: "decision",
        },
        effect: "allow",
        ruleId: "pii-warned",
        ruleChain: [],
        reason: `PII detected (${piiCategoryList([...inputHits, ...outputHits])}) — warned, tool call proceeded`,
      });
    }

    // ADR-0193 P0 — the provenance label and both digests (what upstream returned, what is delivered), written as
    // evidence before anything is delivered; a failure to record throws, so nothing unrecorded leaves.
    await recordContentProvenance(db, dataKey, {
      userId,
      source: { kind: "mcp_tool", serverId, toolName },
      upstream: content,
      delivered: resultContent,
      classification: classifyScannedContent({
        scanned: Boolean(preparedPii || outPiiMode) && !blobWithheld,
        piiHits: outputHits.length,
        piiWithheld: withheld && !blobWithheld,
      }),
      decisionAuditId,
      contextId: args.contextId ?? null,
      projectId,
    });

    return {
      kind: "allowed",
      content: resultContent,
      ...(pii ? { pii } : {}),
      ...(mcpGuardrailView ? { guardrails: mcpGuardrailView } : {}),
      // ADR-0024 (O11): every executed call is metered, so the cost is always
      // reported back — attributed or not. O10: tool-first resolution. ADR-0313: a paid call's settlement.
      costUsd: chargedUsd,
      ...(decision.response?.kind === "advise" ? { advice: agentResponseBody(decision.response) } : {}),
      ...(paidHold?.budgetWarning ? { budgetWarning: paidHold.budgetWarning } : {}),
    };
  } finally {
    // ADR-0313: a hold neither settled nor released above (an exit that billed nothing) is released here; if even that
    // fails, the sweeper releases it at its TTL, and until then it still counts (the safe direction)
    if (paidHold) await releasePaidCall(db, paidHold.holdId, userId, "call_failed").catch(() => undefined);
    await closeUpstream();
  }
}

/**
 * ADR-0185 G3 — THE QUEUEING HALF of a `require_approval`, shared by the tool
 * path and the protocol path (`mcp-protocol.ts`) so both queue, dedupe, stamp
 * and retire consents through ONE implementation (moved here unchanged from
 * `executeGovernedToolCallInner`). `toolName` is the tool, or a protocol
 * method's grant name (`mcp:resources`, ...).
 */
export async function queueGovernedApproval(
  db: Db,
  q: {
    userId: string;
    serverId: string;
    toolName: string;
    projectId: string | null;
    decision: Decision;
    retiredApprovals: readonly RetiredApproval[];
    contextDigest: string;
    approvalScope: "action" | "tool";
    argumentsDigest: string;
    argumentsPreview: (typeof approvals.$inferInsert)["argumentsPreview"];
    argumentsPreviewKind: "arguments_v1" | "mcp_redacted_v1";
    /** ADR-0186 A: the approval rules that matched (their max quorum is snapshotted) */
    matchedApprovalRuleIds?: readonly string[] | undefined;
  },
): Promise<
  Extract<GovernedToolCallOutcome, { kind: "approval_required" | "approval_expired" | "approval_context_stale" | "denied" }>
> {
  const {
    userId,
    serverId,
    toolName,
    projectId,
    decision,
    retiredApprovals,
    contextDigest,
    approvalScope,
    argumentsDigest,
    argumentsPreview,
    argumentsPreviewKind,
  } = q;
  // ADR-0105 — THE VISIBLE DISPOSITION, and it happens BEFORE the re-queue.
  //
  // If this call is here because a consent it was holding went stale or
  // lapsed, that row is retired NOW, with an audit fact naming why, and the
  // fresh entry raised below carries the CURRENT digests. Retire-then-
  // requeue in that order is what makes the pair legible to an approver:
  // the dead signature is marked dead, and the row asking to be signed is
  // the one bound to today's policy.
  //
  // Sited in this branch, not above the deny/compliance/budget gates: a
  // call refused for some OTHER reason has said nothing about whether the
  // stored consent is still good, and retiring on the way past would be
  // acting on a question nobody asked. A genuinely stale row is retired the
  // next time it is actually reached for.
  const superseded = retiredApprovals.length
    ? await supersedeStaleConsent(db, retiredApprovals, {
        userId,
        serverId,
        toolName,
        projectId,
      })
    : [];

  // ADR-0105 — THE TTL DIAL, read at QUEUE time. NULL is a real value and
  // is NOT defaulted away: it is the operator's recorded choice that this
  // org's approvals never expire, which knowingly reopens the gap. The
  // shipped column default is 72 hours (see migration 0107), so an org that
  // has never touched the dial gets expiry.
  const { approvalTtlHours } = await loadOrgSettings(db);

  // ADR-0186 A — DUAL CONTROL, decided at QUEUE time: the quorum this consent
  // will need (max of the matched rules' quorums and, for a project carrying an
  // in-app-only classification, the org's sensitive quorum) and how each
  // approval must be signed, snapshotted onto the row. A pool that can never
  // reach the quorum is a DENIED call, audited, not an approval nobody can give.
  const requirement = await toolApprovalRequirements(db, {
    callerUserId: userId,
    approverUserId: decision.approverUserId!,
    ruleId: decision.ruleId,
    matchedApprovalRuleIds: q.matchedApprovalRuleIds ?? [],
    projectId,
  });
  if (!requirement.satisfiable) {
    const reason = await auditQuorumUnsatisfiableAtQueue(db, {
      userId,
      req: requirement,
      projectId,
      target: { serverId, toolName },
    });
    return {
      kind: "denied",
      decision: { effect: "deny", ruleId: "approval-quorum-unsatisfiable", ruleChain: decision.ruleChain, reason },
    };
  }

  // Reuse an existing pending entry rather than piling up duplicates.
  //
  // ADR-0104 — THE DEDUP MUST KEY ON THE PAYLOAD TOO, under action scope.
  // The old dedup keyed on user/server/tool/pending only. Under a consent
  // that is bound to the arguments, that is the SAME HOLE IN A NEW PLACE: a
  // second call with a completely different payload would collapse into the
  // first call's pending row, the approver would read the first payload,
  // sign it, and the second payload would ride along on that signature.
  // Under 'tool' scope the digest is deliberately NOT in the key — one
  // pending entry standing for a tool regardless of arguments is exactly
  // what that escape hatch means, and the row's preview shows whichever
  // payload first raised it.
  const [pending] = await db
    .select({ id: approvals.id })
    .from(approvals)
    .where(
      and(
        eq(approvals.userId, userId),
        eq(approvals.serverId, serverId),
        eq(approvals.toolName, toolName),
        eq(approvals.status, "pending"),
        eq(approvals.contextDigest, contextDigest),
        eq(approvals.argumentsPreviewKind, argumentsPreviewKind),
        eq(approvals.approvalScope, approvalScope),
        ...(approvalScope === "action"
          ? [eq(approvals.argumentsDigest, argumentsDigest)]
          : []),
      ),
    )
    .orderBy(asc(approvals.requestedAt))
    .limit(1);
  // ADR-0186 A: reused only while its queue-time pool can still reach its quorum
  const reusable = pending && (await reusePendingToolApproval(db, pending.id)) ? pending : undefined;
  const approvalId =
    reusable?.id ??
    (
      await db
        .insert(approvals)
        .values({
          userId,
          serverId,
          toolName,
          /**
           * ADR-0124 — `approvals.rule_id` is a UUID referring to an
           * `approval_rules` row. An ORDINARY require_approval carries one.
           * The execution dial's `require_approval` mode does not: its rule
           * id is symbolic (`execution-require-approval`), because no rule
           * row demanded it — the deployment's posture did. Writing the
           * symbolic id here raised 22P02 and failed the queue outright,
           * which is the same mistake M-039 recorded: a column's type is a
           * claim about every producer. NULL is the honest value, and the
           * audit row beside this carries the symbolic id, so nothing is
           * lost.
           */
          ruleId: UUID_RE.test(decision.ruleId) ? decision.ruleId : null,
          approverUserId: decision.approverUserId!,
          // ADR-0104: the fingerprint the consent will be BOUND to, and
          // beside it the SCRUBBED payload the approver actually reads.
          // Redaction forces action scope and supplies a preview of the
          // effective snapshot; consent also binds the original digest.
          argumentsDigest,
          argumentsPreview: argumentsPreview,
          argumentsPreviewKind: argumentsPreviewKind,
          approvalScope,
          projectId,
          // ADR-0105: the POLICY identity this consent is being asked for,
          // and the clock it dies on. Both stamped HERE, at queue time —
          // the digest so the signature is bound to the policy the
          // approver is signing under, the expiry so a later dial change
          // can never extend a consent that already exists (the same
          // stamp-at-issuance discipline ADR-0098 holds for API keys).
          contextDigest,
          ...(approvalTtlHours != null
            ? { expiresAt: new Date(Date.now() + approvalTtlHours * 3_600_000) }
            : {}),
          // ADR-0186 A/B: snapshotted here, never re-read from a later dial
          quorum: requirement.quorum,
          signatureMode: requirement.signatureMode,
          approverRoleId: requirement.approverRoleId,
          // ADR-0186 A (0172): the approver named now, persisted — never reconstructed later
          namedApproverUserId: decision.approverUserId!,
        })
        .returning({ id: approvals.id })
    )[0]!.id;
  // A retirement that actually moved a row is reported as the distinct
  // outcome it is: "your approval lapsed / the policy moved, here is the
  // replacement" is a different thing to tell a caller than "you need an
  // approval". A context change outranks an expiry when both happened —
  // the policy fact is the more consequential one.
  if (superseded.length > 0) {
    const anyContext = retiredApprovals.some(
      (r) => superseded.includes(r.id) && r.reason === "context_changed",
    );
    return anyContext
      ? {
          kind: "approval_context_stale",
          supersededApprovalIds: superseded,
          requeuedApprovalId: approvalId,
        }
      : {
          kind: "approval_expired",
          supersededApprovalIds: superseded,
          requeuedApprovalId: approvalId,
        };
  }
  return { kind: "approval_required", approvalId, decision };
}

/**
 * ADR-0185 G3 — THE CONSUMING HALF: spend the approved consent atomically, or
 * say which of the three things happened instead (moved here unchanged from
 * `executeGovernedToolCallInner`). Null = consumed, run the call.
 */
export async function consumeApprovalOrRetire(
  db: Db,
  c: {
    approvedApprovalId: string;
    policyEpoch: number;
    approvalScope: "action" | "tool";
    argumentsDigest: string;
    contextDigest: string;
    userId: string;
    serverId: string;
    toolName: string;
    projectId: string | null;
  },
): Promise<Extract<
  GovernedToolCallOutcome,
  { kind: "approval_expired" | "approval_context_stale" | "approval_consumed_race" | "denied" }
> | null> {
  const { approvedApprovalId, policyEpoch, approvalScope, argumentsDigest, contextDigest, userId, serverId, toolName, projectId } = c;
  // Atomically consume the approval; losing the race means another call
  // already spent it, so this call must go back through the queue.
  //
  // A shared lock on the policy epoch orders this consume against policy
  // writes. Their database triggers update the same row. If any write
  // committed after evaluation began, this call must evaluate again.
  //
  //   * `arguments_digest` is asserted ONLY under action scope. Under the
  //     ADR-0104 `tool` escape hatch a different payload's digest — or a
  //     legacy NULL — is exactly what the row is allowed to carry, so
  //     asserting it there would quietly delete the escape hatch.
  //   * `context_digest` must equal this call's. Legacy NULL rows re-queue.
  //   * `expires_at` must be absent or in the future, evaluated by the
  //     DATABASE's clock (`now()`), not this process's — the row is being
  //     changed there and the freshness question has to be answered there
  //     too.
  const spent = await spendBoundApproval(db, {
    approvalId: approvedApprovalId,
    policyEpoch,
    approvalScope,
    argumentsDigest,
    contextDigest,
    call: { serverId, toolName },
  });
  // ADR-0186 B: a signature that does not verify against this call refuses it
  // (the approval was superseded and audited inside the spend)
  if (spent === "signature_recheck_failed") {
    return { kind: "denied", decision: signatureRecheckDenial(approvedApprovalId) };
  }
  if (spent !== "consumed") {
    // ADR-0105 — CLASSIFY, do not return one opaque failure. Re-read the
    // row and say which of the three actually happened: somebody else spent
    // it, it lapsed, or the policy moved underneath it. The first is a
    // benign race; the other two are refusals that owe a visible
    // disposition, so the row is superseded here too. No replacement is
    // queued on this path — raising one needs a fresh evaluation under the
    // policy that has just changed, which is precisely what the caller's
    // retry does.
    const [row] = await db
      .select()
      .from(approvals)
      .where(eq(approvals.id, approvedApprovalId));
    if (row && row.status === "approved") {
      const reason: RetiredApproval["reason"] =
        row.expiresAt != null && row.expiresAt.getTime() <= Date.now()
          ? "expired"
          : "context_changed";
      const superseded = await supersedeStaleConsent(db, [{ id: row.id, reason }], {
        userId,
        serverId,
        toolName,
        projectId,
      });
      return reason === "expired"
        ? {
            kind: "approval_expired",
            supersededApprovalIds: superseded,
            requeuedApprovalId: null,
          }
        : {
            kind: "approval_context_stale",
            supersededApprovalIds: superseded,
            requeuedApprovalId: null,
          };
    }
    return { kind: "approval_consumed_race", approvalId: approvedApprovalId };
  }
  return null;
}

/** Discover the upstream tool manifest and sync it into the registry (§6: auto-discovered tool inventory).
 *
 * EXPORTED for ADR-0100: the scheduled admission re-scan drives THIS function
 * rather than one of its own, so there is exactly one implementation of "fetch
 * a manifest, adjudicate it, store what is admissible". `trigger` only labels
 * the audit row the adjudication writes — it changes no threshold, no state
 * rule and no order of operations. */
/**
 * The prompts, resources and resource templates the upstream serves, for the kinds it advertises. First page only
 * (the pin cap is per kind anyway). A list that fails is `null` (not observed): its stored pins are left alone, so
 * a flaky `prompts/list` never reads as "every prompt was removed".
 */
async function observeServedDefinitions(
  client: Client,
  tools: readonly unknown[],
  /** the same `/metrics` labels the manifest read uses, so each list request is counted once (ADR-0185 G5) */
  observe: { serverId: string; transport?: McpServerTransport | null | undefined },
): Promise<McpServedDefinitions> {
  const caps = client.getServerCapabilities() ?? {};
  const list = async <T>(fetch: (timeout: number) => Promise<T>): Promise<T | null> => {
    try {
      return await withUpstreamRetry(({ deadlineMs }) => fetch(deadlineMs), { budgetMs: timeouts().mcpListToolsMs, observe });
    } catch {
      return null;
    }
  };
  const prompts = caps.prompts ? await list(async (timeout) => (await client.listPrompts(undefined, { timeout })).prompts) : [];
  const resources = caps.resources ? await list(async (timeout) => (await client.listResources(undefined, { timeout })).resources) : [];
  const resourceTemplates = caps.resources
    ? await list(async (timeout) => (await client.listResourceTemplates(undefined, { timeout })).resourceTemplates)
    : [];
  return { tools, prompts, resources, resourceTemplates };
}

export async function syncUpstreamTools(
  db: Db,
  serverId: string,
  client: Client,
  trigger: McpAdmissionTrigger = "sync",
  /** ADR-0185 G5: the row's transport, for the `/metrics` label only */
  transport?: McpServerTransport | null,
  /** the on-demand sync's audit row (mcp-tool-sync.ts), written in the transaction that stores the manifest */
  onStored?: (tx: Db, tools: Tool[]) => Promise<void>,
): Promise<Tool[]> {
  // G2: a manifest is small, so a slow one is a sick upstream, not a busy one.
  // ADR-0128: and reading a manifest is idempotent by definition, so it is one
  // of the two MCP operations that may simply be asked again — within the same
  // one deadline, which is the whole sequence's budget.
  const { tools } = await withUpstreamRetry(
    ({ deadlineMs }) => client.listTools(undefined, { timeout: deadlineMs }),
    { budgetMs: timeouts().mcpListToolsMs, observe: { serverId, transport } },
  );
  // ADR-0097 — SCAN BEFORE UPSERT. This is the one moment the gateway sees a
  // manifest, and scanning here rather than after the upsert is what keeps a
  // poisoned description out of `mcp_tools` ENTIRELY: under `enforce` a dirty
  // manifest is never written, so no discovery surface, cache or later read can
  // hand it to a model even once. Under `off` (the shipped default) nothing
  // below runs at all and this function is byte-identical to pre-0097.
  const admission = await recordManifestScan(db, serverId, tools as ScannableTool[], trigger);
  if (admission.mode === "enforce" && admission.state === "held") {
    throw new McpAdmissionHeldError(
      serverId,
      "held",
      admission.scan?.findings ?? [],
      `MCP server manifest refused by admission scanning: ` +
        `${admissionFindingSummary(admission.scan?.findings ?? [])}. The manifest was NOT stored ` +
        `and no tool from it was returned. An admin must review and clear the server.`,
    );
  }
  // ADR-0246 — DEFINITION PINNING. The prompts and resources lists are read on this same connection (only for a
  // capability the server advertises), before the transaction; the comparison, its audit row and the manifest
  // upsert then commit together. Under 'block' a tool that changed since approval is neither stored nor returned.
  const served = await observeServedDefinitions(client, tools, { serverId, transport });
  let returned: Tool[] = tools;
  await db.transaction(async (rawTx) => {
    const tx = rawTx as unknown as Db;
    const pins = await recordDefinitionPins(tx, serverId, served, trigger);
    // ADR-0246 addendum: offensive tooling makes the server high-risk (over the whole served manifest)
    await recordRiskClassification(tx, serverId, tools, trigger);
    returned = pins.blockedTools.size > 0 ? tools.filter((t) => !pins.blockedTools.has(t.name)) : tools;
    // security review #798: on an SAP business server every stored kind is 'write', whatever the hint says
    // code review #798: FOR SHARE, so a sync waits for a mark in progress instead of storing hint kinds after it
    const systemClass = await serverSystemClass(tx, serverId, { lock: true });
    // ADR-0230 (review #798): a confirmed read stays a read only while the server serves the definition the admin
    // confirmed; another description or input schema drops the confirmation in this transaction, audited
    const confirmed = systemClass === "sap_business" ? await sapConfirmedReads(tx, serverId) : new Map<string, string>();
    for (const tool of returned) {
      let confirmedRead = false;
      const digest = confirmed.get(tool.name);
      if (digest !== undefined) {
        confirmedRead = digest === sapToolDefinitionDigest({ description: tool.description, inputSchema: tool.inputSchema });
        if (!confirmedRead) await dropSapReadConfirmation(tx, serverId, tool.name, trigger);
      }
      const storedKind = sapStoredToolKind(systemClass, toolKind(tool), confirmedRead);
      await tx
        .insert(mcpTools)
        .values({
          serverId,
          name: tool.name,
          kind: storedKind,
          description: tool.description ?? null,
          inputSchema: tool.inputSchema,
          // ADR-0311: the whole definition as served, so a stdio stored manifest keeps outputSchema and annotations
          definition: storedToolDefinition(tool),
        })
        .onConflictDoUpdate({
          target: [mcpTools.serverId, mcpTools.name],
          set: {
            kind: storedKind,
            description: tool.description ?? null,
            inputSchema: tool.inputSchema,
            definition: storedToolDefinition(tool),
          },
        });
    }
    if (onStored) await onStored(tx, returned);
  });
  return returned;
}


/** Pillar 7 tool resolution: turn a worker node's DECLARED tool servers into
 * (a) the model-facing tool defs the initiating user is ENTITLED to on those
 * servers, and (b) a full name→server map for governance routing. Reuses the
 * exact manifest sync + entitlement filter the proxy's tools/list uses, so a
 * node's tools are governed identically to a human's. The declaration is a
 * scoping hint only: a server the user can't reach, or a connect failure,
 * simply contributes nothing (never authority). The name→server map spans the
 * WHOLE manifest of each declared server — not just entitled tools — so a model
 * that asks for a manifested-but-ungranted tool still routes to
 * executeGovernedToolCall and earns a governed deny row rather than silently
 * vanishing. */
export async function resolveNodeToolContext(
  db: Db,
  userId: string,
  serverIds: string[],
  allowNames: string[] | undefined,
  /** §5.1 Team-Lead ceiling: the tool NAMES this worker's lead chain permits.
   * null/undefined = no lead constraint. A non-null set NARROWS the visible
   * tool defs too, so the model is never even offered a tool the lead forbids —
   * belt to executeGovernedToolCall's braces (the hard per-call enforcement).
   * The name→server map still spans the whole manifest so a ceiling-excluded
   * tool the model somehow requests still routes to a governed `lead-ceiling`
   * deny rather than silently vanishing. */
  ceilingToolRefs?: readonly string[] | null,
): Promise<{ toolDefs: ModelToolDef[]; serverByTool: Map<string, string> }> {
  const toolDefs: ModelToolDef[] = [];
  const serverByTool = new Map<string, string>();
  const nameFilter = allowNames && allowNames.length > 0 ? new Set(allowNames) : null;
  const ceilingFilter = ceilingToolRefs != null ? new Set(ceilingToolRefs) : null;
  for (const serverId of serverIds) {
    const [serverRow] = await db.select().from(mcpServers).where(eq(mcpServers.id, serverId));
    if (!serverRow) continue;
    let upstream: Client | null = null;
    try {
      // AER-024: a held or egress-refused server is refused (and audited) here,
      // before it can spend a breaker probe election it was never allowed to use
      await preflightUpstream(db, serverRow);
      if (await breakerAdmits(db, serverRow)) continue;
      let upstreamTools;
      try {
        // ADR-0190 I4 (review M1): for stdio, an UNLINKED manifest placement for the initiating user (no decision
        // exists yet; outside the I4/I8 decision contract, `placeStdioSession`)
        upstream = await connectUpstream(db, serverRow, { placement: { userId, projectId: null } });
        upstreamTools = await syncUpstreamTools(db, serverId, upstream, "sync", serverRow.transport);
      } catch (err) {
        if (classifyUpstreamError(err).why !== "our_own_refusal") {
          await recordUpstreamFailure(db, serverRow, errMessage(err));
        }
        throw err;
      }
      await recordUpstreamSuccess(db, serverRow);
      const entitlements = await loadEntitlements(db, userId, serverId);
      const refs: ToolRef[] = upstreamTools
        // ADR-0185 G3: a reserved `mcp:` name is never offered as a tool
        .filter((t) => !isReservedToolName(t.name))
        .map((t) => ({
          serverId,
          name: t.name,
          kind: toolKind(t),
        }));
      const visible = new Set(visibleTools(userId, serverId, refs, entitlements).map((t) => t.name));
      for (const t of upstreamTools) {
        // first declared server wins for a shared tool name
        if (!serverByTool.has(t.name)) serverByTool.set(t.name, serverId);
        if (!visible.has(t.name)) continue;
        if (nameFilter && !nameFilter.has(t.name)) continue;
        // §5.1: the lead ceiling narrows visibility — a forbidden tool is never
        // offered to the model (it stays in serverByTool for hard enforcement).
        if (ceilingFilter && !ceilingFilter.has(t.name)) continue;
        toolDefs.push({
          name: t.name,
          ...(t.description ? { description: t.description } : {}),
          inputSchema: (t.inputSchema ?? { type: "object" }) as Record<string, unknown>,
        });
      }
    } catch {
      // a declared server we cannot reach contributes no tools — a hint, not authority
    } finally {
      if (upstream) await upstream.close();
    }
  }
  return { toolDefs, serverByTool };
}

/**
 * Where to lift a release-age cooldown (ADR-0175 A5): the admin override, one server at the release shown, with a
 * reason. Named in the refusal so the caller is not left with a bare "held".
 */
export const RELEASE_AGE_COOLDOWN_REMEDY =
  "An admin can allow this server before the cooldown ends: Admission review > Waiting period for new releases, with " +
  "a reason (POST /v1/release-quarantine/override). Otherwise it is usable from readyAt.";

/**
 * The refusals that are OURS before any upstream contact, as a plain answer: the route's pre-hijack 403/409 and the
 * on-demand sync route (mcp-tool-sync.ts) share it, so a refusal reads the same wherever it is met. Null = not ours.
 */
export function mcpPreHijackRefusal(err: unknown): { status: 403 | 409; body: Record<string, unknown> } | null {
  // ADR-0190 decision 7 (I4): a stdio server no executor can run at its required class answers the isolation
  // envelope, 409 `execution_profile_unavailable` with rule id `execution-profile` and the fixed reason
  if (err instanceof McpUpstreamRefusedError && err.error === "execution_profile_unavailable" && err.executionRefusal) {
    return {
      status: 409,
      body: { error: "execution_profile_unavailable", ruleId: "execution-profile", reason: err.executionRefusal, detail: err.decision.reason },
    };
  }
  if (err instanceof McpEgressBlockedError) {
    // ADR-0185 G4: `egress_blocked` for a destination refusal, the
    // transport refusal's own contract code otherwise (e.g.
    // `mcp_stdio_image_unpinned`, `mcp_transport_disabled`)
    return { status: 403, body: { error: err.error, code: err.decision.code, detail: err.decision.reason } };
  }
  // ADR-0207 (G4): a disabled server, refused at the connect gate (a subclass of the held error, so checked first)
  if (err instanceof McpServerDisabledError) {
    return { status: 403, body: { error: "mcp_server_disabled", ruleId: MCP_SERVER_DISABLED_RULE_ID, detail: err.detail } };
  }
    // ADR-0175 A5 (#609 review): the release-age cooldown is not a scan hold, so it has its own code and names its
  // remedy. Checked BEFORE the held branch: the cooldown's error is a subclass of the held one.
  if (err instanceof McpReleaseQuarantinedError) {
    return {
      status: 403,
      body: { error: "mcp_release_age_cooldown", detail: err.detail, readyAt: err.readyAt, remedy: RELEASE_AGE_COOLDOWN_REMEDY },
    };
  }
  // ADR-0097: an admission HOLD surfaces in exactly the same place and the
  // same shape as ADR-0043's egress refusal — a plain pre-hijack 403 naming
  // the real reason, with the refusal already audited and NOTHING having
  // been attempted upstream. The findings ride along counts-only.
  if (err instanceof McpAdmissionHeldError) {
    return { status: 403, body: { error: "mcp_admission_held", detail: err.detail, findings: err.findings } };
  }
  return null;
}

/**
 * ADR-0311 decision 4 (slice 1): what one MCP POST knows about its caller, so the tool handlers are ONE code path for
 * both protocol eras. Every field is resolved by the route before the request is served (auth, attribution, the
 * server row, the stored manifest), exactly as the inline closures read them before.
 */
export interface McpToolCaller {
  db: Db;
  dataKey: string | undefined;
  userId: string;
  serverId: string;
  serverRow: typeof mcpServers.$inferSelect;
  projectId: string | null;
  intent: string | null;
  /** ADR-0188 S4 (for S5): set for a workload caller (its leaf grant, or the nil id) */
  workloadGrantId: string | undefined;
  /** ADR-0250: the engine run's workflow instance, read once per request */
  planGateEngineInstance: string | null;
  /** B3S-01: a stdio server's stored manifest, served with no process started */
  storedManifest: Tool[] | null;
  /** the manifest connection the route opened for a `tools/list`, read when the handler runs */
  upstream: () => Client | null;
  /** ADR-0040: server-derived session facts, read when the call is decided */
  principal: () => AbacPrincipalContext;
}

/**
 * `tools/list` for one caller: the manifest (synced, or the stored stdio one), filtered to what the caller is
 * entitled to see and, under lazy tool-loading, to what is worth sending. Moved out of the v1 handler unchanged
 * (ADR-0311 decision 4); the 2026-07-28 path (`mcp-modern.ts`) calls the same function.
 */
export async function listToolsForCaller(ctx: McpToolCaller): Promise<{ tools: Tool[] }> {
  const { db, userId, serverId, serverRow, storedManifest, workloadGrantId, intent } = ctx;
  const upstream = ctx.upstream();
  // ADR-0097 DRIFT: the connect-time gate passed, but the manifest is
  // re-scanned on every sync, so a server whose tools changed mid-session
  // into something dirty is refused HERE — as a real MCP error naming the
  // reason, never a fabricated empty tool list. The dirty manifest was not
  // stored either (syncUpstreamTools scans before it upserts).
  let upstreamTools: Tool[];
  if (storedManifest) {
    // B3S-01: a stdio server's stored manifest (admission scanned it when
    // it was synced; the preflight above re-checked admission and the
    // command) — no process is started to answer a listing
    upstreamTools = storedManifest;
  } else {
    if (!upstream) throw new McpError(ErrorCode.InternalError, "Missing manifest connection");
    upstreamTools = await syncUpstreamTools(db, serverId, upstream, "sync", serverRow.transport).catch(async (err: unknown) => {
      if (err instanceof McpAdmissionHeldError) {
        throw new McpError(ErrorCode.InvalidRequest, `Denied by policy: ${err.detail}`);
      }
      if (classifyUpstreamError(err).why !== "our_own_refusal") {
        await recordUpstreamFailure(db, serverRow, errMessage(err));
      }
      throw err;
    });
    await recordUpstreamSuccess(db, serverRow);
  }
  const entitlements = await loadEntitlements(db, userId, serverId);
  const refs: ToolRef[] = upstreamTools
    // ADR-0185 G3: a reserved `mcp:` name is never offered as a tool
    .filter((t) => !isReservedToolName(t.name))
    .map((t) => ({
      serverId,
      name: t.name,
      kind: toolKind(t),
    }));
  const visible = new Set(
    visibleTools(userId, serverId, refs, entitlements).map((t) => t.name),
  );
  // ADR-0188 S4: a workload caller is offered only the tools its whole chain may call (each link's grant
  // scope, and its own grants under `own_grants`), read now; an unreadable chain lists nothing
  if (workloadGrantId) {
    const offered = await delegatedToolNames(db, workloadGrantId, refs);
    for (const name of [...visible]) if (!offered.has(name)) visible.delete(name);
  }
  const entitled = upstreamTools.filter((t) => visible.has(t.name));

  // OPTIMIZATION §8: lazy tool-loading. Governance filtering above decides
  // what the user MAY see; this decides what is WORTH sending for the
  // declared intent. Withheld tools remain fully callable — tools/call
  // never consults this selection (§12: entitlements never shrink).
  // ADR-0021: the org lazyToolLoadingEnabled toggle is the ceiling — off
  // returns the full entitled manifest with no selection pass and no
  // ledger row; the maxToolsInManifest dial rides into the kernel.
  const org = await loadOrgSettings(db);
  if (!org.lazyToolLoadingEnabled) {
    return { tools: entitled };
  }
  const [policy] = await db
    .select({ routingMode: userAgentPolicies.routingMode })
    .from(userAgentPolicies)
    .where(eq(userAgentPolicies.userId, userId));
  const selection = selectTools({
    intent: intent ?? null,
    tools: entitled.map((t) => ({
      name: t.name,
      description: t.description ?? null,
      manifestChars: JSON.stringify(t).length,
    })),
    routingMode: effectiveTechniqueMode(org, org.lazyToolLoadingEnabled, policy?.routingMode ?? null),
    maxTools: org.maxToolsInManifest,
  });
  await db.insert(costEvents).values({
    userId,
    objectType: "mcp_tool",
    objectId: serverId,
    technique: "lazy_tool_loading",
    estimatedTokensSaved: selection.estimatedTokensSaved,
    estimatedCostSavedUsd: null,
    estimationBasis: selection.estimationBasis,
    ruleId: selection.ruleId,
    detail: {
      effect: selection.effect,
      selectedCount: selection.selected.length,
      withheldCount: selection.withheld.length,
    },
  });
  const exposed = new Set(selection.selected);
  return { tools: entitled.filter((t) => exposed.has(t.name)) };
}

/**
 * `tools/call` for one caller: one governed decision (entitlements, approvals, scans, cost, audit) through
 * `executeGovernedToolCall`, mapped to the MCP result or error. Moved out of the v1 handler unchanged (ADR-0311
 * decision 4); the 2026-07-28 path (`mcp-modern.ts`) calls the same function.
 */
export async function callToolForCaller(
  ctx: McpToolCaller,
  toolName: string,
  args: Record<string, unknown> | undefined,
  /** ADR-0364 S3 (review B): the caller's abort (cancel, timeout, closed connection), passed to the upstream */
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const { db, userId, serverId, projectId, workloadGrantId, planGateEngineInstance } = ctx;
  // ADR-0070 — a direct proxy tool call is its own one-span trace, grouped
  // by the SERVER as the session so an operator can read a client's whole
  // conversation with one MCP server as one thing. `beginTrace` returns
  // null when tracing is off, and every line below then no-ops.
  const toolTrace = await beginTrace(db, {
    kind: "tool",
    name: `mcp ${toolName}`,
    userId,
    projectId,
    sessionId: `mcp:${serverId}`,
    rootRefId: serverId,
  });
  // The proxy route is now a thin governance-to-MCP-error mapper over the
  // shared primitive; the identical logic serves the worker loop too.
  const outcome = await executeGovernedToolCall(db, ctx.dataKey, {
    planGate: { engineInstanceId: planGateEngineInstance },
    userId,
    serverId,
    toolName,
    arguments: args,
    projectId,
    // ADR-0040: SERVER-DERIVED session facts. These come from the resolved
    // session row, never from a header the caller could set.
    principal: ctx.principal(),
    trace: toolTrace,
    // ADR-0188 S4 (for S5): a WORKLOAD caller's call is decided with its stored delegation chain; one
    // with no grant resolves to no grant and is refused in the core (never decided as the person)
    ...(workloadGrantId ? { delegationGrantId: workloadGrantId } : {}),
    ...(signal ? { signal } : {}),
  }).catch(async (err: unknown) => {
    // AER-024: the reply is already hijacked, so the primitive's admission
    // hold / egress refusal cannot be the pre-hijack 403 the manifest path
    // answers. It is the SAME named policy refusal the manifest handler
    // raises post-hijack — never a generic internal error, and never the
    // breaker's "retry later".
    if (err instanceof McpAdmissionHeldError || err instanceof McpEgressBlockedError || err instanceof IdentityAssertionRefusedError) {
      await finishTrace(db, toolTrace, "denied");
      throw new McpError(ErrorCode.InvalidRequest, `Denied by policy: ${err.message}`);
    }
    // ADR-0190 I4 (recheck N2): a lost stdio session's error is recognised (and its in-process nonce stripped)
    // before anything is answered, so a client never sees a value it could replay
    isStdioSessionLostError(err);
    throw err;
  });
  await finishTrace(
    db,
    toolTrace,
    outcome.kind === "allowed" ? "ok" : outcome.kind === "unknown_tool" ? "error" : "denied",
  );

  switch (outcome.kind) {
    case "unknown_tool":
      throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${toolName}`);
    case "allowed":
      return withBudgetWarning(withPolicyAdvice(outcome.content as Record<string, unknown>, outcome.advice), outcome.budgetWarning);
    default:
      throw mcpErrorForGovernanceOutcome(outcome);
  }
}

/**
 * One governed non-tool protocol request (ADR-0185 G3: resources, prompts, completion, logging) for one caller:
 * `executeGovernedProtocolCall` in its own trace, mapped to the MCP result or error. Moved out of the v1 route's
 * inline `call` unchanged (ADR-0311 decision 4, slice 2); the 2026-07-28 path (`mcp-modern.ts`) calls the same
 * function, so entitlements, data scopes, approvals, scans and audit cannot differ between eras.
 */
export async function protocolCallForCaller(
  ctx: McpToolCaller,
  method: string,
  params: Record<string, unknown> | undefined,
  extra: {
    relay: (n: ServerNotification) => Promise<void>;
    progressToken?: string | number;
    /** ADR-0311 d4 slice 2: false on the 2026-07-28 path, which emits no `notifications/message` (logging removed) */
    relayLogMessages?: boolean;
    /** ADR-0364 S3 (review B): the caller's abort (cancel, timeout, closed connection), passed to the upstream */
    signal?: AbortSignal;
  },
): Promise<Record<string, unknown>> {
  const { db, userId, serverId, projectId, workloadGrantId } = ctx;
  const protocolTrace = await beginTrace(db, {
    kind: "tool",
    name: `mcp ${method.slice(0, 120)}`,
    userId,
    projectId,
    sessionId: `mcp:${serverId}`,
    rootRefId: serverId,
  });
  const outcome = await executeGovernedProtocolCall(db, {
    userId,
    serverId,
    method,
    dataKey: ctx.dataKey,
    params,
    projectId,
    principal: ctx.principal(),
    trace: protocolTrace,
    relay: extra.relay,
    progressToken: extra.progressToken,
    signal: extra.signal,
    ...(extra.relayLogMessages === false ? { relayLogMessages: false } : {}),
    // ADR-0188 S4 (for S5): every protocol method of a workload caller is decided with its chain
    ...(workloadGrantId ? { delegationGrantId: workloadGrantId } : {}),
  }).catch(async (err: unknown) => {
    // the same named policy refusal a tools/call raises post-hijack
    if (err instanceof McpAdmissionHeldError || err instanceof McpEgressBlockedError || err instanceof IdentityAssertionRefusedError) {
      await finishTrace(db, protocolTrace, "denied");
      throw new McpError(ErrorCode.InvalidRequest, `Denied by policy: ${err.message}`);
    }
    throw err;
  });
  await finishTrace(
    db,
    protocolTrace,
    outcome.kind === "allowed" ? "ok" : outcome.kind === "method_not_found" || outcome.kind === "invalid_params" ? "error" : "denied",
  );
  return protocolOutcomeResult(outcome, method, mcpErrorForGovernanceOutcome);
}

/** `dataKey`: ADR-0188 S8, the pairwise subject of an outbound identity assertion is keyed from it */
export function registerMcpProxy(app: FastifyInstance, db: Db, opts: { dataKey?: string | undefined } = {}) {
  // O10 (ADR-0027): admin-only per-tool price override (NOT in
  // NON_ADMIN_ROUTES — the default gate keeps it admin-only, like the server
  // registry writes). Set on the INVENTORY row so a manifest re-sync (which
  // upserts kind/description only) can never clobber it; null clears the
  // override back to the server's flat price. Audited.
  app.patch("/v1/servers/:serverId/tools/:toolName/price", async (req, reply) => {
    const { serverId, toolName } = z
      .object({ serverId: z.string().uuid(), toolName: z.string().min(1) })
      .parse(req.params);
    const body = setToolPriceSchema.parse(req.body);
    const [before] = await db
      .select()
      .from(mcpTools)
      .where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, toolName)));
    if (!before) return reply.status(404).send({ error: "unknown_tool" });
    const [row] = await db
      .update(mcpTools)
      .set({ pricePerCallUsd: body.pricePerCallUsd })
      .where(eq(mcpTools.id, before.id))
      .returning();
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
      serverId,
      toolName,
      objectType: "mcp_tool",
      objectId: before.id,
      detail: {
        phase: "tool-price",
        before: before.pricePerCallUsd,
        after: body.pricePerCallUsd,
        receiptClass: "configuration",
      },
      effect: "allow",
      ruleId: "mcp-tool-price-set",
      ruleChain: [],
      reason:
        body.pricePerCallUsd == null
          ? `per-tool price override cleared for '${toolName}' — the server's flat price applies again`
          : `per-tool price override for '${toolName}' set to $${body.pricePerCallUsd}/call (tool-first, server-flat fallback)`,
    });
    return reply.send(row);
  });

  // MCP Streamable HTTP: after `initialize` a client opens an optional
  // server-to-client SSE stream with GET. This proxy is stateless (one
  // transport per POST, no session id), so it offers none, and the spec's
  // answer for that is 405 with `Allow: POST`. A 404 here made a conformant
  // client report a transport error after every `initialize`. DELETE ends a
  // session, and none is ever issued, so it is 405 too (ADR-0311: the spec's
  // answer for a server without sessions, where a 404 read as "session gone").
  // Auth still runs first (the app-level hook), so an anonymous probe gets 401.
  const postOnly = async (_req: unknown, reply: FastifyReply) =>
    reply.status(405).header("allow", "POST").send({ error: "method_not_allowed", detail: "this MCP endpoint is POST-only (stateless Streamable HTTP)" });
  app.get("/mcp/:serverId", postOnly);
  app.delete("/mcp/:serverId", postOnly);

  app.post("/mcp/:serverId", async (req, reply) => {
    // ADR-0311: the transport MUSTs the SDK does not enforce for us, before anything reaches an upstream
    const originRefused = mcpOriginRefusal(req.headers.origin, resolvePublicUrl());
    if (originRefused) return reply.status(originRefused.status).send({ error: originRefused.error, detail: originRefused.detail });
    if (mcpBatchRefused(req.body, req.headers["mcp-protocol-version"])) return reply.status(400).send(MCP_BATCH_REFUSAL);
    // ADR-0311 decision 4 (slice 1): the v2 SDK's own era classification. Side-effect free; every refusal below runs
    // for both eras, and only the serving step at the end differs.
    const modern = await isModernMcpRequest(req);
    const { serverId } = proxyParams.parse(req.params);
    const queryParse = proxyQuery.safeParse(req.query);
    if (!queryParse.success) {
      // a malformed ?project= is the header's own 400; anything else keeps the
      // route's ordinary validation error
      if (queryParse.error.issues.some((i) => i.path[0] === "project")) {
        return reply.status(400).send({ error: "invalid_project_id" });
      }
      throw queryParse.error;
    }
    const { intent, project: queryProject } = queryParse.data;

    // Identity comes from the app-level auth hook (API key). The bootstrap
    // token has no user identity, so it cannot call tools.
    const userId = req.authCtx.userId;
    if (!userId) {
      return reply.status(403).send({ error: "bootstrap_cannot_call_tools" });
    }

    const [serverRow] = await db.select().from(mcpServers).where(eq(mcpServers.id, serverId));
    if (!serverRow) {
      return reply.status(404).send({ error: "unknown_server" });
    }
    // ADR-0207 (G4): refused before the reply is hijacked into an MCP transport, with a plain HTTP error and its
    // deny audit row; no upstream connect, manifest sync or process start happens for a disabled server
    if (serverRow.disabledAt) {
      const refused = await refuseDisabledServer(db, { userId, serverRow, phase: "mcp" });
      return reply.status(403).send({ error: "mcp_server_disabled", ruleId: refused.ruleId, detail: refused.reason });
    }

    // ADR-0019 pillar-5 attribution. Validated EXACTLY like the invoke paths
    // validate `projectId` — a malformed id is 400, and a project the caller
    // may not bill to is 403 — and validated HERE, before the reply is hijacked
    // into an MCP transport, so the caller gets an ordinary HTTP error rather
    // than a JSON-RPC one. No header = unattributed = today's behaviour.
    let projectId: string | null = null;
    const headerParse = proxyHeaders.safeParse(req.headers);
    if (!headerParse.success) {
      return reply.status(400).send({ error: "invalid_project_id" });
    }
    const headerProject = headerParse.data[PROJECT_HEADER] ?? null;
    if (headerProject && queryProject && headerProject !== queryProject) {
      return reply.status(400).send({
        error: "project_attribution_conflict",
        detail: `the ${PROJECT_HEADER} header and the ?project= query parameter name different projects`,
      });
    }
    projectId = headerProject ?? queryProject ?? null;
    if (projectId) {
      const attribution = await assertProjectAttribution(
        db,
        projectId,
        userId,
        req.authCtx.isAdmin,
      );
      if (!attribution.ok) {
        return reply.status(attribution.status).send({ error: attribution.error });
      }
    } else {
      // ADR-0024 (O11): the admin's lever to CLOSE the unattributed gap
      // entirely — the exact mirror of the compat surfaces'
      // require_project_attribution. Rejected HERE, pre-dispatch and before
      // the reply is hijacked into an MCP transport, with a plain HTTP error
      // naming the header, and audited. ON by default (ADR-0181), and a
      // missing settings row reads as ON; off (an audited admin relaxation) =
      // the call runs and is metered into the Unattributed bucket.
      const [interception] = await db
        .select({ requireMcpAttribution: interceptionSettings.requireMcpAttribution })
        .from(interceptionSettings)
        .where(eq(interceptionSettings.id, INTERCEPTION_SETTINGS_ID));
      if (interception?.requireMcpAttribution ?? true) {
        await db.insert(auditLog).values({
          userId,
          serverId,
          detail: { phase: "attribution", requireMcpAttribution: true, receiptClass: "decision" },
          effect: "deny",
          ruleId: "mcp-attribution-required",
          ruleChain: [],
          reason:
            `unattributed MCP call rejected: this deployment requires the ${PROJECT_HEADER} ` +
            `header on every MCP tool call`,
        });
        return reply.status(400).send({
          error: "mcp_attribution_required",
          detail:
            `this deployment requires every MCP call to be attributed — set the ` +
            `${PROJECT_HEADER} header (a project you may bill to) on the MCP transport`,
        });
      }
    }

    // ADR-0250: the instance an engine run's key works for (the plan gate's one audited exception), read once
    // per MCP session, before the reply is hijacked
    const planGateEngineInstance = await engineKeyWorkflowInstance(db, req);

    // ADR-0043: the connect-time egress verdict surfaces HERE, before the
    // reply is hijacked into an MCP transport, as the route's ordinary
    // pre-hijack refusal shape — a plain 403 naming the real reason. The
    // refusal is already audited inside the guard and nothing left the box.
    let upstream: Client | null = null;
    // B3S-02: the close handler is registered BEFORE anything connects. A
    // client that disconnected while the upstream was still being opened (a
    // stdio spawn + initialize, an HTTP handshake) used to leave it open: the
    // handler was attached only after the connect returned, when the socket's
    // `close` had already fired, so the child kept running and its process
    // slot was never given back. Now the handler closes whatever is open when
    // it fires, and a connect that completes after it fired is closed at once
    // (below).
    let clientGone = false;
    let proxyTransport: StreamableHTTPServerTransport | null = null;
    const closeUpstreamSession = () => {
      const u = upstream;
      upstream = null;
      if (u) void u.close().catch(() => undefined);
    };
    reply.raw.on("close", () => {
      clientGone = true;
      if (proxyTransport) void proxyTransport.close();
      closeUpstreamSession();
    });
    // ADR-0128: the sequence reports into this, so the ONE failure row below can
    // say how hard we tried. A row per attempt was deliberately not written —
    // see upstream-retry.ts for why, which is verbatim the breaker's reasoning.
    const connectRetry = newRetryReport();
    const needsManifest = ListToolsRequestSchema.safeParse(req.body).success;
    // B3S-01: a stdio manifest request starts a process, so it needs an
    // entitlement on the server first (audited deny, nothing started), and an
    // entitled caller is served from the STORED manifest when there is one —
    // the process starts only for a call an allow decision admitted, or for
    // the first listing of a server whose manifest was never synced.
    let storedManifest: Tool[] | null = null;
    if (needsManifest && serverRow.transport === "stdio") {
      if (!(await holdsAnyEntitlement(db, userId, serverId))) {
        const decision = await refuseStdioWithoutEntitlement(db, { userId, serverId, projectId, phase: "tools/list" });
        return reply.status(403).send({ error: "mcp_no_entitlement", detail: decision.reason });
      }
      const stored = await db.select().from(mcpTools).where(eq(mcpTools.serverId, serverId)).orderBy(asc(mcpTools.name));
      if (stored.length > 0) storedManifest = stored.map(storedManifestTool);
    }
    /** The refusals that are OURS, as the route's plain pre-hijack answer (`mcpPreHijackRefusal`). */
    const ownRefusal = (err: unknown) => {
      const refused = mcpPreHijackRefusal(err);
      return refused ? reply.status(refused.status).send(refused.body) : null;
    };
    if (needsManifest) {
      // AER-024: admission and egress are adjudicated BEFORE the breaker is
      // asked. An open circuit used to answer 503 here first, so a held or
      // egress-refused server was reported as an outage — "retry later" — for
      // as long as its breaker stayed open, with no deny row. The preflight is
      // side-effect-free towards the upstream and the breaker alike.
      try {
        await preflightUpstream(db, serverRow);
      } catch (err) {
        const refused = ownRefusal(err);
        if (refused) return refused;
        throw err;
      }
      // B3S-01: served from the stored manifest = no upstream contact, so the
      // breaker (whose half-open election a listing would spend) is not asked
      const refusal = storedManifest ? null : await breakerAdmits(db, serverRow);
      if (refusal) {
        return reply.status(503)
          .header("retry-after", String(Math.ceil(refusal.refusedUntilMs / 1000)))
          .send({ error: "mcp_upstream_circuit_open", detail: refusal.reason,
            retryAfterMs: refusal.refusedUntilMs });
      }
    }
    try {
      // Tool calls own admission in the shared primitive. Protocol setup is
      // local; only a manifest request needs a connection at this boundary.
      if (needsManifest && !storedManifest) {
        // ADR-0190 I4 (review M1): for stdio, an UNLINKED placement for the manifest (no decision exists yet): its
        // own audit row, outside the I4/I8 decision contract (`placeStdioSession`)
        upstream = await connectUpstream(db, serverRow, { retry: connectRetry, placement: { userId, projectId, principal: abacPrincipalFromRequest(req) } });
      }
      // B3S-02: the client left while we were connecting — close it now
      if (clientGone || reply.raw.destroyed || req.raw.socket?.destroyed) {
        closeUpstreamSession();
        reply.hijack();
        return;
      }
    } catch (err) {
      const refused = ownRefusal(err);
      if (refused) return refused;
      // ROADMAP G2 — the third refusal shape, and the one the demo runbook had
      // a troubleshooting row for: the server is registered, the egress guard
      // permitted it and admission cleared it, and the upstream did not answer.
      //
      // This USED TO `throw err`, which escaped to the global handler and
      // became `500 {"error":"internal"}` — with nothing audited. That is the
      // single error shape this product tries hardest never to emit, on a route
      // whose entire value proposition is that every refusal is named. It is
      // also, in practice, the most common failure a new deployment hits: the
      // upstream simply is not running.
      //
      // 502, not 500: the gateway is fine and the upstream is not, and that
      // distinction is the first thing an operator needs. A DEADLINE exceeded
      // reports 504 instead, because "it refused us" and "it never finished"
      // send you to different places.
      const timedOut = isDeadlineError(err);
      const detail = timedOut
        ? `upstream MCP server '${serverRow.name}' did not complete the session handshake within ${timeouts().mcpConnectMs}ms`
        : `upstream MCP server '${serverRow.name}' could not be reached at ${serverRow.url}`;
      await auditMcpUpstreamUnreachable(db, {
        userId,
        serverId: serverRow.id,
        url: serverRow.url,
        reason: detail,
        timedOut,
        deadlineMs: timeouts().mcpConnectMs,
        attempts: connectRetry.attempts,
        retryDelaysMs: connectRetry.delaysMs,
        retryVerdict: connectRetry.lastWhy,
      });
      // count it towards the breaker. This is the ONLY place a connect failure
      // is counted: an egress refusal and an admission hold return above, and
      // neither is the upstream's fault — tripping a breaker on our own policy
      // decision would mean a governance change looked like an outage.
      // ONE failure for the whole sequence, not one per attempt. The breaker's
      // threshold was chosen against the unit "one user-visible failed
      // operation"; counting attempts would silently make it three times more
      // trigger-happy without anybody changing its configuration.
      await recordUpstreamFailure(db, serverRow, detail);
      return reply.status(timedOut ? 504 : 502).send({
        error: timedOut ? "mcp_upstream_timeout" : "mcp_upstream_unreachable",
        detail,
        deadlineMs: timeouts().mcpConnectMs,
      });
    }

    // A handshake cannot establish recovery. Each handler records success
    // only after its list or call operation actually finishes.

    // ADR-0185 G3: `tools` always; resources / prompts / completions / logging
    // only when the org has enabled a method under them (none by default)
    const orgForProtocol = await loadOrgSettings(db);
    // ADR-0188 S4 (for S5): a WORKLOAD caller (a delegated token) acts under its leaf grant on every method
    // of this route; a workload context with no grant resolves to the nil id, which no grant has, so every
    // method refuses (never decided as the person alone)
    const workloadGrantId =
      req.authCtx.via === "workload" ? (req.authCtx.delegationGrantId ?? "00000000-0000-0000-0000-000000000000") : undefined;
    // ADR-0311 decision 4: one caller context, so both eras' tool handlers are the same governed functions
    const caller: McpToolCaller = {
      db,
      dataKey: opts.dataKey,
      userId,
      serverId,
      serverRow,
      projectId,
      intent: intent ?? null,
      workloadGrantId,
      planGateEngineInstance,
      storedManifest,
      upstream: () => upstream,
      principal: () => abacPrincipalFromRequest(req),
    };
    if (modern) {
      return serveModernMcp(req, reply, {
        db,
        userId,
        serverId,
        projectId,
        listTools: () => listToolsForCaller(caller),
        callTool: (name, args, signal) => callToolForCaller(caller, name, args, signal),
        // ADR-0311 d4 slice 2: the same capabilities input as the v1 path below, minus logging (removed in 2026-07-28)
        capabilities: protocolCapabilities(modernProtocolMethods(orgForProtocol.mcpProtocolMethods ?? [])),
        protocolCall: (method, params, extra) => protocolCallForCaller(caller, method, params, extra),
        closeUpstream: closeUpstreamSession,
      });
    }
    const proxy = new Server(
      { name: "regulait-gateway", version: "0.1.0" },
      { capabilities: protocolCapabilities(orgForProtocol.mcpProtocolMethods ?? []) },
    );
    // ADR-0185 G3: every non-tool request is decided by the protocol primitive
    // (refused, disabled, or governed exactly like a tool call)
    // ADR-0364 S3 (review B): the caller's cancellation scope. A client cancels (or times out) with a
    // `notifications/cancelled` on a LATER HTTP request; it reaches the call only within the same user, server and
    // credential, so no caller can cancel another's call
    const cancelScope = [
      userId,
      serverId,
      req.authCtx.via,
      req.authCtx.apiKeyId ?? req.authCtx.virtualKeyId ?? req.authCtx.delegationGrantId ?? req.authCtx.workloadCredentialId ?? "",
    ].join("\u0000");
    const protocolSurface = installProtocolSurface(proxy, {
      db,
      userId,
      serverId,
      projectId,
      cancelScope,
      call: (method, params, extra) => protocolCallForCaller(caller, method, params, extra),
    });

    proxy.setRequestHandler(ListToolsRequestSchema, async () => listToolsForCaller(caller));
    proxy.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
      // ADR-0364 S3 (review B): the call ends when the caller cancels it (by id, from any later request of the same
      // caller), times out on its side, or closes its connection; the abort reaches the upstream (a robot run cancels)
      const tracked = trackCallerRequest(cancelScope, extra.requestId, extra.signal, db);
      try {
        return await callToolForCaller(caller, request.params.name, request.params.arguments, tracked.signal);
      } finally {
        tracked.done();
      }
    });

    // Stateless mode: one transport per request, no session tracking yet.
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    proxyTransport = transport;
    reply.hijack();
    // B3S-02: the client may have left while the protocol surface was built
    if (clientGone || req.raw.socket?.destroyed) {
      void transport.close();
      closeUpstreamSession();
      return;
    }
    await proxy.connect(transport);
    await transport.handleRequest(req.raw, reply.raw, req.body);
    // ADR-0185 G3: notification handlers run on the microtask queue after the
    // transport dispatched them; one audit row for this request's drops
    await new Promise<void>((resolve) => setImmediate(resolve));
    await protocolSurface.flush();
  });
}

/**
 * A governance outcome (shared by the tool and protocol paths) as the MCP
 * error the proxy answers with. Moved out of the `tools/call` handler
 * unchanged, so `mcp-protocol.ts` names every refusal exactly as a tool call
 * does (ADR-0185 G3).
 */
/** ADR-0354 — the `_meta` key the graduated response travels under (structured data, never mixed into markup) */
export const AGENT_RESPONSE_META_KEY = "regulait.ai/response";

/**
 * ADR-0354 — an `advise` answer: the upstream result unchanged, plus the policy's static guidance as structured
 * `_meta` and as one clearly-labelled text item appended AFTER the upstream content, so an agent that reads only text
 * still sees it and can never mistake it for tool output. The guidance is validated plain text (parseAgentGuidance).
 */
export function withPolicyAdvice(
  result: Record<string, unknown>,
  advice: ReturnType<typeof agentResponseBody> | undefined,
): Record<string, unknown> {
  if (!advice?.message) return result;
  const meta = (result._meta && typeof result._meta === "object" ? result._meta : {}) as Record<string, unknown>;
  const content = Array.isArray(result.content) ? result.content : [];
  return {
    ...result,
    content: [...content, { type: "text", text: `[RegulAIt policy advice] ${advice.message}` }],
    _meta: { ...meta, [AGENT_RESPONSE_META_KEY]: advice },
  };
}

/**
 * D-2026-11-22-05: a paid call that warn-only let through over its project budget says so to the agent, the same way
 * policy advice does: a text block it reads and the structured warning under `_meta["io.regulait/budget-warning"]`.
 */
export function withBudgetWarning(
  result: Record<string, unknown>,
  warning: PaidCallBudgetWarning | undefined,
): Record<string, unknown> {
  if (!warning) return result;
  const meta = (result._meta && typeof result._meta === "object" ? result._meta : {}) as Record<string, unknown>;
  const content = Array.isArray(result.content) ? result.content : [];
  return {
    ...result,
    content: [...content, { type: "text", text: `[RegulAIt budget warning] ${warning.message}` }],
    _meta: { ...meta, [PAID_CALL_BUDGET_WARNING_META_KEY]: warning },
  };
}

export function mcpErrorForGovernanceOutcome(
  outcome: Exclude<GovernedToolCallOutcome, { kind: "allowed" | "unknown_tool" }>,
): McpError {
  switch (outcome.kind) {
    case "denied": {
      // ADR-0354: a `correct` refusal also tells the agent the approved route, as validated plain text in the
      // message and as structured error data. It carries no grant: the agent's retry is decided afresh.
      const steer = outcome.decision.response?.kind === "correct" ? agentResponseBody(outcome.decision.response) : null;
      return new McpError(
        ErrorCode.InvalidRequest,
        `Denied by policy: ${outcome.decision.reason}` +
          (steer ? ` — ${steer.message ?? ""} Instead: ${steer.alternative ?? ""}` : ""),
        // ADR-0186 decision 32: the connector route's 403 code, carried in the
        // error data (a JSON-RPC answer has no HTTP status of its own)
        outcome.decision.ruleId === CREDENTIAL_AUDIENCE_RULE_ID
          ? { error: CREDENTIAL_AUDIENCE_ERROR, status: 403 }
          : steer
            ? { [AGENT_RESPONSE_META_KEY]: steer }
            : undefined,
      );
    }
    // §8.4 input block: denied pre-call, nothing executed, nothing billed.
    // The message names CATEGORIES only, never the matched content.
    case "pii_blocked":
      return new McpError(ErrorCode.InvalidRequest, `Denied by policy: ${outcome.reason}`);
    // ADR-0042 input block: same shape, same honesty — a real MCP error,
    // never a fabricated empty success, and CATEGORIES only in the message.
    case "guardrail_blocked":
      return new McpError(ErrorCode.InvalidRequest, `Denied by policy: ${outcome.reason}`);
    // ADR-0103 pillar-5 block: the attributed project's budget is
    // exhausted, so nothing ran, nothing was consumed and nothing billed.
    // The message names the same error the model path returns (409
    // project_budget_exceeded) so an operator reading either surface sees
    // one condition, not two.
    case "budget_blocked":
      return new McpError(
        ErrorCode.InvalidRequest,
        `Denied by policy: ${outcome.error}` + (outcome.detail ? ` — ${outcome.detail}` : ""),
      );
    case "approval_required": {
      // name the approver by display name when the kernel carried one — the
      // approval id keeps the full UUID (a caller retries with it)
      const decision = outcome.decision;
      const approverLabel = decision.approverName
        ? `'${decision.approverName}' (${decision.approverUserId!.slice(0, 8)}…)`
        : `'${decision.approverUserId}'`;
      return new McpError(
        ErrorCode.InvalidRequest,
        `Approval required: approval '${outcome.approvalId}' is pending sign-off by ` +
          `approver ${approverLabel}. Retry after approval.`,
      );
    }
    case "approval_consumed_race":
      return new McpError(
        ErrorCode.InvalidRequest,
        `Approval '${outcome.approvalId}' was already consumed — retry to request a new approval.`,
      );
    // ADR-0105: the two consent-freshness refusals. Both name the retired
    // row AND the replacement, so a caller reading the error knows the old
    // signature is dead and which row now needs signing — never a bare
    // "denied" that leaves them retrying into the same wall.
    case "approval_expired":
      return new McpError(
        ErrorCode.InvalidRequest,
        `Approval ${outcome.supersededApprovalIds.map((id) => `'${id}'`).join(", ")} expired ` +
          `before it was used and has been superseded.` +
          (outcome.requeuedApprovalId
            ? ` Approval '${outcome.requeuedApprovalId}' has been raised in its place and is ` +
              `pending sign-off. Retry after approval.`
            : ` Retry to raise a fresh approval.`),
      );
    case "approval_context_stale":
      return new McpError(
        ErrorCode.InvalidRequest,
        `Approval ${outcome.supersededApprovalIds.map((id) => `'${id}'`).join(", ")} was granted ` +
          `under a policy context that has since changed and has been superseded.` +
          (outcome.requeuedApprovalId
            ? ` Approval '${outcome.requeuedApprovalId}' has been raised under the current policy ` +
              `and is pending sign-off. Retry after approval.`
            : ` Retry to raise a fresh approval.`),
      );
    // Tool admission happens after governance, inside the MCP handler.
    // The response is already hijacked, so expose the retry window in the
    // MCP error; manifest admission can still return a pre-hijack HTTP 503.
    case "upstream_circuit_open":
      return new McpError(
        ErrorCode.InternalError,
        `Upstream unavailable: ${outcome.reason}. Retry after ` +
          `${Math.ceil(outcome.retryAfterMs / 1000)}s.`,
      );
  }
}

/** AER-039 — the upstream a call was bound to, safe for the audit ledger */
/** ADR-0186 decision 32: the refusal as a governed deny (every surface already maps `denied`) */
export function credentialAudienceDecision(reason: string): Decision {
  return { effect: "deny", ruleId: CREDENTIAL_AUDIENCE_RULE_ID, ruleChain: [], reason };
}

function auditTarget(row: { url: string; allowPrivateRanges: boolean | null; admissionManifestDigest: string | null }) {
  let host: string | null = null;
  try {
    host = new URL(row.url).host;
  } catch {
    host = null;
  }
  return { host, allowPrivateRanges: row.allowPrivateRanges ?? null, admissionManifestDigest: row.admissionManifestDigest ?? null };
}

/** AER-039 — the target a queued MCP consent is bound to, as an approver sees it */
export interface ApprovalBoundTarget {
  host: string | null;
  allowPrivateRanges: boolean | null;
  admissionManifestDigest: string | null;
}

/**
 * AER-039 — the target each MCP consent was BOUND to, for the review surface.
 *
 * Read back from the tool-call audit row the queueing call wrote (`auditTarget`
 * above, beside the same `contextDigest`), never from the server row's CURRENT
 * values: an approver signs what the call was evaluated against, and a server
 * edited since must not be shown as the thing being signed. The context digest
 * commits to the full target, so ANY audit row carrying the consent's own digest
 * names exactly its target; the time window is only a scan bound on the
 * (user_id, at) index. The queueing row precedes `requested_at`; the five
 * minutes after it absorb gateway/database clock skew (audit `at` is stamped by
 * the gateway, `requested_at` by Postgres). No such row — a pre-v3 consent, a
 * row not queued by the proxy — is null: shown as not recorded, never filled in
 * from the live row.
 */
export async function boundTargetsForApprovals(
  db: Db,
  approvalIds: string[],
): Promise<Map<string, ApprovalBoundTarget | null>> {
  const out = new Map<string, ApprovalBoundTarget | null>();
  if (approvalIds.length === 0) return out;
  // Raw SQL on purpose: drizzle un-qualifies column refs inside a single-table
  // select's SQL field, which would compare audit_log's columns with themselves.
  const res = await db.execute(sql`
    select a.id as "approvalId", (
      select l.detail -> 'target' from audit_log l
      where l.user_id = a.user_id
        and l.server_id = a.server_id
        and l.tool_name = a.tool_name
        and l.at <= a.requested_at + interval '5 minutes'
        and l.at > a.requested_at - interval '1 hour'
        and l.detail ->> 'contextDigest' = a.context_digest
        and jsonb_typeof(l.detail -> 'target') = 'object'
      order by l.at desc
      limit 1
    ) as "target"
    from approvals a
    where a.id in (${sql.join(approvalIds.map((id) => sql`${id}`), sql`, `)})
  `);
  for (const row of (res as unknown as { rows: Array<{ approvalId: string; target: unknown }> }).rows) {
    const t = row.target;
    if (t === null || typeof t !== "object" || Array.isArray(t)) {
      out.set(row.approvalId, null);
      continue;
    }
    const v = t as Record<string, unknown>;
    out.set(row.approvalId, {
      host: typeof v.host === "string" ? v.host : null,
      allowPrivateRanges: typeof v.allowPrivateRanges === "boolean" ? v.allowPrivateRanges : null,
      admissionManifestDigest: typeof v.admissionManifestDigest === "string" ? v.admissionManifestDigest : null,
    });
  }
  return out;
}
