/**
 * ADR-0185 G3 — MCP PROTOCOL COVERAGE: the non-tool methods, one at a time,
 * each behind the same per-user decision as a tool call.
 *
 * Before G3 the proxy advertised `tools` only and answered every other method
 * with the SDK's -32601. That was not a pass-through, so G3 OPENS methods; it
 * does not close a hole. Each governed method passes, in order:
 *
 *   0. never one of the ALWAYS-REFUSED methods (`resources/subscribe`,
 *      `resources/unsubscribe`, `sampling/*`, `elicitation/*`, `roots/*`):
 *      refused by name and audited `mcp-method-unsupported`, whatever the org
 *      enables. Anything else outside the vocabulary stays -32601.
 *   1. THE ORG ENABLES IT (`org_settings.mcp_protocol_methods`, empty by
 *      default). Disabled = "Denied by policy", audited `mcp-method-disabled`.
 *   2. THE KERNEL DECIDES on `ToolRef{serverId, name: <grant>, kind,
 *      surface: "protocol"}` through `governedEvaluate` — grants by name
 *      (a read-only-all server grant never covers it), revocations, the lead
 *      ceiling, ABAC, data-scope rules (`resources/read` is decided on
 *      `{uri}`, so a rule with toolName `mcp:resources`, argPath `uri` is an
 *      exact allow-list), rate limits, approvals and the execution halt. One
 *      audit row for the decision, as for a tool call. The compliance
 *      read-only posture, the project budget and the approvals queue follow,
 *      through the SAME helpers the tool path uses.
 *   3. THE UPSTREAM ADVERTISES IT. Its capabilities are only known from its
 *      `initialize` answer, and nothing may reach the upstream before an allow
 *      (a deny must cost the upstream zero requests), so this check runs on
 *      the connection opened after the allow: a server that does not
 *      advertise the capability gets the handshake only, never the method,
 *      and the caller gets -32601. (ADR-0185 lists this gate second; the
 *      "connects only after an allow" rule beside it decides the order.)
 *
 * What is sent upstream is EXACTLY what was decided: the params are rebuilt
 * from the decided arguments (`_meta` and unknown keys are not forwarded), so
 * the consent digest, the data-scope check and the bytes on the wire agree.
 *
 * Content: arguments go through the same input scans as tool arguments (PII,
 * guardrails); resource contents, prompt messages, completion values and list
 * results go through the same output scans as a tool result (PII, guardrails
 * including prompt injection). An output block withholds the result.
 */
import { randomUUID } from "node:crypto";
import { agentResponseAuditFacts, type GovernedActor } from "@regulait/policy-kernel";
import { DelegationRefusedError } from "./delegation.js";
import { definitionPinRefusal } from "./mcp-definition-pins.js";
import { actorForGrant, delegationRefusalDecision } from "./in-process-delegation.js";
import { armOutboundIdentity, outboundIdentityFor } from "./mcp-identity-assertion.js";
import { armUpstreamExchange, UpstreamExchangeHolder } from "./upstream-token-exchange.js";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  CompleteRequestSchema,
  CompleteResultSchema,
  EmptyResultSchema,
  ErrorCode,
  GetPromptRequestSchema,
  GetPromptResultSchema,
  ListPromptsRequestSchema,
  ListPromptsResultSchema,
  ListResourcesRequestSchema,
  ListResourcesResultSchema,
  ListResourceTemplatesRequestSchema,
  ListResourceTemplatesResultSchema,
  CancelledNotificationSchema,
  LoggingMessageNotificationSchema,
  McpError,
  ProgressNotificationSchema,
  ReadResourceRequestSchema,
  ReadResourceResultSchema,
  SetLevelRequestSchema,
  type JSONRPCRequest,
  type ServerCapabilities,
  type ServerNotification,
} from "@modelcontextprotocol/sdk/types.js";
import { auditLog, eq, mcpServers, type Db } from "@regulait/db";
import { broadcastCallerCancel, cancelCallerRequest, trackCallerRequest } from "./caller-cancel.js";
import type { Decision } from "@regulait/policy-kernel";
import {
  approvalArgumentsPreview,
  guardrailCategoryList,
  MCP_PROTOCOL_METHOD_GRANTS,
  MCP_PROTOCOL_METHODS,
  MCP_PROTOCOL_REFUSED_METHODS,
  redactPiiPayload,
  type McpProtocolGrantName,
  type McpProtocolMethod,
  type PiiHit,
} from "@regulait/shared";
import { approvalTargetForServer, auditPolicyChangedRefusal, decisionPolicyStillCurrent, governedEvaluate } from "./governed-evaluate.js";
import { applyAgentResponseEffectsInTx, type AgentResponseEffects } from "./agent-response-effects.js";
import { recordDecision } from "./metrics.js";
import { loadOrgSettings } from "./org-settings.js";
import {
  enforcePII,
  piiCategoryList,
  piiInternationalCategories,
  preDispatchProjectGate,
  projectMcpMode,
  projectPiiMode,
  stricterPiiMode,
} from "./projects.js";
import {
  flattenFindings,
  guardrailOutcome,
  recordGuardrailDecision,
  resolveGuardrailPolicy,
  runGuardrailsAsync,
} from "./guardrails.js";
import type { AbacPrincipalContext } from "./abac-principal.js";
import { recordSpan, type TraceContext } from "./tracing.js";
import { decodeMcpBlobs, scannableMcpText } from "./mcp-pii.js";
import { labelRelayedValue, lazyLabelPolicy, mcpResultLabelGate } from "./mcp-labels.js";
import { timeouts } from "./timeouts.js";
import { classifyUpstreamError, withUpstreamRetry } from "./upstream-retry.js";
import { breakerAdmits, recordUpstreamFailure, recordUpstreamSuccess } from "./upstream-breaker.js";
import {
  connectUpstream,
  consumeApprovalOrRetire,
  credentialAudienceDecision,
  preflightUpstream,
  queueGovernedApproval,
  type GovernedToolCallOutcome,
} from "./mcp-proxy.js";
import { refuseOutboundCredentialAudience } from "./outbound-audience.js";
import {
  cancelUnattachedStdioSession,
  placeGovernedStdio,
  registerLinkedStdioSession,
  stdioPlacementContext,
  type GovernedStdioPlacement,
  type StdioSession,
} from "./executor-stdio.js";
import { checkStdioClosure } from "./mcp-transports.js";
import { classifyScannedContent, recordContentProvenance } from "./content-provenance.js";
import { stdioRefusalSentence } from "./mcp-egress.js";
import { mcpCallDestinationUrl } from "./openapi-tools.js";
import { errMessage } from "./err-serializer.js";
import { governedProcessingLimit, processingRefusalDecision } from "./governed-core.js";

/** ADR-0185 G3: the reserved tool-name prefix. Protocol grants live under it
 * (`mcp:resources`, ...), so no upstream TOOL may carry it: a tool so named
 * would be callable under a protocol grant. Admission refuses such a manifest
 * (mcp-admission.ts); the tool path also refuses the name outright. */
export const MCP_RESERVED_TOOL_PREFIX = "mcp:";

export function isReservedToolName(name: string): boolean {
  return name.startsWith(MCP_RESERVED_TOOL_PREFIX);
}

/** the ServerCapabilities key each grant opens */
const CAPABILITY_OF: Record<McpProtocolGrantName, "resources" | "prompts" | "completions" | "logging"> = {
  "mcp:resources": "resources",
  "mcp:prompts": "prompts",
  "mcp:completion": "completions",
  "mcp:logging": "logging",
};

/** how each governed method is parsed, decided, sent and read back */
interface MethodSpec {
  /** the SDK's own request schema (the SDK's zod, not ours) */
  request: { safeParse(v: unknown): { success: boolean; data?: unknown } };
  result: Parameters<Client["request"]>[1];
  /** the arguments the kernel decides on — and EXACTLY the params sent upstream */
  decided: (params: Record<string, unknown>) => Record<string, unknown>;
  /** a listing is bounded like a manifest read; the rest like a tool call */
  budget: "list" | "call";
}

const cursorOnly = (p: Record<string, unknown>) => (p.cursor !== undefined ? { cursor: p.cursor } : {});

const METHOD_SPECS: Record<McpProtocolMethod, MethodSpec> = {
  "resources/list": { request: ListResourcesRequestSchema, result: ListResourcesResultSchema, decided: cursorOnly, budget: "list" },
  "resources/templates/list": {
    request: ListResourceTemplatesRequestSchema,
    result: ListResourceTemplatesResultSchema,
    decided: cursorOnly,
    budget: "list",
  },
  // THE DATA-ACCESS DECISION: the kernel sees `{uri}` and nothing else, so a
  // data-scope rule on argPath `uri` is an exact allow-list of readable URIs
  "resources/read": { request: ReadResourceRequestSchema, result: ReadResourceResultSchema, decided: (p) => ({ uri: p.uri }), budget: "call" },
  "prompts/list": { request: ListPromptsRequestSchema, result: ListPromptsResultSchema, decided: cursorOnly, budget: "list" },
  "prompts/get": {
    request: GetPromptRequestSchema,
    result: GetPromptResultSchema,
    decided: (p) => ({ name: p.name, ...(p.arguments !== undefined ? { arguments: p.arguments } : {}) }),
    budget: "call",
  },
  "completion/complete": {
    request: CompleteRequestSchema,
    result: CompleteResultSchema,
    decided: (p) => ({ ref: p.ref, argument: p.argument, ...(p.context !== undefined ? { context: p.context } : {}) }),
    budget: "call",
  },
  "logging/setLevel": { request: SetLevelRequestSchema, result: EmptyResultSchema, decided: (p) => ({ level: p.level }), budget: "call" },
};

export function isGovernedProtocolMethod(method: string): method is McpProtocolMethod {
  return (MCP_PROTOCOL_METHODS as readonly string[]).includes(method);
}

/** refused always, whatever the org enables (prefix entries end in `/`) */
export function isRefusedProtocolMethod(method: string): boolean {
  return MCP_PROTOCOL_REFUSED_METHODS.some((m) => (m.endsWith("/") ? method.startsWith(m) : method === m));
}

/**
 * The capabilities the proxy advertises: `tools` always, and each protocol
 * capability only when the org has enabled at least one method under it.
 * Never `subscribe` or `listChanged` — the proxy is stateless and relays
 * neither.
 */
export function protocolCapabilities(enabled: readonly string[]): ServerCapabilities {
  const caps: ServerCapabilities = { tools: {} };
  for (const method of enabled) {
    if (!isGovernedProtocolMethod(method)) continue;
    caps[CAPABILITY_OF[MCP_PROTOCOL_METHOD_GRANTS[method].grant]] = {};
  }
  return caps;
}

/** audit text: a client-chosen method name, bounded */
const methodLabel = (method: string) => method.slice(0, 200);

export type GovernedProtocolCallOutcome =
  | { kind: "allowed"; result: Record<string, unknown> }
  /** -32601: not a method this gateway knows, or the upstream does not advertise it */
  | { kind: "method_not_found" }
  /** refused always (`mcp-method-unsupported`) */
  | { kind: "unsupported"; reason: string }
  | { kind: "invalid_params"; detail: string }
  /** the upstream answered, and the output scans withheld it */
  | { kind: "output_withheld"; reason: string }
  | Exclude<GovernedToolCallOutcome, { kind: "allowed" | "unknown_tool" }>;

export interface GovernedProtocolCallArgs {
  userId: string;
  serverId: string;
  method: string;
  params?: Record<string, unknown> | undefined;
  projectId?: string | null;
  principal?: AbacPrincipalContext;
  trace?: TraceContext | null;
  /**
   * Forward an upstream notification to the caller (the route passes the
   * request's `sendNotification`). Used only when the org enables
   * `logging/setLevel`; otherwise upstream `notifications/message` and
   * `notifications/progress` are dropped. Every forwarded one has passed the
   * output scans.
   */
  relay?: ((n: ServerNotification) => Promise<void>) | undefined;
  /** the caller's own progress token, when it asked for progress */
  progressToken?: string | number | undefined;
  /**
   * ADR-0311 decision 4 (slice 2): false = upstream `notifications/message` are never relayed (and no
   * `protocol-relay` decision is made for them). The 2026-07-28 path passes false: that revision removed
   * `logging/setLevel` and a server MUST NOT emit log messages for a request that did not set a per-request log
   * level, which this gateway does not offer. Progress for the caller's own request is unaffected.
   */
  relayLogMessages?: boolean | undefined;
  /**
   * the caller's abort (its cancellation, its own timeout, or its connection closing): passed to the upstream request,
   * so the upstream is told to stop (`notifications/cancelled`) instead of working on for a caller that has gone
   */
  signal?: AbortSignal | undefined;
  /**
   * ADR-0188 S4 — the delegation grant of a WORKLOAD caller (a delegated token, S5): the method is then
   * decided for the sponsor AND the stored chain, read fresh (decision 17). A grant that cannot be read
   * refuses, audited; it is never decided as the person alone.
   */
  delegationGrantId?: string | undefined;
  /** ADR-0188 S8: the gateway data key, which keys the pairwise subject of an outbound identity assertion */
  dataKey?: string | undefined;
}

/**
 * The one governed protocol-call primitive — the twin of
 * `executeGovernedToolCall`. Never throws for a governance outcome; upstream
 * failures (and our own admission/egress refusals) are thrown, as on the tool
 * path, so the route maps them the same way.
 */
export async function executeGovernedProtocolCall(
  db: Db,
  args: GovernedProtocolCallArgs,
): Promise<GovernedProtocolCallOutcome> {
  const startedAt = new Date();
  // ADR-0190 I4 (review M1/low): a governed stdio decision's session that no connect took (a later gate stopped the
  // method) is cancelled: its evidence says `cancelled` (later_gate), never `placed`
  const stdioHold: { session: StdioSession | null } = { session: null };
  let outcome: GovernedProtocolCallOutcome;
  try {
    outcome = await executeInner(db, args, stdioHold);
  } finally {
    if (stdioHold.session) await cancelUnattachedStdioSession(db, stdioHold.session, args.userId).catch(() => undefined);
  }
  if (args.trace) {
    const denied = outcome.kind !== "allowed" && outcome.kind !== "method_not_found" && outcome.kind !== "invalid_params";
    await recordSpan(db, args.trace, {
      kind: "tool",
      name: args.method,
      status: denied ? "denied" : outcome.kind === "allowed" ? "ok" : "error",
      statusReason: outcome.kind === "denied" ? outcome.decision.reason : "reason" in outcome ? String(outcome.reason) : null,
      startedAt,
      mcpServerId: args.serverId,
      costUsd: null,
      inputText: null,
      outputText: null,
      contentWithheld: outcome.kind !== "allowed",
      attributes: { outcome: outcome.kind, method: methodLabel(args.method) },
    });
  }
  return outcome;
}

async function executeInner(db: Db, args: GovernedProtocolCallArgs, stdioHold: { session: StdioSession | null }): Promise<GovernedProtocolCallOutcome> {
  const { userId, serverId, method } = args;
  const projectId = args.projectId ?? null;

  // GATE 0 — refused always, audited by name
  if (isRefusedProtocolMethod(method)) {
    const reason = `MCP method '${methodLabel(method)}' is not supported by this gateway and is always refused`;
    await db.insert(auditLog).values({
      userId,
      serverId,
      detail: { receiptClass:"decision", phase: "protocol", method: methodLabel(method), projectId },
      effect: "deny",
      ruleId: "mcp-method-unsupported",
      ruleChain: [],
      reason,
    });
    recordDecision({ surface: "mcp_protocol", effect: "deny" });
    return { kind: "unsupported", reason };
  }
  if (!isGovernedProtocolMethod(method)) return { kind: "method_not_found" };

  const { grant, kind } = MCP_PROTOCOL_METHOD_GRANTS[method];
  const spec = METHOD_SPECS[method];

  // GATE 1 — the org enables the method (empty by default: all refused)
  const org = await loadOrgSettings(db);
  const enabled = (org.mcpProtocolMethods ?? []) as readonly string[];
  if (!enabled.includes(method)) {
    const decision: Decision = {
      effect: "deny",
      ruleId: "mcp-method-disabled",
      ruleChain: [],
      reason: `MCP method '${method}' is not enabled for this organization (mcpProtocolMethods)`,
    };
    await db.insert(auditLog).values({
      userId,
      serverId,
      toolName: grant,
      detail: { receiptClass:"decision", phase: "protocol", method, projectId },
      ...decision,
    });
    recordDecision({ surface: "mcp_protocol", effect: "deny" });
    return { kind: "denied", decision };
  }

  const parsed = spec.request.safeParse({ method, params: args.params ?? {} });
  if (!parsed.success) {
    return { kind: "invalid_params", detail: `invalid ${method} request` };
  }
  const decided = spec.decided(((parsed.data as { params?: Record<string, unknown> }).params ?? {}) as Record<string, unknown>);

  const [serverRow] = await db.select().from(mcpServers).where(eq(mcpServers.id, serverId));
  if (!serverRow) return { kind: "method_not_found" };

  // ADR-0246 — a prompt or resource that changed since approval is refused (under 'block'), before any connect
  const pinTarget =
    method === "prompts/get" && typeof decided.name === "string"
      ? ({ kind: "prompt", name: decided.name } as const)
      : method === "resources/read" && typeof decided.uri === "string"
        ? ({ kind: "resource", name: decided.uri } as const)
        : null;
  if (pinTarget) {
    const pinned = await definitionPinRefusal(db, serverId, pinTarget.kind, pinTarget.name);
    if (pinned) {
      const decision: Decision = { effect: "deny", ruleId: pinned.ruleId, ruleChain: [], reason: pinned.reason };
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName: grant,
        detail: { receiptClass: "decision", phase: "protocol", method, projectId, definitionPinStatus: pinned.status },
        ...decision,
      });
      recordDecision({ surface: "mcp_protocol", effect: "deny" });
      return { kind: "denied", decision };
    }
  }

  // GATE 2 — the kernel, on the protocol surface
  const ref = { serverId, name: grant, kind, surface: "protocol" as const };
  // ADR-0188 S4: a delegated caller's chain, read now (a protocol call bills nothing: its cost is known)
  let delegatedActor: GovernedActor | null = null;
  if (args.delegationGrantId) {
    try {
      delegatedActor = await actorForGrant(db, args.delegationGrantId, { costKnown: true });
    } catch (err) {
      if (!(err instanceof DelegationRefusedError)) throw err;
      const decision = delegationRefusalDecision(err);
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName: grant,
        detail: { receiptClass: "decision", phase: "protocol", method, projectId, delegationGrantId: args.delegationGrantId },
        ...decision,
      });
      recordDecision({ surface: "mcp_protocol", effect: "deny" });
      return { kind: "denied", decision };
    }
  }
  const {
    decision: evaluatedDecision,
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
      ref,
      decided,
      null,
      projectId,
      args.principal,
      undefined,
      undefined,
      approvalTargetForServer(serverId, serverRow),
      // ADR-0188 S4: a delegated (workload) caller is decided with its stored chain; a person's own call is `null`
      { actor: delegatedActor },
    );
  // ADR-0190 I4 (review M1): a stdio placement refused inside the decision's transaction makes the decision the refusal
  let decision: Decision = evaluatedDecision;
  // ADR-0186 V, decision 32 — the decided params (EXACTLY what is sent) against
  // the registered upstream URL, after the entitlement decision and before its
  // row (see the tool path in mcp-proxy.ts: a refused payload leaves no
  // arguments digest); stdio has no host and is out of scope
  if (decision.effect !== "deny" && serverRow.transport !== "stdio") {
    const audience = await refuseOutboundCredentialAudience(db, {
      userId,
      surface: "mcp_protocol",
      content: [decided],
      // ADR-0353: an openapi server's calls reach its source's base URL
      destinations: [await mcpCallDestinationUrl(db, serverRow)],
      projectId,
      subject: { serverId, toolName: grant },
      detail: { method, approvalScope, contextDigest, target: auditTarget(serverRow) },
    });
    if (audience) {
      recordDecision({ surface: "mcp_protocol", effect: "deny" });
      return { kind: "denied", decision: credentialAudienceDecision(audience.reason) };
    }
  }
  // ADR-0189 B2: written only if the epoch and the kill-switch state it was decided under still hold, read in
  // this transaction (`decisionPolicyStillCurrent`); otherwise refused, nothing written, nothing run
  //
  // ADR-0190 I4 (review M1, with the I8 contract): an ALLOWED method on a stdio server decides its isolation placement
  // in this same transaction, keyed to the decision row's id, exactly as a governed tools/call does (mcp-proxy.ts). A
  // refused placement makes the decision itself the refusal (rule id `execution-profile`); an offered one is the
  // session the connect below attaches to. A row whose closure image is not pinned is left to the connect, which
  // refuses it (`mcp_stdio_image_unpinned`).
  const decisionAuditId = randomUUID();
  let stdioPlacement: GovernedStdioPlacement | null = null;
  const stdioClosure = serverRow.transport === "stdio" ? checkStdioClosure(serverRow.stdioCommandDigest, serverRow.stdioCommand, serverRow.stdioArgs) : null;
  // ADR-0354 §7: a `disable` halts the acting agent in this transaction; a `block_session` ends its run after commit
  let responseEffects: AgentResponseEffects | null = null;
  const recorded = await db.transaction(async (tx) => {
    if (!(await decisionPolicyStillCurrent(tx as unknown as Db, { policyEpoch, killSwitch }, { serverId, toolName: grant }))) return false;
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
      surface: "mcp_protocol",
    });
    if (decision.effect === "allow" && stdioClosure?.ok) {
      const placed = await placeGovernedStdio(tx as unknown as Db, decisionAuditId, {
        ...(await stdioPlacementContext(tx as unknown as Db, { userId, projectId, delegationGrantId: args.delegationGrantId ?? null, principal: args.principal ?? null })),
        mcpServerId: serverId,
        imageDigest: stdioClosure.image,
      });
      stdioPlacement = placed;
      if (placed.kind === "refused") {
        decision = {
          effect: "deny",
          ruleId: "execution-profile",
          ruleChain: decision.ruleChain,
          reason: `stdio MCP server '${serverRow.name}' refused (execution_profile_unavailable: ${placed.code}): ${stdioRefusalSentence(placed.code)}`,
        };
      }
    }
    const placement = stdioPlacement as GovernedStdioPlacement | null;
    await tx.insert(auditLog).values({
    id: decisionAuditId,
    userId,
    serverId,
    toolName: grant,
    detail: {
      receiptClass:"decision",
      phase: "protocol",
      method,
      argumentsDigest,
      approvalScope,
      contextDigest,
      projectId,
      target: auditTarget(serverRow),
      // ADR-0189 B2: the approved queue row this decision relied on (R5), and the policy generation and
      // kill-switch state it was decided under (§4 policy facts)
      ...(approvedApprovalId ? { approvedApprovalId } : {}),
      policyEpoch,
      killSwitch,
      // ADR-0354: every decision row records the response the agent was given, and what its side effects did
      agentResponse: agentResponseAuditFacts(decision),
      ...(responseEffects ? { responseEffects: (responseEffects as AgentResponseEffects).facts } : {}),
      // ADR-0190 I4: the placement this decision made (its row is keyed to this audit row)
      ...(placement
        ? {
            execution: {
              ...(placement.kind === "offered"
                ? { placementId: placement.placementId, offerId: placement.offerId }
                : { placementId: placement.placementId, refusal: "execution_profile_unavailable", reason: placement.code }),
              // ADR-0190 owner decision C: the subject kind and the relaxation the requirement relied on
              ...(placement.relaxation ? { relaxation: placement.relaxation } : {}),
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
      toolName: grant,
      decidedPolicyEpoch: policyEpoch,
      detail: { method, projectId, target: auditTarget(serverRow) },
    });
    recordDecision({ surface: "mcp_protocol", effect: "deny" });
    return { kind: "denied", decision: refusal };
  }
  await (responseEffects as AgentResponseEffects | null)?.afterCommit?.(db);
  // ADR-0190 I4: the executor's stdio window must find the session as soon as its report is accepted. If this call
  // returns without its connect taking the session, `executeGovernedProtocolCall` cancels it (later_gate).
  const linked = stdioPlacement as GovernedStdioPlacement | null;
  const linkedOfferId = linked?.kind === "offered" && stdioClosure?.ok ? linked.offerId : null;
  if (linked?.kind === "offered" && stdioClosure?.ok) {
    stdioHold.session = registerLinkedStdioSession(db, { offerId: linked.offerId, executorId: linked.executorId }, { command: stdioClosure.command, args: stdioClosure.args }, userId);
  }
  recordDecision({ surface: "mcp_protocol", effect: decision.effect });
  if (decision.effect === "deny") return { kind: "denied", decision };

  // ADR-0023 — a read_only project may not run a WRITE method (logging/setLevel)
  if (kind === "write" && projectId) {
    const mcpMode = await projectMcpMode(db, projectId);
    if (mcpMode?.mode === "read_only") {
      const reason =
        `write method '${method}' denied: project '${mcpMode.projectName}' (${projectId}) is read_only under ` +
        `compliance profile(s) ${mcpMode.governingTags.map((t) => `'${t}'`).join(", ")} (mcpDefaultMode)`;
      const deny: Decision = { effect: "deny", ruleId: "mcp-default-mode", ruleChain: [], reason };
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName: grant,
        detail: { receiptClass:"decision", phase: "compliance", method, mcpDefaultMode: "read_only", projectId, governingTags: mcpMode.governingTags },
        ...deny,
      });
      return { kind: "denied", decision: deny };
    }
  }

  // ADR-0103 — a frozen project dispatches nothing, protocol methods included
  const projectBudget = await preDispatchProjectGate(db, projectId, userId);
  if (!projectBudget.ok) {
    await db.insert(auditLog).values({
      userId,
      serverId,
      toolName: grant,
      detail: { receiptClass:"decision", phase: "project-budget", method, projectId },
      effect: "deny",
      ruleId: "project-budget-cap",
      ruleChain: [],
      reason: `MCP method '${method}' blocked: ${projectBudget.error} — ${projectBudget.detail ?? "project budget exhausted"}`,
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
      toolName: grant,
      projectId,
      decision,
      retiredApprovals,
      contextDigest,
      approvalScope,
      argumentsDigest,
      argumentsPreview: approvalArgumentsPreview(decided),
      argumentsPreviewKind: "arguments_v1",
      matchedApprovalRuleIds,
    });
  }

  // INPUT SCANS — the decided arguments (a resource URI, prompt arguments,
  // completion arguments), before anything reaches the upstream
  const piiMode = await projectPiiMode(db, projectId);
  const piiIntl = await piiInternationalCategories(db);
  const inputText = JSON.stringify(decided);
  let inputHits: PiiHit[] = [];
  if (piiMode) {
    // redaction of protocol arguments is not offered (the consent and the
    // data-scope decision are bound to these exact bytes): a hit is refused
    inputHits = piiMode === "redact" ? redactPiiPayload(decided, piiIntl).hits : enforcePII(piiMode, { input: inputText }, piiIntl).hits;
    if (inputHits.length > 0 && (piiMode === "block" || piiMode === "redact")) {
      const reason =
        piiMode === "redact"
          ? `MCP method '${method}' arguments contain PII (${piiCategoryList(inputHits)}) and are not redacted on this path`
          : `input contains PII: ${piiCategoryList(inputHits)}`;
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName: grant,
        detail: { receiptClass:"decision", phase: "pii", method, pii: { mode: piiMode, action: "block", phase: "input", inputHits, outputHits: [] }, projectId },
        effect: "deny",
        ruleId: "pii-blocked",
        ruleChain: [],
        reason,
      });
      return { kind: "pii_blocked", reason, pii: { mode: piiMode, action: "block", inputHits, outputHits: [], withheld: false } };
    }
  }
  // ADR-0224 addendum (2026-11-20): the processing limit, the governed core's one check path, on the decided arguments
  const processingRefusal = await governedProcessingLimit(db, {
    userId,
    target: { type: "mcp_tool", serverId, toolName: grant, method },
    projectId,
    input: inputText,
  });
  if (processingRefusal) return { kind: "denied", decision: processingRefusalDecision(processingRefusal) };
  const guardrails = await resolveGuardrailPolicy(db, { projectId, userId });
  if (guardrails.active) {
    const evaluation = await runGuardrailsAsync(guardrails, "input", inputText);
    const g = guardrailOutcome(evaluation);
    if (g) {
      await recordGuardrailDecision(db, {
        userId,
        objectType: "mcp_server",
        objectId: serverId,
        projectId,
        evaluation,
        outcome: g,
        detail: { toolName: grant, method, serverId },
      });
    }
    if (evaluation.action === "block") {
      const reason = `${method} arguments blocked by guardrail: ${guardrailCategoryList(evaluation.blocking)}`;
      return {
        kind: "guardrail_blocked",
        reason,
        guardrails: { action: "block", phase: "input", findings: flattenFindings(evaluation.findings), withheld: false },
      };
    }
  }

  // ONLY NOW does anything reach the upstream: admission + egress first
  // (AER-024), then the breaker, then the connect.
  await preflightUpstream(db, serverRow);
  // ADR-0188 S8 (decision 8): an opted-in server's request for this method carries a signed assertion of who it is
  // for and who is acting. Armed here, after the decision and before the breaker election and the connect, so a
  // refusal sends nothing and spends no half-open probe.
  const outboundIdentity = outboundIdentityFor(serverRow);
  if (outboundIdentity) {
    const armed = await armOutboundIdentity(outboundIdentity, method, {
      db,
      dataKey: args.dataKey,
      server: serverRow,
      sponsorUserId: userId,
      actors: delegatedActor ? delegatedActor.chain.actors : null,
      toolName: grant,
      projectId,
    });
    if (!armed.ok) return { kind: "denied", decision: armed.decision };
  }
  // ADR-0238: a token-exchange server receives only a token obtained for the scopes mapped to THIS method
  const upstreamExchange = new UpstreamExchangeHolder(serverRow.url);
  {
    const exchanged = await armUpstreamExchange(upstreamExchange, {
      db,
      dataKey: args.dataKey,
      server: serverRow,
      sponsorUserId: userId,
      actors: delegatedActor ? delegatedActor.chain.actors : null,
      action: method,
      projectId,
    });
    if (!exchanged.ok) return { kind: "denied", decision: exchanged.decision };
  }
  const breaker = await breakerAdmits(db, serverRow);
  if (breaker) return { kind: "upstream_circuit_open", reason: breaker.reason, retryAfterMs: breaker.refusedUntilMs };
  let upstream: Client | null = null;
  try {
    try {
      upstream = await connectUpstream(db, serverRow, { outboundIdentity, upstreamExchange, placement: { userId, projectId, delegationGrantId: args.delegationGrantId ?? null, linkedOfferId, principal: args.principal ?? null } });
    } catch (err) {
      if (classifyUpstreamError(err).why !== "our_own_refusal") {
        await recordUpstreamFailure(db, serverRow, errMessage(err));
      }
      throw err;
    }

    // GATE 3 — the upstream advertises the capability (its initialize answer)
    if (!upstream.getServerCapabilities()?.[CAPABILITY_OF[grant]]) {
      await recordUpstreamSuccess(db, serverRow);
      return { kind: "method_not_found" };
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
        toolName: grant,
        projectId,
      });
      if (refused) return refused;
    }

    // upstream notifications: forwarded only when the org enables logging, and
    // only after the output scans; otherwise dropped
    const relaying = !!args.relay && enabled.includes("logging/setLevel");
    const relayLabels = lazyLabelPolicy(db);
    // B3S-05: an upstream LOG message is relayed only to a caller whose own
    // decision on `mcp:logging` allows it — evaluated (and audited) like any
    // other decision. Before, a caller allowed ANY protocol method received
    // the upstream's logs once the org enabled logging. Progress for the
    // caller's own request stays tied to the org setting alone.
    const relayLogs =
      relaying &&
      args.relayLogMessages !== false &&
      (method === "logging/setLevel" ||
        (await loggingRelayAllowed(db, { userId, serverId, serverRow, projectId, forMethod: method, principal: args.principal, delegationGrantId: args.delegationGrantId })));
    if (relayLogs) {
      upstream.setNotificationHandler(LoggingMessageNotificationSchema, async (n) => {
        const params = await scanForRelay(n.params, { labels: relayLabels, projectId, piiIntl, piiMode, guardrails });
        if (params) await args.relay!({ method: "notifications/message", params: params as never });
      });
    }
    const downstreamToken = args.progressToken;
    let result: Record<string, unknown>;
    try {
      result = (await withUpstreamRetry(
        ({ deadlineMs }) =>
          upstream!.request({ method, params: decided } as never, spec.result, {
            timeout: deadlineMs,
            ...(args.signal ? { signal: args.signal } : {}),
            ...(relaying && downstreamToken !== undefined
              ? {
                  onprogress: (p: { progress: number; total?: number; message?: string }) => {
                    void (async () => {
                      const scanned = await scanForRelay(p, { labels: relayLabels, projectId, piiIntl, piiMode, guardrails });
                      if (!scanned) return;
                      await args.relay!({
                        method: "notifications/progress",
                        params: { ...(scanned as Record<string, unknown>), progressToken: downstreamToken } as never,
                      });
                    })().catch(() => undefined);
                  },
                }
              : {}),
          }),
        {
          budgetMs: spec.budget === "list" ? timeouts().mcpListToolsMs : timeouts().mcpCallToolMs,
          // AER-038's rule for tools, kept: one attempt
          maxAttempts: 1,
          // ADR-0185 G5: one upstream operation on /metrics (the connect is
          // observed separately inside guardedMcpConnect)
          observe: { serverId: serverRow.id, transport: serverRow.transport },
        },
      )) as Record<string, unknown>;
    } catch (err) {
      // a caller that gave up is not the upstream failing: nothing is charged to its breaker
      if (!args.signal?.aborted && classifyUpstreamError(err).why !== "our_own_refusal") {
        await recordUpstreamFailure(db, serverRow, errMessage(err));
      }
      throw err;
    }
    await recordUpstreamSuccess(db, serverRow);

    // ADR-0363 (E44): the result's sensitivity labels FIRST, on the raw result, before the other output scans and before
    // anything is released (a resource body is the likeliest place for a labelled file). `block` withholds, `redact`
    // swaps each affected payload for a marker, and a label mapped to a compliance profile raises the PII mode below.
    const labelGate = await mcpResultLabelGate(db, { userId, serverId, toolName: grant, method, projectId }, result);
    if (labelGate.kind === "withhold") return { kind: "output_withheld", reason: labelGate.reason };
    const labelled = (labelGate.kind === "proceed" ? labelGate.value : result) as Record<string, unknown>;
    const outPiiMode = stricterPiiMode(piiMode, labelGate.kind === "proceed" ? labelGate.piiFloor : null);

    // OUTPUT SCANS — the same contract as a tool result
    let released: Record<string, unknown> = labelled;
    let outputHits: PiiHit[] = [];
    let withheldReason: string | null = null;
    const blobs = decodeMcpBlobs(labelled);
    if (outPiiMode === "redact") {
      try {
        // base64 blobs cannot be inspected, so they cannot be released redacted
        if (carriesBlob(labelled)) throw new Error("uninspectable");
        const transformed = redactPiiPayload(labelled, piiIntl);
        outputHits = transformed.hits;
        released = transformed.value as Record<string, unknown>;
      } catch {
        withheldReason = "output could not be released under the PII redaction policy";
      }
    } else if (outPiiMode) {
      // B3S-04: a base64 `blob` is decoded and scanned with the rest; one
      // that cannot be scanned withholds the result (every mode but off)
      if (blobs.unscannable) {
        withheldReason = "output carries encoded content that cannot be scanned for PII";
      } else {
        const chk = enforcePII(outPiiMode, { output: scannableMcpText(labelled, blobs) }, piiIntl);
        outputHits = chk.hits;
        if (chk.action === "block") withheldReason = `output contains PII: ${piiCategoryList(chk.hits)}`;
      }
    }
    if (withheldReason) {
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName: grant,
        detail: { receiptClass:"decision", phase: "pii", method, pii: { mode: outPiiMode, action: "block", phase: "output", inputHits, outputHits }, projectId },
        effect: "deny",
        ruleId: "pii-blocked",
        ruleChain: [],
        reason: `${withheldReason} — withheld`,
      });
      return { kind: "output_withheld", reason: withheldReason };
    }
    if (outPiiMode === "warn" && (inputHits.length > 0 || outputHits.length > 0)) {
      await db.insert(auditLog).values({
        userId,
        serverId,
        toolName: grant,
        detail: { receiptClass:"decision", phase: "pii", method, pii: { mode: outPiiMode, action: "warn", inputHits, outputHits }, projectId },
        effect: "allow",
        ruleId: "pii-warned",
        ruleChain: [],
        reason: `PII detected (${piiCategoryList([...inputHits, ...outputHits])}) — warned, ${method} proceeded`,
      });
    }
    if (guardrails.active) {
      const evaluation = await runGuardrailsAsync(guardrails, "output", scannableMcpText(labelled, blobs));
      const g = guardrailOutcome(evaluation);
      if (g) {
        await recordGuardrailDecision(db, {
          userId,
          objectType: "mcp_server",
          objectId: serverId,
          projectId,
          evaluation,
          outcome: g,
          detail: { toolName: grant, method, serverId },
        });
      }
      if (evaluation.action === "block") {
        return {
          kind: "output_withheld",
          reason: `guardrail violation: ${guardrailCategoryList(evaluation.blocking)}`,
        };
      }
    }
    // ADR-0193 P0 — what a protocol method returns is upstream content (a resource body, a prompt, a completion, a
    // listing's names and descriptions), so it is recorded as a tool result is: the label and both digests, under the
    // method's name, before anything is delivered. A failure to record throws, so nothing unrecorded leaves. These
    // calls carry no causal context (only the direct proxy reaches them), so the record is not gated on (P1).
    await recordContentProvenance(db, args.dataKey, {
      userId,
      source: { kind: "mcp_tool", serverId, toolName: methodLabel(method) },
      upstream: result,
      delivered: released,
      classification: classifyScannedContent({ scanned: Boolean(outPiiMode), piiHits: outputHits.length, piiWithheld: false }),
      decisionAuditId,
      contextId: null,
      projectId,
    });
    return { kind: "allowed", result: released };
  } finally {
    if (upstream) await upstream.close();
  }
}

/**
 * B3S-05: may upstream `notifications/message` be relayed to this caller? The
 * kernel decides on the `mcp:logging` protocol grant (the decision a
 * `logging/setLevel` gets), with no arguments; one audit row, phase
 * `protocol-relay`. Only a plain allow relays — an approval requirement is not
 * queued for a log stream and relays nothing.
 */
async function loggingRelayAllowed(
  db: Db,
  a: {
    userId: string;
    serverId: string;
    serverRow: Parameters<typeof approvalTargetForServer>[1];
    projectId: string | null;
    forMethod: string;
    principal: AbacPrincipalContext | undefined;
    /** ADR-0188 S4 (review M2): a workload caller's relay is decided with its chain; unreadable = no relay */
    delegationGrantId?: string | undefined;
  },
): Promise<boolean> {
  const { grant, kind } = MCP_PROTOCOL_METHOD_GRANTS["logging/setLevel"];
  let relayActor: GovernedActor | null = null;
  if (a.delegationGrantId) {
    try {
      relayActor = await actorForGrant(db, a.delegationGrantId, { costKnown: true });
    } catch (err) {
      if (err instanceof DelegationRefusedError) return false;
      throw err;
    }
  }
  const ref = { serverId: a.serverId, name: grant, kind, surface: "protocol" as const };
  const { decision, argumentsDigest, contextDigest } = await governedEvaluate(
    db,
    a.userId,
    a.serverId,
    ref,
    {},
    null,
    a.projectId,
    a.principal,
    undefined,
    undefined,
    approvalTargetForServer(a.serverId, a.serverRow),
    { actor: relayActor },
  );
  // ADR-0354 slice 2b: a block_session / disable response applies here too (halt with the row, session end after it)
  const relayEffects = await db.transaction(async (tx) => {
    const decisionAuditId = randomUUID();
    const fx = await applyAgentResponseEffectsInTx(tx as unknown as Db, {
      response: decision.response,
      userId: a.userId,
      actor: relayActor,
      decisionAuditId,
      surface: "mcp_protocol",
    });
    await tx.insert(auditLog).values({
      id: decisionAuditId,
      userId: a.userId,
      serverId: a.serverId,
      toolName: grant,
      detail: {
        receiptClass: "decision",
        phase: "protocol-relay",
        method: "notifications/message",
        forMethod: methodLabel(a.forMethod),
        argumentsDigest,
        contextDigest,
        projectId: a.projectId,
        agentResponse: agentResponseAuditFacts(decision),
        ...(fx ? { responseEffects: fx.facts } : {}),
      },
      effect: decision.effect,
      ruleId: decision.ruleId,
      ruleChain: decision.ruleChain,
      reason: decision.effect === "allow" ? decision.reason : `upstream log messages not relayed: ${decision.reason}`,
    });
    return fx;
  });
  await relayEffects?.afterCommit?.(db);
  recordDecision({ surface: "mcp_protocol", effect: decision.effect });
  return decision.effect === "allow";
}

/** does a result carry base64 content (`blob`) anywhere? Redaction cannot
 * inspect it, so such a result is never released under `redact`. */
function carriesBlob(value: unknown, depth = 0): boolean {
  if (depth > 64) return true;
  if (Array.isArray(value)) return value.some((v) => carriesBlob(v, depth + 1));
  if (value && typeof value === "object") {
    return Object.entries(value).some(([k, v]) => k === "blob" || carriesBlob(v, depth + 1));
  }
  return false;
}

/** the output scans for one relayed upstream notification: null = drop it */
async function scanForRelay(
  raw: unknown,
  ctx: {
    /** ADR-0363 (E44): the org's label policy, loaded at most once per relayed call */
    labels: ReturnType<typeof lazyLabelPolicy>;
    projectId: string | null;
    piiIntl: Awaited<ReturnType<typeof piiInternationalCategories>>;
    piiMode: Awaited<ReturnType<typeof projectPiiMode>>;
    guardrails: Awaited<ReturnType<typeof resolveGuardrailPolicy>>;
  },
): Promise<unknown | null> {
  // labels first: a payload a label blocks (or that cannot be read for one) is dropped, a `redact` one is a marker
  const payload = await labelRelayedValue(raw, ctx.labels);
  if (payload === null) return null;
  let value: unknown = payload;
  const blobs = decodeMcpBlobs(payload);
  try {
    // B3S-04: a blob is never relayed unscanned (redact cannot rewrite one)
    if (ctx.piiMode && (blobs.unscannable || (ctx.piiMode === "redact" && blobs.any))) return null;
    if (ctx.piiMode === "redact") {
      value = redactPiiPayload(payload, ctx.piiIntl).value;
    } else if (ctx.piiMode && enforcePII(ctx.piiMode, { output: scannableMcpText(payload, blobs) }, ctx.piiIntl).action === "block") {
      return null;
    }
  } catch {
    return null;
  }
  if (ctx.guardrails.active && (await runGuardrailsAsync(ctx.guardrails, "output", scannableMcpText(value, blobs))).action === "block") {
    return null;
  }
  return value;
}

/** AER-039 — the upstream a call was bound to, safe for the audit ledger
 * (the same shape the tool path writes) */
function auditTarget(row: { url: string; allowPrivateRanges: boolean | null; admissionManifestDigest: string | null }) {
  let host: string | null = null;
  try {
    host = new URL(row.url).host;
  } catch {
    host = null;
  }
  return { host, allowPrivateRanges: row.allowPrivateRanges ?? null, admissionManifestDigest: row.admissionManifestDigest ?? null };
}

/** The protocol outcome as the MCP answer the route returns (or throws). */
export function protocolOutcomeResult(
  outcome: GovernedProtocolCallOutcome,
  method: string,
  governanceError: (o: Exclude<GovernedToolCallOutcome, { kind: "allowed" | "unknown_tool" }>) => McpError,
): Record<string, unknown> {
  switch (outcome.kind) {
    case "allowed":
      return outcome.result;
    case "method_not_found":
      throw new McpError(ErrorCode.MethodNotFound, `Method not found: ${methodLabel(method)}`);
    case "unsupported":
      throw new McpError(ErrorCode.InvalidRequest, `Denied by policy: ${outcome.reason}`);
    case "invalid_params":
      throw new McpError(ErrorCode.InvalidParams, outcome.detail);
    case "output_withheld":
      throw new McpError(ErrorCode.InvalidRequest, `Denied by policy: ${method} output withheld — ${outcome.reason}`);
    default:
      throw governanceError(outcome);
  }
}

// ---------------------------------------------------------------------------
// the caller's cancellation, across stateless requests
// ---------------------------------------------------------------------------

// the registry and the cross-replica broadcast live in caller-cancel.ts (D-2026-11-22-07); re-exported for callers
export { cancelCallerRequest, trackCallerRequest, trackedCallerRequestsForTest } from "./caller-cancel.js";

/**
 * Wire the protocol surface into one proxy `Server` (one per HTTP request,
 * stateless). Every non-tool request reaches the fallback handler, so a
 * disabled method is still ANSWERED ("Denied by policy", audited) rather than
 * left to the SDK's silent -32601, and the SDK's own local `logging/setLevel`
 * handler is removed so the method is decided, not swallowed. Client
 * notifications other than `initialized` / `cancelled` are dropped, with ONE
 * `mcp-notification-dropped` audit row per HTTP request (`flush`).
 */
export function installProtocolSurface(
  proxy: Server,
  ctx: {
    db: Db;
    call: (
      method: string,
      params: Record<string, unknown> | undefined,
      extra: { relay: (n: ServerNotification) => Promise<void>; progressToken?: string | number; signal: AbortSignal },
    ) => Promise<Record<string, unknown>>;
    userId: string;
    serverId: string;
    projectId: string | null;
    /** the caller's cancellation scope (`trackCallerRequest`): its user, server and credential */
    cancelScope: string;
  },
): { flush: () => Promise<void> } {
  proxy.removeRequestHandler("logging/setLevel");
  proxy.fallbackRequestHandler = async (request: JSONRPCRequest, extra) => {
    const params = request.params as (Record<string, unknown> & { _meta?: { progressToken?: string | number } }) | undefined;
    const progressToken = params?._meta?.progressToken;
    const tracked = trackCallerRequest(ctx.cancelScope, extra.requestId, extra.signal, ctx.db);
    try {
      return (await ctx.call(request.method, params, {
        relay: (n) => extra.sendNotification(n as never),
        ...(progressToken !== undefined ? { progressToken } : {}),
        signal: tracked.signal,
      })) as never;
    } finally {
      tracked.done();
    }
  };
  // a client's cancellation names a request it sent, usually on an earlier HTTP request (stateless): it is looked up
  // across this process's in-flight calls for the same caller, and when this process does not serve it, written for
  // every replica to see (caller-cancel.ts). Never answered and never relayed as such.
  proxy.setNotificationHandler(CancelledNotificationSchema, async (n) => {
    const requestId = n.params.requestId;
    if (cancelCallerRequest(ctx.cancelScope, requestId, n.params.reason) || requestId === undefined) return;
    await broadcastCallerCancel(ctx.db, ctx.cancelScope, ctx.userId, requestId);
  });
  const dropped: string[] = [];
  // the Protocol's own progress handler serves requests WE send; the proxy
  // sends none, so a client progress notification is just another drop
  proxy.setNotificationHandler(ProgressNotificationSchema, async (n) => {
    dropped.push(n.method);
  });
  proxy.fallbackNotificationHandler = async (n) => {
    dropped.push(methodLabel(n.method));
  };
  let flushed = false;
  return {
    flush: async () => {
      if (flushed || dropped.length === 0) return;
      flushed = true;
      await ctx.db.insert(auditLog).values({
        userId: ctx.userId,
        serverId: ctx.serverId,
        detail: { receiptClass:"decision", phase: "protocol", notifications: [...new Set(dropped)].slice(0, 20), count: dropped.length, projectId: ctx.projectId },
        effect: "deny",
        ruleId: "mcp-notification-dropped",
        ruleChain: [],
        reason: `${dropped.length} client notification(s) dropped: the gateway relays no client notifications upstream`,
      });
    },
  };
}
