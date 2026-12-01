/**
 * ADR-0173 — THE GOVERNED CONNECTOR CALL, in-process.
 *
 * Extracted VERBATIM from `POST /v1/connectors/:connectorId/invoke` so the
 * builder's tool loop (builder-runtime.ts) runs exactly the code a person's own
 * invoke runs — entitlement kernel (with the kill switch), the decision audit
 * row, the pillar-5 project budget, the credential, §8.4 PII, ADR-0042
 * guardrails, the ADR-0034/0062/0167 egress guards, the provider call, the
 * usage row and the connector span — and can never drift from it. The route is
 * now a thin wrapper that maps `{status, body}` onto the reply.
 *
 * Two optional inputs exist for in-process callers and change nothing for the
 * route (which passes neither):
 *  - `trace`: the caller owns the trace tree, so the connector span hangs from
 *    the caller's context (a model turn) instead of opening a one-span trace;
 *  - `detail`: correlation ids merged into the DECISION audit row (the builder
 *    passes its thread / step ids), so the governed call stays findable from
 *    the step that made it.
 *
 * It never decides anything the route did not: every refusal is the same
 * status and body the route returns, and an unexpected failure throws (the
 * route lets Fastify answer 500, exactly as before the extraction).
 *
 * ADR-0173 batch 2b — CONNECTOR WRITES IN THE APPROVALS QUEUE. Under the
 * execution dial's `require_approval` mode a connector WRITE used to be
 * refused ("this path has no per-call approval queue"). It now gets one, and it
 * is the MCP path's queue under the MCP path's rules, reused rather than
 * re-derived:
 *  - the kernel resolves ENTITLEMENT FIRST and only then holds the write
 *    (AER-017), so an approval can never stand in for a missing grant;
 *  - the queued row is bound to the call's ARGUMENT DIGEST (ADR-0104; the
 *    redacted digest under PII redact mode, ADR-0144) and to its POLICY
 *    CONTEXT — the dial's hold, the named approver and the connector target
 *    (ADR-0105/0166) — and dies on the org's approval TTL;
 *  - an identical pending call reuses the pending row instead of piling up;
 *  - an approved row is spent by `consumeBoundApproval` (the MCP primitive) in
 *    one guarded UPDATE right before the provider is called, so two re-submits
 *    of one approved call execute ONCE; a consent that went stale or expired is
 *    superseded visibly (`supersedeStaleConsent`) and re-queued.
 * A caller is answered 202 with the approval id (`status: pending_approval`);
 * a re-submit after the decision executes the identical call. A READ under the
 * dial is still refused, as before: the hold is defined for writes.
 */
import { randomUUID } from "node:crypto";
import type { GovernedActor } from "@regulait/policy-kernel";
import type { AbacPrincipalContext } from "./abac-principal.js";
import { abacHoldOf, type GovernedAbacHold } from "./model-call-consent.js";
import { DelegationRefusedError, settleDelegationCharge } from "./delegation.js";
import { actorColumns, actorForGrant, delegationRefusalDecision, usdToMicros } from "./in-process-delegation.js";
import {
  and,
  approvals,
  asc,
  auditLog,
  connectorCredentials,
  connectorGrants,
  connectors,
  eq,
  governancePolicyEpoch,
  usageEvents,
  type Db,
  type PaidCallPriceRow,
} from "@regulait/db";
import {
  type PaidCallBudgetWarning,
  paidPriceForConnector,
  releasePaidCall,
  reservePaidCall,
  runIdOfCall,
  settlementAmount,
  settlePaidCall,
} from "./paid-calls.js";
import { agentResponseAuditFacts, agentResponseBody, evaluateConnector, governedCoreErrorDecision, matchingResourceApprovalRulesWith, type GovernedResource } from "@regulait/policy-kernel";
import { applyAgentResponseEffectsInTx, finishAgentResponse, type AgentResponseEffects } from "./agent-response-effects.js";
import { governedEvaluateResource, governedProcessingLimit, loadResourceRestrictions, type ResourceRestrictions } from "./governed-core.js";
import { CONNECTOR_PIECE_GATE_RULE_ID, refusePieceConnector } from "./connector-catalogue.js";
import {
  CREDENTIAL_HOST_CONNECTOR_KINDS,
  ConnectorProviderError,
  connectorCredentialHosts,
  connectorDefaultBaseUrl,
  isConnectorProviderKind,
  resolveConnectorProvider,
  reservedChatControl,
} from "@regulait/connector-provider";
import {
  approvalArgumentsDigest,
  approvalArgumentsPreview,
  approvalContextDigest,
  canonicalJson,
  sha256Hex,
  guardrailCategoryList,
  guardrailWithheldMarker,
  redactPiiPayload,
  type PiiHit,
  CONTENT_TRUST_REFUSAL_CODE,
  CONTENT_TRUST_RULE_ID,
  contentTrustRefusalReason,
  PROCESSING_NOT_PERMITTED,
} from "@regulait/shared";
import { ConnectorPolicyChangedError, prepareConnectorPiiAction } from "./connector-pii.js";
import { killSwitchState, loadExecutionDial, postureOf } from "./execution-posture.js";
import { literacySlot } from "./ai-literacy.js"; // ADR-0182 A14
import { signatureRecheckDenial, spendBoundApproval, supersedeStaleConsent } from "./mcp-proxy.js";
import { auditQuorumUnsatisfiableAtQueue, reusePendingToolApproval, toolApprovalRequirements } from "./approval-signatures.js";
import { loadOrgSettings } from "./org-settings.js";
import { auditPolicyChangedRefusal, runDecisionRecheckHookForTest, type RetiredApproval } from "./governed-evaluate.js";
import {
  flattenFindings,
  guardrailOutcome,
  recordGuardrailDecision,
  resolveGuardrailPolicy,
  runGuardrailsAsync,
  type DispatchGuardrails,
  type GuardrailPolicy,
} from "./guardrails.js";
import { decryptSecret } from "./secrets.js";
import {
  assertProjectAttribution,
  enforcePII,
  piiCategoryList,
  piiInternationalCategories,
  piiWithheldMarker,
  preDispatchProjectGate,
  projectPiiMode,
} from "./projects.js";
import { loadConnectorRevocations, loadRoleConnectorGrants } from "./entitlements.js";
import { egressRefusal } from "./egress-guard.js";
import {
  ConnectionEgressBlockedError,
  guardConnectionCall,
  guardCredentialDerivedCall,
} from "./connection-egress.js";
import {
  auditCompiledDefaultDenied,
  decideCompiledDefault,
  loadCompiledEgressContext,
} from "./compiled-egress.js";
import { beginTrace, finishTrace, recordSpan, type TraceContext } from "./tracing.js";
// ADR-0185 G5 — the decision counter (a no-op seam until the meter lands)
import { recordDecision } from "./metrics.js";
import { classifyScannedContent, contentTrustGate, recordContentProvenance } from "./content-provenance.js";
import { CREDENTIAL_AUDIENCE_ERROR, CREDENTIAL_AUDIENCE_RULE_ID, refuseOutboundCredentialAudience } from "./outbound-audience.js";
import { exchangeUpstreamToken, loadUpstreamExchange } from "./upstream-token-exchange.js";

/**
 * ADR-0186 decision 32 — every host a connector call can reach, as the egress
 * branches below adjudicate it: the typed `baseUrl`; the credential-named and
 * compiled hosts of a credential-derived kind; the compiled vendor default.
 * `[]` = the call reaches no network host (the mock, or a kind that cannot be
 * built without a `baseUrl`); `null` = the host cannot be named, so no
 * credential audience exempts anything.
 */
function connectorDestinations(kind: string, baseUrl: string | null, token: string | null): string[] | null {
  if (baseUrl) return [baseUrl];
  if (CREDENTIAL_HOST_CONNECTOR_KINDS.has(kind)) {
    try {
      const hosts = connectorCredentialHosts(kind, token);
      const all = [...(hosts.typed ? [hosts.typed] : []), ...hosts.compiled];
      return all.length > 0 ? all : null;
    } catch {
      return null;
    }
  }
  const compiled = connectorDefaultBaseUrl(kind);
  if (compiled === null) return [];
  return compiled === undefined ? null : [compiled];
}

/**
 * ADR-0070 amendment (2026-08-15) — what the governed connector body answers
 * into instead of the Fastify reply, so that ONE wrapper can see EVERY exit and
 * write the `connector` span from it.
 *
 * It is deliberately not a Fastify reply and is deliberately not named `reply`:
 * it sends nothing, it decides nothing, it only captures the status and payload
 * the attempt chose so the wrapper can classify them and then send them on
 * unchanged. The shape mirrors `reply.status(n).send(body)` exactly so the body
 * it wraps reads the same as every other route.
 */
export interface ConnectorAttemptResult {
  status: number;
  body: Record<string, unknown>;
}
interface ConnectorReplyRecorder {
  status(code: number): ConnectorReplyRecorder;
  send(body: Record<string, unknown>): ConnectorAttemptResult;
}
function connectorReplyRecorder(): ConnectorReplyRecorder {
  let code = 200;
  const api: ConnectorReplyRecorder = {
    status(c) {
      code = c;
      return api;
    },
    send(body) {
      return { status: code, body };
    },
  };
  return api;
}

export interface GovernedConnectorCallArgs {
  /** the person the call runs as (their grants, revocations, project) */
  userId: string;
  /** project-attribution re-check: an admin may bill any project */
  isAdmin: boolean;
  connectorId: string;
  operation: "read" | "write";
  object?: string | undefined;
  payload?: Record<string, unknown> | undefined;
  /** pillar 5: the project this call bills to (re-checked for the person) */
  projectId?: string | null | undefined;
  /** UNDEFINED (the route): a one-span trace of its own. A context or null:
   * the caller owns the tree; the span hangs from it (null records nothing). */
  trace?: TraceContext | null | undefined;
  /** correlation ids merged into the decision audit row's detail */
  detail?: Record<string, unknown> | undefined;
  /**
   * ADR-0188 S4 (decision 6) — the delegation grant an in-process agent makes
   * this call under: decided for the person AND the stored chain, read fresh
   * (decision 17), its price settled along the chain with the usage row.
   * Absent = the person's own call (`actor: null`).
   */
  delegationGrantId?: string | undefined;
  /**
   * ADR-0251 slice 4b — the request's session facts (`abacPrincipalFromRequest`), for the ABAC v5 request. Absent
   * (an in-process caller with no request) = each reads as its strict value.
   */
  principal?: AbacPrincipalContext | null | undefined;
  /**
   * ADR-0193 P1 — the causal context this call runs in (a builder thread). Its result is recorded under it, and a
   * WRITE is refused when the context already holds content from a source below the write floor. Absent = the
   * direct invoke route, whose context the gateway cannot see: recorded (P0), not gated.
   */
  contextId?: string | null | undefined;
}

/** the approval-queue object type of a held connector write */
export const CONNECTOR_APPROVAL_OBJECT_TYPE = "connector_call" as const;

/** the fingerprint of a connector call's argument envelope, shown beside a
 * redacted preview where an MCP tool shows its input schema's */
const CONNECTOR_INVOCATION_SCHEMA_DIGEST = sha256Hex(
  canonicalJson({ namespace: "regulait.connector-invocation.v1", fields: ["operation", "object", "payload"] }),
);

/**
 * ADR-0173 batch 2b — the consent identity of one connector WRITE, computed
 * only while the dial holds writes. Pure reads; nothing is written here.
 */
interface ConnectorWriteBinding {
  argumentsDigest: string;
  argumentsPreview: unknown;
  argumentsPreviewKind: "arguments_v1" | "mcp_redacted_v1";
  contextDigest: string;
  /** a fresh, payload-matching approved row this call may spend */
  approvedApprovalId: string | null;
  /** payload-matching approved rows that lapsed or went stale */
  retired: RetiredApproval[];
}

async function connectorWriteBinding(
  db: Db,
  input: {
    userId: string;
    connector: typeof connectors.$inferSelect;
    projectId: string | null;
    invocation: { operation: "read" | "write"; object: string | null; payload: Record<string, unknown> | null };
    preparedPii: { argumentsDigest: string; argumentsPreview: unknown } | null;
    approverUserId: string | null;
    /** the "rules" that demanded this consent: the dial's hold and/or ADR-0251 approval rules, in a stable order */
    ruleIds: readonly string[];
    /** ADR-0251 slice 4c: the ABAC policy version this consent answers to (the ABAC hold's binding only) */
    abacPolicy?: GovernedAbacHold | undefined;
  },
): Promise<ConnectorWriteBinding> {
  const { connector } = input;
  const [cred] = await db
    .select({ baseUrl: connectorCredentials.baseUrl })
    .from(connectorCredentials)
    .where(eq(connectorCredentials.connectorId, connector.id));
  // ADR-0104: computed on the RAW arguments, so a credential scrub cannot move
  // consent identity; under PII redact the redacted binding (ADR-0144) instead,
  // and its preview never carries the original payload.
  const argumentsDigest =
    input.preparedPii?.argumentsDigest ??
    approvalArgumentsDigest({ projectId: input.projectId, arguments: input.invocation });
  const dualControlOrg = await loadOrgSettings(db);
  const contextDigest = approvalContextDigest({
    // the dial's hold and/or the ADR-0251 approval rules that demanded this consent (the dial alone is byte-identical
    // to the pre-ADR-0251 digest)
    ruleVersions: input.ruleIds.map((ruleId) => ({ ruleId, activeVersionId: null })),
    // ADR-0251 slice 4c: an ABAC hold's consent is bound to the policy VERSION that held the call (immutable rows)
    ...(input.abacPolicy ? { abacPolicies: [{ policyId: input.abacPolicy.policyId, version: input.abacPolicy.policyVersion, source: "" }] } : {}),
    requiredApproverUserId: input.approverUserId,
    approvalScope: "action",
    // ADR-0186 A: the org's signing and sensitive quorum, as for an MCP consent
    orgDualControl: {
      signatureMode: dualControlOrg.approvalSignatureMode,
      sensitiveQuorum: dualControlOrg.toolApprovalSensitiveQuorum,
    },
    target: {
      kind: "connector",
      connectorId: connector.id,
      providerKind: connector.providerKind ?? null,
      baseUrl: cred?.baseUrl ?? connector.baseUrl ?? null,
    },
  });
  const approved = await db
    .select({ id: approvals.id, argumentsDigest: approvals.argumentsDigest, contextDigest: approvals.contextDigest, expiresAt: approvals.expiresAt })
    .from(approvals)
    .where(
      and(
        eq(approvals.userId, input.userId),
        eq(approvals.objectType, CONNECTOR_APPROVAL_OBJECT_TYPE),
        eq(approvals.connectorId, connector.id),
        eq(approvals.status, "approved"),
        eq(approvals.argumentsDigest, argumentsDigest),
      ),
    )
    .orderBy(asc(approvals.requestedAt))
    .limit(50);
  const now = Date.now();
  const expired = (r: (typeof approved)[number]) => r.expiresAt != null && r.expiresAt.getTime() <= now;
  const fresh = (r: (typeof approved)[number]) => !expired(r) && r.contextDigest === contextDigest;
  return {
    argumentsDigest,
    // under PII redact the preview has the redacted-action shape the approval
    // review reads (`{prepared, schemaDigest}`, as mcp-pii.ts writes it): a
    // connector's input "schema" is the fixed invocation envelope
    argumentsPreview: input.preparedPii
      ? { prepared: input.preparedPii.argumentsPreview, schemaDigest: CONNECTOR_INVOCATION_SCHEMA_DIGEST }
      : approvalArgumentsPreview(input.invocation),
    argumentsPreviewKind: input.preparedPii ? "mcp_redacted_v1" : "arguments_v1",
    contextDigest,
    approvedApprovalId: approved.find(fresh)?.id ?? null,
    retired: approved.filter((r) => !fresh(r)).map((r) => ({ id: r.id, reason: expired(r) ? "expired" : "context_changed" })),
  };
}

/** ADR-0207 (G3): the rule id of the refusal a disabled connector answers with */
export const CONNECTOR_DISABLED_RULE_ID = "connector-disabled-refused";

export async function executeGovernedConnectorCall(
  db: Db,
  dataKey: string | undefined,
  args: GovernedConnectorCallArgs,
): Promise<ConnectorAttemptResult> {
  const { userId, connectorId } = args;
  const body = {
    operation: args.operation,
    ...(args.object !== undefined ? { object: args.object } : {}),
    ...(args.payload !== undefined ? { payload: args.payload } : {}),
    ...(args.projectId ? { projectId: args.projectId } : {}),
  } as { operation: "read" | "write"; object?: string; payload?: Record<string, unknown>; projectId?: string };

  const [admissionGeneration] = await db.select().from(governancePolicyEpoch);
  const generationCurrent = async () => {
    const [current] = await db.select().from(governancePolicyEpoch);
    return !!admissionGeneration && current?.epoch === admissionGeneration.epoch;
  };
  let externalRequests = 0;
  const beforeConnectorSend = async () => {
    if (!await generationCurrent()) throw new ConnectorPolicyChangedError();
    externalRequests++;
  };
  const [connector] = await db.select().from(connectors).where(eq(connectors.id, connectorId));
  if (!connector) return { status: 404, body: { error: "unknown_connector" } };

  // ─────────────────────────────────────────────────────────────────────
  // ADR-0070 amendment (2026-08-15) — THE CONNECTOR SPAN.
  //
  // `connector` was a DECLARED span kind with no writer, which made the
  // vocabulary promise coverage the product did not have. It is emitted here,
  // and it is emitted by a WRAPPER for exactly the reason the dispatch core's
  // span is: this handler has FOURTEEN exits and eleven of them are refusals.
  // A recorder sprinkled through the branches would trace the successes and
  // miss the denials — "a trace of only the successes" is failure mode 2 in
  // the ADR, and on a connector it is the worst one available, because a
  // connector call is where customer data actually moves.
  //
  // So the whole governed body answers into a RECORDER instead of the Fastify
  // reply, and the one span is written from whatever came back. Adding a
  // fifteenth refusal below cannot forget to be traced, because nothing below
  // mentions tracing.
  //
  // WHAT COUNTS AS A REFUSAL, and why the split is where it is: every 4xx this
  // route produces is a DECISION (the entitlement kernel, §8.4 PII, an
  // ADR-0042 guardrail, the ADR-0034/0062 egress guard, a missing credential,
  // an unrecognised provider). Only a 5xx is a fault — a 502 from the upstream
  // connector or a 503 for a missing data key. That is the same line
  // `dispatchOnce` draws when it calls `model_dispatch_failed` the one
  // non-decision, and it is the line ADR-0072 exists to protect: a defence
  // working must never be scored as a defence failing.
  // ─────────────────────────────────────────────────────────────────────
  const projectId = body.projectId ?? null;
  const piiMode = await projectPiiMode(db, projectId);
  const piiIntl = await piiInternationalCategories(db);
  const originalInvocation = { operation: body.operation, object: body.object ?? null, payload: body.payload ?? null };
  let effectiveInvocation = originalInvocation;
  let preparedPii: ReturnType<typeof prepareConnectorPiiAction>["prepared"] | null = null;
  let preparationFailed = false;
  if (piiMode === "redact") {
    try {
      const prepared = prepareConnectorPiiAction(projectId, originalInvocation, piiIntl);
      preparedPii = prepared.prepared;
      effectiveInvocation = prepared.invocation as typeof originalInvocation;
    } catch { preparationFailed = true; }
  }
  let policyChanged = false;
  const policyChangedBody = () => ({ error: "connector_policy_changed", detail: "Connector policy changed; result withheld. Review external effects before retrying.",
    externalRequests, mayHaveExecuted: externalRequests > 0, retrySafe: externalRequests === 0,
    costUsd: sink.costUsd ?? null, withheld: true });
  /** a `connector_policy_changed` refusal after the decision committed (at execution, at the trace commit or at
   * release) writes ONE deny audit row, not only a trace span; the decision-commit refusal and the billed-and-withheld
   * output check write their own rows and set this too, so no refusal is recorded twice. */
  let policyChangedAudited = false;
  const auditPolicyChangedAfterDecision = async (conn: Db, phase: "execution" | "trace-commit" | "release") => {
    if (policyChangedAudited) return;
    policyChangedAudited = true;
    await conn.insert(auditLog).values({ userId, objectType: "connector", objectId: connectorId,
      detail: { phase, operation: body.operation, ...(projectId ? { projectId } : {}), ...(args.detail ?? {}),
        decidedPolicyEpoch: admissionGeneration?.epoch ?? null, externalRequests, mayHaveExecuted: externalRequests > 0,
        withheld: true, receiptClass: "decision" },
      effect: "deny", ruleId: "connector-policy-changed", ruleChain: [],
      reason: `Connector policy changed at ${phase}; result withheld` +
        (externalRequests > 0 ? " (the call may have executed: review its external effects before retrying)" : " (nothing was sent)") });
  };
  /** filled at the ONE place the ledger row is written, so the span
   * REFERENCES that row rather than recomputing its figures (rule 1). */
  const sink: { usageEventId?: string | null; costUsd?: number | null } = {};
  let binding: ConnectorWriteBinding | null = null;
  /** ADR-0251 finding 1: one consent per required approver (the dial's and each matching rule's) */
  let bindings: Array<{ approverUserId: string | null; binding: ConnectorWriteBinding }> = [];
  const attempt = async (out: ConnectorReplyRecorder): Promise<ConnectorAttemptResult> => {
    // ADR-0207 (G3): a disabled connector refuses every governed call, first and before any other check, so a call
    // that waited for an approval is refused when it comes back to run, and nothing is sent or metered.
    if (connector.disabledAt) {
      const reason =
        `Connector '${connector.name}' is disabled (since ${connector.disabledAt.toISOString()}): every governed call ` +
        "to it is refused until an admin enables it again";
      await db.insert(auditLog).values({ userId, objectType: "connector", objectId: connectorId,
        detail: { phase: "connector-disabled", operation: body.operation, ...(projectId ? { projectId } : {}), ...(args.detail ?? {}),
          receiptClass: "decision" },
        effect: "deny", ruleId: CONNECTOR_DISABLED_RULE_ID, ruleChain: [], reason });
      return out.status(403).send({ error: "connector_disabled", ruleId: CONNECTOR_DISABLED_RULE_ID, detail: reason });
    }
    // pillar 5 + ADR-0011: attribution must point at a real project the caller
    // may bill to — mirror the model invoke path. Checked up front, before any
    // execution or metering can happen.
    if (projectId) {
      const attribution = await assertProjectAttribution(db, projectId, userId, args.isAdmin);
      if (!attribution.ok) return out.status(attribution.status).send({ error: attribution.error });
    }

    if (preparationFailed) {
      await db.insert(auditLog).values({ userId, objectType: "connector", objectId: connectorId,
        detail: { phase: "input", operation: body.operation, projectId, receiptClass: "decision" }, effect: "deny",
        ruleId: "pii-transform-refused", ruleChain: [], reason: "Connector payload or routing identity cannot be safely transformed" });
      return out.status(403).send({ error: "pii_transform_refused", detail: "Connector payload or routing identity cannot be safely transformed." });
    }

    // ADR-0173 batch 2b review — the product's own chat controls are not a
    // connector call's to use: no rewriting a message (`chat.update` is the
    // courier's alone) and no posting a card that carries our reserved
    // approve / confirm controls. Checked on what the CALLER sent, before the
    // kernel, so nothing is queued for approval, executed or billed.
    const reserved = reservedChatControl(connector.providerKind ?? "", body.operation, originalInvocation.payload);
    if (reserved) {
      await db.insert(auditLog).values({ userId, objectType: "connector", objectId: connectorId,
        detail: { phase: "input", operation: body.operation, code: reserved.code, projectId, ...(args.detail ?? {}), receiptClass: "decision" }, effect: "deny",
        ruleId: "connector-reserved-chat-control", ruleChain: [], reason: `connector '${connector.name}': ${reserved.detail}` });
      return out.status(403).send({ error: reserved.code, detail: reserved.detail });
    }

    const [grants, roleConnectorGrantsForUser, connectorRevocationsForUser] = await Promise.all([
      db.select().from(connectorGrants).where(eq(connectorGrants.userId, userId)),
      // §5 role-bundled grants (ADR-0014): unioned in the kernel so a narrow
      // direct grant cannot mask a broader role grant.
      loadRoleConnectorGrants(db, userId),
      // ADR-0019: the subtractive bound on that union.
      loadConnectorRevocations(db, userId),
    ]);

    // ADR-0173 batch 2b: the dial WITH its approver, and — only while it holds
    // writes, or while an ADR-0251 approval rule binds this call — this call's consent binding (nothing is read
    // otherwise).
    const dial = await loadExecutionDial(db);
    const connectorLiteracy = await literacySlot(db, userId); // ADR-0182 A14
    // ADR-0188 S4: a delegated call carries the stored chain, read now (before the
    // governed core, whose ABAC request carries it, ADR-0251 slice 4b); a grant that cannot be read refuses
    let delegatedActor: GovernedActor | null = null;
    let delegationRefusal: ReturnType<typeof delegationRefusalDecision> | null = null;
    if (args.delegationGrantId) {
      try {
        delegatedActor = await actorForGrant(db, args.delegationGrantId, { costKnown: connector.pricePerCallUsd != null });
      } catch (err) {
        if (!(err instanceof DelegationRefusedError)) throw err;
        delegationRefusal = delegationRefusalDecision(err);
      }
    }
    // ADR-0251 — the one governed core's restrictions for this call, loaded BEFORE the consent binding so a matching
    // approval rule's id enters the consent's context digest. A load that fails is a deny (`governed-core-error`).
    const coreResource: GovernedResource = { type: "connector", id: connectorId, name: connector.name, operation: body.operation };
    let coreRestrictions: ResourceRestrictions | null = null;
    let coreError: unknown = null;
    try {
      // the window is counted once, under the rate lock, by governedEvaluateResource below (hard windows)
      coreRestrictions = await loadResourceRestrictions(db, {
        userId,
        resource: coreResource,
        projectId,
        counts: false,
        facts: { principal: args.principal ?? null, actor: delegatedActor },
      });
    } catch (err) {
      coreError = err;
    }
    const dialHolds = dial.mode === "require_approval" && body.operation === "write";
    // ADR-0239 slice 2b: on Cedar, sharing the kernel's one request; an engine error binds no consent here, and the
    // kernel refuses the call on the same error (governedEvaluateResource below)
    const matchVerdict = coreRestrictions
      ? matchingResourceApprovalRulesWith(coreRestrictions.approvalRuleEvaluator, coreResource, coreRestrictions.approvalRules)
      : null;
    const matchedRules = matchVerdict?.kind === "matched" ? matchVerdict.rules : [];
    // ADR-0251 review #715 finding 1 — EVERY NAMED APPROVER SIGNS. The dial's approver and each matching rule's approver
    // is a separate required consent: one binding per distinct approver (its context digest names that approver and the
    // rules that demanded it), and the call is released only when every one of them holds an approved, bound consent.
    // One approver can never release a call another approver was named for.
    const required: Array<{ approverUserId: string | null; ruleIds: string[]; abacPolicy?: GovernedAbacHold }> = [];
    const requireFrom = (approverUserId: string | null, ruleId: string) => {
      const slot = required.find((r) => r.approverUserId === approverUserId && !r.abacPolicy);
      if (slot) slot.ruleIds.push(ruleId);
      else required.push({ approverUserId, ruleIds: [ruleId] });
    };
    if (dialHolds) requireFrom(dial.approverUserId, "execution-require-approval");
    // ADR-0251 slice 4c: an ABAC hold is its own required consent (never merged), bound to the policy version
    const abacHold = abacHoldOf(coreRestrictions?.abacDecision);
    if (abacHold) required.push({ approverUserId: abacHold.approverUserId, ruleIds: [abacHold.policyId], abacPolicy: abacHold });
    for (const r of matchedRules) requireFrom(r.approverUserId, r.id);
    bindings = await Promise.all(
      required.map(async (r) => ({
        approverUserId: r.approverUserId,
        binding: await connectorWriteBinding(db, {
          userId,
          connector,
          projectId,
          invocation: originalInvocation,
          preparedPii: preparedPii ? { argumentsDigest: preparedPii.argumentsDigest, argumentsPreview: preparedPii.argumentsPreview } : null,
          approverUserId: r.approverUserId,
          ruleIds: r.ruleIds,
          ...(r.abacPolicy ? { abacPolicy: r.abacPolicy } : {}),
        }),
      })),
    );
    // a consent that is fresh for ONE required approver is not stale for another (their context digests differ by design)
    const freshIds = new Set(bindings.map((b) => b.binding.approvedApprovalId).filter((id): id is string => id !== null));
    for (const b of bindings) b.binding.retired = b.binding.retired.filter((r) => !freshIds.has(r.id));
    const allConsented = bindings.length > 0 && bindings.every((b) => b.binding.approvedApprovalId !== null);
    // the consent this call still lacks (dial first, then rules by specificity); null when nothing is missing
    const missing = bindings.find((b) => b.binding.approvedApprovalId === null) ?? null;
    binding = missing?.binding ?? bindings[0]?.binding ?? null;
    const entitlement = delegationRefusal
      ? (delegationRefusal as ReturnType<typeof evaluateConnector>)
      : evaluateConnector({
      userId,
      actor: delegatedActor,
      // ADR-0124 — the kill switch on the connector path. A connector has no
      // per-subject halt of its own; the dial governs it.
      execution: { ...postureOf(dial.mode, null), approverUserId: dial.approverUserId, ...connectorLiteracy },
      // this path CAN queue a write (ADR-0173 batch 2b)
      // the dial's hold is released only when EVERY required consent is in hand (finding 1)
      writeApprovalQueue: { approvedApprovalId: allConsented ? (bindings[0]!.binding.approvedApprovalId) : null },
      connectorId,
      connectorName: connector.name,
      operation: body.operation,
      object: body.object ?? null,
      connectorGrants: grants,
      roleConnectorGrants: roleConnectorGrantsForUser,
      connectorRevocations: connectorRevocationsForUser,
    });
    // ADR-0251 — the restriction layer on top of the entitlement decision: attribution mandate, rate limits, ABAC,
    // approval rules. A deny stays a deny; an error is a deny.
    const composed =
      coreError || !coreRestrictions
        ? governedCoreErrorDecision(coreResource, coreError)
        : await governedEvaluateResource(db, {
            userId,
            resource: coreResource,
            projectId,
            base: entitlement,
            approvedApprovalId: allConsented ? bindings[0]!.binding.approvedApprovalId : null,
            canQueue: true,
            restrictions: coreRestrictions,
          });
    // a hold is raised for the approver whose consent is still missing, so each named approver is asked in turn
    const decision =
      composed.effect === "require_approval" && missing?.approverUserId
        ? { ...composed, approverUserId: missing.approverUserId }
        : composed;
    recordDecision({ surface: "connector", effect: decision.effect });

    // ADR-0186 V, decision 32 — OUTBOUND CREDENTIAL AUDIENCE. The caller's own
    // `object` and `payload`, as they would be sent, against every host this
    // call can reach. After the entitlement decision and BEFORE its row (a
    // refused payload leaves no arguments digest, only this check's rule ids
    // and counts), and before the budget gate, the hold, the egress guard and
    // the adapter. The stored connector credential is what the gateway
    // injects: it is never in the scanned content, which is built from the
    // invocation alone; it is read here only to name a credential-derived host.
    // A connector with no recognised provider executes nothing, so is skipped.
    if (decision.effect !== "deny" && connector.providerKind && isConnectorProviderKind(connector.providerKind)) {
      const [destCred] = await db
        .select({ baseUrl: connectorCredentials.baseUrl, tokenCiphertext: connectorCredentials.tokenCiphertext })
        .from(connectorCredentials)
        .where(eq(connectorCredentials.connectorId, connectorId));
      const destBaseUrl = destCred?.baseUrl ?? connector.baseUrl ?? null;
      let destToken: string | null = null;
      if (!destBaseUrl && destCred && dataKey && CREDENTIAL_HOST_CONNECTOR_KINDS.has(connector.providerKind)) {
        try {
          destToken = decryptSecret(dataKey, destCred.tokenCiphertext);
        } catch {
          destToken = null; // unnamed host: no audience exemption (fails closed)
        }
      }
      const audience = await refuseOutboundCredentialAudience(db, {
        userId,
        surface: "connector",
        content: [effectiveInvocation.object, effectiveInvocation.payload],
        destinations: connectorDestinations(connector.providerKind, destBaseUrl, destToken),
        projectId,
        subject: { objectType: "connector", objectId: connectorId },
        detail: {
          // not `object`: it is caller content and may be the carrier
          operation: body.operation,
          connectorKind: connector.providerKind,
          ...(args.detail ?? {}),
        },
      });
      if (audience) {
        return out.status(403).send({
          decision: { effect: "deny", ruleId: CREDENTIAL_AUDIENCE_RULE_ID, ruleChain: [], reason: audience.reason },
          error: CREDENTIAL_AUDIENCE_ERROR,
          detail: audience.reason,
          violations: audience.violations,
        });
      }
    }

    // Order evidence containing routing identity against policy activation.
    // ADR-0193 P0: the decision row's id, which the result's provenance record names
    const decisionAuditId = randomUUID();
    // ADR-0354 slice 2b: block_session / disable side effects, applied with the decision row (see the MCP tool path)
    let responseEffects: AgentResponseEffects | null = null;
    const audited = await db.transaction(async (tx) => {
      await runDecisionRecheckHookForTest();
      const [current] = await tx.select().from(governancePolicyEpoch).for("share");
      if (!admissionGeneration || current?.epoch !== admissionGeneration.epoch) return false;
      responseEffects = await applyAgentResponseEffectsInTx(tx as unknown as Db, {
        response: decision.response,
        userId,
        actor: delegatedActor,
        decisionAuditId,
        surface: "connector",
      });
      await tx.insert(auditLog).values({
        id: decisionAuditId,
        userId,
        objectType: "connector",
        objectId: connectorId,
        // ADR-0058 SCOPE, same reason as the MCP tool path: a pack's
        // `audit_decisions` collector reaches a decision only through
        // `detail->>'projectId'`. The PII-block rows on this same path already
        // carried it; the DECISION row did not, so a project-scoped count of
        // connector refusals was structurally zero. Null when unattributed.
        detail: {
          operation: body.operation,
          ...(body.object ? { object: body.object } : {}),
          projectId: projectId ?? null,
          // ADR-0104/0105 forensic half: WHICH payload and WHICH policy, as
          // digests, whenever the write was under the dial's hold
          ...(binding ? { argumentsDigest: binding.argumentsDigest, approvalScope: "action", contextDigest: binding.contextDigest } : {}),
          ...(args.detail ?? {}),
          // ADR-0189 B2: the approved queue row this decision relied on (R5), and the policy generation (checked
          // equal to the current one in this transaction) and kill-switch state it was decided under (§4)
          ...(allConsented ? { approvedApprovalId: bindings[0]!.binding.approvedApprovalId } : {}),
          // ADR-0251 finding 1: every consent that released this call, when more than one approver was named
          ...(allConsented && bindings.length > 1 ? { approvedApprovalIds: bindings.map((h) => h.binding.approvedApprovalId) } : {}),
          policyEpoch: admissionGeneration.epoch,
          killSwitch: killSwitchState(postureOf(dial.mode, null)),
          // ADR-0354: the response the call was answered with, and the side effects of block_session / disable
          agentResponse: agentResponseAuditFacts(decision),
          ...(responseEffects ? { responseEffects: (responseEffects as AgentResponseEffects).facts } : {}),
          receiptClass: "decision",
        },
        effect: decision.effect,
        ruleId: decision.ruleId,
        ruleChain: decision.ruleChain,
        reason: decision.reason,
      });
      return true;
    });
    if (!audited) {
      // the refused transaction wrote nothing: the refusal's own row, committed on its own (review follow-up)
      await auditPolicyChangedRefusal(db, {
        userId,
        objectType: "connector",
        objectId: connectorId,
        decidedPolicyEpoch: admissionGeneration?.epoch ?? null,
        detail: { operation: body.operation, ...(body.object ? { object: body.object } : {}), projectId: projectId ?? null, ...(args.detail ?? {}) },
      });
      policyChangedAudited = true;
      policyChanged = true;
      return out.status(409).send(policyChangedBody());
    }

    // ADR-0354: the session end of block_session / disable runs after the decision row commits (never throws)
    const told = await finishAgentResponse(db, decision.response, responseEffects as AgentResponseEffects | null);

    // A DENIED call bills nothing and executes nothing (mirror the model path).
    if (decision.effect === "deny") {
      // ADR-0354 slice 2b: correct / block_session / disable tell the agent why and what next (structured data only)
      return out.status(403).send({ decision, ...(told ? { agentResponse: told } : {}) });
    }

    // ADR-0193 P1 — CONTENT TRUST, connector path (as on the MCP path): a write whose causal context already holds
    // content from a source below the write floor is refused, before the budget gate, the hold, the credential and
    // the provider, so it executes and bills nothing. Categorical, so it beats approval.
    if (body.operation === "write" && args.contextId) {
      const trust = await contentTrustGate(db, "write", args.contextId);
      if (!trust.ok) {
        const reason = contentTrustRefusalReason(trust.lowest, trust.floor, `${connector.name}.write`);
        await db.insert(auditLog).values({
          userId,
          objectType: "connector",
          objectId: connectorId,
          detail: {
            ...(args.detail ?? {}),
            phase: "content-trust",
            code: CONTENT_TRUST_REFUSAL_CODE,
            contextId: args.contextId,
            lowestTier: trust.lowest,
            writeFloor: trust.floor,
            operation: body.operation,
            ...(body.object ? { object: body.object } : {}),
            projectId,
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: CONTENT_TRUST_RULE_ID,
          ruleChain: [],
          reason,
        });
        return out.status(403).send({
          decision: { effect: "deny", ruleId: CONTENT_TRUST_RULE_ID, ruleChain: [], reason },
          error: CONTENT_TRUST_REFUSAL_CODE,
          detail: reason,
        });
      }
    }

    // PILLAR 5 enforcement, connector path (F02 / ADR-0103 amendment
    // 2026-10-03). An attributed invoke is gated on the project's MEASURED
    // budget here — after the categorical entitlement decision (no budget
    // makes a forbidden call permissible), and strictly BEFORE the credential
    // is read, before PII/guardrail work, before the egress guard, and before
    // the provider is ever contacted — so a budget-blocked call executes
    // nothing, consumes nothing and bills nothing. The gate itself is REUSED
    // from the model and MCP paths, not reimplemented: the compliance
    // ceiling, sanctioned overage, budgetHardBlockPct, warn_only vs block
    // with strictest-wins, and the escalation into the one approvals queue
    // all carry over unchanged. Unattributed calls (projectId null) pass
    // straight through and meter into the disclosed Unattributed bucket.
    const projectBudget = await preDispatchProjectGate(db, projectId, userId);
    if (!projectBudget.ok) {
      await db.insert(auditLog).values({
        userId,
        objectType: "connector",
        objectId: connectorId,
        detail: {
          phase: "project-budget",
          projectId,
          operation: body.operation,
          ...(body.object ? { object: body.object } : {}),
          pricePerCallUsd: connector.pricePerCallUsd ?? null,
          receiptClass: "decision",
        },
        effect: "deny",
        ruleId: "project-budget-cap",
        ruleChain: [],
        reason: `connector '${connector.name}' blocked: ${projectBudget.error} — ${projectBudget.detail ?? "project budget exhausted"}`,
      });
      return out.status(projectBudget.status).send({
        decision,
        error: projectBudget.error,
        ...(projectBudget.detail ? { detail: projectBudget.detail } : {}),
      });
    }

    // ADR-0255 (P31) — a CATALOGUE PIECE runs only while an admin has it enabled, never on an air-gapped deployment,
    // and never against a typed baseUrl (the connector's or its credential's). Checked on every invoke (an enablement
    // can be withdrawn after the connector was created), after the entitlement decision and the budget gate, and
    // BEFORE the approvals hold, so an approver is never asked to consent to a call that would be refused. It can only
    // refuse, and its answer carries its own deny decision, matching the audit row.
    if (connector.providerKind && isConnectorProviderKind(connector.providerKind)) {
      const [pieceCred] = await db
        .select({ baseUrl: connectorCredentials.baseUrl })
        .from(connectorCredentials)
        .where(eq(connectorCredentials.connectorId, connectorId));
      const pieceRefusal = await refusePieceConnector(db, {
        providerKind: connector.providerKind,
        baseUrl: pieceCred?.baseUrl ?? connector.baseUrl ?? null,
        label: `connector '${connector.name}' (${connector.providerKind})`,
      });
      if (pieceRefusal) {
        await db.insert(auditLog).values({
          userId,
          objectType: "connector",
          objectId: connectorId,
          detail: {
            phase: "piece_gate",
            error: pieceRefusal.error,
            connectorKind: connector.providerKind,
            operation: body.operation,
            ...(projectId ? { projectId } : {}),
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: CONNECTOR_PIECE_GATE_RULE_ID,
          ruleChain: [],
          reason: pieceRefusal.detail,
        });
        return out.status(pieceRefusal.status).send({
          decision: { effect: "deny", ruleId: CONNECTOR_PIECE_GATE_RULE_ID, ruleChain: [], reason: pieceRefusal.detail },
          error: pieceRefusal.error,
          detail: pieceRefusal.detail,
        });
      }
    }

    // ADR-0173 batch 2b — THE HOLD. After the entitlement deny and the budget
    // gate (a write that cannot run is never queued), before the credential,
    // PII, guardrails, egress and the provider: a held write executes nothing.
    if (decision.effect === "require_approval") {
      const b = binding!;
      const superseded = b.retired.length
        ? await supersedeStaleConsent(db, b.retired, { userId, connector: { id: connector.id, name: connector.name }, projectId })
        : [];
      const { approvalTtlHours } = await loadOrgSettings(db);
      // ADR-0186 A — dual control decided at queue time (see mcp-proxy's
      // queueGovernedApproval): the hold names one approver and no rule, so the
      // quorum is the sensitive-project quorum or 1, and a pool that can never
      // reach it is a denied, audited call.
      const connectorToolName = `${connector.name}.${body.operation}`;
      const requirement = await toolApprovalRequirements(db, {
        callerUserId: userId,
        approverUserId: decision.approverUserId!,
        ruleId: null,
        // finding 1: the matched ADR-0251 rules ride along (each has its own consent binding above)
        matchedApprovalRuleIds: decision.matchedApprovalRuleIds,
        projectId,
      });
      if (!requirement.satisfiable) {
        const reason = await auditQuorumUnsatisfiableAtQueue(db, {
          userId,
          req: requirement,
          projectId,
          target: { connectorId: connector.id, toolName: connectorToolName },
        });
        return out.status(403).send({
          decision: { effect: "deny", ruleId: "approval-quorum-unsatisfiable", ruleChain: decision.ruleChain, reason },
          error: "approval_quorum_unsatisfiable",
          detail: reason,
        });
      }
      // an identical pending call reuses its pending row (the dedup keys on the
      // payload: a different payload is a different consent)
      const [pending] = await db
        .select({ id: approvals.id })
        .from(approvals)
        .where(
          and(
            eq(approvals.userId, userId),
            eq(approvals.objectType, CONNECTOR_APPROVAL_OBJECT_TYPE),
            eq(approvals.connectorId, connector.id),
            eq(approvals.status, "pending"),
            eq(approvals.argumentsDigest, b.argumentsDigest),
            eq(approvals.contextDigest, b.contextDigest),
            eq(approvals.argumentsPreviewKind, b.argumentsPreviewKind),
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
              objectType: CONNECTOR_APPROVAL_OBJECT_TYPE,
              connectorId: connector.id,
              // the operation and the object a person reads in the queue
              toolName: connectorToolName,
              approverUserId: decision.approverUserId!,
              argumentsDigest: b.argumentsDigest,
              argumentsPreview: b.argumentsPreview,
              argumentsPreviewKind: b.argumentsPreviewKind,
              approvalScope: "action",
              projectId,
              contextDigest: b.contextDigest,
              ...(approvalTtlHours != null ? { expiresAt: new Date(Date.now() + approvalTtlHours * 3_600_000) } : {}),
              // ADR-0186 A/B: snapshotted here
              quorum: requirement.quorum,
              signatureMode: requirement.signatureMode,
              approverRoleId: requirement.approverRoleId,
              // ADR-0186 A (0172): the approver named now, persisted — never reconstructed later
              namedApproverUserId: decision.approverUserId!,
            })
            .returning({ id: approvals.id })
        )[0]!.id;
      const anyContext = b.retired.some((r) => superseded.includes(r.id) && r.reason === "context_changed");
      const approvalKind = superseded.length ? (anyContext ? "approval_context_stale" : "approval_expired") : "approval_required";
      return out.status(202).send({
        status: "pending_approval",
        approvalId,
        approvalKind,
        ...(superseded.length ? { supersededApprovalIds: superseded } : {}),
        decision,
        detail:
          `approval '${approvalId}' is pending sign-off; nothing ran. Re-submit the identical call once it is approved` +
          (superseded.length ? ` (approval ${superseded.join(", ")} ${anyContext ? "was granted under a policy that has since changed" : "expired"} and was superseded)` : ""),
      });
    }

    // ADR-0173 batch 2b — spend the consent this write was released by, ONCE,
    // atomically, right before anything executes. Losing the race (a second
    // re-submit of the same approved call) runs nothing.
    const consumeHeld = async (): Promise<ConnectorAttemptResult | null> => {
      // finding 1: spend every required consent, each exactly once
      for (const held of bindings) {
        const refused = await consumeOne(held.binding);
        if (refused) return refused;
      }
      return null;
    };
    const consumeOne = async (binding: ConnectorWriteBinding): Promise<ConnectorAttemptResult | null> => {
      const approvedId = binding.approvedApprovalId;
      if (!approvedId) return null;
      const spent = await spendBoundApproval(db, {
        approvalId: approvedId,
        policyEpoch: admissionGeneration!.epoch,
        approvalScope: "action",
        argumentsDigest: binding.argumentsDigest,
        contextDigest: binding.contextDigest,
        // ADR-0186 B: what the approvers signed besides the digests
        call: { connectorId: connector.id, toolName: `${connector.name}.${body.operation}` },
      });
      if (spent === "consumed") return null;
      if (spent === "signature_recheck_failed") {
        return out.status(403).send({
          decision: signatureRecheckDenial(approvedId),
          error: "approval_signature_recheck_failed",
          approvalId: approvedId,
          detail: signatureRecheckDenial(approvedId).reason,
        });
      }
      const [row] = await db.select().from(approvals).where(eq(approvals.id, approvedId));
      if (row && row.status === "approved") {
        const reason: RetiredApproval["reason"] =
          row.expiresAt != null && row.expiresAt.getTime() <= Date.now() ? "expired" : "context_changed";
        const superseded = await supersedeStaleConsent(db, [{ id: row.id, reason }], {
          userId, connector: { id: connector.id, name: connector.name }, projectId,
        });
        return out.status(409).send({
          decision,
          error: reason === "expired" ? "approval_expired" : "approval_context_stale",
          supersededApprovalIds: superseded,
          detail: `approval '${approvedId}' ${reason === "expired" ? "expired before it was used" : "was granted under a policy that has since changed"}; nothing ran — re-submit to raise a fresh one`,
        });
      }
      return out.status(409).send({
        decision,
        error: "approval_consumed_race",
        approvalId: approvedId,
        detail: `approval '${approvedId}' was already used by another call; nothing ran`,
      });
    };

    // EXECUTION runs strictly INSIDE the allow branch, after the audit insert.
    // A connector with no providerKind keeps TODAY'S behaviour exactly:
    // governance-only, no execution, no cost, no usage row.
    if (!connector.providerKind) {
      const spent = await consumeHeld();
      if (spent) return spent;
      return out.send({ decision });
    }
    if (!isConnectorProviderKind(connector.providerKind)) {
      return out.status(409).send({
        decision,
        error: "unknown_connector_provider",
        detail: `connector '${connector.name}' has an unrecognized provider_kind '${connector.providerKind}'`,
      });
    }

    // Resolve the platform credential (connector_credentials → decrypt with the
    // data key). Keyless kinds (mock, unauthenticated generic) skip it; a keyed
    // kind with no stored credential fails explicit like the model path. A
    // credential.baseUrl overrides the connector's, mirroring model_credentials.
    const keylessKinds = new Set(["mock", "generic", "http", "webhook"]);
    let token: string | null = null;
    let baseUrl: string | null = connector.baseUrl ?? null;
    const [cred] = await db
      .select()
      .from(connectorCredentials)
      .where(eq(connectorCredentials.connectorId, connectorId));
    if (cred) {
      if (!dataKey) {
        return out.status(503).send({ error: "no_data_key", detail: "set REGULAIT_DATA_KEY" });
      }
      token = decryptSecret(dataKey, cred.tokenCiphertext);
      if (cred.baseUrl) baseUrl = cred.baseUrl;
    } else if (!keylessKinds.has(connector.providerKind) && !(await loadUpstreamExchange(db, { kind: "connector", id: connectorId }))?.row.enabled) {
      // ADR-0238: a connector with token exchange on gets its token per call below, so it needs no stored credential
      return out.status(409).send({
        decision,
        error: "no_connector_credential",
        detail: `connector '${connector.name}' (${connector.providerKind}) has no stored credential`,
      });
    }

    // §8.4 PII ENFORCEMENT (pillar 3), connector path. The effective piiMode
    // comes from the attributed project's cascade; an unattributed or
    // unclassified call falls to the ORG FLOOR (ADR-0021 defaultPiiMode, null
    // when unset). The resolver is called unconditionally — the old
    // `projectId ? … : null` ternary here was exactly the one-keystroke
    // attribution dodge the floor exists to close. The INPUT check runs BEFORE
    // provider.invoke, so a block executes nothing and bills nothing.
    let inputHits: PiiHit[] = [...(preparedPii?.hits ?? [])];
    if (piiMode && piiMode !== "redact") {
      const chk = enforcePII(
        piiMode,
        { input: JSON.stringify({ object: body.object ?? null, payload: body.payload ?? null }) },
        piiIntl,
      );
      inputHits = chk.hits;
      if (chk.action === "block") {
        const reason = `input contains PII: ${piiCategoryList(chk.hits)}`;
        await db.insert(auditLog).values({
          userId,
          objectType: "connector",
          objectId: connectorId,
          detail: {
            phase: "pii",
            pii: { mode: piiMode, action: "block", phase: "input", inputHits: chk.hits, outputHits: [] },
            operation: body.operation,
            ...(projectId ? { projectId } : {}),
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: "pii-blocked",
          ruleChain: [],
          reason,
        });
        return out.status(403).send({
          decision,
          error: "pii_blocked",
          detail: reason,
          pii: { mode: piiMode, action: "block", inputHits: chk.hits, outputHits: [], withheld: false },
        });
      }
    }

    // ADR-0224 addendum (2026-11-20): the processing limit (records of processing), through the governed core's one
    // check path, on what would leave the gateway (after any redaction). After the PII-mode rung, so a cascade `block`
    // has already refused; before guardrails and provider.invoke, so a refusal executes nothing and bills nothing.
    const processingRefusal = await governedProcessingLimit(db, {
      userId,
      target: { type: "connector", connectorId, connectorName: connector.name, operation: body.operation },
      projectId,
      input: JSON.stringify({ object: effectiveInvocation.object ?? null, payload: effectiveInvocation.payload ?? null }),
    });
    if (processingRefusal) {
      return out.status(processingRefusal.status).send({ decision, error: processingRefusal.error, detail: processingRefusal.detail });
    }

    // ADR-0042 GUARDRAIL ENGINE, connector path — the same two phases, the same
    // exclusion of PII (enforced on its own path above), the same audit rules.
    // Scoped to this connector's override (or the org default), MAX-composed
    // with the attributed project's compliance floor.
    const connectorGuardrails: GuardrailPolicy = await resolveGuardrailPolicy(db, {
      projectId,
      connectorId,
      userId,
    });
    let cgInput: Awaited<ReturnType<typeof runGuardrailsAsync>> | null = null;
    if (connectorGuardrails.active) {
      cgInput = await runGuardrailsAsync(
        connectorGuardrails,
        "input",
        JSON.stringify({ object: body.object ?? null, payload: body.payload ?? null }),
      );
      const outcome = guardrailOutcome(cgInput);
      if (outcome) {
        await recordGuardrailDecision(db, {
          userId,
          objectType: "connector",
          objectId: connectorId,
          projectId,
          evaluation: cgInput,
          outcome,
          detail: { operation: body.operation, connectorKind: connector.providerKind },
        });
      }
      if (cgInput.action === "block") {
        const reason = `input blocked by guardrail: ${guardrailCategoryList(cgInput.blocking)}`;
        return out.status(403).send({
          decision,
          error: "guardrail_blocked",
          detail: reason,
          guardrails: {
            action: "block",
            phase: "input",
            findings: flattenFindings(cgInput.findings),
            withheld: false,
          },
        });
      }
      if (preparedPii) {
        const effectiveCheck = await runGuardrailsAsync(connectorGuardrails, "input", JSON.stringify(effectiveInvocation));
        if (effectiveCheck.action === "block") {
          await recordGuardrailDecision(db, { userId, objectType: "connector", objectId: connectorId, projectId,
            evaluation: effectiveCheck, outcome: "blocked", detail: { phase: "effective_input", operation: body.operation } });
          return out.status(403).send({ decision, error: "guardrail_blocked", detail: "Effective connector input blocked by guardrail." });
        }
      }
    }

    // ADR-0034 amendment #2 — THE CONNECTOR `baseUrl`, BEHIND THE EGRESS GUARD.
    //
    // This is the surface both earlier amendments named as the highest-priority
    // one still open, and it is worse than the model paths in one specific way:
    // the `webhook` kind does not READ the URL, it **POSTs `body.payload` to
    // it**. A governed connector call is exactly where customer data lives, so
    // an admin-typed `baseUrl` here is an exfiltration pipe, not merely an SSRF
    // primitive. It is checked HERE, on every invoke — not only at write time —
    // because a write-time verdict is not a fact about the future and because
    // rows written before this guard existed are in the live database now.
    //
    // NO OVERRIDE MEANS NO CHECK: with `baseUrl` null the adapter uses its
    // compiled vendor endpoint (slack/github/jira/... defaults), which nobody
    // can type, so a non-overriding connector behaves byte-identically — the
    // global fetch, no allow-list entry required.
    //
    // ── AMENDED BY ADR-0062 (2026-08-03) ────────────────────────────────────
    // Still true as an SSRF argument, still not an egress policy. A connector
    // is the surface that carries CUSTOMER DATA by construction, so a Slack or
    // GitHub connector running on its compiled endpoint inside an air-gapped
    // install is the exact thing that mode promises does not happen. Under a
    // strict posture the compiled destination is adjudicated against the same
    // `egress_allow_hosts` table; under `hosted` this is byte-identical.
    let connectorFetch: typeof fetch | undefined;
    if (baseUrl) {
      let guarded;
      try {
        guarded = await guardConnectionCall(db, {
          surface: "connector",
          deps: { beforeSend: beforeConnectorSend },
          baseUrl,
          userId,
          objectId: connectorId,
          label: `connector '${connector.name}' (${connector.providerKind})`,
          detail: {
            connectorKind: connector.providerKind,
            operation: body.operation,
            source: cred?.baseUrl ? "connector_credential" : "connector",
            ...(projectId ? { projectId } : {}),
          },
        });
      } catch (err) {
        if (err instanceof ConnectionEgressBlockedError) {
          return out.status(403).send({
            decision,
            error: "egress_blocked",
            code: err.decision.code,
            detail:
              `connector '${connector.name}' (${connector.providerKind}): ${err.decision.reason}` +
              ` (an admin adds permitted destinations under Egress Allow Hosts)`,
          });
        }
        throw err;
      }
      connectorFetch = guarded.fetchImpl;
    } else if (CREDENTIAL_HOST_CONNECTOR_KINDS.has(connector.providerKind)) {
      // ADR-0167 (SEC-01) — a destination NAMED BY THE CREDENTIAL. With no
      // baseUrl these three kinds used to fall into the compiled-default
      // branch below, which (under the default posture) checks nothing and
      // hands the adapter the GLOBAL fetch — so an admin-typed `loginBaseUrl`
      // or snowflake `account` reached the network with no allow-list, no
      // private-range/IMDS check, no DNS pin, redirects followed and no audit
      // row, and the upstream body came back to the non-admin invoker. The
      // typed host is now adjudicated like a typed baseUrl, the vendor's
      // compiled hosts follow the posture exactly as below, and the adapter
      // gets the guarded fetch — which re-checks every URL it is handed.
      let hosts: { typed: string | null; compiled: string[] };
      try {
        hosts = connectorCredentialHosts(connector.providerKind, token);
      } catch (err) {
        if (err instanceof ConnectorProviderError) {
          return out
            .status(400)
            .send({ decision, error: "invalid_connector_credential", detail: err.message });
        }
        throw err;
      }
      const guarded = await guardCredentialDerivedCall(db, {
        surface: "connector",
        kind: connector.providerKind,
        typedBaseUrl: hosts.typed,
        compiledBaseUrls: hosts.compiled,
        userId,
        objectId: connectorId,
        label: `connector '${connector.name}' (${connector.providerKind})`,
        detail: {
          connectorKind: connector.providerKind,
          operation: body.operation,
          source: "connector_credential",
          ...(projectId ? { projectId } : {}),
        },
        deps: { beforeSend: beforeConnectorSend },
      });
      if (!guarded.ok) {
        const alsoReaches =
          connector.providerKind === "snowflake"
            ? ""
            : " (this kind reaches the Microsoft Entra login host as well as the service host — a typed login host needs an Egress Allow Hosts entry)";
        // `guarded.reason` already names the connector (the label above)
        return out.status(403).send({
          decision,
          error: "egress_blocked",
          code: guarded.code,
          detail: `${guarded.reason}${alsoReaches} (an admin adds permitted destinations under Egress Allow Hosts)`,
        });
      }
      connectorFetch = guarded.fetchImpl;
    } else {
      // ADR-0062 — the compiled connector endpoint. Every kind that cannot
      // exist without an explicit baseUrl resolves to "nothing to
      // adjudicate"; a kind whose default this registry cannot name is
      // REFUSED under a strict posture rather than assumed safe. (The
      // credential-derived kinds take the branch above, ADR-0167.)
      const { posture, allowList } = await loadCompiledEgressContext(db);
      const compiled = decideCompiledDefault({
        posture,
        surface: "connector",
        kind: connector.providerKind,
        defaultBaseUrl: connectorDefaultBaseUrl(connector.providerKind),
        allowList,
      });
      if (!compiled.ok) {
        await auditCompiledDefaultDenied(db, {
          userId,
          surface: "connector",
          objectId: connectorId,
          kind: connector.providerKind,
          decision: compiled,
          posture,
          detail: {
            connectorKind: connector.providerKind,
            operation: body.operation,
            ...(projectId ? { projectId } : {}),
          },
        });
        return out.status(403).send({
          decision,
          error: "egress_blocked",
          code: compiled.code,
          detail: `connector '${connector.name}': ${compiled.reason}`,
        });
      }
    }

    // ADR-0238: a connector with token exchange on receives only a token obtained for THIS operation's mapped scopes,
    // in place of any stored credential. Last before the call: every gate above has passed, nothing held has been
    // spent, and a refusal contacts the provider not at all. The token lives in this invocation only (never cached).
    {
      const exchanged = await exchangeUpstreamToken({
        db,
        dataKey,
        target: { kind: "connector", id: connectorId },
        sponsorUserId: userId,
        actors: delegatedActor ? delegatedActor.chain.actors : null,
        action: body.operation,
        projectId: projectId ?? null,
        // the destination this call is about to use: a token is obtained only for the one it was configured for
        destination: baseUrl,
      });
      if (exchanged.kind === "refused") {
        return out.status(403).send({
          decision: exchanged.decision,
          error: "upstream_token_exchange_refused",
          code: exchanged.code,
          detail: exchanged.decision.reason,
        });
      }
      if (exchanged.kind === "token") token = exchanged.token;
    }

    // Execute. A FAILED call (ConnectorProviderError) bills NOTHING and
    // surfaces as 502 — the same discipline as a failed model dispatch.
    // ADR-0313: a PAID connector reserves its worst-case charge against the call's project budget and run cap before
    // anything is sent (and before a held approval is spent); over budget, or no budget at all, is a refusal routed to
    // the approvals queue. A hold this path does not settle or release is released by the sweeper at its TTL.
    const paidPrice = await paidPriceForConnector(db, connectorId);
    let paidHold: { holdId: string; heldUsd: number; price: PaidCallPriceRow; budgetWarning?: PaidCallBudgetWarning } | null = null;
    if (paidPrice) {
      const reserved = await reservePaidCall(db, {
        price: paidPrice,
        userId,
        projectId: projectId ?? null,
        runId: runIdOfCall(args),
        subject: { kind: "connector", connectorId },
      });
      if (!reserved.ok) return out.status(reserved.status).send({ decision, error: reserved.error, detail: reserved.detail });
      paidHold = reserved;
    }
    const spent = await consumeHeld();
    if (spent) {
      if (paidHold) await releasePaidCall(db, paidHold.holdId, userId, "not_executed");
      return spent;
    }
    let result;
    try {
      if (!await generationCurrent()) throw new ConnectorPolicyChangedError();
      const admittedFetch: typeof fetch = connectorFetch ?? (async (input, init) => {
        await beforeConnectorSend();
        return fetch(input, init);
      });
      const provider = resolveConnectorProvider(
        { kind: connector.providerKind, baseUrl, token },
        admittedFetch as unknown as Parameters<typeof resolveConnectorProvider>[1],
      );
      result = await provider.invoke(effectiveInvocation);
    } catch (err) {
      // ADR-0313: a failed call bills nothing, so its hold is released
      if (paidHold) await releasePaidCall(db, paidHold.holdId, userId, "call_failed");
      if (err instanceof ConnectorPolicyChangedError || !await generationCurrent()) {
        policyChanged = true;
        await auditPolicyChangedAfterDecision(db, "execution");
        return out.status(409).send(policyChangedBody());
      }
      // ADR-0034 amendment #2 — a refusal raised by the GUARDED FETCH itself
      // (the allow-list withdrawn between the pre-check and the request, or an
      // approved endpoint answering 302 -> IMDS) is a GOVERNANCE decision, not
      // an upstream failure. Without this it would surface as an opaque 500 or
      // be laundered into a 502 "the connector broke", hiding the one fact an
      // operator needs. `egressRefusal` digs it out of whatever the adapter
      // wrapped it in, exactly as the model paths do.
      const refusal = egressRefusal(err);
      if (refusal) {
        const reason = piiMode === "redact" ? "Connector destination refused by egress policy; upstream details withheld"
          : `connector '${connector.name}': ${refusal}`;
        await db.insert(auditLog).values({
          userId,
          objectType: "connector",
          objectId: connectorId,
          detail: {
            phase: "call",
            baseUrl,
            connectorKind: connector.providerKind,
            operation: body.operation,
            ...(projectId ? { projectId } : {}),
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: "connector-egress-blocked",
          ruleChain: [],
          reason,
        });
        return out.status(403).send({
          decision,
          error: "egress_blocked",
          detail: reason,
        });
      }
      if (piiMode === "redact") {
        return out.status(502).send({ error: "connector_invoke_failed", detail: "Connector call failed; upstream details withheld.",
          externalRequests, mayHaveExecuted: externalRequests > 0, retrySafe: externalRequests === 0 });
      }
      if (err instanceof ConnectorProviderError) {
        return out
          .status(502)
          .send({ decision, error: "connector_invoke_failed", detail: err.message });
      }
      throw err;
    }

    return db.transaction(async (evidenceDb) => {
      const [outputGeneration] = await evidenceDb.select().from(governancePolicyEpoch).for("share");
      // §8.4 OUTPUT check: the call ran, so a block is BILL-AND-WITHHOLD — the
      // usage row records honest spend, but result.body is replaced by the
      // withheld marker and the response is denial-shaped.
      let outputHits: PiiHit[] = [];
      let respBody = result.body;
      let withheld = false;
      let transformRefused = false;
      policyChanged = !admissionGeneration || outputGeneration?.epoch !== admissionGeneration.epoch;
      if (policyChanged) {
        withheld = true;
        respBody = "[WITHHELD: connector policy changed]";
      } else if (piiMode === "redact") {
        try {
          const transformed = redactPiiPayload(result.body ?? null, piiIntl);
          respBody = transformed.value;
          outputHits = transformed.hits;
        } catch {
          transformRefused = withheld = true;
          respBody = "[WITHHELD: connector output cannot be safely transformed]";
        }
      } else if (piiMode) {
        const chk = enforcePII(piiMode, { output: JSON.stringify(result.body ?? null) }, piiIntl);
        outputHits = chk.hits;
        if (chk.action === "block") {
          withheld = true;
          respBody = piiWithheldMarker(chk.hits);
        }
      }
      const anyHits = inputHits.length > 0 || outputHits.length > 0;
      const piiAction: "block" | "warn" | "log" | "redact" = withheld
        ? "block"
        : piiMode === "redact" ? "redact"
        : piiMode === "warn"
          ? "warn"
          : "log";
      const pii =
        piiMode && (anyHits || transformRefused)
          ? { mode: piiMode, action: piiAction, inputHits, outputHits, withheld }
          : null;

      // ADR-0042 OUTPUT phase, connector path — bill-and-withhold, same as PII.
      let cgOutput: Awaited<ReturnType<typeof runGuardrailsAsync>> | null = null;
      let cgWithheld = false;
      if (!policyChanged && !transformRefused && connectorGuardrails.active) {
        cgOutput = await runGuardrailsAsync(connectorGuardrails, "output", JSON.stringify(result.body ?? null));
        if (piiMode === "redact") {
          const effectiveCheck = await runGuardrailsAsync(connectorGuardrails, "output", JSON.stringify(respBody));
          const rank = { allow: 0, log: 1, warn: 2, block: 3 };
          if (rank[effectiveCheck.action] > rank[cgOutput.action]) cgOutput = effectiveCheck;
        }
        if (cgOutput.action === "block") {
          cgWithheld = true;
          respBody = guardrailWithheldMarker(cgOutput.blocking);
        }
      }
      const cgFindings = [...(cgInput?.findings ?? []), ...(cgOutput?.findings ?? [])];
      const connectorGuardrailView: DispatchGuardrails | null = cgFindings.length
        ? {
            action: cgWithheld ? "block" : cgFindings.some((f) => f.action === "warn") ? "warn" : "log",
            phase: cgWithheld ? "output" : cgInput?.findings.length ? "input" : "output",
            findings: flattenFindings(cgFindings),
            withheld: cgWithheld,
          }
        : null;

      // pillar 5 actuals: an allowed, executed call bills the connector's flat
      // list price. Unpriced → null, never an invented figure (agents' rule).
      // ADR-0313: a paid connector bills its quoted price (never above its hold) instead of the flat list price
      const paidSettlement = paidHold ? settlementAmount(paidHold.price, paidHold.heldUsd, undefined) : null;
      const costUsd = paidSettlement ? paidSettlement.amountUsd : (connector.pricePerCallUsd ?? null);
      const [connectorUsageRow] = await evidenceDb.insert(usageEvents).values({
        // ADR-0188 S4: the acting agent, when one acts (decision 9)
        ...actorColumns(),
        userId,
        objectType: "connector",
        connectorId,
        operation: body.operation,
        costUsd,
        projectId,
        detail: {
          status: result.status,
          // ADR-0313 / ADR-0312: the run this call was made in, so the run's cap and cost per outcome see the spend
          ...(runIdOfCall(args) ? { runId: runIdOfCall(args) } : {}),
          ...(!policyChanged && body.object ? { object: body.object } : {}),
          providerKind: connector.providerKind,
          ...(policyChanged ? { withheld: true, reason: "policy_changed" } : {}),
          ...(preparedPii ? { transformation: preparedPii.transformation, argumentsDigest: preparedPii.argumentsDigest,
            originalArgumentsDigest: preparedPii.originalArgumentsDigest, effectiveArgumentsDigest: preparedPii.effectiveArgumentsDigest } : {}),
          // §8.4 COUNTS ONLY — never the matched substrings
          ...(pii ? { pii: { mode: pii.mode, action: pii.action, inputHits, outputHits } } : {}),
          // ADR-0042 COUNTS ONLY, same contract
          ...(connectorGuardrailView
            ? {
                guardrails: {
                  action: connectorGuardrailView.action,
                  findings: connectorGuardrailView.findings,
                  withheld: cgWithheld,
                },
              }
            : {}),
        },
      }).returning({ id: usageEvents.id });
      // ADR-0070 — the span REFERENCES this row and copies its figure from it,
      // in the same call that inserted it. Never a recomputed price.
      sink.usageEventId = connectorUsageRow?.id ?? null;
      sink.costUsd = costUsd;
      if (paidHold && paidSettlement) {
        await settlePaidCall(evidenceDb as unknown as Db, { holdId: paidHold.holdId, userId, amountUsd: paidSettlement.amountUsd,
          usageEventId: connectorUsageRow?.id ?? null, capped: false, reported: false });
      }
      // ADR-0188 S4 (decision 22): settled along the chain in the usage row's transaction
      if (args.delegationGrantId && connectorUsageRow) {
        await settleDelegationCharge(evidenceDb, { usageEventId: connectorUsageRow.id, leafGrantId: args.delegationGrantId, amountMicros: usdToMicros(costUsd) });
      }
      if (cgOutput) {
        const outcome = guardrailOutcome(cgOutput);
        if (outcome) {
          await recordGuardrailDecision(evidenceDb, {
            userId,
            objectType: "connector",
            objectId: connectorId,
            projectId,
            evaluation: cgOutput,
            outcome,
            detail: { operation: body.operation, connectorKind: connector.providerKind },
          });
        }
      }
      // §8.4 audit rows for a PII event (never for a clean payload): an OUTPUT
      // block is a deny; a warn is an allow with 'pii-warned'; log is silent
      // (counts already recorded in the usage detail above).
      if (withheld) {
        await evidenceDb.insert(auditLog).values({
          userId,
          objectType: "connector",
          objectId: connectorId,
          detail: {
            phase: "pii",
            pii: { mode: piiMode, action: "block", phase: "output", inputHits, outputHits },
            operation: body.operation,
            ...(projectId ? { projectId } : {}),
            receiptClass: "decision",
          },
          effect: "deny",
          ruleId: policyChanged ? "connector-policy-changed" : transformRefused ? "pii-transform-refused" : "pii-blocked",
          ruleChain: [],
          reason: policyChanged ? "Connector policy changed; billed and withheld" : transformRefused
            ? "Connector output transformation refused; billed and withheld"
            : `output contains PII: ${piiCategoryList(outputHits)} — billed and withheld`,
        });
        if (policyChanged) policyChangedAudited = true;
      } else if (piiMode === "warn" && anyHits) {
        await evidenceDb.insert(auditLog).values({
          userId,
          objectType: "connector",
          objectId: connectorId,
          detail: {
            phase: "pii",
            pii: { mode: piiMode, action: "warn", inputHits, outputHits },
            operation: body.operation,
            ...(projectId ? { projectId } : {}),
            receiptClass: "decision",
          },
          effect: "allow",
          ruleId: "pii-warned",
          ruleChain: [],
          reason: `PII detected (${piiCategoryList([...inputHits, ...outputHits])}) — warned, invoke proceeded`,
        });
      }

      if (policyChanged) return out.status(409).send(policyChangedBody());
      // ADR-0193 P0 — the provenance label and both digests (the provider's body, the delivered body), in the
      // evidence transaction: a failure to record rolls the evidence back and delivers nothing.
      await recordContentProvenance(evidenceDb as unknown as Db, dataKey, {
        userId,
        source: { kind: "connector", connectorId, operation: body.operation, object: body.object ?? null },
        upstream: result.body ?? null,
        delivered: respBody,
        classification: classifyScannedContent({ scanned: Boolean(piiMode), piiHits: outputHits.length, piiWithheld: withheld }),
        decisionAuditId,
        contextId: args.contextId ?? null,
        projectId,
      });
      return out.send({
        decision,
        // ADR-0354 slice 2b: an `advise` policy's message rides on the allowed result
        ...(decision.response?.kind === "advise" ? { advice: agentResponseBody(decision.response) } : {}),
        result: { status: result.status, body: respBody },
        costUsd,
        // D-2026-11-22-05: an over-budget paid call that the org's warn-only enforcement let through says so
        ...(paidHold?.budgetWarning ? { budgetWarning: paidHold.budgetWarning } : {}),
        ...(pii ? { pii } : {}),
        ...(connectorGuardrailView ? { guardrails: connectorGuardrailView } : {}),
      });
    });
  };

  const ownTrace = args.trace === undefined;
  const traceCtx = !ownTrace ? (args.trace ?? null) : await beginTrace(db, {
    // a direct connector call is its own one-span trace, grouped by the
    // CONNECTOR as the session — the same idiom the MCP proxy uses for
    // `mcp:<serverId>`.
    kind: "tool",
    name: `connector ${connector.name}.${body.operation}`,
    userId,
    projectId,
    sessionId: `connector:${connectorId}`,
    rootRefId: connectorId,
  });
  const spanStartedAt = new Date();
  let outcome: ConnectorAttemptResult;
  try {
    outcome = await attempt(connectorReplyRecorder());
  } catch (err) {
    // An unexpected throw is still a thing that happened to a governed call.
    await recordSpan(db, traceCtx, {
      kind: "connector",
      name: `${connector.name}.${body.operation}`,
      status: "error",
      statusReason: "Connector call failed; details withheld",
      startedAt: spanStartedAt,
      connectorId,
      attributes: { operation: body.operation, ...(projectId ? { projectId } : {}) },
    });
    if (ownTrace) await finishTrace(db, traceCtx, "error", spanStartedAt);
    if (piiMode === "redact") return { status: 502, body: { error: "connector_invoke_failed", detail: "Connector call failed; details withheld." } };
    throw new Error("Connector call failed; details withheld");
  }

  await db.transaction(async (tx) => {
    // No network is inside this lock. Policy activation and content persistence
    // are ordered so a tightened policy cannot race a stale trace write.
    const [traceGeneration] = await tx.select().from(governancePolicyEpoch).for("share");
    if (!admissionGeneration || traceGeneration?.epoch !== admissionGeneration.epoch) {
      policyChanged = true;
      outcome = { status: 409, body: policyChangedBody() };
      await auditPolicyChangedAfterDecision(tx as unknown as Db, "trace-commit");
    }
    const errCode =
      typeof outcome.body["error"] === "string" ? (outcome.body["error"] as string) : null;
    const outDetail =
      typeof outcome.body["detail"] === "string" ? (outcome.body["detail"] as string) : null;
    const outDecision = outcome.body["decision"] as
      | { reason?: string; ruleId?: string }
      | undefined;
    // a held write (202) executed nothing: it traces as a refusal, not a success
    const held = outcome.status === 202 && typeof outcome.body["approvalId"] === "string";
    const spanStatus: "ok" | "denied" | "error" =
      held ? "denied" : outcome.status < 400 ? "ok" : outcome.status >= 500 ? "error" : "denied";
    // A refusal ABOUT the input does not store the input — storing the very
    // payload a block refused would defeat the block (ADR-0070 rule 3).
    const inputRefused = errCode === "pii_blocked" || errCode === "guardrail_blocked" || errCode === "pii_transform_refused" ||
      // ADR-0224 addendum: personal data no record of processing permits is not stored by the refusal either
      errCode === PROCESSING_NOT_PERMITTED ||
      // ADR-0186 decision 32: the refused input carries a credential
      errCode === CREDENTIAL_AUDIENCE_ERROR;
    const resultBody = (outcome.body["result"] as { body?: unknown } | undefined)?.body;
    const withheld =
      inputRefused || policyChanged ||
      !!(outcome.body["pii"] as { withheld?: boolean } | undefined)?.withheld ||
      !!(outcome.body["guardrails"] as { withheld?: boolean } | undefined)?.withheld;
    await recordSpan(tx, traceCtx, {
      kind: "connector",
      name: `${connector.name}.${body.operation}`,
      status: spanStatus,
      statusReason: spanStatus === "ok" ? null : (outDetail ?? outDecision?.reason ?? errCode),
      startedAt: spanStartedAt,
      connectorId,
      // THE REFERENCE, and the figure copied from it in the same call.
      usageEventId: sink.usageEventId ?? null,
      costUsd: sink.costUsd ?? null,
      inputText: policyChanged ? null : inputRefused
        ? outDetail
        : JSON.stringify({ object: effectiveInvocation.object, payload: effectiveInvocation.payload }),
      // ALREADY-ADJUDICATED text: the withheld marker is already substituted.
      outputText: resultBody === undefined ? null : JSON.stringify(resultBody),
      contentWithheld: withheld,
      attributes: {
        operation: body.operation,
        httpStatus: outcome.status,
        ...(!policyChanged && !preparationFailed && errCode !== CREDENTIAL_AUDIENCE_ERROR && body.object ? { object: body.object } : {}),
        ...(connector.providerKind ? { providerKind: connector.providerKind } : {}),
        ...(projectId ? { projectId } : {}),
        ...(errCode ? { error: errCode } : {}),
        ...(outDecision?.ruleId ? { ruleId: outDecision.ruleId } : {}),
        ...(held ? { approvalId: outcome.body["approvalId"] } : {}),
      },
    });
    if (ownTrace) await finishTrace(tx, traceCtx, spanStatus, spanStartedAt);
  });
  if (!await generationCurrent()) {
    await recordSpan(db, traceCtx, { kind: "connector", name: `${connector.name}.response-policy`,
      status: "denied", statusReason: "Connector policy changed before response release", startedAt: spanStartedAt,
      connectorId, contentWithheld: true, attributes: { operation: body.operation, error: "connector_policy_changed" } });
    await auditPolicyChangedAfterDecision(db, "release");
    if (ownTrace) await finishTrace(db, traceCtx, "denied", spanStartedAt);
    return { status: 409, body: policyChangedBody() };
  }
  return outcome;
}
