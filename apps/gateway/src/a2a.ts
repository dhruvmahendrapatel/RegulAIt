/**
 * ADR-0219 (P10) — GOVERNED AGENT-TO-AGENT (A2A) CALLS.
 *
 * A remote agent that speaks the A2A protocol is a third kind of callable, beside a model agent and an MCP tool. It is
 * governed at the same kind of choke point as an MCP tool call: `executeGovernedA2aCall` is the ONLY function that
 * sends a message to a remote agent, and the route, any future orchestration worker and any test all go through it.
 *
 * ONE CALL, IN ORDER (each refusal is audited and returned as `denied`; nothing leaves the box):
 *  1. the org setting `a2aEnabled` (default false, ADR-0180);
 *  2. the agent exists and is enabled, and the named skill is on its card;
 *  3. ADR-0251: the one governed core. The kernel's `evaluateA2a` decides the kill switch, safe modes and AI literacy
 *     gate first, then the lead ceiling: a worker may call only the agents its lead chain allows (it can only NARROW);
 *  4. the person's grant: default-deny, for the whole agent or that one skill. A direct grant (`a2a_agent_grants`), or a
 *     grant to a role the person holds (`a2a_agent_role_grants`) unless their role-derived access to this agent was
 *     revoked (`a2a_agent_revocations`, ADR-0019: a revocation never subtracts a direct grant). A worker never has a
 *     grant of its own: it calls as the person who started the run, so it never exceeds them;
 *     The core then adds the attribution mandate (`a2a_attribution_required`, on by default), the A2A rate limits
 *     and the A2A approval rules (no queue yet, so a matching rule refuses). An error is a deny.
 *  5. the project: it exists and the person may attribute to it (`assertProjectAttribution`), then the pillar-5
 *     budget gate (`preDispatchProjectGate`: a project over its hard block is refused and escalated);
 *  6. the project's PII mode (`projectPiiMode`, the org floor when unattributed): block refuses on a hit, warn and log
 *     record it, and redact refuses because no A2A redaction path exists yet (fail closed);
 *  7. the egress decision on the CURRENT posture (the MCP allow-list and private-range default), then the guarded
 *     fetch for every request (re-validated, pinned, redirect-refused);
 *  6b. the ADR-0042 guardrails on the message (the org default, MAX-composed with the project's compliance floor): a
 *     block refuses and nothing is sent; warn and log are recorded;
 *  7. the egress decision on the CURRENT posture (see below);
 *  8. the credential, opened at send time and sent only to the registered origin.
 * THE REPLY (ADR-0219 follow-up, P10): the remote agent's text is checked before anyone sees it, with the same PII mode
 * and guardrail policy. A block WITHHOLDS the reply (a marker naming the categories, never the text) and the call is
 * still charged, because the remote agent did the work: bill-and-withhold, as on the connector and model paths.
 * The outcome is written in ONE transaction: the pillar-5 `usage_events` row (`object_type` 'a2a_agent', the agent's
 * flat price, the project) and the audit row, both with the PII and guardrail COUNTS only.
 *
 * ADMIN. Registration, the card refresh, the credential and the grants are admin-only (the default gate) and audited in
 * the same transaction as the write. Registration reads the agent card through the guarded fetch and refuses a card
 * whose JSON-RPC or HTTP+JSON interface is on another origin than the registered url, or speaks a protocol version
 * other than 0.3.x or 1.x.
 *
 * BINDINGS (ADR-0231 §3, slice B1). The gateway speaks the JSON-RPC and the HTTP+JSON (REST) bindings, each in A2A 1.x
 * and in the legacy 0.3.x that SAP's Agent Gateway speaks. A 0.3 card (no `supportedInterfaces`) is converted to the
 * 1.0 shape by the SDK's own compatibility layer at read time, and every converted interface carries version '0.3'.
 * Which transport a call uses is decided from the STORED card's interface version, never from anything the remote
 * sends at call time. We write no transport: the SDK's factories, with `legacyCompat`, pick the 0.3 or 1.0 one. A private-range opt-in and every credential
 * write need a `settings_relax` step-up. The secret is the data-key envelope and no read returns it.
 *
 * Open source first (ADR-0176): the A2A wire protocol is the A2A project's own SDK (`@a2a-js/sdk`, Apache-2.0, pinned,
 * pure JavaScript with no runtime downloads), given our guarded fetch. What is ours is who may call and what is
 * recorded.
 */
import type { FastifyInstance, FastifyRequest } from "fastify";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { AgentCard, Role, type Message, type Part, type Task } from "@a2a-js/sdk";
import { ClientFactory, DefaultAgentCardResolver, JsonRpcTransportFactory, RestTransportFactory } from "@a2a-js/sdk/client";
import {
  a2aAgentCredentials,
  a2aAgentGrants,
  a2aAgentRevocations,
  a2aAgentRoleGrants,
  a2aAgentSkillAcceptances,
  a2aAgents,
  a2aGatewayConnections,
  and,
  roleAssignments,
  roles,
  asc,
  auditLog,
  eq,
  isNull,
  sql,
  usageEvents,
  users,
  type A2aAgentCredentialRow,
  type A2aAgentRow,
  type Db,
} from "@regulait/db";
import { mcpUpstreamHeaderNameProblem, mcpUpstreamSecretProblem, setMcpUpstreamCredentialSchema } from "@regulait/shared";
import { createGuardedFetch, EGRESS_REDIRECT_REASON, egressRedirectRefused, egressRefusal, egressResponseTooLarge } from "./egress-guard.js";
import { checkMcpServerUrl, loadMcpEgressPosture } from "./mcp-egress.js";
import { loadOrgSettings, piiInternationalCategories } from "./org-settings.js";
import { assertProjectAttribution, enforcePII, piiCategoryList, piiWithheldMarker, preDispatchProjectGate, projectPiiMode } from "./projects.js";
import { guardrailCategoryList, guardrailWithheldMarker } from "@regulait/shared";
import { flattenFindings, guardrailOutcome, recordGuardrailDecision, resolveGuardrailPolicy, runGuardrailsAsync, type DispatchGuardrails } from "./guardrails.js";
import { decryptSecret, encryptSecret } from "./secrets.js";
import { checkStepUp, grantMintStepUp, requireStepUp, revocationLiftStepUp } from "./step-up.js";
import { refuseSodMint } from "./sod.js";
import { insertRoleGrantLocked, lockPersonForRevocation, roleNotFoundBody } from "./workload-identity-admin.js";
import { answerListExport, answerListPage, noListFilters } from "./identity-lists.js";
import type { ListReader, ListSpec } from "./list-contract.js";
import { timeouts } from "./timeouts.js";
import {
  agentResponseAuditFacts,
  evaluateA2a,
  governedCoreErrorDecision,
  matchingResourceApprovalRulesWith,
  RESOURCE_RULE_IDS,
  type EntitlementDecision,
  type GovernedResource,
  type GovernedResourceDecision,
} from "@regulait/policy-kernel";
import { applyAgentResponseEffectsInTx, finishAgentResponse } from "./agent-response-effects.js";
import { abacPrincipalFromRequest, type AbacPrincipalContext } from "./abac-principal.js";
import { governedEvaluateResource, governedProcessingLimit, loadResourceRestrictions } from "./governed-core.js";
import {
  abacHoldOf,
  modelConsentState,
  queueModelConsent,
  spendModelConsents,
  type A2aCallTarget,
  type A2aInvocation,
  type ModelConsentState,
} from "./model-call-consent.js";
import { PRIVACY_RULE_IDS } from "./privacy-ops.js";
import { loadExecutionDial, postureOf } from "./execution-posture.js";
import { literacySlot } from "./ai-literacy.js";

const NIL_USER = "00000000-0000-0000-0000-000000000000";
/** the two bindings this gateway speaks to a remote agent (ADR-0231 §3); gRPC and anything else is filtered out */
const JSONRPC = "JSONRPC";
const HTTP_JSON = "HTTP+JSON";
export const A2A_BINDINGS: readonly string[] = Object.freeze([JSONRPC, HTTP_JSON]);
/** the SDK's v0.3 compatibility layer, on in the card resolver and both transport factories */
const LEGACY_COMPAT = { legacyCompat: { enabled: true } } as const;
/** a stored card is at most this many bytes of JSON (the 0253 CHECK allows a little more for jsonb overhead) */
export const A2A_CARD_MAX_BYTES = 60_000;
/** what a caller may send and what we hand back, in characters */
export const A2A_MESSAGE_MAX_CHARS = 32_000;
export const A2A_REPLY_MAX_CHARS = 64_000;
/**
 * A2A-SEC-02: the transport bounds on what a remote agent may send back, counted while the body streams and after
 * content decoding, before the SDK parses a byte. The card bound sits above A2A_CARD_MAX_BYTES (the stored,
 * normalised card) so a card with some unknown fields still registers; the RPC bound covers a full
 * A2A_REPLY_MAX_CHARS reply with JSON escaping and envelope, and also caps a non-2xx error body.
 */
export const A2A_CARD_RESPONSE_MAX_BYTES = 256 * 1024;
export const A2A_RPC_RESPONSE_MAX_BYTES = 1024 * 1024;
/** headers the A2A transport sets itself, so a credential may never name them */
const A2A_RESERVED_HEADERS = ["a2a-version", "a2a-extensions", "x-a2a-extensions"];

export const A2A_RULE_IDS = Object.freeze({
  registered: "a2a-agent-registered",
  registrationRefused: "a2a-agent-registration-refused",
  cardRefreshed: "a2a-agent-card-refreshed",
  updated: "a2a-agent-updated",
  removed: "a2a-agent-removed",
  credentialSet: "a2a-credential-set",
  credentialRotated: "a2a-credential-rotated",
  credentialCleared: "a2a-credential-cleared",
  credentialRefused: "a2a-credential-refused",
  granted: "a2a-grant-added",
  grantRemoved: "a2a-grant-removed",
  roleGranted: "a2a-role-grant-added",
  roleGrantRemoved: "a2a-role-grant-removed",
  revoked: "a2a-access-revoked",
  revocationRemoved: "a2a-revocation-removed",
  callAllowed: "a2a-call",
  disabled: "a2a-disabled",
  unknownAgent: "a2a-unknown-agent",
  unknownSkill: "a2a-unknown-skill",
  leadCeiling: "lead-ceiling",
  noGrant: "a2a-default-deny",
  egress: "a2a-egress-blocked",
  credentialUnavailable: "a2a-credential-unavailable",
  upstreamError: "a2a-upstream-error",
  // the same rule ids the MCP and model paths use, so one query finds every refusal of its kind
  projectAttribution: "project-attribution",
  projectBudget: "project-budget-cap",
  piiBlocked: "pii-blocked",
  piiUnsupported: "a2a-pii-unsupported",
  gatewayDisabled: "a2a-gateway-disabled",
  guardrailBlocked: "guardrail-blocked",
  // ADR-0231 B4: the agent's own hold (an approval for every call), and that hold with nobody named to sign it
  approvalPerCall: "a2a-approval-per-call",
  approvalUnroutable: "a2a-approval-unroutable",
});

// ---------------------------------------------------------------------------
// Data key (set once by registerA2aRoutes, like the MCP upstream credential's)
// ---------------------------------------------------------------------------

let a2aDataKey: string | undefined;
export function configureA2aDataKey(dataKey: string | undefined): void {
  a2aDataKey = dataKey;
}

// ---------------------------------------------------------------------------
// The card
// ---------------------------------------------------------------------------

export interface A2aSkillView {
  id: string;
  name: string;
  description: string;
}

/** the skills a stored card lists (bounded; an unreadable card lists none) */
export function cardSkills(card: Record<string, unknown>): A2aSkillView[] {
  const skills = Array.isArray(card.skills) ? card.skills : [];
  return skills.slice(0, 200).flatMap((s) => {
    if (!s || typeof s !== "object") return [];
    const o = s as Record<string, unknown>;
    if (typeof o.id !== "string" || o.id.length === 0 || o.id.length > 128) return [];
    return [{ id: o.id, name: typeof o.name === "string" ? o.name.slice(0, 200) : o.id, description: typeof o.description === "string" ? o.description.slice(0, 1000) : "" }];
  });
}

const originOf = (raw: string): string | null => {
  try {
    return new URL(raw).origin;
  } catch {
    return null;
  }
};

/**
 * ADR-0231 §3: the protocol versions the gateway speaks, 0.3.x (the legacy wire, through the SDK's compatibility
 * transports) and 1.x. Anything else, an empty version included, is refused rather than guessed: the SDK would treat an
 * empty version as 0.3, and a version we never tested is not one we send a person's message over.
 */
export function a2aProtocolVersionSupported(version: string | undefined): boolean {
  if (typeof version !== "string") return false;
  return /^0\.3(\.\d{1,4})?$/.test(version) || /^1(\.\d{1,4}){0,2}$/.test(version);
}
/** 0.3.x is the legacy wire; the version comes from the stored card, never from the remote at call time */
export const isLegacyA2aVersion = (version: string | undefined): boolean => typeof version === "string" && /^0\.3(\.|$)/.test(version);

/** the interfaces a card offers in a binding the gateway speaks */
const spokenInterfaces = (card: AgentCard) => card.supportedInterfaces.filter((i) => A2A_BINDINGS.includes(i.protocolBinding));

/**
 * Why `card` cannot be registered at `registeredUrl`, or null. It needs a JSON-RPC or HTTP+JSON interface; every such
 * interface must be on the registered origin, because the card is the remote party's own claim and may not move our
 * calls (or the credential) to another host; and each must speak a supported protocol version. Interfaces in other
 * bindings (gRPC) are ignored: the client is never built with them.
 */
export function cardProblem(card: AgentCard, registeredUrl: string): string | null {
  const origin = originOf(registeredUrl);
  const spoken = spokenInterfaces(card);
  if (spoken.length === 0) return "the agent card offers no JSON-RPC or HTTP+JSON interface, the transports the gateway uses";
  const elsewhere = spoken.find((i) => originOf(i.url) !== origin);
  if (elsewhere) return `the agent card names a ${elsewhere.protocolBinding} interface on another origin (${originOf(elsewhere.url) ?? "an invalid url"}) than the registered url`;
  const unsupported = spoken.find((i) => !a2aProtocolVersionSupported(i.protocolVersion));
  if (unsupported) return `the agent card names a ${unsupported.protocolBinding} interface with protocol version '${(unsupported.protocolVersion ?? "").slice(0, 32)}'; the gateway speaks 0.3.x and 1.x only`;
  if (Buffer.byteLength(JSON.stringify(AgentCard.toJSON(card)), "utf8") > A2A_CARD_MAX_BYTES) return `the agent card is larger than ${A2A_CARD_MAX_BYTES} bytes`;
  return null;
}

/** the bindings and versions a stored card offers to the gateway, for the admin view and the trail (bounded) */
export function cardBindings(stored: Record<string, unknown>): Array<{ binding: string; protocolVersion: string; legacy: boolean }> {
  let card: AgentCard;
  try {
    card = AgentCard.fromJSON(stored);
  } catch {
    return [];
  }
  return spokenInterfaces(card)
    .slice(0, 20)
    .map((i) => ({ binding: i.protocolBinding, protocolVersion: (i.protocolVersion ?? "").slice(0, 32), legacy: isLegacyA2aVersion(i.protocolVersion) }));
}

/** the card the client is built from: only the JSON-RPC and HTTP+JSON interfaces on the registered origin, in a supported version */
function clientCard(stored: Record<string, unknown>, registeredUrl: string): AgentCard {
  const card = AgentCard.fromJSON(stored);
  const origin = originOf(registeredUrl);
  return { ...card, supportedInterfaces: spokenInterfaces(card).filter((i) => originOf(i.url) === origin && a2aProtocolVersionSupported(i.protocolVersion)) };
}

// ---------------------------------------------------------------------------
// ADR-0231 B3: a refreshed card held for review (the diff, and the card a call may use meanwhile)
// ---------------------------------------------------------------------------

function interfaceKeyList(card: Record<string, unknown>): string[] {
  try {
    return AgentCard.fromJSON(card).supportedInterfaces.map((i) => `${i.protocolBinding} ${i.protocolVersion ?? ""} ${i.url}`);
  } catch {
    return [];
  }
}

export interface CardDiff {
  skillsAdded: string[];
  skillsRemoved: string[];
  interfacesAdded: string[];
  interfacesRemoved: string[];
  /** true when the new card can do something the stored one could not: accepting it is a relaxation */
  widens: boolean;
}

export function cardDiff(stored: Record<string, unknown>, next: Record<string, unknown>): CardDiff {
  const before = new Set(cardSkills(stored).map((s) => s.id));
  const after = new Set(cardSkills(next).map((s) => s.id));
  const ib = new Set(interfaceKeyList(stored));
  const ia = new Set(interfaceKeyList(next));
  const skillsAdded = [...after].filter((s) => !before.has(s));
  const skillsRemoved = [...before].filter((s) => !after.has(s));
  const interfacesAdded = [...ia].filter((s) => !ib.has(s));
  const interfacesRemoved = [...ib].filter((s) => !ia.has(s));
  return { skillsAdded, skillsRemoved, interfacesAdded, interfacesRemoved, widens: skillsAdded.length > 0 || interfacesAdded.length > 0 };
}

/**
 * The card a call may use while a change is pending: only the skills and interfaces on BOTH cards (narrowing applies
 * at once, widening waits for an admin). With nothing pending it is the stored card.
 */
export function effectiveCard(agent: { card: Record<string, unknown>; pendingCard: Record<string, unknown> | null }): Record<string, unknown> {
  if (!agent.pendingCard) return agent.card;
  const pendingSkills = new Set(cardSkills(agent.pendingCard).map((s) => s.id));
  const pendingIfaces = new Set(interfaceKeyList(agent.pendingCard));
  const skills = Array.isArray(agent.card.skills) ? agent.card.skills : [];
  const ifaces = Array.isArray(agent.card.supportedInterfaces) ? agent.card.supportedInterfaces : [];
  return {
    ...agent.card,
    skills: skills.filter((s) => s && typeof s === "object" && pendingSkills.has(String((s as Record<string, unknown>).id))),
    supportedInterfaces: ifaces.filter((i) => {
      if (!i || typeof i !== "object") return false;
      const o = i as Record<string, unknown>;
      return pendingIfaces.has(`${String(o.protocolBinding)} ${String(o.protocolVersion ?? "")} ${String(o.url)}`);
    }),
  };
}

// ---------------------------------------------------------------------------
// Egress and the credential
// ---------------------------------------------------------------------------

export interface A2aDeps {
  /** tests only: replaces the pinned transport under the guarded fetch (see `GuardedFetchOptions.fetchImpl`) */
  fetchImpl?: typeof fetch;
}

/** the guarded fetch for one agent, on the CURRENT posture, with the credential added on the registered origin only */
async function agentFetch(db: Db, agent: { url: string; allowPrivateRanges: boolean | null }, credential: { headerName: string; value: string } | null, maxResponseBytes: number, deps: A2aDeps): Promise<typeof fetch> {
  const posture = await loadMcpEgressPosture(db, agent.allowPrivateRanges);
  const guarded = createGuardedFetch({
    allowList: posture.allowList,
    privateLan: { openByDefault: posture.openByDefault },
    maxResponseBytes,
    ...(deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {}),
  });
  const registered = originOf(agent.url);
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    if (credential) {
      headers.delete(credential.headerName);
      if (registered !== null && originOf(url) === registered) headers.set(credential.headerName, credential.value);
    }
    return guarded(url, { ...init, headers });
  }) as typeof fetch;
}

type OpenedCredential = { ok: true; credential: { headerName: string; value: string } | null } | { ok: false; reason: "data_key_unavailable" | "undecryptable" };

async function openCredential(db: Db, agentId: string): Promise<OpenedCredential> {
  const [row] = await db.select().from(a2aAgentCredentials).where(eq(a2aAgentCredentials.agentId, agentId));
  if (!row) return { ok: true, credential: null };
  if (!a2aDataKey) return { ok: false, reason: "data_key_unavailable" };
  try {
    const secret = decryptSecret(a2aDataKey, row.secretCiphertext);
    return { ok: true, credential: { headerName: row.headerName, value: row.scheme === "bearer" ? `Bearer ${secret}` : secret } };
  } catch {
    return { ok: false, reason: "undecryptable" };
  }
}

export function a2aCredentialView(row: A2aAgentCredentialRow | undefined | null) {
  if (!row) return { set: false, scheme: null, headerName: null, last4: null, setBy: null, setAt: null };
  return { set: true, scheme: row.scheme, headerName: row.headerName, last4: row.secretLast4, setBy: row.setBy, setAt: row.secretSetAt.toISOString() };
}

/** read the card at `url` through the guarded fetch (no credential: a card is public by the protocol) */
async function fetchCard(db: Db, url: string, allowPrivateRanges: boolean | null, deps: A2aDeps): Promise<{ ok: true; card: AgentCard } | { ok: false; code: string; detail: string }> {
  const fetchImpl = await agentFetch(db, { url, allowPrivateRanges }, null, A2A_CARD_RESPONSE_MAX_BYTES, deps);
  try {
    const card = await new DefaultAgentCardResolver({ fetchImpl, ...LEGACY_COMPAT }).resolve(url);
    const problem = cardProblem(card, url);
    return problem ? { ok: false, code: "card_refused", detail: problem } : { ok: true, card };
  } catch (err) {
    if (egressResponseTooLarge(err)) return { ok: false, code: "card_too_large", detail: `the agent card response was larger than ${A2A_CARD_RESPONSE_MAX_BYTES} bytes, so it was refused` };
    if (egressRedirectRefused(err)) return { ok: false, code: "egress_blocked", detail: EGRESS_REDIRECT_REASON };
    const blocked = egressRefusal(err);
    if (blocked) return { ok: false, code: "egress_blocked", detail: blocked };
    return { ok: false, code: "card_unreadable", detail: "the agent card could not be read from the url" };
  }
}

// ---------------------------------------------------------------------------
// WHO MAY CALL: direct grants, then role grants less revocations
// ---------------------------------------------------------------------------

/**
 * The grants that may let `userId` call `agentId`, in the shape the kernel's `evaluateA2a` reads. Direct grants come
 * first, so the kernel names a direct grant when both exist. Role grants count only for roles the person holds now
 * (direct or IdP-group origin, ADR-0038), and not at all for an agent their role-derived access was revoked on. A role
 * grant row carries the person's own id here: the kernel matches on it, and it never widens past the role's grant.
 */
export async function a2aGrantsFor(
  db: Db,
  agentId: string,
  userId: string,
  skillId: string | null = null,
): Promise<Array<{ id: string; userId: string; agentId: string; skillId: string | null; source: "direct" | "role" }>> {
  const [direct, viaRoles, revoked, accepted] = await Promise.all([
    db
      .select({ id: a2aAgentGrants.id, skillId: a2aAgentGrants.skillId, createdAt: a2aAgentGrants.createdAt })
      .from(a2aAgentGrants)
      .where(and(eq(a2aAgentGrants.agentId, agentId), eq(a2aAgentGrants.userId, userId))),
    db
      .selectDistinct({ id: a2aAgentRoleGrants.id, skillId: a2aAgentRoleGrants.skillId, createdAt: a2aAgentRoleGrants.createdAt })
      .from(a2aAgentRoleGrants)
      .innerJoin(roleAssignments, eq(roleAssignments.roleId, a2aAgentRoleGrants.roleId))
      .where(and(eq(a2aAgentRoleGrants.agentId, agentId), eq(roleAssignments.userId, userId))),
    db
      .select({ id: a2aAgentRevocations.id })
      .from(a2aAgentRevocations)
      .where(and(eq(a2aAgentRevocations.agentId, agentId), eq(a2aAgentRevocations.userId, userId)))
      .limit(1),
    skillId === null
      ? // A call that names no skill can reach any skill the agent has, since the remote agent picks its skill from
        // the text. So it is held to the agent's LATEST acceptance (served by the (agent_id, skill_id) index).
        db
          .select({ acceptedAt: sql<Date | null>`max(${a2aAgentSkillAcceptances.acceptedAt})`.mapWith((v: unknown) => (v == null ? null : v instanceof Date ? v : new Date(v as string))) })
          .from(a2aAgentSkillAcceptances)
          .where(eq(a2aAgentSkillAcceptances.agentId, agentId))
      : db
          .select({ acceptedAt: a2aAgentSkillAcceptances.acceptedAt })
          .from(a2aAgentSkillAcceptances)
          .where(and(eq(a2aAgentSkillAcceptances.agentId, agentId), eq(a2aAgentSkillAcceptances.skillId, skillId)))
          .limit(1),
  ]);
  // ADR-0231 §2: a skill an accepted card change ADDED is not reached by a whole-agent grant made before that
  // acceptance; it needs a fresh grant (whole-agent or for that skill). Skill-scoped grants are unaffected. An
  // unscoped call compares with the agent's latest acceptance, so it cannot reach an added skill by naming none.
  const acceptedAt = accepted[0]?.acceptedAt ?? null;
  const covers = (g: { skillId: string | null; createdAt: Date }) => !(acceptedAt && g.skillId === null && g.createdAt < acceptedAt);
  return [
    ...direct.filter(covers).map((g) => ({ id: g.id, userId, agentId, skillId: g.skillId, source: "direct" as const })),
    ...(revoked.length ? [] : viaRoles.filter(covers).map((g) => ({ id: g.id, userId, agentId, skillId: g.skillId, source: "role" as const }))),
  ];
}

// ---------------------------------------------------------------------------
// THE GOVERNED CALL
// ---------------------------------------------------------------------------

/**
 * The message metadata key that names the skill a call was granted for. A2A has no skill field on a message: the
 * remote agent chooses its skill from the content. So a skill-scoped grant decides whether the call is made and
 * labels it in the trail and the ledger, and the skill is passed to the agent as a request it may honour. It cannot
 * stop the agent from doing something else with the text.
 */
export const A2A_SKILL_METADATA_KEY = "regulait.requestedSkill";

export interface GovernedA2aCallArgs {
  /** the person the call is made for: the caller, or the person who started a worker's run */
  userId: string;
  agentId: string;
  /** null = no named skill (the grant must then cover the whole agent) */
  skillId?: string | null;
  text: string;
  /** pillar 5 attribution; null = the Unattributed bucket */
  projectId?: string | null;
  /** §5.1 lead ceiling: the agent ids a worker's lead chain permits. null/undefined = no lead constraint */
  ceilingAgentIds?: readonly string[] | null;
  /** an admin may attribute to any project; anyone else must be a member of a project that has members (absent = not an admin) */
  callerIsAdmin?: boolean;
  /** ADR-0251 slice 4b: the request's session facts (`abacPrincipalFromRequest`) for the ABAC v5 request; absent = strict values */
  principal?: AbacPrincipalContext | null;
}

export type GovernedA2aCallOutcome =
  | {
      kind: "allowed";
      reply: string;
      taskState: string | null;
      costUsd: number | null;
      usageEventId: string;
      auditId: string;
      /** true when the reply was replaced by a marker because a PII or guardrail check on it blocked */
      withheld: boolean;
      /** COUNTS ONLY, when the reply's checks found anything */
      pii: { mode: string; action: string; outputHits: unknown[] } | null;
      guardrails: DispatchGuardrails | null;
    }
  /** ADR-0231 B4: held in the approvals queue; nothing was sent and nothing was billed. Re-submit the identical call
   * once it is approved. */
  | { kind: "pending"; status: 202; error: "approval_pending"; approvalId: string; reason: string; auditId: string | null }
  /** `auditId` is null only when the refusal's audit row is written by a shared helper that does not return its id */
  | { kind: "denied"; status: number; error: string; ruleId: string; reason: string; auditId: string | null; agentResponse?: NonNullable<Awaited<ReturnType<typeof finishAgentResponse>>> }
  | { kind: "upstream_error"; status: 502; error: "a2a_upstream_error"; reason: string; auditId: string };

/** the text of a reply: a message's text parts, or a task's artifacts and status message, capped */
export function replyText(result: Message | Task): { text: string; taskState: string | null } {
  const texts = (parts: readonly Part[] | undefined) => (parts ?? []).flatMap((p) => (p.content?.$case === "text" ? [p.content.value] : []));
  if ("messageId" in result && "parts" in result) return { text: texts(result.parts).join("\n").slice(0, A2A_REPLY_MAX_CHARS), taskState: null };
  const task = result as Task;
  const out = [...task.artifacts.flatMap((a) => texts(a.parts)), ...texts(task.status?.message?.parts)];
  return { text: out.join("\n").slice(0, A2A_REPLY_MAX_CHARS), taskState: task.status ? String(task.status.state) : null };
}

/** ADR-0251 — the HTTP status and error code of a refusal the core decided. The two refusals the route made before
 * ADR-0251 (lead ceiling, no grant) keep their 403 `forbidden`. */
function a2aRefusalStatus(d: GovernedResourceDecision): [number, string] {
  if (d.ruleId === A2A_RULE_IDS.leadCeiling || d.ruleId === A2A_RULE_IDS.noGrant) return [403, "forbidden"];
  // ADR-0231 B4: the agent's own hold that could not be queued (no approver named)
  if (d.ruleId === A2A_RULE_IDS.approvalPerCall) return [403, "approval_required"];
  if (d.ruleId.startsWith("execution-") || d.ruleId.startsWith("ai-literacy")) return [403, "execution_refused"];
  if (d.ruleId === RESOURCE_RULE_IDS.attribution) return [409, "attribution_required"];
  if (d.ruleId === RESOURCE_RULE_IDS.coreError) return [503, "governed_core_error"];
  if (d.ruleChain.some((t) => t.rule === RESOURCE_RULE_IDS.rateLimit && t.outcome === "deny")) return [429, "rate_limited"];
  // an approval rule, or (ADR-0251 slice 4c) an ABAC hold, that could not be queued (fail closed)
  if (d.matchedApprovalRuleIds.length || d.ruleChain.some((t) => t.rule === RESOURCE_RULE_IDS.abacApproval)) return [403, "approval_required"];
  return [403, "forbidden"];
}

export async function executeGovernedA2aCall(db: Db, args: GovernedA2aCallArgs, deps: A2aDeps = {}): Promise<GovernedA2aCallOutcome> {
  const skillId = args.skillId ?? null;
  const projectId = args.projectId ?? null;
  const base = { phase: "call", skillId, projectId, ...(args.ceilingAgentIds ? { ceiling: true } : {}) };
  const deny = async (status: number, error: string, ruleId: string, reason: string, label: string, extra: Record<string, unknown> = {}, id?: string): Promise<GovernedA2aCallOutcome> => {
    const [row] = await db
      .insert(auditLog)
      .values({ ...(id ? { id } : {}), userId: args.userId, objectType: "a2a_agent", objectId: args.agentId, toolName: skillId, detail: { ...base, ...extra, receiptClass: "decision" }, effect: "deny", ruleId, ruleChain: [ruleId], reason: `${label}: ${reason}` })
      .returning({ id: auditLog.id });
    return { kind: "denied", status, error, ruleId, reason, auditId: row!.id };
  };

  // 1. the org setting
  const org = await loadOrgSettings(db);
  if (!org.a2aEnabled) return deny(403, "a2a_disabled", A2A_RULE_IDS.disabled, "calls to remote agents are turned off for this organisation", "Remote agent call refused");

  // 2. the agent and the skill
  const [agent] = await db.select().from(a2aAgents).where(eq(a2aAgents.id, args.agentId));
  if (!agent || !agent.enabled) return deny(404, "unknown_agent", A2A_RULE_IDS.unknownAgent, agent ? "the remote agent is turned off" : "no such remote agent", "Remote agent call refused");
  const label = `Remote agent '${agent.name}'`;
  // ADR-0231 §5: an agent imported from an agent gateway is callable only while the org allows that gateway kind and
  // the connection itself is on
  if (agent.gatewayConnectionId) {
    const [conn] = await db.select({ provider: a2aGatewayConnections.provider, enabled: a2aGatewayConnections.enabled }).from(a2aGatewayConnections).where(eq(a2aGatewayConnections.id, agent.gatewayConnectionId));
    if (!conn || !conn.enabled) return deny(403, "gateway_disabled", A2A_RULE_IDS.gatewayDisabled, "the agent gateway it was imported from is turned off", label);
    if (conn.provider === "sap_agent_gateway" && !org.sapAgentGatewayEnabled) return deny(403, "sap_agent_gateway_disabled", A2A_RULE_IDS.gatewayDisabled, "SAP Agent Gateway agents are turned off for this organisation", label);
  }
  // ADR-0231 B3: while a changed card waits for review, only what BOTH cards allow (narrowing applies at once)
  const callCard = effectiveCard(agent);
  if (skillId !== null && !cardSkills(callCard).some((s) => s.id === skillId)) {
    return deny(400, "unknown_skill", A2A_RULE_IDS.unknownSkill, `its card lists no skill '${skillId.slice(0, 128)}'`, label);
  }

  // 3-4. ADR-0251 slice 3 (review S-05): the ONE GOVERNED CORE. The kernel's `evaluateA2a` decides the posture (kill
  //    switch, safe modes, AI literacy), the lead ceiling (only ever narrows) and the person's grant (default-deny);
  //    the core then adds the attribution mandate (`a2a_attribution_required`, on by default), the A2A rate limits and
  //    the holds. An error is a deny.
  //    ADR-0231 B4: a hold is QUEUED in the one approvals queue (an `a2a_call` approval per required approver, bound to
  //    the message, the skill and the project), as a model call's is (`model-call-consent.ts`). The holds are the
  //    agent's own (`requires_approval`, on for SAP Agent Gateway agents, named to `approver_user_id`), an ABAC hold
  //    and every matching approval rule. The identical re-submitted call is released once every consent is approved,
  //    and each consent is spent once, right before the message is sent.
  const resource: GovernedResource = { type: "a2a", id: agent.id, name: agent.name, skillId };
  const target: A2aCallTarget = { kind: "a2a", a2aAgentId: agent.id, agentName: agent.name, url: agent.url, skillId };
  const invocation: A2aInvocation = { mode: skillId ?? "message", skillId, text: args.text };
  let core: GovernedResourceDecision;
  let grantId: string | null = null;
  let grantSource: "direct" | "role" | null = null;
  let consent: ModelConsentState | null = null;
  try {
    const [grants, dial, literacy] = await Promise.all([a2aGrantsFor(db, agent.id, args.userId, skillId), loadExecutionDial(db), literacySlot(db, args.userId)]);
    const entitlement = evaluateA2a({
      userId: args.userId,
      execution: { ...postureOf(dial.mode, null), approverUserId: dial.approverUserId, ...literacy },
      agent: { id: agent.id, name: agent.name },
      skillId,
      grants,
      ceilingAgentIds: args.ceilingAgentIds ?? null,
    });
    let held: EntitlementDecision = entitlement;
    // A2A has no delegated path yet (no grant id reaches it), so the actor is the person: an empty chain
    const restrictions = await loadResourceRestrictions(db, { userId: args.userId, resource, projectId, counts: false, facts: { principal: args.principal ?? null, actor: null } });
    if (entitlement.effect === "allow") {
      grantId = entitlement.ruleId;
      grantSource = grants.find((g) => g.id === grantId)?.source ?? null;
      // the consents this call needs: the agent's own hold first, then an ABAC hold, then each matching rule's approver
      // (an engine error binds nothing here; the kernel refuses the call on the same error)
      const verdict = matchingResourceApprovalRulesWith(restrictions.approvalRuleEvaluator, resource, restrictions.approvalRules);
      const matched = verdict.kind === "matched" ? verdict.rules : [];
      const abacHold = abacHoldOf(restrictions.abacDecision);
      const targetHold = agent.requiresApproval && agent.approverUserId ? { approverUserId: agent.approverUserId, ruleId: A2A_RULE_IDS.approvalPerCall } : null;
      // the agent's own hold with nobody named binds no consent at all: no other approver's consent may release it
      // (review #1387 finding 1), so the kernel refuses it below
      const unroutable = agent.requiresApproval && !agent.approverUserId;
      if (!unroutable && (matched.length || abacHold || targetHold)) {
        consent = await modelConsentState(db, { userId: args.userId, target, projectId, invocation, matchedRules: matched, abacHold, targetHold });
      }
      // the agent's own hold stands until EVERY required consent is in hand; with nobody named to sign it, the kernel
      // refuses it (a hold that can never be released is never queued)
      if (agent.requiresApproval && (unroutable || !consent?.allConsented)) {
        held = {
          effect: "require_approval",
          ruleId: A2A_RULE_IDS.approvalPerCall,
          ...(agent.approverUserId ? { approverUserId: agent.approverUserId } : {}),
          reason: `remote agent '${agent.name}' requires an approval for every call; the call is queued, not refused`,
          ruleChain: [...entitlement.ruleChain, { rule: A2A_RULE_IDS.approvalPerCall, outcome: "require-approval" }],
        };
      }
    }
    core = await governedEvaluateResource(db, {
      userId: args.userId,
      resource,
      projectId,
      base: held,
      approvedApprovalId: consent?.allConsented ? consent.bindings[0]!.approvedApprovalId : null,
      canQueue: true,
      restrictions,
    });
  } catch (err) {
    core = governedCoreErrorDecision(resource, err);
  }
  if (core.effect === "require_approval" && grantId && consent?.missing) {
    // THE HOLD: one consent per required approver, each asked in turn (the one still missing)
    const decision = { ...core, approverUserId: consent.missing.approverUserId };
    try {
      const q = await queueModelConsent(db, { userId: args.userId, target, projectId, mode: invocation.mode, decision, state: consent });
      if (q.status === 202 && q.approvalId) return { kind: "pending", status: 202, error: "approval_pending", approvalId: q.approvalId, reason: q.detail, auditId: q.auditLogId ?? null };
      return { kind: "denied", status: q.status, error: q.error, ruleId: q.ruleId, reason: q.detail, auditId: q.auditLogId ?? null };
    } catch (err) {
      core = governedCoreErrorDecision(resource, err);
    }
  }
  if (core.effect !== "allow" || !grantId) {
    const [status, error] = a2aRefusalStatus(core);
    // ADR-0231 B4: the agent's own hold with nobody named to sign it is refused under its own rule id
    const unroutable = core.ruleId === A2A_RULE_IDS.approvalPerCall;
    // ADR-0354 slice 2b: A2A has no delegated path yet (the actor is the person), so a block_session / disable
    // response has no agent to quarantine and no run to end: it is a deny whose row records exactly that
    const decisionAuditId = randomUUID();
    const effects = await applyAgentResponseEffectsInTx(db, { response: core.response, userId: args.userId, actor: null, decisionAuditId, surface: "a2a" });
    const denied = await deny(
      status,
      error,
      unroutable ? A2A_RULE_IDS.approvalUnroutable : core.ruleId,
      unroutable ? "every call to it needs an approval, but no approver is named for it; nothing was sent" : core.reason,
      label,
      {
        ...(core.matchedApprovalRuleIds.length ? { matchedApprovalRuleIds: core.matchedApprovalRuleIds } : {}),
        agentResponse: agentResponseAuditFacts(core),
        ...(effects ? { responseEffects: effects.facts } : {}),
      },
      decisionAuditId,
    );
    const told = await finishAgentResponse(db, core.response, effects);
    return told && denied.kind === "denied" ? { ...denied, agentResponse: told } : denied;
  }
  const grant = { id: grantId };

  // 5. the project: it must exist and the person may attribute to it, then the pillar-5 budget gate (the same
  //    `assertProjectAttribution` and `preDispatchProjectGate` the MCP and model paths call). Unattributed = the
  //    Unattributed bucket, which has no project budget to exceed.
  if (projectId !== null) {
    const attribution = await assertProjectAttribution(db, projectId, args.userId, args.callerIsAdmin === true);
    if (!attribution.ok) {
      return deny(attribution.status, attribution.error, A2A_RULE_IDS.projectAttribution, attribution.error === "invalid_reference" ? "no such project" : "you are not a member of that project", label);
    }
  }
  const budget = await preDispatchProjectGate(db, projectId, args.userId);
  if (!budget.ok) return deny(budget.status, budget.error, A2A_RULE_IDS.projectBudget, `${budget.error}: ${budget.detail ?? "the project budget is exhausted"}`, label);

  // 6. the project's PII mode (the pillar-3 cascade, the org floor when unattributed or unclassified), on the text
  //    before it leaves. Block refuses on a hit; warn and log record it. Redact has no prepared A2A path yet, so it
  //    refuses (fail closed) rather than sending the text unredacted. No profile or org setting can produce redact
  //    today (it is in the PiiMode type only); the branch keeps a future one from passing silently.
  const piiMode = await projectPiiMode(db, projectId);
  let piiDetail: Record<string, unknown> | null = null;
  if (piiMode === "redact") {
    return deny(403, "pii_unsupported", A2A_RULE_IDS.piiUnsupported, "the project's PII mode is redact, which calls to remote agents cannot apply yet, so nothing was sent", label, { pii: { mode: piiMode } });
  }
  if (piiMode) {
    const chk = enforcePII(piiMode, { input: args.text }, await piiInternationalCategories(db));
    // COUNTS ONLY, never the matched text
    piiDetail = { mode: piiMode, action: chk.action, phase: "input", inputHits: chk.hits };
    if (chk.action === "block") return deny(403, "pii_blocked", A2A_RULE_IDS.piiBlocked, `the message contains PII (${piiCategoryList(chk.hits)})`, label, { pii: piiDetail });
  }

  // 6a. ADR-0224 addendum (2026-11-21): the records-of-processing limit, the governed core's one check path, on the
  //     text that would leave. After the PII mode (the cascade decides first), before guardrails and egress. The gate
  //     writes the one audit row for the refusal, so it is returned here without a second.
  const processingRefusal = await governedProcessingLimit(db, {
    userId: args.userId,
    target: { type: "a2a", agentId: agent.id, agentName: agent.name, skillId },
    projectId,
    input: args.text,
  });
  if (processingRefusal) {
    return { kind: "denied", status: processingRefusal.status, error: processingRefusal.error, ruleId: PRIVACY_RULE_IDS.dispatchRefused, reason: processingRefusal.detail, auditId: processingRefusal.auditLogId };
  }

  // 6b. the ADR-0042 guardrails on the message (PII has its own path above, so the detectors exclude it). There is no
  //     per-agent override scope for a remote agent yet: the org default, MAX-composed with the project's floor.
  const guardrailPolicy = await resolveGuardrailPolicy(db, { projectId, userId: args.userId });
  let guardrailInput: Awaited<ReturnType<typeof runGuardrailsAsync>> | null = null;
  if (guardrailPolicy.active) {
    guardrailInput = await runGuardrailsAsync(guardrailPolicy, "input", args.text);
    if (guardrailInput.action === "block") {
      // the one audit row is the refusal itself, with the counts; the guardrail rule id so one query finds every block
      return deny(403, "guardrail_blocked", A2A_RULE_IDS.guardrailBlocked, `the message was blocked by a guardrail (${guardrailCategoryList(guardrailInput.blocking)})`, label, {
        // the shape `recordGuardrailDecision` writes, so the guardrail violations view lists this refusal too
        guardrail: { phase: "input", outcome: "blocked", action: "block", findings: flattenFindings(guardrailInput.findings) },
      });
    }
    const outcome = guardrailOutcome(guardrailInput);
    if (outcome) await recordGuardrailDecision(db, { userId: args.userId, objectType: "a2a_agent", objectId: agent.id, projectId, evaluation: guardrailInput, outcome, detail: { skillId } });
  }

  // 7. the egress decision on the current posture
  const { decision } = await checkMcpServerUrl(db, agent.url, agent.allowPrivateRanges);
  if (!decision.ok) return deny(403, "egress_blocked", A2A_RULE_IDS.egress, decision.reason, label, { code: decision.code });

  // 8. the credential
  const opened = await openCredential(db, agent.id);
  if (!opened.ok) return deny(503, opened.reason, A2A_RULE_IDS.credentialUnavailable, "its credential could not be opened, so nothing was sent", label);

  // ADR-0231 B4 THE REPLAY: every required consent is spent once, after every other check and right before the
  //    message is sent; a consent that went stale, lost a race or fails its signature recheck sends nothing (the helper
  //    writes the refusal's audit row and retires the stale consent, all or nothing)
  const approvedApprovalIds = consent?.allConsented ? consent.bindings.map((b) => b.approvedApprovalId!) : [];
  if (consent?.allConsented) {
    const spent = await spendModelConsents(db, { userId: args.userId, target, projectId, mode: invocation.mode, state: consent, decision: core });
    if (spent) return { kind: "denied", status: spent.status, error: spent.error, ruleId: spent.ruleId, reason: spent.detail, auditId: spent.auditLogId ?? null };
  }

  const grantDetail = {
    ...base,
    grantId: grant.id,
    grantSource,
    url: agent.url,
    ...(piiDetail ? { pii: piiDetail } : {}),
    ...(approvedApprovalIds.length ? { approvedApprovalIds } : {}),
    // ADR-0354: an `advise` policy's response is recorded on the allowed row
    agentResponse: agentResponseAuditFacts(core),
  };
  let result: Message | Task;
  try {
    const fetchImpl = await agentFetch(db, agent, opened.credential, A2A_RPC_RESPONSE_MAX_BYTES, deps);
    // ADR-0231 §3: both bindings, JSON-RPC preferred; with `legacyCompat` each factory picks the SDK's 0.3 transport
    // when the STORED interface's version is 0.3.x, and the 1.0 one otherwise
    const client = await new ClientFactory({
      transports: [new JsonRpcTransportFactory({ fetchImpl, ...LEGACY_COMPAT }), new RestTransportFactory({ fetchImpl, ...LEGACY_COMPAT })],
      preferredTransports: [JSONRPC, HTTP_JSON],
    }).createFromAgentCard(clientCard(callCard, agent.url));
    result = await client.sendMessage(
      {
        tenant: "",
        message: { messageId: randomUUID(), contextId: "", taskId: "", role: Role.ROLE_USER, parts: [{ content: { $case: "text", value: args.text }, metadata: undefined, filename: "", mediaType: "text/plain" }], metadata: skillId ? { [A2A_SKILL_METADATA_KEY]: skillId } : undefined, extensions: [], referenceTaskIds: [] },
        configuration: undefined,
        metadata: undefined,
      },
      { signal: AbortSignal.timeout(timeouts().outboundDefaultMs) },
    );
  } catch (err) {
    // the remote party's text is not ours to repeat, and that includes a redirect's Location (A2A-SEC-01): every
    // outcome below is a fixed sentence, or the egress reason the guard produced from our own configuration
    let outcome: "redirect_refused" | "response_too_large" | "egress_blocked" | "upstream_error";
    let reason: string;
    const blocked = egressRefusal(err);
    if (egressRedirectRefused(err)) [outcome, reason] = ["redirect_refused", EGRESS_REDIRECT_REASON];
    else if (egressResponseTooLarge(err)) [outcome, reason] = ["response_too_large", `the remote agent's response was larger than ${A2A_RPC_RESPONSE_MAX_BYTES} bytes, so it was refused`];
    else if (blocked) [outcome, reason] = ["egress_blocked", blocked];
    else [outcome, reason] = ["upstream_error", "the remote agent did not return a usable reply"];
    const [row] = await db
      .insert(auditLog)
      .values({ userId: args.userId, objectType: "a2a_agent", objectId: agent.id, toolName: skillId, detail: { ...grantDetail, outcome, receiptClass: "decision" }, effect: "allow", ruleId: A2A_RULE_IDS.upstreamError, ruleChain: [A2A_RULE_IDS.callAllowed], reason: `${label}: the call was allowed, but ${reason}; nothing was charged` })
      .returning({ id: auditLog.id });
    return { kind: "upstream_error", status: 502, error: "a2a_upstream_error", reason, auditId: row!.id };
  }

  const { text: rawReply, taskState } = replyText(result);
  // THE REPLY'S CHECKS (bill-and-withhold): the remote agent's text is untrusted content; nobody sees it until it passes
  let text = rawReply;
  let withheld = false;
  let replyPii: { mode: string; action: string; outputHits: ReturnType<typeof enforcePII>["hits"] } | null = null;
  if (piiMode) {
    const chk = enforcePII(piiMode, { output: rawReply }, await piiInternationalCategories(db));
    if (chk.hits.length) replyPii = { mode: piiMode, action: chk.action, outputHits: chk.hits };
    if (chk.action === "block") {
      withheld = true;
      text = piiWithheldMarker(chk.hits);
    }
  }
  let guardrailOutput: Awaited<ReturnType<typeof runGuardrailsAsync>> | null = null;
  if (guardrailPolicy.active && !withheld) {
    guardrailOutput = await runGuardrailsAsync(guardrailPolicy, "output", rawReply);
    if (guardrailOutput.action === "block") {
      withheld = true;
      text = guardrailWithheldMarker(guardrailOutput.blocking);
    }
  }
  const guardrailFindings = [...(guardrailInput?.findings ?? []), ...(guardrailOutput?.findings ?? [])];
  const guardrailView: DispatchGuardrails | null = guardrailFindings.length
    ? {
        action: guardrailOutput?.action === "block" ? "block" : guardrailFindings.some((f) => f.action === "warn") ? "warn" : "log",
        phase: guardrailOutput?.findings.length ? "output" : "input",
        findings: flattenFindings(guardrailFindings),
        withheld: guardrailOutput?.action === "block",
      }
    : null;
  const checks = {
    ...(replyPii ? { replyPii: { mode: replyPii.mode, action: replyPii.action, outputHits: replyPii.outputHits } } : {}),
    ...(guardrailView ? { guardrails: { action: guardrailView.action, findings: guardrailView.findings, withheld: guardrailView.withheld } } : {}),
    ...(withheld ? { withheld: true } : {}),
  };
  const costUsd = agent.pricePerCallUsd;
  // the spend and the decision, together
  const written = await db.transaction(async (tx) => {
    const [usage] = await tx
      .insert(usageEvents)
      .values({ userId: args.userId, objectType: "a2a_agent", operation: skillId ?? "message", costUsd, projectId, detail: { a2aAgentId: agent.id, agentName: agent.name, taskState, ...checks } })
      .returning({ id: usageEvents.id });
    const [audit] = await tx
      .insert(auditLog)
      .values({ userId: args.userId, objectType: "a2a_agent", objectId: agent.id, toolName: skillId, detail: { ...grantDetail, ...checks, outcome: withheld ? "replied_withheld" : "replied", taskState, usageEventId: usage!.id, costUsd, replyChars: rawReply.length, receiptClass: "decision" }, effect: "allow", ruleId: A2A_RULE_IDS.callAllowed, ruleChain: [A2A_RULE_IDS.callAllowed], reason: `${label}: message sent${skillId ? ` for skill '${skillId}'` : ""} and a reply received${withheld ? `, but the reply was withheld (${replyPii?.action === "block" ? `PII: ${piiCategoryList(replyPii.outputHits)}` : `guardrail: ${guardrailCategoryList(guardrailOutput?.blocking ?? [])}`}); the call was charged` : ""}` })
      .returning({ id: auditLog.id });
    // the reply's guardrail finding, in the same transaction as the spend it rode on
    const outcome = guardrailOutput ? guardrailOutcome(guardrailOutput) : null;
    if (guardrailOutput && outcome) await recordGuardrailDecision(tx, { userId: args.userId, objectType: "a2a_agent", objectId: agent.id, projectId, evaluation: guardrailOutput, outcome, detail: { skillId, usageEventId: usage!.id } });
    return { usageEventId: usage!.id, auditId: audit!.id };
  });
  return { kind: "allowed", reply: text, taskState, costUsd, ...written, withheld, pii: replyPii, guardrails: guardrailView };
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

const agentParam = z.object({ agentId: z.string().uuid() });
const grantParam = z.object({ agentId: z.string().uuid(), grantId: z.string().uuid() });
const registerSchema = z
  .object({
    name: z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/),
    url: z.string().url().max(2048),
    allowPrivateRanges: z.boolean().nullable().optional(),
    pricePerCallUsd: z.number().min(0).max(1000).nullable().optional(),
  })
  .strict();
const updateSchema = z
  .object({
    enabled: z.boolean().optional(),
    pricePerCallUsd: z.number().min(0).max(1000).nullable().optional(),
    // ADR-0231 B4: the approval per call and who signs it
    requiresApproval: z.boolean().optional(),
    approverUserId: z.string().uuid().nullable().optional(),
  })
  .strict();
const grantSchema = z.object({ userId: z.string().uuid(), skillId: z.string().min(1).max(128).nullable().optional() }).strict();
const roleGrantSchema = z.object({ roleId: z.string().uuid(), skillId: z.string().min(1).max(128).nullable().optional() }).strict();
const revocationSchema = z.object({ userId: z.string().uuid(), reason: z.string().min(1).max(500).nullable().optional() }).strict();

// --- the role-grant and revocation lists under the shared list contract (ADR-0226; PR #810 review: bounded, paginated) ---

interface A2aRoleGrantListRow {
  id: string;
  roleId: string;
  roleName: string;
  skillId: string | null;
  createdAt: Date;
}
const a2aRoleGrantsReader = (db: Db): ListReader<A2aRoleGrantListRow> => ({
  fetch: (q) =>
    db
      .select({
        id: a2aAgentRoleGrants.id,
        roleId: a2aAgentRoleGrants.roleId,
        roleName: roles.name,
        skillId: a2aAgentRoleGrants.skillId,
        createdAt: a2aAgentRoleGrants.createdAt,
        _cursorAt: q.cursorAt,
      })
      .from(a2aAgentRoleGrants)
      .innerJoin(roles, eq(roles.id, a2aAgentRoleGrants.roleId))
      .where(q.where)
      .orderBy(...q.orderBy)
      .limit(q.limit)
      .offset(q.offset),
  countable: (where) => db.select({ one: sql`1` }).from(a2aAgentRoleGrants).innerJoin(roles, eq(roles.id, a2aAgentRoleGrants.roleId)).where(where),
  idOf: (r) => r.id,
});
const A2A_ROLE_GRANTS_LIST: ListSpec<A2aRoleGrantListRow> = {
  id: "a2a-agent-role-grants",
  sorts: {
    role: { expr: sql`lower(${roles.name})` },
    skill: { expr: sql`lower(${a2aAgentRoleGrants.skillId})` },
    created: { expr: a2aAgentRoleGrants.createdAt, keysetAt: a2aAgentRoleGrants.createdAt },
  },
  columns: {
    role: { label: "Role", value: (r) => r.roleName },
    skill: { label: "Skill", value: (r) => r.skillId ?? "every skill" },
    created: { label: "Created", value: (r) => r.createdAt },
  },
  filters: [],
  defaultSort: { col: "role", dir: "asc" },
  idCol: a2aAgentRoleGrants.id,
};

interface A2aRevocationListRow {
  id: string;
  userId: string;
  email: string;
  displayName: string | null;
  reason: string | null;
  createdAt: Date;
}
const a2aRevocationsReader = (db: Db): ListReader<A2aRevocationListRow> => ({
  fetch: (q) =>
    db
      .select({
        id: a2aAgentRevocations.id,
        userId: a2aAgentRevocations.userId,
        email: users.email,
        displayName: users.displayName,
        reason: a2aAgentRevocations.reason,
        createdAt: a2aAgentRevocations.createdAt,
        _cursorAt: q.cursorAt,
      })
      .from(a2aAgentRevocations)
      .innerJoin(users, eq(users.id, a2aAgentRevocations.userId))
      .where(q.where)
      .orderBy(...q.orderBy)
      .limit(q.limit)
      .offset(q.offset),
  countable: (where) => db.select({ one: sql`1` }).from(a2aAgentRevocations).innerJoin(users, eq(users.id, a2aAgentRevocations.userId)).where(where),
  idOf: (r) => r.id,
});
const A2A_REVOCATIONS_LIST: ListSpec<A2aRevocationListRow> = {
  id: "a2a-agent-revocations",
  sorts: {
    person: { expr: sql`lower(${users.email})` },
    reason: { expr: sql`lower(${a2aAgentRevocations.reason})` },
    created: { expr: a2aAgentRevocations.createdAt, keysetAt: a2aAgentRevocations.createdAt },
  },
  columns: {
    person: { label: "Person", value: (r) => r.email },
    reason: { label: "Reason", value: (r) => r.reason },
    created: { label: "Created", value: (r) => r.createdAt },
  },
  filters: [],
  defaultSort: { col: "person", dir: "asc" },
  idCol: a2aAgentRevocations.id,
};
const userParam = z.object({ agentId: z.string().uuid(), userId: z.string().uuid() });
const callSchema = z
  .object({ text: z.string().min(1).max(A2A_MESSAGE_MAX_CHARS), skillId: z.string().min(1).max(128).nullable().optional(), projectId: z.string().uuid().nullable().optional() })
  .strict();

export function a2aAgentView(row: A2aAgentRow, credential: A2aAgentCredentialRow | undefined | null) {
  const card = row.card;
  return {
    id: row.id,
    name: row.name,
    url: row.url,
    cardName: typeof card.name === "string" ? card.name.slice(0, 200) : row.name,
    cardDescription: typeof card.description === "string" ? card.description.slice(0, 2000) : "",
    cardVersion: typeof card.version === "string" ? card.version.slice(0, 64) : "",
    skills: cardSkills(card),
    bindings: cardBindings(card),
    cardFetchedAt: row.cardFetchedAt.toISOString(),
    allowPrivateRanges: row.allowPrivateRanges,
    pricePerCallUsd: row.pricePerCallUsd,
    enabled: row.enabled,
    credential: a2aCredentialView(credential),
    createdAt: row.createdAt.toISOString(),
    gatewayConnectionId: row.gatewayConnectionId,
    ardIdentifier: row.ardIdentifier,
    cardProtocolVersion: row.cardProtocolVersion,
    pendingCard: row.pendingCard ? { fetchedAt: row.pendingCardFetchedAt?.toISOString() ?? null, diff: cardDiff(row.card, row.pendingCard) } : null,
    requiresApproval: row.requiresApproval,
    approverUserId: row.approverUserId,
  };
}

const actor = (req: FastifyRequest) => req.authCtx.userId ?? NIL_USER;

export function registerA2aRoutes(app: FastifyInstance, db: Db, opts: { dataKey?: string | undefined; deps?: A2aDeps } = {}): void {
  configureA2aDataKey(opts.dataKey);
  const deps = opts.deps ?? {};

  const audit = (tx: Db, req: FastifyRequest, agentId: string, ruleId: string, effect: "allow" | "deny", reason: string, detail: Record<string, unknown>) =>
    tx.insert(auditLog).values({ userId: actor(req), objectType: "a2a_agent", objectId: agentId, detail, effect, ruleId, ruleChain: [], reason });

  const loadAgent = async (agentId: string) => (await db.select().from(a2aAgents).where(eq(a2aAgents.id, agentId)))[0];

  app.get("/v1/a2a/agents", async () => {
    const [org, rows, creds] = await Promise.all([
      loadOrgSettings(db),
      db.select().from(a2aAgents).orderBy(asc(a2aAgents.name)).limit(500),
      db.select().from(a2aAgentCredentials).limit(500),
    ]);
    const byAgent = new Map(creds.map((c) => [c.agentId, c]));
    return { enabled: org.a2aEnabled, agents: rows.map((r) => a2aAgentView(r, byAgent.get(r.id))) };
  });

  app.post("/v1/a2a/agents", async (req, reply) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: "invalid_request", detail: "expected { name (lower-case letters, digits, hyphens), url, allowPrivateRanges?, pricePerCallUsd? }" });
    const body = parsed.data;
    const allowPrivateRanges = body.allowPrivateRanges ?? null;
    const org = await loadOrgSettings(db);
    const refuse = async (status: number, code: string, detail: string) => {
      await db.insert(auditLog).values({ userId: actor(req), objectType: "a2a_agent", objectId: null, detail: { phase: "registration", code, name: body.name, url: body.url }, effect: "deny", ruleId: A2A_RULE_IDS.registrationRefused, ruleChain: [], reason: `Remote agent '${body.name}' refused: ${detail}. Nothing was saved.` });
      return reply.status(status).send({ error: "a2a_registration_refused", code, detail });
    };
    if (!org.a2aEnabled) return refuse(409, "a2a_disabled", "calls to remote agents are turned off for this organisation; an admin turns them on in Organisation settings");
    const [taken] = await db.select({ id: a2aAgents.id }).from(a2aAgents).where(eq(a2aAgents.name, body.name));
    if (taken) return reply.status(409).send({ error: "name_taken", detail: "a remote agent with this name is already registered" });
    // write-time egress decision, before anything is fetched
    const { decision } = await checkMcpServerUrl(db, body.url, allowPrivateRanges);
    if (!decision.ok) return refuse(400, "egress_blocked", decision.reason);
    if (allowPrivateRanges === true) {
      const su = await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { op: "a2a_agent_create", name: body.name, url: body.url, values: { allowPrivateRanges: true } } });
      if (!su.ok) return reply;
    }
    const got = await fetchCard(db, body.url, allowPrivateRanges, deps);
    if (!got.ok) return refuse(got.code === "card_refused" ? 400 : 502, got.code, got.detail);
    const card = AgentCard.toJSON(got.card) as Record<string, unknown>;
    const row = await db.transaction(async (tx) => {
      const [created] = await tx
        .insert(a2aAgents)
        .values({ name: body.name, url: body.url, card, allowPrivateRanges, pricePerCallUsd: body.pricePerCallUsd ?? null, createdBy: req.authCtx.userId ?? null, cardProtocolVersion: cardBindings(card)[0]?.protocolVersion ?? null })
        .onConflictDoNothing()
        .returning();
      if (!created) return null;
      await audit(tx as unknown as Db, req, created.id, A2A_RULE_IDS.registered, "allow", `Remote agent '${created.name}' registered at ${new URL(created.url).origin} with ${cardSkills(card).length} skill(s); nobody may call it until granted`, {
        phase: "registration",
        name: created.name,
        url: created.url,
        allowPrivateRanges,
        pricePerCallUsd: created.pricePerCallUsd,
        skills: cardSkills(card).map((s) => s.id),
        bindings: cardBindings(card),
        ...(allowPrivateRanges === true ? { relaxation: true } : {}),
      });
      return created;
    });
    if (!row) return reply.status(409).send({ error: "name_taken", detail: "a remote agent with this name is already registered" });
    return reply.status(201).send(a2aAgentView(row, null));
  });

  app.post("/v1/a2a/agents/:agentId/card", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    // ADR-0231 B3: an imported agent's card changes only through its gateway's refresh, which holds it for review
    if (agent.gatewayConnectionId) return reply.status(409).send({ error: "use_gateway_refresh", detail: "this agent was imported from an agent gateway; refresh the gateway connection, which holds a changed card for review" });
    const got = await fetchCard(db, agent.url, agent.allowPrivateRanges, deps);
    if (!got.ok) {
      await audit(db, req, agentId, A2A_RULE_IDS.registrationRefused, "deny", `Remote agent '${agent.name}': card refresh refused (${got.code}): ${got.detail}. The stored card is unchanged.`, { phase: "card-refresh", code: got.code });
      return reply.status(got.code === "card_refused" ? 400 : 502).send({ error: "a2a_card_refused", code: got.code, detail: got.detail });
    }
    const card = AgentCard.toJSON(got.card) as Record<string, unknown>;
    const row = await db.transaction(async (tx) => {
      const [updated] = await tx.update(a2aAgents).set({ card, cardFetchedAt: new Date(), updatedAt: new Date() }).where(eq(a2aAgents.id, agentId)).returning();
      if (!updated) return null;
      const before = cardSkills(agent.card).map((s) => s.id);
      const after = cardSkills(card).map((s) => s.id);
      // ADR-0231 §2 applies to every A2A agent: an admin's manual refresh that ADDS a skill is its acceptance, so a
      // whole-agent grant made before it does not reach that skill. The database clock, as for a grant's created_at.
      const acceptedAt = sql`now()`;
      for (const skillId of after.filter((id) => !before.includes(id))) {
        await tx
          .insert(a2aAgentSkillAcceptances)
          .values({ agentId, skillId, acceptedAt, acceptedBy: req.authCtx.userId ?? null })
          .onConflictDoUpdate({ target: [a2aAgentSkillAcceptances.agentId, a2aAgentSkillAcceptances.skillId], set: { acceptedAt, acceptedBy: req.authCtx.userId ?? null } });
      }
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.cardRefreshed, "allow", `Remote agent '${agent.name}': card refreshed (${after.length} skill(s))`, { phase: "card-refresh", skillsBefore: before, skillsAfter: after, bindingsBefore: cardBindings(agent.card), bindingsAfter: cardBindings(card) });
      return updated;
    });
    if (!row) return reply.status(404).send({ error: "unknown_agent" });
    const [cred] = await db.select().from(a2aAgentCredentials).where(eq(a2aAgentCredentials.agentId, agentId));
    return a2aAgentView(row, cred);
  });

  app.patch("/v1/a2a/agents/:agentId", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const parsed = updateSchema.safeParse(req.body);
    if (!parsed.success || Object.keys(parsed.data).length === 0) {
      return reply.status(400).send({ error: "invalid_request", detail: "expected { enabled?, pricePerCallUsd?, requiresApproval?, approverUserId? }" });
    }
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const changes = parsed.data;
    if (changes.approverUserId) {
      const [approver] = await db.select({ id: users.id }).from(users).where(and(eq(users.id, changes.approverUserId), isNull(users.disabledAt)));
      if (!approver) return reply.status(400).send({ error: "invalid_reference", detail: "the approver must be an active person" });
    }
    // ADR-0231 B4 (ADR-0180): turning the approval per call off, or naming someone else to sign it, is a relaxation.
    // Clearing the approver is not: with nobody to sign, every call is refused.
    const next = {
      requiresApproval: changes.requiresApproval ?? agent.requiresApproval,
      approverUserId: changes.approverUserId !== undefined ? changes.approverUserId : agent.approverUserId,
    };
    const relaxed = [
      ...(agent.requiresApproval && !next.requiresApproval ? ["requiresApproval"] : []),
      ...(next.approverUserId !== null && next.approverUserId !== agent.approverUserId ? ["approverUserId"] : []),
    ];
    if (relaxed.length) {
      const su = await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { op: "a2a_agent_approval", agentId, values: next } });
      if (!su.ok) return reply;
    }
    const row = await db.transaction(async (tx) => {
      const [updated] = await tx.update(a2aAgents).set({ ...changes, updatedAt: new Date() }).where(eq(a2aAgents.id, agentId)).returning();
      if (!updated) return null;
      const shape = (a: A2aAgentRow) => ({ enabled: a.enabled, pricePerCallUsd: a.pricePerCallUsd, requiresApproval: a.requiresApproval, approverUserId: a.approverUserId });
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.updated, "allow", `Remote agent '${agent.name}' updated${relaxed.length ? ` — RELAXED: ${relaxed.join(", ")}` : ""}`, {
        phase: "update",
        before: shape(agent),
        after: shape(updated),
        ...(relaxed.length ? { relaxed, stepUp: "settings_relax" } : {}),
      });
      return updated;
    });
    if (!row) return reply.status(404).send({ error: "unknown_agent" });
    const [cred] = await db.select().from(a2aAgentCredentials).where(eq(a2aAgentCredentials.agentId, agentId));
    return a2aAgentView(row, cred);
  });

  app.delete("/v1/a2a/agents/:agentId", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    await db.transaction(async (tx) => {
      // the credential and the grants go with it (ON DELETE CASCADE); the trail keeps what was removed
      const grants = await tx.select({ id: a2aAgentGrants.id }).from(a2aAgentGrants).where(eq(a2aAgentGrants.agentId, agentId));
      await tx.delete(a2aAgents).where(eq(a2aAgents.id, agentId));
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.removed, "allow", `Remote agent '${agent.name}' removed, with its credential and ${grants.length} grant(s)`, { phase: "removal", name: agent.name, url: agent.url, grantsRemoved: grants.length });
    });
    return reply.status(204).send();
  });

  // --- the credential -------------------------------------------------------

  const credentialStepUp = (op: "set" | "rotate" | "clear", agent: { id: string; url: string }, values: { scheme: string; headerName: string } | null) => ({
    kind: "settings_relax" as const,
    facts: { op: `a2a_credential_${op}`, agentId: agent.id, url: agent.url, ...(values ? { values: { credential: values } } : {}) },
  });

  app.get("/v1/a2a/agents/:agentId/credential", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    if (!(await loadAgent(agentId))) return reply.status(404).send({ error: "unknown_agent" });
    const [row] = await db.select().from(a2aAgentCredentials).where(eq(a2aAgentCredentials.agentId, agentId));
    return { credential: a2aCredentialView(row) };
  });

  app.put("/v1/a2a/agents/:agentId/credential", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const parsed = setMcpUpstreamCredentialSchema.safeParse(req.body);
    // the zod issue list could echo the body back, and the body holds the secret: a fixed sentence instead
    if (!parsed.success) return reply.status(400).send({ error: "invalid_request", detail: "expected { scheme: 'bearer' | 'header', headerName?, secret, rotate? }" });
    const body = parsed.data;
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const label = `Remote agent '${agent.name}'`;
    const refuse = async (code: string, detail: string) => {
      await audit(db, req, agentId, A2A_RULE_IDS.credentialRefused, "deny", `${label}: credential refused (${code}): ${detail}. Nothing was saved.`, { phase: "credential", code });
      return reply.status(400).send({ error: "a2a_credential_refused", code, detail });
    };
    if (!opts.dataKey) return reply.status(503).send({ error: "data_key_unavailable", detail: "the data key is not configured, so a secret cannot be stored encrypted" });
    const headerName = body.scheme === "bearer" ? "authorization" : (body.headerName ?? "").trim().toLowerCase();
    if (body.scheme === "bearer" && body.headerName !== undefined && body.headerName.trim().toLowerCase() !== "authorization") {
      return refuse("header_with_bearer", "the Bearer scheme always uses Authorization; choose the header scheme to name another header");
    }
    if (body.scheme === "header") {
      const problem = mcpUpstreamHeaderNameProblem(body.headerName ?? "") ?? (A2A_RESERVED_HEADERS.includes(headerName) ? `'${headerName}' is reserved: the A2A transport sets it` : null);
      if (problem) return refuse("header_refused", problem);
    }
    const secretProblem = mcpUpstreamSecretProblem(body.secret);
    if (secretProblem) return refuse("secret_refused", secretProblem);
    const rotate = body.rotate === true;
    const [existing] = await db.select({ id: a2aAgentCredentials.id }).from(a2aAgentCredentials).where(eq(a2aAgentCredentials.agentId, agentId));
    if (Boolean(existing) !== rotate) {
      return reply.status(409).send(
        existing
          ? { error: "credential_exists", detail: "this agent already has a credential: rotate it to replace it" }
          : { error: "no_credential", detail: "this agent has no credential to rotate: set one" },
      );
    }
    const su = await checkStepUp(db, req, credentialStepUp(rotate ? "rotate" : "set", agent, { scheme: body.scheme, headerName }));
    if (!su.ok) return reply.status(su.status).send(su.body);
    const values = { scheme: body.scheme, headerName, secretCiphertext: encryptSecret(opts.dataKey, body.secret), secretLast4: body.secret.slice(-4), setBy: req.authCtx.userId ?? null };
    const row = await db.transaction(async (tx) => {
      const [saved] = rotate
        ? await tx.update(a2aAgentCredentials).set(values).where(eq(a2aAgentCredentials.agentId, agentId)).returning()
        : await tx.insert(a2aAgentCredentials).values({ agentId, ...values }).onConflictDoNothing().returning();
      if (!saved) return null;
      await audit(tx as unknown as Db, req, agentId, rotate ? A2A_RULE_IDS.credentialRotated : A2A_RULE_IDS.credentialSet, "allow", `${label}: credential ${rotate ? "rotated" : "set"} (${saved.scheme === "bearer" ? "Authorization: Bearer" : `header ${saved.headerName}`}), sent only to ${new URL(agent.url).origin}`, {
        phase: "credential",
        scheme: saved.scheme,
        headerName: saved.headerName,
        url: agent.url,
        relaxation: true,
      });
      return saved;
    });
    if (!row) return reply.status(409).send({ error: "changed_concurrently", detail: "the credential changed while this was being saved; reload and try again" });
    return reply.status(rotate ? 200 : 201).send({ credential: a2aCredentialView(row) });
  });

  app.delete("/v1/a2a/agents/:agentId/credential", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const [existing] = await db.select({ id: a2aAgentCredentials.id }).from(a2aAgentCredentials).where(eq(a2aAgentCredentials.agentId, agentId));
    if (!existing) return reply.status(404).send({ error: "no_credential", detail: "this agent has no credential" });
    const su = await checkStepUp(db, req, credentialStepUp("clear", agent, null));
    if (!su.ok) return reply.status(su.status).send(su.body);
    await db.transaction(async (tx) => {
      const gone = await tx.delete(a2aAgentCredentials).where(eq(a2aAgentCredentials.id, existing.id)).returning({ scheme: a2aAgentCredentials.scheme });
      if (gone.length === 0) return;
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.credentialCleared, "allow", `Remote agent '${agent.name}': credential cleared; its stored secret was destroyed`, { phase: "credential", scheme: gone[0]!.scheme });
    });
    return { credential: a2aCredentialView(null) };
  });

  // --- grants (who may call) --------------------------------------------------

  app.get("/v1/a2a/agents/:agentId/grants", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    if (!(await loadAgent(agentId))) return reply.status(404).send({ error: "unknown_agent" });
    const rows = await db
      .select({ id: a2aAgentGrants.id, userId: a2aAgentGrants.userId, email: users.email, displayName: users.displayName, skillId: a2aAgentGrants.skillId, createdAt: a2aAgentGrants.createdAt })
      .from(a2aAgentGrants)
      .innerJoin(users, eq(users.id, a2aAgentGrants.userId))
      .where(eq(a2aAgentGrants.agentId, agentId))
      .orderBy(asc(users.email))
      .limit(1000);
    return { grants: rows.map((r) => ({ ...r, createdAt: r.createdAt.toISOString() })) };
  });

  app.post("/v1/a2a/agents/:agentId/grants", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const parsed = grantSchema.safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: "invalid_request", detail: "expected { userId, skillId? }" });
    const { userId } = parsed.data;
    const skillId = parsed.data.skillId ?? null;
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const [user] = await db.select({ id: users.id, email: users.email }).from(users).where(eq(users.id, userId));
    if (!user) return reply.status(404).send({ error: "unknown_user" });
    if (skillId !== null && !cardSkills(agent.card).some((s) => s.id === skillId)) return reply.status(400).send({ error: "unknown_skill", detail: "the agent's card lists no such skill" });
    // ADR-0091: the SoD mint gate; ADR-0250 (S-04): a grant widens default deny, so a fresh step-up bound to it
    // (an admin API key can never give one). PR #810 review: the same gates every other grant mint passes.
    const sod = await refuseSodMint(db, { kind: "a2a", userId, agentId }, req.authCtx.userId);
    if (sod) return reply.status(409).send(sod);
    if (!(await requireStepUp(db, req, reply, grantMintStepUp({ kind: "a2a", userId, agentId, skillId }))).ok) return reply;
    const row = await db.transaction(async (tx) => {
      const [created] = await tx.insert(a2aAgentGrants).values({ agentId, userId, skillId, grantedBy: req.authCtx.userId ?? null }).onConflictDoNothing().returning();
      if (!created) return null;
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.granted, "allow", `Remote agent '${agent.name}': ${user.email} may now call ${skillId ? `it for skill '${skillId}' (passed to the agent as the requested skill; the agent chooses what it does with the text)` : "every skill"}`, { phase: "grant", grantId: created.id, userId, skillId });
      return created;
    });
    if (!row) return reply.status(409).send({ error: "grant_exists", detail: "this person already has this access" });
    return reply.status(201).send({ id: row.id, userId, skillId, createdAt: row.createdAt.toISOString() });
  });

  app.delete("/v1/a2a/agents/:agentId/grants/:grantId", async (req, reply) => {
    const { agentId, grantId } = grantParam.parse(req.params);
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const removed = await db.transaction(async (tx) => {
      const [gone] = await tx.delete(a2aAgentGrants).where(and(eq(a2aAgentGrants.id, grantId), eq(a2aAgentGrants.agentId, agentId))).returning();
      if (!gone) return false;
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.grantRemoved, "allow", `Remote agent '${agent.name}': access removed`, { phase: "grant", grantId, userId: gone.userId, skillId: gone.skillId });
      return true;
    });
    if (!removed) return reply.status(404).send({ error: "unknown_grant" });
    return reply.status(204).send();
  });

  // --- role grants and per-person revocations (ADR-0219 follow-up; admin-only, audited with the write) ---------

  app.get("/v1/a2a/agents/:agentId/role-grants/export.xlsx", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    if (!(await loadAgent(agentId))) return reply.status(404).send({ error: "unknown_agent" });
    return answerListExport(db, req, reply, A2A_ROLE_GRANTS_LIST, a2aRoleGrantsReader(db), noListFilters, () => eq(a2aAgentRoleGrants.agentId, agentId), { agentId });
  });
  app.get("/v1/a2a/agents/:agentId/role-grants", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    if (!(await loadAgent(agentId))) return reply.status(404).send({ error: "unknown_agent" });
    return answerListPage(db, req, reply, A2A_ROLE_GRANTS_LIST, a2aRoleGrantsReader(db), noListFilters, () => eq(a2aAgentRoleGrants.agentId, agentId));
  });

  app.post("/v1/a2a/agents/:agentId/role-grants", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const parsed = roleGrantSchema.safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: "invalid_request", detail: "expected { roleId, skillId? }" });
    const { roleId } = parsed.data;
    const skillId = parsed.data.skillId ?? null;
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const [role] = await db.select({ id: roles.id, name: roles.name }).from(roles).where(eq(roles.id, roleId));
    if (!role) return reply.status(404).send({ error: "unknown_role" });
    if (skillId !== null && !cardSkills(agent.card).some((s) => s.id === skillId)) return reply.status(400).send({ error: "unknown_skill", detail: "the agent's card lists no such skill" });
    // PR #810 review: the gates of `POST /v1/roles/:roleId/grants/agents`. ADR-0091 SoD per current assignee; ADR-0250
    // (S-04) a role grant widens default deny for every holder, so a fresh step-up bound to it; and the insert under
    // the role's row lock (PR #339 review), serialized with the workload-identity steward check.
    const sod = await refuseSodMint(db, { kind: "role_a2a", roleId, agentId }, req.authCtx.userId);
    if (sod) return reply.status(409).send(sod);
    if (!(await requireStepUp(db, req, reply, grantMintStepUp({ kind: "role_a2a", roleId, agentId, skillId }))).ok) return reply;
    const locked = await insertRoleGrantLocked(db, roleId, { actorUserId: req.authCtx.userId, via: "POST /v1/a2a/agents/:agentId/role-grants" }, async (tx) => {
      const [created] = await tx.insert(a2aAgentRoleGrants).values({ agentId, roleId, skillId, grantedBy: req.authCtx.userId ?? null }).onConflictDoNothing().returning();
      if (!created) return { created: null };
      const holders = await tx.selectDistinct({ userId: roleAssignments.userId }).from(roleAssignments).where(eq(roleAssignments.roleId, roleId));
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.roleGranted, "allow", `Remote agent '${agent.name}': everyone holding role '${role.name}' (${holders.length} now) may call ${skillId ? `it for skill '${skillId}'` : "every skill"}`, {
        phase: "grant",
        grantSource: "role",
        roleGrantId: created.id,
        roleId,
        skillId,
        holdersAtGrant: holders.length,
      });
      return { created };
    });
    if (!locked) return reply.status(404).send(roleNotFoundBody(roleId));
    const row = locked.created;
    if (!row) return reply.status(409).send({ error: "grant_exists", detail: "this role already has this access" });
    return reply.status(201).send({ id: row.id, roleId, roleName: role.name, skillId, createdAt: row.createdAt.toISOString() });
  });

  app.delete("/v1/a2a/agents/:agentId/role-grants/:grantId", async (req, reply) => {
    const { agentId, grantId } = grantParam.parse(req.params);
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const removed = await db.transaction(async (tx) => {
      const [gone] = await tx.delete(a2aAgentRoleGrants).where(and(eq(a2aAgentRoleGrants.id, grantId), eq(a2aAgentRoleGrants.agentId, agentId))).returning();
      if (!gone) return false;
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.roleGrantRemoved, "allow", `Remote agent '${agent.name}': a role's access removed`, { phase: "grant", grantSource: "role", roleGrantId: grantId, roleId: gone.roleId, skillId: gone.skillId });
      return true;
    });
    if (!removed) return reply.status(404).send({ error: "unknown_grant" });
    return reply.status(204).send();
  });

  app.get("/v1/a2a/agents/:agentId/revocations/export.xlsx", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    if (!(await loadAgent(agentId))) return reply.status(404).send({ error: "unknown_agent" });
    return answerListExport(db, req, reply, A2A_REVOCATIONS_LIST, a2aRevocationsReader(db), noListFilters, () => eq(a2aAgentRevocations.agentId, agentId), { agentId });
  });
  app.get("/v1/a2a/agents/:agentId/revocations", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    if (!(await loadAgent(agentId))) return reply.status(404).send({ error: "unknown_agent" });
    return answerListPage(db, req, reply, A2A_REVOCATIONS_LIST, a2aRevocationsReader(db), noListFilters, () => eq(a2aAgentRevocations.agentId, agentId));
  });

  app.post("/v1/a2a/agents/:agentId/revocations", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const parsed = revocationSchema.safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: "invalid_request", detail: "expected { userId, reason? (1 to 500 characters) }" });
    const { userId } = parsed.data;
    const reason = parsed.data.reason ?? null;
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    const [user] = await db.select({ id: users.id, email: users.email }).from(users).where(eq(users.id, userId));
    if (!user) return reply.status(404).send({ error: "unknown_user" });
    const row = await db.transaction(async (tx) => {
      // ADR-0188 S4+S5 follow-up (review L5): the person's row first, serialized with the workload-identity steward check
      await lockPersonForRevocation(tx as unknown as Db, userId);
      const [created] = await tx.insert(a2aAgentRevocations).values({ agentId, userId, revokedBy: req.authCtx.userId ?? null, reason }).onConflictDoNothing().returning();
      if (!created) return null;
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.revoked, "allow", `Remote agent '${agent.name}': ${user.email} may no longer call it through a role (a direct grant, if any, still applies)`, { phase: "revocation", revocationId: created.id, userId, reason });
      return created;
    });
    if (!row) return reply.status(409).send({ error: "revocation_exists", detail: "this person's role-derived access to this agent is already revoked" });
    return reply.status(201).send({ id: row.id, userId, reason: row.reason, createdAt: row.createdAt.toISOString() });
  });

  app.delete("/v1/a2a/agents/:agentId/revocations/:userId", async (req, reply) => {
    const { agentId, userId } = userParam.parse(req.params);
    const agent = await loadAgent(agentId);
    if (!agent) return reply.status(404).send({ error: "unknown_agent" });
    // lifting a revocation widens access again: a relaxation, so a step-up as for a credential write
    const [existing] = await db.select({ id: a2aAgentRevocations.id }).from(a2aAgentRevocations).where(and(eq(a2aAgentRevocations.agentId, agentId), eq(a2aAgentRevocations.userId, userId)));
    if (!existing) return reply.status(404).send({ error: "unknown_revocation" });
    // B4S-05 (PR #810 review): the one revocation-lift step-up every kind uses
    if (!(await requireStepUp(db, req, reply, revocationLiftStepUp("a2a", existing.id, userId))).ok) return reply;
    await db.transaction(async (tx) => {
      const gone = await tx.delete(a2aAgentRevocations).where(eq(a2aAgentRevocations.id, existing.id)).returning({ id: a2aAgentRevocations.id });
      if (gone.length === 0) return;
      await audit(tx as unknown as Db, req, agentId, A2A_RULE_IDS.revocationRemoved, "allow", `Remote agent '${agent.name}': a person's role-derived access restored`, { phase: "revocation", userId, relaxation: true });
    });
    return reply.status(204).send();
  });

  // --- the call (any authenticated person; the grant decides) ----------------

  app.post("/v1/a2a/agents/:agentId/messages", async (req, reply) => {
    const { agentId } = agentParam.parse(req.params);
    const parsed = callSchema.safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: "invalid_request", detail: `expected { text (1 to ${A2A_MESSAGE_MAX_CHARS} characters), skillId?, projectId? }` });
    const userId = req.authCtx.userId;
    if (!userId) return reply.status(403).send({ error: "forbidden", detail: "a remote agent is called as a person; this credential has none" });
    const out = await executeGovernedA2aCall(db, { userId, agentId, skillId: parsed.data.skillId ?? null, text: parsed.data.text, projectId: parsed.data.projectId ?? null, callerIsAdmin: req.authCtx.isAdmin === true, principal: abacPrincipalFromRequest(req) }, deps);
    if (out.kind === "allowed")
      return { reply: out.reply, taskState: out.taskState, costUsd: out.costUsd, auditId: out.auditId, withheld: out.withheld, ...(out.pii ? { pii: out.pii } : {}), ...(out.guardrails ? { guardrails: out.guardrails } : {}) };
    // ADR-0231 B4: held for approval; re-submit the identical call once it is approved
    if (out.kind === "pending") return reply.status(202).send({ error: out.error, detail: out.reason, approvalId: out.approvalId, auditId: out.auditId });
    return reply.status(out.status).send({ error: out.error, detail: out.reason, auditId: out.auditId, ...(out.kind === "denied" ? { ruleId: out.ruleId, ...(out.agentResponse ? { agentResponse: out.agentResponse } : {}) } : {}) });
  });
}
