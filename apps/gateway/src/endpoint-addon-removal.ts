/**
 * ADR-0331 — GOVERNED REMOVAL OF FLAGGED MCP SERVERS FROM ENDPOINTS: the gateway half.
 *
 * An admin names one MCP server identity (exactly as ADR-0259's `mcpIdentityOf` derives it), the endpoints to remove
 * it from, and a second administrator to approve it. Nothing reaches a device until that person approves (ADR-0186):
 * the request queues an approval whose arguments digest binds the request AND the target set it resolved to
 * (`endpoint_mcp_servers` evidence, user-writable config roots only, live devices only). On approval the targets are
 * resolved again; only when they are unchanged are they written, each one signed directive the endpoint agent fetches
 * under its own DPoP-bound token, verifies against its pinned keyring and applies (or refuses), then reports an outcome
 * for. Signing a directive is an external write (`device_policy.sign_payload`) behind the execution-mode barrier, so a halt or
 * read-only stops it at once. Both lifecycles are ADR-0348 machines (@regulait/shared).
 *
 * STRICT DEFAULT (ADR-0180), at two levels:
 *   - the org switch `discovery_settings.endpoint_addon_removal_enabled` is off; turning it on is a `settings_relax`
 *     step-up through `PUT /v1/discovery/settings` (discovery-routes.ts). While it is off no removal is created and no
 *     directive is delivered, pending ones included;
 *   - directives are signed by the shared ADR-0334 device-policy key (owner decision B4; ADR-0331 addendum), created
 *     on the switch's first enable when the operator configured none (slice 4), and only when one exists: with no key the directive route answers `503 directive_signer_unavailable` and serves
 *     nothing. An agent applies a directive only under a key its admin pinned (`devicePolicyKeys`, ADR-0330 §8), and
 *     the signature carries its own domain (`DIRECTIVE_SIGNATURE_DOMAIN`), so it can never pass as a policy.
 *
 * Admin routes (admin-only: none is in NON_ADMIN_ROUTES; every write audited in its own transaction):
 *   POST /v1/discovery/endpoint-addon-removals              request: `endpoint_remediation` step-up, queues the approval
 *   GET  /v1/discovery/endpoint-addon-removals              list contract, newest first, target counts per status
 *   GET  /v1/discovery/endpoint-addon-removals/:id          one removal and its targets (list contract, bounded)
 *   POST /v1/discovery/endpoint-addon-removals/:id/cancel   stops undelivered targets (narrows: no step-up); a delivered
 *                                                           directive's outcome is still recorded
 * The approval is decided through the one decide path (`POST /v1/approvals/:id/decide`, app.ts): not by the requester,
 * only by an admin in the approval's pool, with an `approval_decide` step-up bound to {approvalId, decision,
 * argumentsDigest}.
 *
 * Agent routes (registered inside endpoint-agent-routes.ts's agent scope, so they share `agentOf`, its refusals and
 * its audit; listed in ENDPOINT_AGENT_TOKEN_ROUTES):
 *   GET  /v1/endpoint-agent/directives            at most 20 signed envelopes `{keyId, payload, signature}`
 *   POST /v1/endpoint-agent/directive-outcomes    `{outcomes: [...]}`: final, idempotent per directive, refused per item
 *
 * Open source first (ADR-0176): the signature is Ed25519 from the platform (`node:crypto` in the test signer, the
 * agent's `crypto/ed25519`); the payload is plain JSON. No module was needed.
 */
import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  and,
  approvals,
  asc,
  auditLog,
  discoverySettings,
  endpointAddonRemovalDevices,
  endpointAddonRemovals,
  endpointAddonRemovalTargets,
  endpointAgentIdentities,
  endpointAgentReports,
  endpointDevices,
  endpointMcpServers,
  ENDPOINT_ADDON_REMOVAL_ROOTS,
  ENDPOINT_DIRECTIVE_OUTCOME_CODES,
  ENDPOINT_MCP_LINK_IDENTITY_KINDS,
  eq,
  gt,
  inArray,
  isNull,
  sql,
  type Db,
  type EndpointAddonRemovalRow,
  users,
  workloadIdentities,
  ENDPOINT_ADDON_TARGET_STATUSES,
  runWithRlsSystem,
  type SQL,
} from "@regulait/db";
import { canonicalJson, ENDPOINT_ADDON_REMOVAL_MACHINE, ENDPOINT_ADDON_TARGET_MACHINE, scrubAuditText, sha256Hex } from "@regulait/shared";
import { loadApprovalPool, requestedAtOf } from "./approval-pool.js";
import { databaseNow } from "./db-clock.js";
import { loadDiscoverySettings } from "./discovery-posture.js";
import { ENDPOINT_AGENT_PATHS, type EndpointAgentContext } from "./endpoint-agent.js";
import { mcpIdentityInput, mcpServerSchema } from "./endpoint-mcp-config.js";
import { filterParams, parseListPage, runListPage, sendListError, type ListReader, type ListSpec } from "./list-contract.js";
import { loadExecutionMode } from "./execution-posture.js";
import { resolveDirectiveSigner, type DirectiveSigner } from "./directive-signer.js";
import { devicePolicySignerPreflight, DEVICE_POLICY_KEY_FILE_ENV, ensureDevicePolicySigner } from "./device-policy-signer.js";
import { INSTALL_SECRETS_DIR_ENV } from "./receipt-signing-key.js";
import { ExternalEffectBlockedError, runExternalWrite } from "./external-effects.js";
import { whereFrom } from "./state-transition.js";
import { idempotentReplay, readIdempotencyKey, requestDigestOf, withIdempotencyKey } from "./request-idempotency.js";
import { checkStepUp, isStepUpPrompt, type StepUpCheckArgs } from "./step-up.js";

const NIL_UUID = "00000000-0000-0000-0000-000000000000";

// ---------------------------------------------------------------------------
// Bounds (secure by default, ADR-0180: each is the strict value; none is a setting)
// ---------------------------------------------------------------------------

export const DIRECTIVE_SCHEMA = "regulait.endpoint-directive/1";
export const DIRECTIVE_ACTION = "remove_mcp_server";
/** a removal's directives are valid for 7 days from its creation (ADR-0331 §4); the migration's CHECK pins it */
export const ADDON_REMOVAL_VALIDITY_DAYS = 7;
/** a selected list names at most 500 devices; a `recent` scope looks back 1 to 90 days */
export const ADDON_REMOVAL_MAX_DEVICES = 500;
export const ADDON_REMOVAL_MAX_DAYS = 90;
/** one removal resolves to at most this many config entries; more is refused (narrow the scope), never truncated */
export const ADDON_REMOVAL_MAX_TARGETS = 5000;
/** the approval's `stage_id` names its removal (as ADR-0159's `__remediation__:` prefix) */
export const ENDPOINT_ADDON_REMOVAL_APPROVAL_PREFIX = "__endpoint_addon_removal__:";
/** at most this many directives per sync, and outcomes per post (the agent's MaxDirectivesPerSync) */
export const DIRECTIVES_PER_SYNC = 20;
/** an outcomes body: 20 outcomes of about 150 bytes fit well inside it */
const OUTCOMES_BODY_LIMIT = 8 * 1024;
/** the agent's key id shape (agents/endpoint/internal/enforce: keyIDShape); a signer with another is not used */
const KEY_ID_SHAPE = /^[a-z0-9][a-z0-9-]{2,63}$/;
/** an addressable server entry name (the agent's serverShape); `(unnamed)` never is */
const SERVER_NAME_SHAPE = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$";

export type { DirectiveSigner } from "./directive-signer.js";

/**
 * ADR-0331 addendum (slice 4): turning the removal switch on makes sure a directive can be signed, as turning browser
 * governance on does (ADR-0334). Without a key the switch would be on while every directive is `503`.
 *
 * Two steps, so a key is only made by an admin whose step-up was accepted, and an unusable configuration is refused
 * before the step-up is spent:
 *  1. `addonRemovalSignerPreflight` (before the step-up): a configured key, or an install secrets directory to make one
 *     in; otherwise the refusal below.
 *  2. `ensureAddonRemovalSigner` (after the step-up, before the switch is written): reuses the configured key or creates
 *     the install-generated one. The caller audits the result: the key id, where it comes from and whether this enable
 *     created it. Only those public facts ever leave this function, never key material.
 */
export const ADDON_REMOVAL_SIGNER_UNAVAILABLE = {
  error: "policy_signer_unavailable",
  detail: `removing MCP servers needs a device policy signing key, and none is configured or can be created (set ${DEVICE_POLICY_KEY_FILE_ENV}, or ${INSTALL_SECRETS_DIR_ENV} for an install-generated key)`,
} as const;

export type AddonRemovalSignerFacts = { keyId: string; source: "operator_managed" | "install_generated"; created: boolean };

export async function addonRemovalSignerPreflight(env: NodeJS.ProcessEnv = process.env): Promise<boolean> {
  return (await devicePolicySignerPreflight(env)).state !== "unavailable";
}

export async function ensureAddonRemovalSigner(env: NodeJS.ProcessEnv = process.env): Promise<AddonRemovalSignerFacts | null> {
  const key = await ensureDevicePolicySigner(env);
  return key.state === "ok" ? { keyId: key.signer.active.keyId, source: key.signer.source, created: key.created } : null;
}

type OutcomeKind = keyof typeof ENDPOINT_DIRECTIVE_OUTCOME_CODES;
const OUTCOMES = Object.keys(ENDPOINT_DIRECTIVE_OUTCOME_CODES) as OutcomeKind[];
const ALL_CODES = [...new Set(OUTCOMES.flatMap((o) => [...ENDPOINT_DIRECTIVE_OUTCOME_CODES[o]]))] as [string, ...string[]];
/** does `code` belong to `outcome` (ADR-0331 §7)? */
export const outcomeCodeValid = (outcome: OutcomeKind, code: string): boolean => (ENDPOINT_DIRECTIVE_OUTCOME_CODES[outcome] as readonly string[]).includes(code);

// ---------------------------------------------------------------------------
// Bodies (strict: an unknown member is refused)
// ---------------------------------------------------------------------------

const serverNameInput = mcpServerSchema.shape.name.refine((n) => n !== "(unnamed)", { message: "an unnamed entry cannot be addressed" });
const scopeSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("device"), deviceId: z.string().uuid() }).strict(),
  z
    .object({ kind: z.literal("devices"), deviceIds: z.array(z.string().uuid()).min(1).max(ADDON_REMOVAL_MAX_DEVICES) })
    .strict()
    .refine((s) => new Set(s.deviceIds.map((d) => d.toLowerCase())).size === s.deviceIds.length, { message: "deviceIds must be unique" }),
  z.object({ kind: z.literal("recent"), days: z.number().int().min(1).max(ADDON_REMOVAL_MAX_DAYS) }).strict(),
]);
export const createRemovalSchema = z
  .object({
    // `unknown` is not in the link kinds, so it is refused here (ADR-0331 §3)
    identityKind: z.enum(ENDPOINT_MCP_LINK_IDENTITY_KINDS),
    identity: mcpIdentityInput,
    packageVersion: mcpServerSchema.shape.packageVersion,
    serverName: serverNameInput.optional(),
    scope: scopeSchema,
    blockReinstall: z.boolean().default(true),
    /** the second administrator who decides the approval (ADR-0186): never the requester */
    approverUserId: z.string().uuid(),
    reason: z
      .string()
      .trim()
      .min(1)
      .max(500)
      .refine((s) => [...s].every((c) => c >= " " && c !== "\u007f"), { message: "printable" }),
  })
  .strict();
export type CreateRemovalRequest = z.infer<typeof createRemovalSchema>;

const outcomesSchema = z
  .object({
    outcomes: z
      .array(
        z
          .object({
            directiveId: z.string().uuid(),
            outcome: z.enum(OUTCOMES as [OutcomeKind, ...OutcomeKind[]]),
            code: z.enum(ALL_CODES),
            notified: z.boolean(),
          })
          .strict(),
      )
      .min(1)
      .max(DIRECTIVES_PER_SYNC),
  })
  .strict();

/** the scope as the step-up binds it and the audit records it (a device list in canonical order) */
function canonicalScope(s: CreateRemovalRequest["scope"]): Record<string, unknown> {
  if (s.kind === "device") return { kind: "device", deviceId: s.deviceId.toLowerCase() };
  if (s.kind === "devices") return { kind: "devices", deviceIds: s.deviceIds.map((d) => d.toLowerCase()).sort() };
  return { kind: "recent", days: s.days };
}

/** what a removal asks for, canonically (the same facts from a request body and from a stored removal row) */
interface RemovalFacts {
  identityKind: string;
  identity: string;
  packageVersion: string | null;
  serverName: string | null;
  scope: Record<string, unknown>;
  blockReinstall: boolean;
  reason: string;
}
const factsOfRequest = (b: CreateRemovalRequest): RemovalFacts => ({
  identityKind: b.identityKind,
  identity: b.identity,
  packageVersion: b.packageVersion ?? null,
  serverName: b.serverName ?? null,
  scope: canonicalScope(b.scope),
  blockReinstall: b.blockReinstall,
  reason: b.reason,
});
function scopeOfRow(r: EndpointAddonRemovalRow, deviceIds: string[]): CreateRemovalRequest["scope"] {
  if (r.scopeKind === "recent") return { kind: "recent", days: r.scopeDays! };
  if (r.scopeKind === "device") return { kind: "device", deviceId: deviceIds[0]! };
  return { kind: "devices", deviceIds };
}
const factsOfRow = (r: EndpointAddonRemovalRow, deviceIds: string[]): RemovalFacts => ({
  identityKind: r.identityKind,
  identity: r.identity,
  packageVersion: r.packageVersion,
  serverName: r.serverName,
  scope: canonicalScope(scopeOfRow(r, deviceIds)),
  blockReinstall: r.blockReinstall,
  reason: r.reason,
});

/**
 * ADR-0331 §3: a removal is an `endpoint_remediation` step-up bound to everything it asks for (the identity, the asset
 * version, the endpoints, the reinstall block, the reason and the approver), so the grant cannot start a different
 * removal. What it resolves to is bound by the approval's arguments digest instead (`removalArgumentsDigest`).
 */
export const endpointRemediationStepUp = (b: CreateRemovalRequest): StepUpCheckArgs => ({
  kind: "endpoint_remediation",
  facts: { op: "endpoint_addon_removal", ...factsOfRequest(b), approverUserId: b.approverUserId.toLowerCase() },
});

/** one resolved config entry, as a target row stores it */
export interface ResolvedTarget {
  deviceId: string;
  identityId: string;
  signatureId: string;
  provider: string;
  configRoot: string;
  configPath: string;
  serverName: string;
}

/**
 * The approval's `argumentsDigest`: the canonical request plus every config entry it resolved to (sorted), so the
 * approver's `approval_decide` step-up binds exactly what will be sent, and an approval of one target set never sends
 * another (ADR-0186, ADR-0331 §3).
 */
export function removalArgumentsDigest(facts: RemovalFacts, targets: readonly ResolvedTarget[]): string {
  const entries = targets
    .map((t) => [t.identityId, t.signatureId, t.provider, t.configRoot, t.configPath, t.serverName])
    .sort((a, b) => (canonicalJson(a) < canonicalJson(b) ? -1 : 1));
  return sha256Hex(canonicalJson({ v: 1, op: "endpoint_addon_removal", request: facts, targets: entries }));
}

/** the approver's step-up: bound to the approval, the decision and the digest of what it sends */
export const endpointAddonRemovalDecideStepUp = (approvalId: string, decision: "approved" | "denied", argumentsDigest: string): StepUpCheckArgs => ({
  kind: "approval_decide",
  facts: { op: "endpoint_addon_removal", approvalId, decision, argumentsDigest },
});

/**
 * the config entries a request resolves to, from the evidence (user-writable roots, live devices), capped. Each is
 * bound to the identity whose signed report last showed it (last_report_id → the report's identity): an entry whose
 * report is gone is skipped (never guessed), and a revoked identity is never targeted.
 */
function resolveTargets(t: Db, b: Pick<CreateRemovalRequest, "identityKind" | "identity" | "packageVersion" | "serverName" | "scope">): Promise<ResolvedTarget[]> {
  const conds: SQL[] = [
    eq(endpointMcpServers.identityKind, b.identityKind),
    eq(endpointMcpServers.identity, b.identity),
    inArray(endpointMcpServers.configRoot, [...ENDPOINT_ADDON_REMOVAL_ROOTS]),
    sql`${endpointMcpServers.serverName} ~ ${SERVER_NAME_SHAPE}`,
    isNull(endpointDevices.revokedAt),
    eq(workloadIdentities.status, "active"),
  ];
  if (b.packageVersion !== undefined) conds.push(eq(endpointMcpServers.packageVersion, b.packageVersion));
  if (b.serverName !== undefined) conds.push(eq(endpointMcpServers.serverName, b.serverName));
  const s = b.scope;
  if (s.kind === "device") conds.push(eq(endpointMcpServers.deviceId, s.deviceId.toLowerCase()));
  else if (s.kind === "devices") conds.push(inArray(endpointMcpServers.deviceId, s.deviceIds.map((d) => d.toLowerCase())));
  else conds.push(sql`${endpointMcpServers.lastSeenAt} >= now() - make_interval(days => ${s.days})`);
  return t
    .select({
      deviceId: endpointMcpServers.deviceId,
      identityId: endpointAgentReports.identityId,
      signatureId: endpointMcpServers.signatureId,
      provider: endpointMcpServers.provider,
      configRoot: endpointMcpServers.configRoot,
      configPath: endpointMcpServers.configPath,
      serverName: endpointMcpServers.serverName,
    })
    .from(endpointMcpServers)
    .innerJoin(endpointDevices, eq(endpointDevices.id, endpointMcpServers.deviceId))
    .innerJoin(endpointAgentReports, and(eq(endpointAgentReports.id, endpointMcpServers.lastReportId), eq(endpointAgentReports.deviceId, endpointMcpServers.deviceId)))
    .innerJoin(workloadIdentities, eq(workloadIdentities.id, endpointAgentReports.identityId))
    .where(and(...conds))
    .orderBy(asc(endpointMcpServers.deviceId), asc(endpointMcpServers.configRoot), asc(endpointMcpServers.configPath), asc(endpointMcpServers.serverName))
    .limit(ADDON_REMOVAL_MAX_TARGETS + 1);
}

/** the target status each reported outcome moves to, as a machine event */
const OUTCOME_EVENT = { removed: "report_removed", nothing_to_remove: "report_nothing", failed: "report_failed" } as const;
/** the states a directive is still served in: not yet delivered, or delivered and not yet reported */
const SERVABLE_TARGET_STATES = [...new Set([...ENDPOINT_ADDON_TARGET_MACHINE.sourcesOf("deliver"), ...ENDPOINT_ADDON_TARGET_MACHINE.sourcesOf("report_removed")])];

// ---------------------------------------------------------------------------
// The directive (ADR-0331 §4): closed JSON, the agent strict-decodes it
// ---------------------------------------------------------------------------

/** RFC 3339 at whole seconds (truncated: an earlier `notAfter` only narrows the window) */
const rfc3339 = (d: Date) => new Date(Math.floor(d.getTime() / 1000) * 1000).toISOString().replace(/\.000Z$/, "Z");

export interface DirectiveInput {
  directiveId: string;
  removalId: string;
  identityId: string;
  issuedAt: Date;
  notAfter: Date;
  signatureId: string;
  root: string;
  path: string;
  serverName: string;
  identityKind: string;
  identity: string;
  packageVersion: string | null;
}

/** the exact payload, member order as in the ADR; `packageVersion` is omitted when the removal names none */
export function directivePayload(d: DirectiveInput) {
  return {
    schema: DIRECTIVE_SCHEMA,
    directiveId: d.directiveId,
    removalId: d.removalId,
    identityId: d.identityId,
    issuedAt: rfc3339(d.issuedAt),
    notAfter: rfc3339(d.notAfter),
    action: DIRECTIVE_ACTION,
    asset: {
      signatureId: d.signatureId,
      root: d.root,
      path: d.path,
      serverName: d.serverName,
      identityKind: d.identityKind,
      identity: d.identity,
      ...(d.packageVersion === null ? {} : { packageVersion: d.packageVersion }),
    },
  };
}

/** the exact payload bytes of one directive (the envelope's `payload`) */
export const directiveBytes = (d: DirectiveInput): Buffer => Buffer.from(JSON.stringify(directivePayload(d)), "utf8");

/**
 * Domain separation (#1033, ADR-0331 addendum): one device-policy key signs browser policies, the endpoint policy and
 * these directives (owner decision B4). A directive's signature is over this prefix followed by the payload bytes, so
 * it never verifies as a policy, and a policy's (over bare JSON, which starts with `{`) never verifies as a directive.
 * The agent checks the same bytes (agents/endpoint/internal/directive: SignatureDomain).
 */
export const DIRECTIVE_SIGNATURE_DOMAIN = Buffer.from(`${DIRECTIVE_SCHEMA}\u0000`, "utf8");

/** the exact bytes the device-policy key signs for one directive: the domain, then the payload */
export const directiveSigningInput = (payload: Buffer): Buffer => Buffer.concat([DIRECTIVE_SIGNATURE_DOMAIN, payload]);

/** one signed envelope (the agent's `enforce.Envelope`): standard base64 of the exact payload bytes and the signature */
export function directiveEnvelope(keyId: string, bytes: Buffer, sig: Buffer): { keyId: string; payload: string; signature: string } {
  if (!Buffer.isBuffer(sig) || sig.length !== 64) throw new Error("the directive signer returned no Ed25519 signature");
  return { keyId, payload: bytes.toString("base64"), signature: sig.toString("base64") };
}

// ---------------------------------------------------------------------------
// Views and lists (ADR-0226 list contract)
// ---------------------------------------------------------------------------

type StatusCounts = Record<(typeof endpointAddonRemovalTargets.$inferSelect)["status"], number> & { total: number };
const emptyCounts = (): StatusCounts => ({ pending: 0, delivered: 0, removed: 0, nothing_to_remove: 0, failed: 0, cancelled: 0, total: 0 });

function removalView(r: EndpointAddonRemovalRow, now: Date) {
  return {
    id: r.id,
    createdBy: r.createdBy,
    createdAt: r.createdAt.toISOString(),
    action: r.action,
    identityKind: r.identityKind,
    identity: r.identity,
    packageVersion: r.packageVersion,
    serverName: r.serverName,
    scope: r.scopeKind === "recent" ? { kind: r.scopeKind, days: r.scopeDays } : { kind: r.scopeKind },
    blockReinstall: r.blockReinstall,
    // ADR-0331 §6: recorded, shown and audited; nothing on the device enforces it until SD4 policy delivery
    blockEnforced: false,
    reason: r.reason,
    expiresAt: r.expiresAt.toISOString(),
    cancelledAt: r.cancelledAt?.toISOString() ?? null,
    cancelledBy: r.cancelledBy,
    approvalId: r.approvalId,
    /** the stored lifecycle state (ADR-0348); `expired` when an open removal is past `expiresAt` */
    status: r.status,
    state: (r.status === "awaiting_approval" || r.status === "active") && r.expiresAt.getTime() <= now.getTime() ? "expired" : r.status,
    /** what the state means and what can happen next, from the declared machine (readable by people and agents) */
    lifecycle: ENDPOINT_ADDON_REMOVAL_MACHINE.describe(r.status),
  };
}
type RemovalListRow = ReturnType<typeof removalView> & { targets: StatusCounts };

async function countsFor(db: Db, removalIds: string[]): Promise<Map<string, StatusCounts>> {
  const out = new Map<string, StatusCounts>();
  if (removalIds.length === 0) return out;
  const rows = await db
    .select({ removalId: endpointAddonRemovalTargets.removalId, status: endpointAddonRemovalTargets.status, n: sql<number>`count(*)::int` })
    .from(endpointAddonRemovalTargets)
    .where(inArray(endpointAddonRemovalTargets.removalId, removalIds))
    .groupBy(endpointAddonRemovalTargets.removalId, endpointAddonRemovalTargets.status);
  for (const r of rows) {
    const c = out.get(r.removalId) ?? emptyCounts();
    c[r.status] = Number(r.n);
    c.total += Number(r.n);
    out.set(r.removalId, c);
  }
  return out;
}

export const ADDON_REMOVALS_LIST: ListSpec<RemovalListRow> = {
  id: "endpoint-addon-removals",
  sorts: {
    created: { expr: endpointAddonRemovals.createdAt, keysetAt: endpointAddonRemovals.createdAt },
    expires: { expr: endpointAddonRemovals.expiresAt, keysetAt: endpointAddonRemovals.expiresAt },
    identity: { expr: endpointAddonRemovals.identity },
  },
  columns: {
    identity: { label: "MCP server", value: (r) => `${r.identityKind} ${r.identity}${r.packageVersion ? `@${r.packageVersion}` : ""}${r.serverName ? ` (${r.serverName})` : ""}` },
    state: { label: "State", value: (r) => r.state },
    targets: { label: "Endpoints", value: (r) => r.targets.total },
    removed: { label: "Removed", value: (r) => r.targets.removed },
    created: { label: "Created", value: (r) => new Date(r.createdAt) },
    expires: { label: "Expires", value: (r) => new Date(r.expiresAt) },
  },
  filters: [],
  defaultSort: { col: "created", dir: "desc" },
  idCol: endpointAddonRemovals.id,
};

type TargetListRow = {
  id: string;
  deviceId: string;
  devicePseudonym: string;
  /** the device user the directive is bound to: pseudonymous ids only, never a name (as the devices route) */
  identityId: string;
  deviceUserPseudonym: string;
  provider: string;
  config: { root: string; path: string };
  serverName: string;
  status: string;
  code: string | null;
  notified: boolean | null;
  deliveredAt: string | null;
  reportedAt: string | null;
};
export const ADDON_REMOVAL_TARGETS_LIST: ListSpec<TargetListRow> = {
  id: "endpoint-addon-removal-targets",
  sorts: {
    device: { expr: endpointDevices.devicePseudonym },
    status: { expr: endpointAddonRemovalTargets.status },
    reported: { expr: endpointAddonRemovalTargets.reportedAt },
  },
  columns: {
    device: { label: "Device", value: (r) => r.devicePseudonym },
    user: { label: "Device user", value: (r) => r.deviceUserPseudonym },
    config: { label: "Config file", value: (r) => `${r.config.root}/${r.config.path}` },
    status: { label: "Status", value: (r) => (r.code && r.code !== r.status ? `${r.status} (${r.code})` : r.status) },
    reported: { label: "Reported", value: (r) => (r.reportedAt ? new Date(r.reportedAt) : null) },
  },
  filters: ["status"],
  defaultSort: { col: "device", dir: "asc" },
  idCol: endpointAddonRemovalTargets.id,
};

const idParam = z.object({ id: z.string().uuid() });
const targetsFilter = z.object({ status: z.enum(ENDPOINT_ADDON_TARGET_STATUSES).optional() }).strict();

interface Refusal {
  status: number;
  body: Record<string, unknown>;
}
const refusal = (status: number, error: string, detail: string): Refusal => ({ status, body: { error, detail } });
/** a refusal thrown out of the Idempotency-Key transaction, so the key's claim rolls back with the rest */
class RemovalRefused extends Error {
  constructor(readonly refusal: Refusal) {
    super(String(refusal.body.error));
  }
}

/** a stored replay: the removal it created and what the first answer counted (no request text is kept, ADR-0179) */
function replayOfStored(stored: Record<string, unknown>): { id: string; resolved: number; devices: number } | null {
  const { replayOf, resolved, devices } = stored;
  return typeof replayOf === "string" && typeof resolved === "number" && typeof devices === "number" ? { id: replayOf, resolved, devices } : null;
}

const isRefusal = (x: unknown): x is Refusal => typeof x === "object" && x !== null && "status" in x && "body" in x;

// ---------------------------------------------------------------------------
// Admin routes
// ---------------------------------------------------------------------------

export function registerEndpointAddonRemovalRoutes(app: FastifyInstance, db: Db, opts: { signer?: DirectiveSigner | null | undefined } = {}): void {
  // an injected signer (buildApp's test seam) or, in production, the shared device-policy key, read again each time
  const signerOf = async (): Promise<DirectiveSigner | null> => (opts.signer !== undefined ? opts.signer : await resolveDirectiveSigner());
  const actor = (req: FastifyRequest) => req.authCtx.userId ?? NIL_UUID;
  const badRequest = (reply: FastifyReply, err: z.ZodError) =>
    reply.status(400).send({ error: "invalid_request", detail: err.issues.map((i) => `${i.path.join(".") || "body"}: ${i.message}`).join("; ") });
  const audit = (t: Db, req: FastifyRequest, objectId: string | null, ruleId: string, effect: "allow" | "deny" | "require_approval", reason: string, detail: Record<string, unknown>) =>
    t.insert(auditLog).values({
      userId: actor(req),
      objectType: "endpoint_addon_removal",
      objectId,
      detail: { subsystem: "shadow-ai-discovery", adr: "0331", ...detail },
      effect,
      ruleId,
      ruleChain: [],
      reason,
    });

  app.post("/v1/discovery/endpoint-addon-removals", async (req, reply) => {
    const parsed = createRemovalSchema.safeParse(req.body ?? {});
    if (!parsed.success) return badRequest(reply, parsed.error);
    const b = parsed.data;
    // a removal names the person who started it; a credential with no person behind it cannot start one
    const userId = req.authCtx.userId;
    if (!userId) return reply.status(403).send({ error: "person_required", detail: "a removal is started by a signed-in administrator" });
    const approverUserId = b.approverUserId.toLowerCase();
    // #1033: an optional Idempotency-Key, so a retried POST after a lost answer replays the first removal rather than
    // queueing a second approval (the shared ADR-0179 store; checked before anything else, as a replay writes nothing)
    const keyRead = readIdempotencyKey(req);
    if (!keyRead.ok) return reply.status(400).send(keyRead.body);
    const claim = keyRead.key ? { userId, scope: "endpoint-addon-removal", key: keyRead.key, requestDigest: requestDigestOf(b) } : null;
    const replayed = async (stored: Record<string, unknown>) => {
      const ref = replayOfStored(stored);
      const [row] = ref ? await db.select().from(endpointAddonRemovals).where(eq(endpointAddonRemovals.id, ref.id)) : [];
      if (!ref || !row) return reply.status(409).send({ error: "idempotency_replay_unavailable", detail: "the removal this key created is no longer readable" });
      const [now, counts] = await Promise.all([databaseNow(db), countsFor(db, [row.id])]);
      return reply
        .status(200)
        .header("Idempotent-Replay", "true")
        .send({ removal: { ...removalView(row, now), targets: counts.get(row.id) ?? emptyCounts() }, resolved: ref.resolved, devices: ref.devices });
    };
    if (claim) {
      const prior = await idempotentReplay(db, claim);
      if (prior?.kind === "replay") return replayed(prior.body);
      if (prior?.kind === "conflict") return reply.status(prior.status).send(prior.body);
    }
    // the execution dial (ADR-0186 kill switch): outside `normal` no removal is even queued
    const mode = await loadExecutionMode(db);
    if (mode !== "normal") {
      const blocked = new ExternalEffectBlockedError("device_policy.sign_payload", mode);
      return reply.status(409).send({ error: blocked.code, detail: `removing MCP servers from endpoints is stopped while the execution mode is '${mode}'` });
    }
    const stepUp = endpointRemediationStepUp(b);
    // a step-up refusal is audited even when the key's transaction rolls back (written after it, below)
    let stepUpRefusalAudit: Record<string, unknown> | null = null;
    const work = async (t: Db): Promise<Refusal | { removal: EndpointAddonRemovalRow; targets: number; devices: number }> => {
      // FOR SHARE: a concurrent switch-off (FOR UPDATE in PUT /v1/discovery/settings) waits for this removal, or wins
      const [settings] = await t.select({ on: discoverySettings.endpointAddonRemovalEnabled }).from(discoverySettings).where(eq(discoverySettings.id, 1)).for("share");
      if (!settings?.on) {
        return refusal(403, "addon_removal_disabled", "removing MCP servers from endpoints is off: an admin turns it on in the discovery settings (that asks you to confirm it's you, and is audited)");
      }
      // the second person: an active admin in the approval pool (never the requester, nor anyone delegation-linked)
      if (approverUserId === userId) return refusal(422, "approver_is_requester", "a removal is approved by a second administrator, not the person who asks for it");
      const [approver] = await t
        .select({ id: users.id })
        .from(users)
        .where(and(eq(users.id, approverUserId), eq(users.isAdmin, true), isNull(users.disabledAt)));
      const pool = approver ? await loadApprovalPool(t, { namedApproverUserId: approverUserId, approverRoleId: null, callerUserId: userId }) : null;
      if (!pool || !pool.members.includes(approverUserId)) {
        return refusal(422, "approver_not_eligible", "the approver must be another active administrator who is not linked to you by a delegation");
      }
      // resolved before the step-up, so a request that matches nothing never spends a grant
      const found = await resolveTargets(t, b);
      if (found.length === 0) return refusal(409, "no_matching_endpoints", "no live endpoint's reports show that MCP server in a user-writable config within the scope");
      if (found.length > ADDON_REMOVAL_MAX_TARGETS) {
        return refusal(409, "too_many_endpoints", `that removal resolves to more than ${ADDON_REMOVAL_MAX_TARGETS} config entries; narrow the scope`);
      }
      // the grant is spent in this transaction, with the writes it authorises (ADR-0331 §3)
      const su = await checkStepUp(t, req, stepUp, { spend: true });
      if (!su.ok) {
        if (!isStepUpPrompt(su.body)) stepUpRefusalAudit = { actionKind: stepUp.kind, error: su.body.error };
        return { status: su.status, body: su.body };
      }
      const id = randomUUID();
      const facts = factsOfRequest(b);
      const argumentsDigest = removalArgumentsDigest(facts, found);
      // the approval and the removal expire together (the same transaction's now()): an approval decided later
      // could only send directives that are already past their window
      const [approval] = await t
        .insert(approvals)
        .values({
          userId,
          objectType: "endpoint_addon_removal",
          approverUserId,
          stageId: `${ENDPOINT_ADDON_REMOVAL_APPROVAL_PREFIX}${id}`,
          argumentsDigest,
          expiresAt: sql`now() + make_interval(days => ${ADDON_REMOVAL_VALIDITY_DAYS})`,
        })
        .returning({ id: approvals.id });
      const [removal] = await t
        .insert(endpointAddonRemovals)
        .values({
          id,
          createdBy: userId,
          identityKind: b.identityKind,
          identity: b.identity,
          packageVersion: b.packageVersion ?? null,
          serverName: b.serverName ?? null,
          scopeKind: b.scope.kind,
          scopeDays: b.scope.kind === "recent" ? b.scope.days : null,
          blockReinstall: b.blockReinstall,
          reason: b.reason,
          approvalId: approval!.id,
          // the same transaction's now(): the CHECK holds expires_at = created_at + 7 days exactly
          createdAt: sql`now()`,
          expiresAt: sql`now() + make_interval(days => ${ADDON_REMOVAL_VALIDITY_DAYS})`,
        })
        .returning();
      const scopeDevices = b.scope.kind === "device" ? [b.scope.deviceId] : b.scope.kind === "devices" ? b.scope.deviceIds : [];
      if (scopeDevices.length) {
        await t.insert(endpointAddonRemovalDevices).values(scopeDevices.map((d) => ({ removalId: id, deviceId: d.toLowerCase() }))).onConflictDoNothing();
      }
      const devices = new Set(found.map((f) => f.deviceId)).size;
      await audit(
        t,
        req,
        id,
        "endpoint-addon-removal-requested",
        "require_approval",
        `removal of MCP server ${b.identityKind} '${b.identity}' requested for ${found.length} config entr${found.length === 1 ? "y" : "ies"} on ${devices} endpoint(s), awaiting a second administrator's approval (step-up ${su.method}) (ADR-0331)`,
        {
          ...facts,
          reason: scrubAuditText(b.reason),
          targets: found.length,
          devices,
          approvalId: approval!.id,
          approverUserId,
          argumentsDigest,
          expiresAt: removal!.expiresAt.toISOString(),
          stepUp: su.method,
          stepUpKind: stepUp.kind,
          ...(claim ? { idempotencyKey: true } : {}),
        },
      );
      return { removal: removal!, targets: found.length, devices };
    };
    let out: Refusal | { removal: EndpointAddonRemovalRow; targets: number; devices: number };
    if (!claim) {
      out = await db.transaction((tx) => work(tx as unknown as Db));
    } else {
      // a refusal throws, so the key's claim rolls back with it and the same key can be retried once it is fixed
      const outcome = await withIdempotencyKey(
        db,
        claim,
        async (t) => {
          const r = await work(t);
          if (isRefusal(r)) throw new RemovalRefused(r);
          return r;
        },
        (r) => ({ replayOf: r.removal.id, resolved: r.targets, devices: r.devices }),
      ).catch((e: unknown) => {
        if (e instanceof RemovalRefused) return { kind: "refused" as const, refusal: e.refusal };
        throw e;
      });
      if (outcome.kind === "replay") return replayed(outcome.body);
      if (outcome.kind === "conflict") return reply.status(outcome.status).send(outcome.body);
      out = outcome.kind === "refused" ? outcome.refusal : outcome.body;
    }
    // (set inside `work`, which TypeScript's narrowing cannot see)
    const refusedStepUp = stepUpRefusalAudit as Record<string, unknown> | null;
    if (refusedStepUp) {
      await audit(db, req, null, "endpoint-addon-removal-step-up-refused", "deny", `an endpoint add-on removal was refused: ${String(refusedStepUp.error)} (ADR-0331)`, refusedStepUp);
    }
    if (isRefusal(out)) return reply.status(out.status).send(out.body);
    const now = await databaseNow(db);
    // nothing is written for the targets until the approval: `resolved` is what the approver is asked to approve
    return reply.status(201).send({ removal: { ...removalView(out.removal, now), targets: emptyCounts() }, resolved: out.targets, devices: out.devices });
  });

  const removalsReader: ListReader<RemovalListRow> = {
    fetch: async (q) => {
      const rows = await db
        .select({ r: endpointAddonRemovals, _cursorAt: q.cursorAt })
        .from(endpointAddonRemovals)
        .where(q.where)
        .orderBy(...q.orderBy)
        .limit(q.limit)
        .offset(q.offset);
      const now = await databaseNow(db);
      const counts = await countsFor(db, rows.map((r) => r.r.id));
      return rows.map((r) => ({ ...removalView(r.r, now), targets: counts.get(r.r.id) ?? emptyCounts(), _cursorAt: r._cursorAt }));
    },
    countable: (where) => db.select({ one: sql`1` }).from(endpointAddonRemovals).where(where),
    idOf: (r) => r.id,
  };

  app.get("/v1/discovery/endpoint-addon-removals", async (req, reply) => {
    try {
      const q = (req.query ?? {}) as Record<string, unknown>;
      z.object({}).strict().parse(filterParams(q));
      const page = parseListPage(ADDON_REMOVALS_LIST, q);
      const [out, settings, signer] = await Promise.all([runListPage(db, ADDON_REMOVALS_LIST, removalsReader, undefined, page), loadDiscoverySettings(db), signerOf()]);
      // the posture an admin screen shows: whether removals are on, and whether a directive can be signed (and by which key)
      return reply.send({ ...out, enabled: settings.endpointAddonRemoval, signerConfigured: !!signer, signerKeyId: signer?.keyId ?? null });
    } catch (e) {
      if (e instanceof z.ZodError) return badRequest(reply, e);
      return sendListError(reply, e);
    }
  });

  const targetsReader: ListReader<TargetListRow> = {
    fetch: async (q) => {
      const rows = await db
        .select({
          t: endpointAddonRemovalTargets,
          deviceId: endpointAgentIdentities.deviceId,
          deviceUserPseudonym: endpointAgentIdentities.deviceUserPseudonym,
          devicePseudonym: endpointDevices.devicePseudonym,
          _cursorAt: q.cursorAt,
        })
        .from(endpointAddonRemovalTargets)
        .innerJoin(endpointAgentIdentities, eq(endpointAgentIdentities.identityId, endpointAddonRemovalTargets.identityId))
        .innerJoin(endpointDevices, eq(endpointDevices.id, endpointAgentIdentities.deviceId))
        .where(q.where)
        .orderBy(...q.orderBy)
        .limit(q.limit)
        .offset(q.offset);
      return rows.map(({ t, deviceId, deviceUserPseudonym, devicePseudonym, _cursorAt }) => ({
        id: t.id,
        deviceId,
        devicePseudonym,
        identityId: t.identityId,
        deviceUserPseudonym,
        provider: t.provider,
        config: { root: t.configRoot, path: t.configPath },
        serverName: t.serverName,
        status: t.status,
        code: t.code,
        notified: t.notified,
        deliveredAt: t.deliveredAt?.toISOString() ?? null,
        reportedAt: t.reportedAt?.toISOString() ?? null,
        _cursorAt,
      }));
    },
    countable: (where) =>
      db
        .select({ one: sql`1` })
        .from(endpointAddonRemovalTargets)
        .innerJoin(endpointAgentIdentities, eq(endpointAgentIdentities.identityId, endpointAddonRemovalTargets.identityId))
        .innerJoin(endpointDevices, eq(endpointDevices.id, endpointAgentIdentities.deviceId))
        .where(where),
    idOf: (r) => r.id,
  };

  app.get("/v1/discovery/endpoint-addon-removals/:id", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return reply.status(400).send({ error: "invalid_request", detail: "id must be a uuid" });
    const id = p.data.id.toLowerCase();
    try {
      const q = (req.query ?? {}) as Record<string, unknown>;
      const f = targetsFilter.parse(filterParams(q));
      const page = parseListPage(ADDON_REMOVAL_TARGETS_LIST, q);
      const [r] = await db.select().from(endpointAddonRemovals).where(eq(endpointAddonRemovals.id, id));
      if (!r) return reply.status(404).send({ error: "not_found", detail: "no such removal" });
      const where = and(eq(endpointAddonRemovalTargets.removalId, id), f.status ? eq(endpointAddonRemovalTargets.status, f.status) : undefined);
      const [targets, counts, now] = await Promise.all([runListPage(db, ADDON_REMOVAL_TARGETS_LIST, targetsReader, where, page), countsFor(db, [id]), databaseNow(db)]);
      return reply.send({ removal: { ...removalView(r, now), targets: counts.get(id) ?? emptyCounts() }, targets });
    } catch (e) {
      if (e instanceof z.ZodError) return badRequest(reply, e);
      return sendListError(reply, e);
    }
  });

  app.post("/v1/discovery/endpoint-addon-removals/:id/cancel", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return reply.status(400).send({ error: "invalid_request", detail: "id must be a uuid" });
    const b = z.object({}).strict().safeParse(req.body ?? {});
    if (!b.success) return badRequest(reply, b.error);
    const id = p.data.id.toLowerCase();
    // cancelling narrows, so it needs no step-up (ADR-0331 §3); the removal, its targets, its approval and the audit row
    // commit together. Only undelivered targets stop: a delivered directive may already have run on the device, so it
    // stays `delivered` and its real outcome is still recorded when the agent reports it.
    const out = await db.transaction(async (tx) => {
      const t = tx as unknown as Db;
      const [r] = await t.select().from(endpointAddonRemovals).where(eq(endpointAddonRemovals.id, id)).for("update");
      if (!r) return null;
      if (r.status === "cancelled") return { removal: r, cancelled: 0, alreadyCancelled: true };
      if (!ENDPOINT_ADDON_REMOVAL_MACHINE.sourcesOf("cancel").includes(r.status)) return { refusal: r.status };
      const stopped = await t
        .update(endpointAddonRemovalTargets)
        .set({ status: ENDPOINT_ADDON_TARGET_MACHINE.def.transitions.cancel.to })
        .where(and(eq(endpointAddonRemovalTargets.removalId, id), whereFrom(endpointAddonRemovalTargets.status, ENDPOINT_ADDON_TARGET_MACHINE, "cancel")))
        .returning({ id: endpointAddonRemovalTargets.id });
      const [stillOut] = await t
        .select({ n: sql<number>`count(*)::int` })
        .from(endpointAddonRemovalTargets)
        .where(and(eq(endpointAddonRemovalTargets.removalId, id), eq(endpointAddonRemovalTargets.status, "delivered")));
      const [cancelled] = await t
        .update(endpointAddonRemovals)
        .set({
          status: ENDPOINT_ADDON_REMOVAL_MACHINE.def.transitions.cancel.to,
          cancelledAt: sql`GREATEST(now(), ${endpointAddonRemovals.createdAt})`,
          cancelledBy: req.authCtx.userId ?? null,
        })
        .where(and(eq(endpointAddonRemovals.id, id), whereFrom(endpointAddonRemovals.status, ENDPOINT_ADDON_REMOVAL_MACHINE, "cancel")))
        .returning();
      // a removal still awaiting its decision: the queued approval is withdrawn, so nobody can approve it later
      const withdrawn = r.status === "awaiting_approval"
        ? await t.update(approvals).set({ status: "superseded" }).where(and(eq(approvals.id, r.approvalId), eq(approvals.status, "pending"))).returning({ id: approvals.id })
        : [];
      const awaitingOutcome = Number(stillOut?.n ?? 0);
      await audit(
        t,
        req,
        id,
        "endpoint-addon-removal-cancelled",
        "allow",
        `removal of MCP server ${r.identityKind} '${r.identity}' cancelled: ${stopped.length} undelivered target(s) stopped, ${awaitingOutcome} delivered target(s) still awaiting their outcome (ADR-0331)`,
        { from: r.status, stopped: stopped.length, awaitingOutcome, approvalWithdrawn: withdrawn.length > 0 },
      );
      return { removal: cancelled!, cancelled: stopped.length, alreadyCancelled: false };
    });
    if (out && "refusal" in out) {
      return reply.status(409).send({ error: "removal_not_cancellable", detail: `a removal that is ${out.refusal} cannot be cancelled`, lifecycle: ENDPOINT_ADDON_REMOVAL_MACHINE.describe(out.refusal as never) });
    }
    if (!out) return reply.status(404).send({ error: "not_found", detail: "no such removal" });
    const [counts, now] = await Promise.all([countsFor(db, [id]), databaseNow(db)]);
    return reply.send({ removal: { ...removalView(out.removal, now), targets: counts.get(id) ?? emptyCounts() }, cancelled: out.cancelled, alreadyCancelled: out.alreadyCancelled });
  });
}

// ---------------------------------------------------------------------------
// The decide path's two hooks (app.ts decideOneApprovalUnguarded), as ADR-0159's remediation
// ---------------------------------------------------------------------------

type DecideRefusal = { status: number; body: Record<string, unknown> };
type ApprovalLike = { id: string; userId: string; approverUserId: string; approverRoleId: string | null; argumentsDigest: string | null };

const removalOfApproval = (db: Db, approvalId: string) => db.select().from(endpointAddonRemovals).where(eq(endpointAddonRemovals.approvalId, approvalId));

/**
 * Before anything is written: the decider is not the requester (by any route: as the named approver, a delegate or an
 * admin override), is an active admin in the approval's pool, the dial is `normal` for an approval, and the decider
 * holds an `approval_decide` step-up bound to {approvalId, decision, argumentsDigest}. Only the HTTP decide route
 * carries the request a step-up needs, so bulk and ChatOps decisions of this kind are refused by name.
 */
export async function precheckEndpointAddonRemovalDecision(
  db: Db,
  approval: ApprovalLike,
  deciderUserId: string,
  decision: "approved" | "denied",
  req: FastifyRequest | undefined,
): Promise<DecideRefusal | null> {
  const [r] = await removalOfApproval(db, approval.id);
  if (!r) return null;
  if (r.createdBy === deciderUserId || approval.userId === deciderUserId) {
    return { status: 403, body: { error: "cannot_approve_own_endpoint_addon_removal", detail: "the decider asked for this removal; another administrator must decide it" } };
  }
  const [decider] = await db.select({ id: users.id }).from(users).where(and(eq(users.id, deciderUserId), eq(users.isAdmin, true), isNull(users.disabledAt)));
  const pool = await loadApprovalPool(db, { namedApproverUserId: approval.approverUserId, approverRoleId: approval.approverRoleId, callerUserId: approval.userId, asOf: requestedAtOf(approval.id) });
  if (!decider || !pool.members.includes(deciderUserId)) {
    return { status: 403, body: { error: "not_in_approval_pool", detail: "an MCP server removal is decided by the administrator it names (or their delegate), never by an override" } };
  }
  if (decision === "approved") {
    const mode = await loadExecutionMode(db);
    if (mode !== "normal") {
      const blocked = new ExternalEffectBlockedError("device_policy.sign_payload", mode);
      return { status: 409, body: { error: blocked.code, detail: `an MCP server removal cannot be approved while the execution mode is '${mode}'` } };
    }
  }
  if (!req) return { status: 403, body: { error: "step_up_required", actionKind: "approval_decide", methods: [], detail: "decide an MCP server removal from the approval itself, confirming it is you" } };
  if (!approval.argumentsDigest) return { status: 409, body: { error: "approval_unbound", detail: "this approval carries no arguments digest" } };
  // only looks here (the grant is spent inside the decision's transaction, with its writes)
  const su = await checkStepUp(db, req, endpointAddonRemovalDecideStepUp(approval.id, decision, approval.argumentsDigest), { spend: false });
  if (!su.ok) return { status: su.status, body: su.body };
  return null;
}

/** the approvals queue's label for each removal approval (stage id → "remove package '…' from N endpoint config(s)") */
export async function endpointAddonRemovalApprovalLabels(db: Db, stageIds: readonly (string | null)[]): Promise<Map<string, string>> {
  const ids = [...new Set(stageIds.filter((s): s is string => !!s?.startsWith(ENDPOINT_ADDON_REMOVAL_APPROVAL_PREFIX)).map((s) => s.slice(ENDPOINT_ADDON_REMOVAL_APPROVAL_PREFIX.length)))];
  const out = new Map<string, string>();
  if (ids.length === 0) return out;
  const rows = await db
    .select({ id: endpointAddonRemovals.id, kind: endpointAddonRemovals.identityKind, identity: endpointAddonRemovals.identity, version: endpointAddonRemovals.packageVersion, scope: endpointAddonRemovals.scopeKind })
    .from(endpointAddonRemovals)
    .where(inArray(endpointAddonRemovals.id, ids));
  for (const r of rows) {
    const where = r.scope === "recent" ? "every endpoint that recently reported it" : r.scope === "device" ? "one endpoint" : "the selected endpoints";
    out.set(`${ENDPOINT_ADDON_REMOVAL_APPROVAL_PREFIX}${r.id}`, `remove MCP server ${r.kind} '${r.identity}${r.version ? `@${r.version}` : ""}' from ${where}`);
  }
  return out;
}

/** the decision's own failure inside its transaction: the whole decision rolls back */
export class EndpointAddonRemovalDecideError extends Error {
  constructor(readonly statusCode: number, readonly code: string, message: string) {
    super(message);
    this.name = "EndpointAddonRemovalDecideError";
  }
}

/**
 * Inside the decision's transaction. The approver's grant is spent here, with the writes. Denied: the removal is
 * `denied`, nothing is sent. Approved: the targets are resolved again from the evidence and must give the approval's
 * arguments digest exactly; then they are written and the removal is `active` (its directives may be delivered).
 * Anything else (the endpoints changed, the switch is off) makes it `stale`: nothing is sent, a new request is needed.
 */
export async function applyEndpointAddonRemovalDecision(
  tx: Db,
  approval: ApprovalLike,
  decision: "approved" | "denied",
  deciderUserId: string,
  req: FastifyRequest | undefined,
): Promise<void> {
  const [r] = await tx.select().from(endpointAddonRemovals).where(eq(endpointAddonRemovals.approvalId, approval.id)).for("update");
  if (!r || r.status !== "awaiting_approval") return;
  if (!req || !approval.argumentsDigest) throw new EndpointAddonRemovalDecideError(403, "step_up_required", "an MCP server removal needs the approver's step-up");
  const su = await checkStepUp(tx, req, endpointAddonRemovalDecideStepUp(approval.id, decision, approval.argumentsDigest), { spend: true });
  if (!su.ok) throw new EndpointAddonRemovalDecideError(su.status, String(su.body.error ?? "step_up_required"), "the approver's step-up was not accepted");
  const record = (ruleId: string, effect: "allow" | "deny", reason: string, detail: Record<string, unknown>) =>
    tx.insert(auditLog).values({
      userId: deciderUserId,
      objectType: "endpoint_addon_removal",
      objectId: r.id,
      detail: { subsystem: "shadow-ai-discovery", adr: "0331", approvalId: approval.id, stepUp: su.method, ...detail },
      effect,
      ruleId,
      ruleChain: [],
      reason,
    });
  const move = (event: "approve" | "deny" | "go_stale") =>
    tx
      .update(endpointAddonRemovals)
      .set({ status: ENDPOINT_ADDON_REMOVAL_MACHINE.def.transitions[event].to })
      .where(and(eq(endpointAddonRemovals.id, r.id), whereFrom(endpointAddonRemovals.status, ENDPOINT_ADDON_REMOVAL_MACHINE, event)))
      .returning({ id: endpointAddonRemovals.id });
  const label = `${r.identityKind} '${r.identity}'`;
  if (decision === "denied") {
    await move("deny");
    await record("endpoint-addon-removal-denied", "deny", `removal of MCP server ${label} denied by the approver; nothing was sent (ADR-0331)`, {});
    return;
  }
  const deviceIds = (await tx.select({ d: endpointAddonRemovalDevices.deviceId }).from(endpointAddonRemovalDevices).where(eq(endpointAddonRemovalDevices.removalId, r.id)))
    .map((x) => x.d)
    .sort();
  const scope = scopeOfRow(r, deviceIds);
  const found = await resolveTargets(tx, { identityKind: r.identityKind as CreateRemovalRequest["identityKind"], identity: r.identity, packageVersion: r.packageVersion ?? undefined, serverName: r.serverName ?? undefined, scope });
  const [settings] = await tx.select({ on: discoverySettings.endpointAddonRemovalEnabled }).from(discoverySettings).where(eq(discoverySettings.id, 1)).for("share");
  const digest = removalArgumentsDigest(factsOfRow(r, deviceIds), found);
  const why = !settings?.on ? "switch_off" : found.length === 0 || found.length > ADDON_REMOVAL_MAX_TARGETS ? "no_targets" : digest !== approval.argumentsDigest ? "targets_changed" : null;
  if (why) {
    await move("go_stale");
    await record("endpoint-addon-removal-stale", "deny", `removal of MCP server ${label} was approved but not sent (${why}); a new request is needed (ADR-0331)`, { why, resolved: found.length });
    return;
  }
  await tx.insert(endpointAddonRemovalTargets).values(
    found.map((f) => ({
      removalId: r.id,
      identityId: f.identityId,
      signatureId: f.signatureId,
      provider: f.provider,
      configRoot: f.configRoot as (typeof ENDPOINT_ADDON_REMOVAL_ROOTS)[number],
      configPath: f.configPath,
      serverName: f.serverName,
    })),
  );
  await move("approve");
  const devices = new Set(found.map((f) => f.deviceId)).size;
  await record("endpoint-addon-removal-approved", "allow", `removal of MCP server ${label} approved for ${found.length} config entr${found.length === 1 ? "y" : "ies"} on ${devices} endpoint(s) (ADR-0331)`, {
    targets: found.length,
    devices,
    argumentsDigest: digest,
  });
}

// ---------------------------------------------------------------------------
// Agent routes (registered inside the endpoint agent scope of endpoint-agent-routes.ts)
// ---------------------------------------------------------------------------

export interface DirectiveRouteDeps {
  /** the calling agent, or null with the reply already sent (endpoint-agent-routes.ts) */
  agentOf(req: FastifyRequest, reply: FastifyReply): Promise<EndpointAgentContext | null>;
  /** an agent-route audit row (the scope's own, fixed fields only), written on `t` */
  audit(t: Db, sourceId: string, ruleId: string, effect: "allow" | "deny", reason: string, detail: Record<string, unknown>): Promise<unknown>;
  refuse(reply: FastifyReply, status: number, error: string): FastifyReply;
  /** the raw body as JSON, or undefined (never echoed) */
  jsonOf(body: unknown): unknown;
  /** an injected signer; undefined means the shared device-policy key (owner decision B4), resolved per read */
  signer: DirectiveSigner | null | undefined;
}

export function registerEndpointDirectiveRoutes(scope: FastifyInstance, db: Db, deps: DirectiveRouteDeps): void {
  // Owner answer (2026-11-15): this is the agent's one narrow, audited read of its device's flagged-asset list. It is
  // scoped to the calling agent's own identity on its own device (from its token, never a parameter), and EVERY call writes one audit row
  // with fixed fields only: {deviceId, identityId, served, outcome} and, when served, the target ids. There is no other
  // agent-side read of removals or targets.
  type ReadOutcome = "served" | "none" | "switch_off" | "signer_unavailable" | "execution_halted" | "execution_read_only" | "execution_requires_approval";
  const readAudit = (t: Db, agent: EndpointAgentContext, outcome: ReadOutcome, served: string[]) =>
    deps.audit(
      t,
      agent.sourceId,
      "endpoint-agent-directives-read",
      outcome === "signer_unavailable" || outcome.startsWith("execution_") ? "deny" : "allow",
      outcome === "signer_unavailable"
        ? "an endpoint agent request was refused: directive_signer_unavailable (ADR-0331)"
        : outcome.startsWith("execution_")
          ? `an endpoint agent's directive read served nothing: ${outcome}, the execution dial stops delivery (ADR-0331)`
        : `an endpoint agent read its device's removal directives: ${served.length} served (${outcome}) (ADR-0331)`,
      { deviceId: agent.deviceId, identityId: agent.identityId, served: served.length, outcome, ...(served.length ? { directiveIds: served } : {}) },
    );

  // RLS (ADR-0234): the removal tables admit an admin or `system_task`. The agent's two routes enter `system_task` for
  // their one read and one outcome write, and every query below is scoped to the calling agent's own identity.
  const asSystem = <T>(label: string, fn: () => Promise<T>) => runWithRlsSystem("system_task", `endpoint-addon-removal.${label}`, fn);

  scope.get(ENDPOINT_AGENT_PATHS.directives, async (req, reply) => {
    const agent = await deps.agentOf(req, reply);
    if (!agent) return reply;
    return asSystem("directives", async () => {
      // while the org switch is off nothing is delivered, pending directives included (ADR-0331 §2)
      if (!(await loadDiscoverySettings(db)).endpointAddonRemoval) {
        await readAudit(db, agent, "switch_off", []);
        return reply.send({ directives: [] });
      }
      // the execution dial: outside `normal` nothing is signed or delivered (read_only and halted serve an empty list;
      // a halt destroys nothing, ADR-0186 execution control principle 4, so the targets wait, undelivered)
      const mode = await loadExecutionMode(db);
      if (mode !== "normal") {
        await readAudit(db, agent, new ExternalEffectBlockedError("device_policy.sign_payload", mode).code as ReadOutcome, []);
        return reply.send({ directives: [] });
      }
      const due = await db
        .select({ t: endpointAddonRemovalTargets, r: endpointAddonRemovals })
        .from(endpointAddonRemovalTargets)
        .innerJoin(endpointAddonRemovals, eq(endpointAddonRemovals.id, endpointAddonRemovalTargets.removalId))
        .where(
          and(
            // only the calling identity's own targets: the paths are relative to that device user's home
            eq(endpointAddonRemovalTargets.identityId, agent.identityId),
            inArray(endpointAddonRemovalTargets.status, SERVABLE_TARGET_STATES),
            // only an approved removal is ever delivered
            eq(endpointAddonRemovals.status, "active"),
            gt(endpointAddonRemovals.expiresAt, sql`now()`),
          ),
        )
        .orderBy(asc(endpointAddonRemovals.createdAt), asc(endpointAddonRemovalTargets.id))
        .limit(DIRECTIVES_PER_SYNC);
      if (due.length === 0) {
        await readAudit(db, agent, "none", []);
        return reply.send({ directives: [] });
      }
      // the injected signer, or the shared device-policy key as it is configured now (a rotation applies at once)
      const signer = deps.signer !== undefined ? deps.signer : await resolveDirectiveSigner();
      if (!signer || !KEY_ID_SHAPE.test(signer.keyId)) {
        // no device-policy signer yet: an unsigned directive is never served (the agent refuses one anyway)
        await readAudit(db, agent, "signer_unavailable", []);
        return deps.refuse(reply, 503, "directive_signer_unavailable");
      }
      const ids = due.map((d) => d.t.id);
      // the external write: signing and the delivery mark, behind the barrier that re-reads the dial at the last moment
      let directives: Array<{ keyId: string; payload: string; signature: string }>;
      try {
        const issuedAt = await databaseNow(db);
        const payloads = due.map(({ t, r }) =>
          directiveBytes({
            directiveId: t.id,
            removalId: r.id,
            identityId: agent.identityId,
            issuedAt,
            notAfter: r.expiresAt,
            signatureId: t.signatureId,
            root: t.configRoot,
            path: t.configPath,
            serverName: t.serverName,
            identityKind: r.identityKind,
            identity: r.identity,
            packageVersion: r.packageVersion,
          }),
        );
        // each signature is the barrier's direct body: the dial is re-read immediately before every one
        const signed = await Promise.all(
          payloads.map(async (bytes) => directiveEnvelope(signer.keyId, bytes, await runExternalWrite(db, "device_policy.sign_payload", () => signer.signPayload(directiveSigningInput(bytes))))),
        );
        // the delivery mark and the read's audit row commit together
        await db.transaction(async (tx) => {
          const t = tx as unknown as Db;
          await t
            .update(endpointAddonRemovalTargets)
            .set({ status: ENDPOINT_ADDON_TARGET_MACHINE.def.transitions.deliver.to, deliveredAt: sql`now()` })
            .where(and(inArray(endpointAddonRemovalTargets.id, ids), whereFrom(endpointAddonRemovalTargets.status, ENDPOINT_ADDON_TARGET_MACHINE, "deliver")));
          await readAudit(t, agent, "served", ids);
        });
        directives = signed;
      } catch (e) {
        if (e instanceof ExternalEffectBlockedError) {
          await readAudit(db, agent, e.code as ReadOutcome, []);
          return reply.send({ directives: [] });
        }
        await readAudit(db, agent, "signer_unavailable", []);
        return deps.refuse(reply, 503, "directive_signer_unavailable");
      }
      return reply.send({ directives });
    });
  });

  scope.post(ENDPOINT_AGENT_PATHS.directiveOutcomes, { bodyLimit: OUTCOMES_BODY_LIMIT }, async (req, reply) => {
    const agent = await deps.agentOf(req, reply);
    if (!agent) return reply;
    const parsed = outcomesSchema.safeParse(deps.jsonOf(req.body));
    if (!parsed.success) {
      await deps.audit(db, agent.sourceId, "endpoint-agent-directive-outcomes-refused", "deny", "an endpoint agent request was refused: invalid_body (ADR-0331)", { code: "invalid_body", deviceId: agent.deviceId, identityId: agent.identityId });
      return deps.refuse(reply, 400, "invalid_body");
    }
    const items = parsed.data.outcomes.map((o) => ({ ...o, directiveId: o.directiveId.toLowerCase() }));
    const result = await asSystem("directive-outcomes", () => db.transaction(async (tx) => {
      const t = tx as unknown as Db;
      const rows = await t
        .select({ id: endpointAddonRemovalTargets.id, identityId: endpointAddonRemovalTargets.identityId, status: endpointAddonRemovalTargets.status, code: endpointAddonRemovalTargets.code })
        .from(endpointAddonRemovalTargets)
        .where(inArray(endpointAddonRemovalTargets.id, [...new Set(items.map((i) => i.directiveId))]))
        .for("update");
      const byId = new Map(rows.map((r) => [r.id, r]));
      const seen = new Set<string>();
      const accepted: Array<{ directiveId: string; outcome: string; code: string; notified: boolean; repeat: boolean }> = [];
      const refused: Array<{ directiveId: string; code: string }> = [];
      const refusedDetail: Array<{ directiveId: string; code: string; outcome: string; outcomeCode: string }> = [];
      const refuseItem = (i: (typeof items)[number], code: string) => {
        refused.push({ directiveId: i.directiveId, code });
        refusedDetail.push({ directiveId: i.directiveId, code, outcome: i.outcome, outcomeCode: i.code });
      };
      for (const i of items) {
        if (seen.has(i.directiveId)) {
          refuseItem(i, "duplicate_directive");
          continue;
        }
        seen.add(i.directiveId);
        if (!outcomeCodeValid(i.outcome, i.code)) {
          refuseItem(i, "code_mismatch");
          continue;
        }
        const row = byId.get(i.directiveId);
        if (!row) {
          refuseItem(i, "unknown_directive");
          continue;
        }
        // an outcome counts only from the identity the directive is bound to (another user's, or another device's)
        if (row.identityId !== agent.identityId) {
          refuseItem(i, "not_your_directive");
          continue;
        }
        // a cancelled removal's DELIVERED targets still take their outcome: the directive may already have run
        const event = OUTCOME_EVENT[i.outcome];
        if ((ENDPOINT_ADDON_TARGET_MACHINE.sourcesOf(event) as readonly string[]).includes(row.status)) {
          await t
            .update(endpointAddonRemovalTargets)
            .set({ status: ENDPOINT_ADDON_TARGET_MACHINE.def.transitions[event].to, code: i.code, notified: i.notified, reportedAt: sql`GREATEST(now(), ${endpointAddonRemovalTargets.deliveredAt})` })
            .where(and(eq(endpointAddonRemovalTargets.id, row.id), whereFrom(endpointAddonRemovalTargets.status, ENDPOINT_ADDON_TARGET_MACHINE, event)));
          accepted.push({ directiveId: row.id, outcome: i.outcome, code: i.code, notified: i.notified, repeat: false });
        } else if (row.status === i.outcome && row.code === i.code) {
          // final already, with this same outcome: a retry of a post whose answer was lost
          accepted.push({ directiveId: row.id, outcome: i.outcome, code: i.code, notified: i.notified, repeat: true });
        } else if (row.status === "pending") {
          refuseItem(i, "not_delivered");
        } else if (row.status === "cancelled") {
          refuseItem(i, "directive_cancelled");
        } else {
          refuseItem(i, "outcome_conflict");
        }
      }
      const fresh = accepted.filter((a) => !a.repeat);
      if (accepted.length > 0) {
        await deps.audit(t, agent.sourceId, "endpoint-agent-directive-outcomes-recorded", "allow", `an endpoint agent reported ${fresh.length} add-on removal outcome(s) (${accepted.length - fresh.length} repeated) (ADR-0331)`, {
          deviceId: agent.deviceId,
          identityId: agent.identityId,
          outcomes: accepted,
        });
      }
      if (refused.length > 0) {
        // the refused outcomes are kept as evidence (closed vocabulary only), never applied
        await deps.audit(t, agent.sourceId, "endpoint-agent-directive-outcomes-refused", "deny", `an endpoint agent reported ${refused.length} add-on removal outcome(s) that were refused (ADR-0331)`, {
          deviceId: agent.deviceId,
          identityId: agent.identityId,
          refused: refusedDetail,
        });
      }
      return { accepted: accepted.length, refused };
    }));
    return reply.send(result);
  });
}
