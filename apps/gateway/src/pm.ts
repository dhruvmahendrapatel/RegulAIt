import type { FastifyInstance } from "fastify";
import {
  and,
  approvals,
  asc,
  auditLog,
  decisions,
  desc,
  eq,
  inArray,
  isNull,
  orchestrationRuns,
  orgSettings,
  pmConnections,
  pmLinks,
  pmSyncEvents,
  pmWebhookDeliveries,
  pmWorkTriggers,
  runAsPrincipalStepIfScoped,
  sql,
  users,
  workflowInstances,
  type Db,
} from "@regulait/db";
import {
  PmProviderError,
  inboundDeliveryKey,
  mappingFor,
  parseInboundWebhook,
  resolveApprovalAction,
  resolveDecisionAction,
  pmDefaultBaseUrl,
  resolvePmProvider,
  resolveStatus,
  resolveTaskFields,
  type PmProvider,
  type NormalizedInboundEvent,
} from "@regulait/pm-provider";
import { ExternalEffectBlockedError, runExternalWrite } from "./external-effects.js";
import type { RunState, TaskGraph } from "@regulait/orchestration-kernel";
import type { WorkflowDefinition } from "@regulait/workflow-kernel";
import {
  createDecisionSchema,
  createPmConnectionSchema,
  pmSyncSchema,
  replaceConnectionTokenSchema,
  rotatePmWebhookSecretSchema,
  updatePmConnectionSchema,
} from "@regulait/shared";
import { refuseIfExpansionBlocked } from "./licensing.js";
import { decryptSecret, encryptSecret } from "./secrets.js";
import { requireStepUp } from "./step-up.js";
import { connectionMoveStepUp, connectionTokenStepUp, TOKEN_REQUIRED_FOR_MOVE } from "./integration-lifecycle.js";
import {
  ConnectionEgressBlockedError,
  guardConnectionCall,
  refuseConnectionEgressWrite,
} from "./connection-egress.js";
// ADR-0062 — the compiled PM endpoint, adjudicated under a strict posture.
import {
  auditCompiledDefaultDenied,
  CompiledDefaultEgressBlockedError,
  decideCompiledDefault,
  loadCompiledEgressContext,
} from "./compiled-egress.js";
import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import { errMessage } from "./err-serializer.js";
import { redactLogText } from "./gateway-logger.js";

/** N8 S4 — a provider's refusal text embeds the provider's own response body,
 * which can echo the work-item payload we sent: it is bounded and scrubbed
 * before it is stored in an audit row or returned */
export const PROVIDER_TEXT_MAX = 300;
export function providerErrorText(err: PmProviderError): string {
  return redactLogText(err.message).slice(0, PROVIDER_TEXT_MAX);
}

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

const runIdParam = z.object({ runId: z.string().uuid() });

/** the audit actor when a bootstrap credential (no user) acts */
const SYSTEM_IDENTITY = "00000000-0000-0000-0000-000000000000";

const CONNECTION_COLUMNS = {
  id: pmConnections.id,
  name: pmConnections.name,
  provider: pmConnections.provider,
  baseUrl: pmConnections.baseUrl,
  project: pmConnections.project,
  mapping: pmConnections.mapping,
  apiVersion: pmConnections.apiVersion,
  driftResolution: pmConnections.driftResolution,
  /** ADR-0207 (G6): while a rotation's grace window is open (database clock), when the previous webhook secret stops
   * being accepted; null otherwise */
  previousSecretValidUntil: sql<Date | null>`CASE WHEN ${pmConnections.previousWebhookSecretValidUntil} > now() THEN ${pmConnections.previousWebhookSecretValidUntil} END`.mapWith(
    pmConnections.previousWebhookSecretValidUntil,
  ),
  createdAt: pmConnections.createdAt,
};

/** ADR-0207 (G6): how long the previous webhook secret is still accepted after a rotation */
export const PM_WEBHOOK_SECRET_OVERLAP_HOURS = 24;
/** a fresh per-connection webhook secret (ADR-0010): shown once, stored as a hash and an envelope */
const mintWebhookSecret = () => `rglwh_${randomBytes(24).toString("hex")}`;

/**
 * ADR-0034 amendment #2 — EVERY PM PROVIDER RESOLUTION GOES THROUGH THE EGRESS
 * GUARD.
 *
 * `pm_connections.baseUrl` is admin-typed (the SPA exposes the field) and is
 * the root every Jira/ADO/Linear/Asana/monday call is issued against — and for
 * `generic_webhook` it is a URL this gateway **POSTs work-item content to**, so
 * it is an exfiltration channel as well as an SSRF one. This function is the
 * single chokepoint through which all seven call sites in this file resolve a
 * provider, so guarding it here guards the outbound path once rather than
 * seven times.
 *
 * It is async now, and it can throw `ConnectionEgressBlockedError`. The two
 * `pm-sync` endpoints turn that into a real 403; every other site already sits
 * inside a `try` that surfaces the failure to the caller (a mirror reports
 * `{ok:false,error}` and the link's `lastSyncedAt` stays visibly stale) — in
 * all cases nothing leaves the box.
 *
 * A null `baseUrl` (mock, and Linear/Asana/monday on their vendor defaults) is
 * unchecked and gets the global fetch: nobody can type a compiled endpoint.
 *
 * ── AMENDED BY ADR-0062 (2026-08-03) ─────────────────────────────────────────
 * The last paragraph holds under the default (`hosted`) posture and only there.
 * Under a strict posture — an air-gapped deployment, or an org that opted in —
 * the compiled Linear/Asana/monday endpoint is adjudicated against the SAME
 * `egress_allow_hosts` table, and a refusal throws
 * `CompiledDefaultEgressBlockedError`, which both pm-sync endpoints turn into
 * the same honest 403 the guarded path produces.
 */
export async function providerFor(
  db: Db,
  conn: {
    id: string;
    name: string;
    provider: (typeof pmConnections.$inferSelect)["provider"];
    baseUrl: string | null;
    apiVersion: number | null;
    tokenCiphertext: string;
  },
  dataKey: string,
  ctx: { userId?: string | null; detail?: Record<string, unknown> } = {},
) {
  let pmFetch: typeof fetch | undefined;
  if (conn.baseUrl) {
    pmFetch = (
      await guardConnectionCall(db, {
        surface: "pm_connection",
        baseUrl: conn.baseUrl,
        userId: ctx.userId ?? null,
        objectId: conn.id,
        label: `pm connection '${conn.name}' (${conn.provider})`,
        detail: { connection: conn.name, provider: conn.provider, ...(ctx.detail ?? {}) },
      })
    ).fetchImpl;
  } else {
    // ADR-0062 — the compiled PM endpoint (api.linear.app, app.asana.com,
    // api.monday.com). Under a strict posture the host must be in the same
    // egress allow-list. The refusal throws, exactly like the guarded path's
    // does, so the two PM-sync endpoints that already map
    // `ConnectionEgressBlockedError` to a 403 get an equivalent honest failure
    // and every other caller sees the same shape it sees today.
    const { posture, allowList } = await loadCompiledEgressContext(db);
    const compiled = decideCompiledDefault({
      posture,
      surface: "pm_connection",
      kind: conn.provider,
      defaultBaseUrl: pmDefaultBaseUrl(conn.provider),
      allowList,
    });
    if (!compiled.ok) {
      await auditCompiledDefaultDenied(db, {
        userId: ctx.userId ?? null,
        surface: "pm_connection",
        objectId: conn.id,
        kind: conn.provider,
        decision: compiled,
        posture,
        detail: { connection: conn.name, ...(ctx.detail ?? {}) },
      });
      throw new CompiledDefaultEgressBlockedError("pm_connection", compiled);
    }
  }
  const provider = resolvePmProvider(
    {
      provider: conn.provider,
      token: decryptSecret(dataKey, conn.tokenCiphertext),
      baseUrl: conn.baseUrl,
      apiVersion: conn.apiVersion,
    },
    pmFetch as unknown as Parameters<typeof resolvePmProvider>[1],
  );
  // A new PM method fails typecheck until this final-call wrapper classifies it.
  return {
    kind: provider.kind,
    getWorkItem: (...args) => provider.getWorkItem(...args),
    // ADR-0289: a read, like getWorkItem (the generic contract's work_item.list is a POST that changes nothing)
    // an adapter without a listing answers 501, which the importer refuses by name (never an empty import)
    listWorkItems: (project: string, page: { cursor?: string | undefined; limit: number }) =>
      provider.listWorkItems
        ? provider.listWorkItems(project, page)
        : Promise.reject(new PmProviderError(`the ${provider.kind} adapter cannot list a project's work items`, 501)),
    createWorkItem: (...args) => runExternalWrite(db, "pm.create_work_item", () => provider.createWorkItem(...args)),
    updateFields: (...args) => runExternalWrite(db, "pm.update_fields", () => provider.updateFields(...args)),
    transitionState: (...args) => runExternalWrite(db, "pm.transition_state", () => provider.transitionState(...args)),
    addComment: (...args) => runExternalWrite(db, "pm.add_comment", () => provider.addComment(...args)),
  } satisfies PmProvider;
}

/** §3/§5 outbound mirror: RegulAIt owns node status (it owns the state
 * machine), so status changes flow out through the mapping's statusMap. An
 * unmapped status is skipped, never invented; a provider failure is surfaced
 * to the caller and never fails the run event itself. Returns null when there
 * is nothing to mirror. */
async function mirrorNodeStatusInScope(
  db: Db,
  dataKey: string | undefined,
  runId: string,
  nodeId: string,
  nodeStatus: string,
  actorUserId: string,
): Promise<{ ok: boolean; state?: string; error?: string } | null> {
  // Orphaned links (item deleted in the tool, or unrepairable at sync time)
  // are dead: mirrors skip them rather than writing into the void.
  // ADR-0107 (F01): `pm_links_conn_obj_node_uq` is UNIQUE on
  // (connection_id, object_type, object_id, node_id) — CONNECTION FIRST. This
  // predicate does not name a connection, and pillar 8 is explicitly
  // multi-provider, so one run node linked in both Azure DevOps and Jira has
  // TWO rows here. Unordered, which external system received the mirrored
  // state was arbitrary. Oldest link wins: the first tool this object was
  // linked into is the one that has been tracking it, and `id` totalises the
  // order. (Mirroring into every link is a behaviour change, not a
  // determinism fix — see the ADR.)
  const [link] = await db
    .select()
    .from(pmLinks)
    .where(
      and(
        eq(pmLinks.objectType, "run_node"),
        eq(pmLinks.objectId, runId),
        eq(pmLinks.nodeId, nodeId),
        isNull(pmLinks.orphanedAt),
      ),
    )
    .orderBy(asc(pmLinks.createdAt), asc(pmLinks.id))
    .limit(1);
  if (!link || !dataKey) return null;
  const [conn] = await db.select().from(pmConnections).where(eq(pmConnections.id, link.connectionId));
  if (!conn) return null;
  const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
  const state = resolveStatus(mapping, nodeStatus);
  if (state === null) return null;
  try {
    const provider = await providerFor(db, conn, dataKey, {
      userId: actorUserId,
      detail: { op: "mirror_node_status", runId, nodeId },
    });
    await provider.transitionState(conn.project, link.externalId, state);
    await db.update(pmLinks).set({ lastSyncedAt: new Date() }).where(eq(pmLinks.id, link.id));
    await db.insert(auditLog).values({
      userId: actorUserId,
      objectType: "pm_work_item",
      objectId: runId,
      detail: { nodeId, externalId: link.externalId, state, connection: conn.name },
      effect: "allow",
      ruleId: "pm-status-mirrored",
      ruleChain: [],
      reason: `node '${nodeId}' status '${nodeStatus}' mirrored to PM state '${state}'`,
    });
    return { ok: true, state };
  } catch (err) {
    // §3 "never drift silently": the failure is returned to the caller and
    // the link's lastSyncedAt stays stale — visible, not hidden.
    return { ok: false, error: errMessage(err) };
  }
}

/** §5: mirror a decided sign-off onto the linked work item — a status
 * transition when the mapping names one for this stage, a comment otherwise
 * (never a silent drop). Strictly a mirror of the ONE approvals queue: the
 * decision is already made and recorded; a mirror failure never unwinds it. */
async function mirrorApprovalDecisionInScope(
  db: Db,
  dataKey: string | undefined,
  approvalRow: {
    objectType: string;
    instanceId: string | null;
    runId: string | null;
    stageId: string | null;
    status: string;
    decisionReason: string | null;
  },
  deciderUserId: string,
): Promise<{ ok: boolean; action?: string; error?: string } | null> {
  if (!dataKey || !approvalRow.stageId) return null;
  // O8 (ADR-0027): a RUN BUDGET-CAP escalation decision mirrors too — onto
  // the RUN-LEVEL PARENT work item (which exists for exactly this), always
  // as a COMMENT: a budget sanction is not a stage outcome, so it must never
  // enter a customer's "Approved" state. Both directions (approved AND
  // denied) mirror — decide-hook parity with sign-offs.
  const isBudgetEscalation =
    approvalRow.objectType === "run" &&
    (approvalRow.stageId.startsWith("__budget__") ||
      approvalRow.stageId.startsWith("__nodebudget__"));
  let linkWhere;
  if (approvalRow.objectType === "workflow" && approvalRow.instanceId) {
    // ADR-0356 PR 2: an instance a PM trigger started is told through the idempotent write-back (pm-write-back.ts),
    // which carries this mirror's behaviour; mirroring here as well would tell the item twice
    const [triggered] = await db
      .select({ id: pmWorkTriggers.id })
      .from(pmWorkTriggers)
      .where(eq(pmWorkTriggers.instanceId, approvalRow.instanceId))
      .limit(1);
    if (triggered) return null;
    linkWhere = and(
      eq(pmLinks.objectType, "workflow_instance"),
      eq(pmLinks.objectId, approvalRow.instanceId),
      isNull(pmLinks.nodeId),
      isNull(pmLinks.orphanedAt),
    );
  } else if (isBudgetEscalation && approvalRow.runId) {
    linkWhere = and(
      eq(pmLinks.objectType, "run"),
      eq(pmLinks.objectId, approvalRow.runId),
      isNull(pmLinks.orphanedAt),
    );
  } else if (approvalRow.objectType === "run" && approvalRow.runId) {
    linkWhere = and(
      eq(pmLinks.objectType, "run_node"),
      eq(pmLinks.objectId, approvalRow.runId),
      eq(pmLinks.nodeId, approvalRow.stageId),
      isNull(pmLinks.orphanedAt),
    );
  } else {
    return null;
  }
  // ADR-0107 (F01): same connection-blind predicate as `mirrorNodeStatus`; see
  // the note there. Oldest link wins, deterministically.
  const [link] = await db
    .select()
    .from(pmLinks)
    .where(linkWhere)
    .orderBy(asc(pmLinks.createdAt), asc(pmLinks.id))
    .limit(1);
  if (!link) return null;
  const [conn] = await db.select().from(pmConnections).where(eq(pmConnections.id, link.connectionId));
  if (!conn) return null;
  const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
  // Sign-off decisions only transition on approval; a denial is always a
  // comment — a customer's "Approved" state must never be entered on a deny.
  // O8: a budget escalation is ALWAYS a comment (never a transition) — a
  // spend sanction is a first-class linked record, not a stage state.
  const action =
    approvalRow.status === "approved" && !isBudgetEscalation
      ? resolveApprovalAction(mapping, approvalRow.stageId)
      : ({ kind: "comment" } as const);
  try {
    const provider = await providerFor(db, conn, dataKey, {
      userId: deciderUserId,
      detail: { op: "mirror_approval_decision", stageId: approvalRow.stageId },
    });
    const [decider] = await db.select({ email: users.email }).from(users).where(eq(users.id, deciderUserId));
    const nodeRef = isBudgetEscalation ? approvalRow.stageId.split(":")[1] : null;
    const note = isBudgetEscalation
      ? `[RegulAIt] budget-cap escalation${nodeRef ? ` (node '${nodeRef}')` : ""} ${approvalRow.status === "approved" ? "SANCTIONED — another attempt may run" : "DENIED — the run stays capped"} by ${decider?.email ?? deciderUserId}` +
        (approvalRow.decisionReason ? `: ${approvalRow.decisionReason}` : "")
      : `[RegulAIt] sign-off '${approvalRow.stageId}' ${approvalRow.status} by ${decider?.email ?? deciderUserId}` +
        (approvalRow.decisionReason ? `: ${approvalRow.decisionReason}` : "");
    if (action.kind === "transition") {
      await provider.transitionState(conn.project, link.externalId, action.state);
    }
    await provider.addComment(conn.project, link.externalId, note);
    await db.update(pmLinks).set({ lastSyncedAt: new Date() }).where(eq(pmLinks.id, link.id));
    await db.insert(auditLog).values({
      userId: deciderUserId,
      objectType: "pm_work_item",
      objectId: approvalRow.instanceId ?? approvalRow.runId,
      detail: {
        stageId: approvalRow.stageId,
        externalId: link.externalId,
        decision: approvalRow.status,
        action: action.kind,
        ...(action.kind === "transition" ? { state: action.state } : {}),
      },
      effect: "allow",
      ruleId: isBudgetEscalation ? "pm-budget-decision-mirrored" : "pm-approval-mirrored",
      ruleChain: [],
      reason: isBudgetEscalation
        ? `budget-cap escalation decision (${approvalRow.status}) mirrored as a comment on the run's parent work item`
        : `sign-off '${approvalRow.stageId}' (${approvalRow.status}) mirrored as ${action.kind}`,
    });
    return { ok: true, action: action.kind };
  } catch (err) {
    return { ok: false, error: errMessage(err) };
  }
}

/**
 * ADR-0234 PM follow-up: the pm_sync principal step for the PM-table statements of a non-admin route, one statement at
 * a time. The route's other statements (its run or instance, decisions, users, audit_log, the egress guard) run as the
 * plain request principal, so row-level security, not only the route's own predicate, still bounds them, and no
 * `pm_connections` row is visible outside the statements that read one.
 */
const pmStatements = (path: string) => <T>(statement: () => T): T => asPmSync(path, statement);

/** ADR-0356: what the webhook route hands a verified, recorded delivery to for its trigger signals (pm-triggers.ts's
 * handlePmTriggers, injected by app.ts so this file does not import it: no import cycle) */
export type PmTriggerHandler = (
  conn: typeof pmConnections.$inferSelect,
  delivery: { rawBody: string; query: Record<string, string | undefined>; contentSha256: string },
) => Promise<unknown[]>;

export function registerPmRoutes(app: FastifyInstance, db: Db, opts: { dataKey?: string; triggers?: PmTriggerHandler }) {
  // Read-only widening for the PM strip's GETs, mirroring loadRunFor /
  // loadInstanceFor: the named approver of a PENDING approval on a run or
  // workflow instance may read its links/decisions (200 with [] when there is
  // nothing) — they can already read the object itself, and a guaranteed 404
  // under their cross-read was pure console noise. Every write keeps the
  // admin/initiator gate.
  const isPendingApproverOn = async (
    userId: string | null,
    ref: { runId?: string; instanceId?: string },
  ): Promise<boolean> => {
    if (!userId) return false;
    const scope = ref.runId
      ? eq(approvals.runId, ref.runId)
      : eq(approvals.instanceId, ref.instanceId!);
    const [naming] = await db
      .select({ id: approvals.id })
      .from(approvals)
      .where(
        and(scope, eq(approvals.approverUserId, userId), eq(approvals.status, "pending")),
      )
      .limit(1);
    return Boolean(naming);
  };

  app.post("/v1/pm/connections", async (req, reply) => {
    const body = createPmConnectionSchema.parse(req.body);
    // ADR-0052 — THE EXPANSION GATE (inventory: `pm_connection.create`, "a new
    // integrated system is a wider footprint"). Refused once the license has
    // lapsed past its grace window; permitted in every other state including
    // absent (no tier flag in the §4 matrix covers PM connections — recorded
    // in the ADR amendment rather than invented). Syncing through a
    // connection that already exists is committed footprint and stays open.
    const licenseRefusal = await refuseIfExpansionBlocked(db, {
      actorUserId: req.authCtx.userId ?? null,
      objectType: "pm_connection",
      what: `creating PM connection '${body.name}'`,
    });
    if (licenseRefusal) return reply.status(licenseRefusal.status).send(licenseRefusal.body);
    if (!opts.dataKey) {
      return reply.status(503).send({ error: "pm_connections_require_data_key" });
    }
    // Validate the mapping override (or confirm a default exists) and the
    // provider up front — a connection that can never resolve is a 422 now,
    // not a surprise at sync time.
    try {
      mappingFor(body.provider, body.mapping);
      resolvePmProvider({
        provider: body.provider,
        token: body.token,
        baseUrl: body.baseUrl ?? null,
        apiVersion: body.apiVersion ?? null,
      });
    } catch (err) {
      if (err instanceof PmProviderError) {
        return reply.status(422).send({ error: "unsupported_pm_provider", detail: err.message });
      }
      throw err; // zod mapping errors → 400 via the app error handler
    }
    // ADR-0034 amendment #2 — the earliest honest failure for a PM endpoint.
    // NOT a substitute for the per-call check in providerFor: this is so an
    // IMDS/collector URL is a 400 at the moment an admin types it in the SPA.
    if (body.baseUrl) {
      const refusal = await refuseConnectionEgressWrite(db, {
        surface: "pm_connection",
        baseUrl: body.baseUrl,
        userId: req.authCtx.userId ?? null,
        phase: "pm_connection_write",
        label: `pm connection '${body.name}' baseUrl`,
        detail: { name: body.name, provider: body.provider },
      });
      if (refusal) return reply.status(400).send(refusal);
    }
    // ADR-0010: per-connection webhook secret — plaintext returned exactly
    // once. The hash is stored for the legacy shared-secret-header check;
    // an AES-256-GCM ciphertext is stored alongside because provider-native
    // verification (linear/asana HMAC signatures, generic's signed envelope)
    // must re-derive MACs from the secret itself — a hash cannot key an HMAC.
    const webhookSecret = mintWebhookSecret();
    const dataKey = opts.dataKey;
    // #453 follow-up: the creation is on the record in the same transaction as the row, as the delete is
    const row = await db.transaction(async (tx) => {
      const [created] = await tx
        .insert(pmConnections)
        .values({
          name: body.name,
          provider: body.provider,
          baseUrl: body.baseUrl ?? null,
          project: body.project,
          tokenCiphertext: encryptSecret(dataKey, body.token),
          mapping: body.mapping ?? null,
          apiVersion: body.apiVersion ?? null,
          webhookSecretHash: sha256(webhookSecret),
          webhookSecretCiphertext: encryptSecret(dataKey, webhookSecret),
          // O7 (ADR-0027): drift policy — manual (today) unless the admin chose
          driftResolution: body.driftResolution ?? "manual",
        })
        .returning(CONNECTION_COLUMNS);
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? SYSTEM_IDENTITY,
        objectType: "pm_connection",
        objectId: created!.id,
        detail: { phase: "created", name: body.name, provider: body.provider, project: body.project, baseUrl: body.baseUrl ?? null },
        effect: "allow",
        ruleId: "pm-connection-created",
        ruleChain: [],
        reason: `PM connection '${body.name}' (${body.provider}) created`,
      });
      return created!;
    });
    return reply.status(201).send({ ...row, webhookSecret });
  });

  app.get("/v1/pm/connections", async () => ({
    connections: await db.select(CONNECTION_COLUMNS).from(pmConnections),
  }));

  // #453: a connection holding a wrong token is replaced by deleting it and creating it again. Deleting cascades to the
  // connection's work-item links and inbound sync events, and clears it as the alert-ticket connection (the schema's
  // FKs), so the audit row, written in the same transaction, records what went with it. Re-creating mints a new
  // inbound webhook secret, which must be registered again in the PM tool. Deleting only removes access: no step-up.
  app.delete("/v1/pm/connections/:name", async (req, reply) => {
    const { name } = z.object({ name: z.string().min(1) }).parse(req.params);
    const removed = await db.transaction(async (tx) => {
      const [conn] = await tx
        .select({ id: pmConnections.id, provider: pmConnections.provider, project: pmConnections.project })
        .from(pmConnections)
        .where(eq(pmConnections.name, name))
        .for("update");
      if (!conn) return null;
      const [links] = await tx.select({ n: sql<number>`count(*)::int` }).from(pmLinks).where(eq(pmLinks.connectionId, conn.id));
      const [events] = await tx
        .select({ n: sql<number>`count(*)::int` })
        .from(pmSyncEvents)
        .where(eq(pmSyncEvents.connectionId, conn.id));
      const alertTicket = await tx
        .select({ id: orgSettings.id })
        .from(orgSettings)
        .where(eq(orgSettings.alertTicketConnectionId, conn.id));
      await tx.delete(pmConnections).where(eq(pmConnections.id, conn.id));
      const cascade = { links: links?.n ?? 0, syncEvents: events?.n ?? 0, alertTicketConnectionCleared: alertTicket.length > 0 };
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? SYSTEM_IDENTITY,
        objectType: "pm_connection",
        objectId: conn.id,
        detail: { phase: "removed", name, provider: conn.provider, project: conn.project, ...cascade },
        effect: "allow",
        ruleId: "pm-connection-removed",
        ruleChain: [],
        reason: `PM connection '${name}' (${conn.provider}) removed with ${cascade.links} work-item link(s)`,
      });
      return cascade;
    });
    if (!removed) return reply.status(404).send({ error: "unknown_connection" });
    return { removed: true, ...removed };
  });

  // ADR-0207 (G6): edit a connection, replace its token and rotate its webhook secret. The name is part of the webhook
  // address and the provider decides the adapter, so neither can change. A new base URL is adjudicated by the egress
  // guard again, as on create; a rotation only tightens, so it needs no step-up. Review of #605: a base URL change
  // would send the stored token to another host, so it needs the new host's token in the same request (the stored one
  // is replaced, never sent there) and a `settings_relax` step-up bound to the connection and both URLs; replacing the
  // token needs one bound to the connection. Each change is audited in the same transaction as its write, and no
  // response ever carries the token.
  const pmName = z.object({ name: z.string().min(1).max(256) });
  app.patch("/v1/pm/connections/:name", async (req, reply) => {
    const { name } = pmName.parse(req.params);
    const parsedBody = updatePmConnectionSchema.safeParse(req.body);
    // the body may hold a token, and a zod issue list could echo it: the messages only, never the values
    if (!parsedBody.success) return reply.status(400).send({ error: "invalid_request", detail: parsedBody.error.issues.map((i) => i.message).join("; ") });
    const body = parsedBody.data;
    if (!opts.dataKey) return reply.status(503).send({ error: "pm_connections_require_data_key" });
    const [before] = await db.select().from(pmConnections).where(eq(pmConnections.name, name));
    if (!before) return reply.status(404).send({ error: "unknown_connection" });
    const moves = body.baseUrl !== undefined && body.baseUrl !== before.baseUrl;
    if (moves && body.token === undefined) return reply.status(422).send(TOKEN_REQUIRED_FOR_MOVE);
    if (!moves && body.token !== undefined) {
      return reply.status(400).send({ error: "invalid_request", detail: "the base URL is unchanged: replace the token with POST /v1/pm/connections/:name/token" });
    }
    if (body.apiVersion != null && before.provider !== "jira") {
      return reply.status(400).send({ error: "invalid_request", detail: "apiVersion only applies to jira connections" });
    }
    const next = {
      project: body.project ?? before.project,
      baseUrl: body.baseUrl === undefined ? before.baseUrl : body.baseUrl,
      apiVersion: body.apiVersion === undefined ? before.apiVersion : body.apiVersion,
      driftResolution: body.driftResolution ?? before.driftResolution,
    };
    // the edited connection must still resolve, exactly as a new one must
    try {
      resolvePmProvider({ provider: before.provider, token: moves && body.token !== undefined ? body.token : decryptSecret(opts.dataKey, before.tokenCiphertext), baseUrl: next.baseUrl, apiVersion: next.apiVersion });
    } catch (err) {
      if (err instanceof PmProviderError) return reply.status(422).send({ error: "unsupported_pm_provider", detail: err.message });
      throw err;
    }
    if (next.baseUrl && next.baseUrl !== before.baseUrl) {
      const refusal = await refuseConnectionEgressWrite(db, {
        surface: "pm_connection",
        baseUrl: next.baseUrl,
        userId: req.authCtx.userId ?? null,
        phase: "pm_connection_write",
        label: `pm connection '${name}' baseUrl`,
        detail: { name, provider: before.provider },
      });
      if (refusal) return reply.status(400).send(refusal);
    }
    const fields = ["project", "baseUrl", "apiVersion", "driftResolution"] as const;
    const changed = fields.filter((f) => next[f] !== before[f]);
    if (changed.length === 0) {
      const [row] = await db.select(CONNECTION_COLUMNS).from(pmConnections).where(eq(pmConnections.id, before.id));
      return row;
    }
    let stepUp: string | null = null;
    if (moves) {
      const su = await requireStepUp(db, req, reply, connectionMoveStepUp("pm_connection", before.id, before.baseUrl, next.baseUrl));
      if (!su.ok) return reply;
      stepUp = su.method;
    }
    const dataKey = opts.dataKey;
    const row = await db.transaction(async (tx) => {
      const [r] = await tx
        .update(pmConnections)
        .set({ ...next, ...(moves && body.token !== undefined ? { tokenCiphertext: encryptSecret(dataKey, body.token) } : {}) })
        // compare-and-set on every field the audit row reports as "from"
        .where(
          and(
            eq(pmConnections.id, before.id),
            eq(pmConnections.project, before.project),
            sql`${pmConnections.baseUrl} IS NOT DISTINCT FROM ${before.baseUrl}`,
            sql`${pmConnections.apiVersion} IS NOT DISTINCT FROM ${before.apiVersion}`,
            eq(pmConnections.driftResolution, before.driftResolution),
          ),
        )
        .returning(CONNECTION_COLUMNS);
      if (!r) return null;
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? SYSTEM_IDENTITY,
        objectType: "pm_connection",
        objectId: before.id,
        detail: {
          phase: "updated",
          name,
          provider: before.provider,
          from: Object.fromEntries(changed.map((f) => [f, before[f]])),
          to: Object.fromEntries(changed.map((f) => [f, next[f]])),
          ...(moves ? { tokenReplaced: true, stepUp } : {}),
        },
        effect: "allow",
        ruleId: "pm-connection-updated",
        ruleChain: [],
        reason:
          `PM connection '${name}' updated: ${changed.join(", ")}` +
          (moves ? "; the token was replaced with the new host's (the previous one was never sent there)" : ""),
      });
      return r;
    });
    if (!row) return reply.status(409).send({ error: "changed_concurrently", detail: "the connection changed while this edit was decided; reload and try again" });
    return row;
  });

  app.post("/v1/pm/connections/:name/token", async (req, reply) => {
    const { name } = pmName.parse(req.params);
    const parsed = replaceConnectionTokenSchema.safeParse(req.body);
    // the zod issue list could echo the body back, and the body holds the token: a fixed sentence instead
    if (!parsed.success) return reply.status(400).send({ error: "invalid_request", detail: "expected { token } (1 to 512 characters)" });
    if (!opts.dataKey) return reply.status(503).send({ error: "pm_connections_require_data_key" });
    const dataKey = opts.dataKey;
    const [target] = await db.select({ id: pmConnections.id }).from(pmConnections).where(eq(pmConnections.name, name));
    if (!target) return reply.status(404).send({ error: "unknown_connection" });
    // review of #605: a credential change, so a step-up bound to this connection (ADR-0204's credential routes)
    const su = await requireStepUp(db, req, reply, connectionTokenStepUp("pm_connection", target.id));
    if (!su.ok) return reply;
    const out = await db.transaction(async (tx) => {
      const [r] = await tx
        .update(pmConnections)
        .set({ tokenCiphertext: encryptSecret(dataKey, parsed.data.token) })
        .where(eq(pmConnections.id, target.id))
        .returning({ id: pmConnections.id, provider: pmConnections.provider, secretSetAt: pmConnections.secretSetAt });
      if (!r) return null;
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? SYSTEM_IDENTITY,
        objectType: "pm_connection",
        objectId: r.id,
        detail: { phase: "token-rotated", name, provider: r.provider, stepUp: su.method },
        effect: "allow",
        ruleId: "pm-connection-token-rotated",
        ruleChain: [],
        reason: `PM connection '${name}': token replaced; the previous token was destroyed here (revoke it in the PM tool)`,
      });
      return r;
    });
    if (!out) return reply.status(404).send({ error: "unknown_connection" });
    return { replaced: true, secretSetAt: out.secretSetAt };
  });

  app.post("/v1/pm/connections/:name/webhook-secret/rotate", async (req, reply) => {
    const { name } = pmName.parse(req.params);
    const body = rotatePmWebhookSecretSchema.parse(req.body ?? {});
    if (!opts.dataKey) return reply.status(503).send({ error: "pm_connections_require_data_key" });
    const dataKey = opts.dataKey;
    const webhookSecret = mintWebhookSecret();
    const immediate = body.immediate === true;
    const out = await db.transaction(async (tx) => {
      const [conn] = await tx
        .select({
          id: pmConnections.id,
          provider: pmConnections.provider,
          hash: pmConnections.webhookSecretHash,
          ciphertext: pmConnections.webhookSecretCiphertext,
          // decided on the database clock, like the webhook's own check
          windowOpen: sql<boolean>`coalesce(${pmConnections.previousWebhookSecretValidUntil} > now(), false)`,
          validUntil: pmConnections.previousWebhookSecretValidUntil,
        })
        .from(pmConnections)
        .where(eq(pmConnections.name, name))
        .for("update");
      if (!conn) return { status: 404, body: { error: "unknown_connection" } as Record<string, unknown> };
      if (conn.windowOpen && !immediate) {
        return {
          status: 409,
          body: {
            error: "rotation_in_progress",
            detail: "a rotation's grace window is still open: wait until the previous secret expires, or rotate immediately",
            previousValidUntil: conn.validUntil,
          } as Record<string, unknown>,
        };
      }
      // the current secret becomes the previous one for the overlap; an immediate rotation (or a connection with no
      // secret yet) keeps none, so every older secret stops working now
      const keepPrevious = !immediate && conn.hash !== null;
      const [r] = await tx
        .update(pmConnections)
        .set({
          webhookSecretHash: sha256(webhookSecret),
          webhookSecretCiphertext: encryptSecret(dataKey, webhookSecret),
          previousWebhookSecretHash: keepPrevious ? conn.hash : null,
          previousWebhookSecretCiphertext: keepPrevious ? conn.ciphertext : null,
          previousWebhookSecretValidUntil: keepPrevious ? sql`now() + make_interval(hours => ${PM_WEBHOOK_SECRET_OVERLAP_HOURS})` : null,
        })
        .where(eq(pmConnections.id, conn.id))
        .returning({ previousValidUntil: pmConnections.previousWebhookSecretValidUntil });
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? SYSTEM_IDENTITY,
        objectType: "pm_connection",
        objectId: conn.id,
        detail: { phase: "webhook-secret-rotated", name, provider: conn.provider, immediate, previousValidUntil: r?.previousValidUntil ?? null },
        effect: "allow",
        ruleId: "pm-webhook-secret-rotated",
        ruleChain: [],
        reason:
          `PM connection '${name}': webhook secret rotated; ` +
          (r?.previousValidUntil
            ? `the previous secret is accepted until ${r.previousValidUntil.toISOString()}`
            : "every older secret stopped working at once"),
      });
      return { status: 200, body: { webhookSecret, previousValidUntil: r?.previousValidUntil ?? null } as Record<string, unknown> };
    });
    return reply.status(out.status).send(out.body);
  });

  // §2/§3: link every task-graph node to a real work item in the customer's
  // tool. Idempotent — already-linked nodes are skipped, not duplicated.
  app.post("/v1/runs/:runId/pm-sync", async (req, reply) => {
    const pm = pmStatements("pm.route.run-sync");
    const { runId } = runIdParam.parse(req.params);
    const body = pmSyncSchema.parse(req.body);
    const [run] = await db.select().from(orchestrationRuns).where(eq(orchestrationRuns.id, runId));
    if (!run) return reply.status(404).send({ error: "unavailable" });
    if (!req.authCtx.isAdmin && req.authCtx.userId !== run.initiatingUserId) {
      return reply.status(404).send({ error: "unavailable" });
    }
    if (!req.authCtx.userId) return reply.status(403).send({ error: "bootstrap_cannot_sync" });
    if (!opts.dataKey) return reply.status(503).send({ error: "pm_connections_require_data_key" });
    const [conn] = await pm(() =>
      db.select().from(pmConnections).where(eq(pmConnections.name, body.connectionName)),
    );
    if (!conn) return reply.status(404).send({ error: "unknown_connection" });

    const graph = run.graph as TaskGraph;
    const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
    let provider;
    try {
      provider = await providerFor(db, conn, opts.dataKey, {
        userId: req.authCtx.userId,
        detail: { op: "run_pm_sync", runId },
      });
    } catch (err) {
      // ADR-0034 amendment #2 — a real 403 at the HTTP boundary that exists on
      // this path, with nothing having left the box and the attempt audited.
      // ADR-0062: the compiled-vendor-default refusal is the same governance
      // decision reached one branch earlier, so it gets the same 403 rather
      // than surfacing as an opaque 500.
      if (
        err instanceof ConnectionEgressBlockedError ||
        err instanceof CompiledDefaultEgressBlockedError
      ) {
        return reply
          .status(403)
          .send({ error: "egress_blocked", code: err.decision.code, detail: err.decision.reason });
      }
      if (err instanceof PmProviderError) {
        return reply.status(422).send({ error: "unsupported_pm_provider", detail: err.message });
      }
      throw err;
    }
    // HONEST sync: every existing link is verified against the provider
    // before this call claims anything. Alive → verified. Missing → repaired
    // in place with a write against the same id (upsert-capable providers —
    // the mock — recreate it, so restart drift heals instead of festering).
    // Unrepairable → orphanedAt set, skipped by all future mirrors, reported.
    const allLinks = await pm(() =>
      db
        .select()
        .from(pmLinks)
        .where(and(inArray(pmLinks.objectType, ["run", "run_node"]), eq(pmLinks.objectId, runId))),
    );
    const titleFor = (link: (typeof allLinks)[number]) =>
      link.objectType === "run"
        ? `run: ${graph.run}`
        : (graph.nodes.find((n) => n.id === link.nodeId)?.title ?? link.nodeId ?? "task");

    const verified: Array<{ nodeId: string | null; externalId: string }> = [];
    const repaired: Array<{ nodeId: string | null; externalId: string }> = [];
    const orphaned: Array<{ nodeId: string | null; externalId: string; error: string }> = [];
    for (const link of allLinks) {
      if (link.orphanedAt) continue; // known-dead from a previous pass; stays skipped
      try {
        await provider.getWorkItem(conn.project, link.externalId);
        verified.push({ nodeId: link.nodeId, externalId: link.externalId });
        continue;
      } catch (err) {
        if (!(err instanceof PmProviderError)) throw err;
      }
      try {
        await provider.updateFields(
          conn.project,
          link.externalId,
          resolveTaskFields(mapping, { title: titleFor(link) }),
        );
        await pm(() => db.update(pmLinks).set({ lastSyncedAt: new Date() }).where(eq(pmLinks.id, link.id)));
        repaired.push({ nodeId: link.nodeId, externalId: link.externalId });
        await db.insert(auditLog).values({
          userId: req.authCtx.userId,
          objectType: "pm_work_item",
          objectId: runId,
          detail: { nodeId: link.nodeId, externalId: link.externalId, connection: conn.name, phase: "repair" },
          effect: "allow",
          ruleId: "pm-link-repaired",
          ruleChain: [],
          reason: `work item '${link.externalId}' was missing at the provider; recreated in place during sync`,
        });
      } catch (repairErr) {
        if (!(repairErr instanceof PmProviderError)) throw repairErr;
        await pm(() => db.update(pmLinks).set({ orphanedAt: new Date() }).where(eq(pmLinks.id, link.id)));
        orphaned.push({ nodeId: link.nodeId, externalId: link.externalId, error: providerErrorText(repairErr) });
        await db.insert(auditLog).values({
          userId: req.authCtx.userId,
          objectType: "pm_work_item",
          objectId: runId,
          detail: { nodeId: link.nodeId, externalId: link.externalId, connection: conn.name, phase: "orphan" },
          effect: "allow",
          ruleId: "pm-link-orphaned",
          ruleChain: [],
          reason: `work item '${link.externalId}' could not be verified or repaired (${providerErrorText(repairErr)}); link marked orphaned`,
        });
      }
    }

    // Idempotent creation for what has NO link row yet. Orphaned links keep
    // their row (and the unique index) — those objects stay visibly orphaned
    // rather than silently re-linked.
    const linked = new Set(
      allLinks.filter((l) => l.objectType === "run_node").map((l) => l.nodeId),
    );
    const hasRunLink = allLinks.some((l) => l.objectType === "run");
    if (!hasRunLink) {
      const ref = await provider.createWorkItem(
        conn.project,
        mapping.task.workItemType,
        resolveTaskFields(mapping, { title: `run: ${graph.run}` }),
      );
      await pm(() =>
        db.insert(pmLinks).values({
          connectionId: conn.id,
          objectType: "run",
          objectId: runId,
          nodeId: null,
          externalId: ref.id,
          externalUrl: ref.url,
          lastSyncedAt: new Date(),
        }),
      );
    }

    const created: Array<{ nodeId: string; externalId: string; externalUrl: string }> = [];
    for (const node of graph.nodes) {
      if (linked.has(node.id)) continue;
      // The node's multi-sentence instruction (gateway-level enrichment, see
      // orchestration.ts) seeds the work item's description — an INITIAL
      // value the PM tool owns from then on (§3), so it is set at creation
      // and never re-written by later syncs.
      const instruction = (node as { instruction?: unknown }).instruction;
      const ref = await provider.createWorkItem(
        conn.project,
        mapping.task.workItemType,
        resolveTaskFields(mapping, {
          title: node.title,
          ...(typeof instruction === "string" && instruction.trim()
            ? { description: instruction }
            : {}),
        }),
      );
      await pm(() =>
        db.insert(pmLinks).values({
          connectionId: conn.id,
          objectType: "run_node",
          objectId: runId,
          nodeId: node.id,
          externalId: ref.id,
          externalUrl: ref.url,
          lastSyncedAt: new Date(),
        }),
      );
      await db.insert(auditLog).values({
        userId: req.authCtx.userId,
        objectType: "pm_work_item",
        objectId: runId,
        detail: { nodeId: node.id, externalId: ref.id, connection: conn.name, phase: "create" },
        effect: "allow",
        ruleId: "pm-work-item-created",
        ruleChain: [],
        reason: `task-graph node '${node.id}' linked to ${conn.provider} work item '${ref.id}'`,
      });
      created.push({ nodeId: node.id, externalId: ref.id, externalUrl: ref.url });
    }
    return reply.status(201).send({
      created,
      verified,
      repaired,
      orphaned,
      skipped: [...linked].filter((n): n is string => n !== null),
    });
  });

  // §5: link a workflow instance to ONE work item so its sign-offs are
  // visible in the customer's tool without opening RegulAIt.
  app.post("/v1/workflows/instances/:instanceId/pm-sync", async (req, reply) => {
    const pm = pmStatements("pm.route.instance-sync");
    const { instanceId } = z.object({ instanceId: z.string().uuid() }).parse(req.params);
    const body = pmSyncSchema.parse(req.body);
    const [instance] = await db
      .select()
      .from(workflowInstances)
      .where(eq(workflowInstances.id, instanceId));
    if (!instance) return reply.status(404).send({ error: "unavailable" });
    if (!req.authCtx.isAdmin && req.authCtx.userId !== instance.initiatorUserId) {
      return reply.status(404).send({ error: "unavailable" });
    }
    if (!req.authCtx.userId) return reply.status(403).send({ error: "bootstrap_cannot_sync" });
    if (!opts.dataKey) return reply.status(503).send({ error: "pm_connections_require_data_key" });
    const [conn] = await pm(() =>
      db.select().from(pmConnections).where(eq(pmConnections.name, body.connectionName)),
    );
    if (!conn) return reply.status(404).send({ error: "unknown_connection" });

    const def = instance.definition as WorkflowDefinition;
    const change = instance.change as { description: string };
    const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
    let provider;
    try {
      provider = await providerFor(db, conn, opts.dataKey, {
        userId: req.authCtx.userId,
        detail: { op: "workflow_pm_sync", instanceId },
      });
    } catch (err) {
      // ADR-0034 amendment #2 — see the run pm-sync endpoint above.
      // ADR-0062: the compiled-vendor-default refusal is the same governance
      // decision reached one branch earlier, so it gets the same 403 rather
      // than surfacing as an opaque 500.
      if (
        err instanceof ConnectionEgressBlockedError ||
        err instanceof CompiledDefaultEgressBlockedError
      ) {
        return reply
          .status(403)
          .send({ error: "egress_blocked", code: err.decision.code, detail: err.decision.reason });
      }
      if (err instanceof PmProviderError) {
        return reply.status(422).send({ error: "unsupported_pm_provider", detail: err.message });
      }
      throw err;
    }
    const title = `${def.workflow}: ${change.description}`;

    // Same honest-sync contract as the run endpoint: an existing link is
    // VERIFIED, not assumed — alive → verified, missing → repaired in place
    // (upsert), unrepairable → orphaned and skipped by future mirrors.
    // ADR-0107 (F01): connection-blind; see `mirrorNodeStatus`. Oldest wins.
    const [existing] = await pm(() =>
      db
        .select()
        .from(pmLinks)
        .where(
          and(
            eq(pmLinks.objectType, "workflow_instance"),
            eq(pmLinks.objectId, instanceId),
            isNull(pmLinks.nodeId),
          ),
        )
        .orderBy(asc(pmLinks.createdAt), asc(pmLinks.id))
        .limit(1),
    );
    if (existing) {
      const base = { created: false, externalId: existing.externalId, externalUrl: existing.externalUrl };
      if (existing.orphanedAt) {
        return reply.status(200).send({ ...base, orphaned: true });
      }
      try {
        await provider.getWorkItem(conn.project, existing.externalId);
        return reply.status(200).send({ ...base, verified: true });
      } catch (err) {
        if (!(err instanceof PmProviderError)) throw err;
      }
      try {
        await provider.updateFields(
          conn.project,
          existing.externalId,
          resolveTaskFields(mapping, { title }),
        );
        await pm(() => db.update(pmLinks).set({ lastSyncedAt: new Date() }).where(eq(pmLinks.id, existing.id)));
        await db.insert(auditLog).values({
          userId: req.authCtx.userId,
          objectType: "pm_work_item",
          objectId: instanceId,
          detail: { externalId: existing.externalId, connection: conn.name, phase: "repair" },
          effect: "allow",
          ruleId: "pm-link-repaired",
          ruleChain: [],
          reason: `work item '${existing.externalId}' was missing at the provider; recreated in place during sync`,
        });
        return reply.status(200).send({ ...base, repaired: true });
      } catch (repairErr) {
        if (!(repairErr instanceof PmProviderError)) throw repairErr;
        await pm(() => db.update(pmLinks).set({ orphanedAt: new Date() }).where(eq(pmLinks.id, existing.id)));
        await db.insert(auditLog).values({
          userId: req.authCtx.userId,
          objectType: "pm_work_item",
          objectId: instanceId,
          detail: { externalId: existing.externalId, connection: conn.name, phase: "orphan" },
          effect: "allow",
          ruleId: "pm-link-orphaned",
          ruleChain: [],
          reason: `work item '${existing.externalId}' could not be verified or repaired (${providerErrorText(repairErr)}); link marked orphaned`,
        });
        return reply.status(200).send({ ...base, orphaned: true, error: providerErrorText(repairErr) });
      }
    }

    const ref = await provider.createWorkItem(
      conn.project,
      mapping.task.workItemType,
      resolveTaskFields(mapping, { title }),
    );
    await pm(() =>
      db.insert(pmLinks).values({
        connectionId: conn.id,
        objectType: "workflow_instance",
        objectId: instanceId,
        nodeId: null,
        externalId: ref.id,
        externalUrl: ref.url,
        lastSyncedAt: new Date(),
      }),
    );
    await db.insert(auditLog).values({
      userId: req.authCtx.userId,
      objectType: "pm_work_item",
      objectId: instanceId,
      detail: { externalId: ref.id, connection: conn.name, phase: "create" },
      effect: "allow",
      ruleId: "pm-work-item-created",
      ruleChain: [],
      reason: `workflow instance linked to ${conn.provider} work item '${ref.id}'`,
    });
    return reply
      .status(201)
      .send({ created: true, externalId: ref.id, externalUrl: ref.url });
  });

  // ADR-0010 inbound processing for ONE normalized event — unchanged
  // semantics: every event lands in the append-only pm_sync_events log;
  // inbound state is recorded, never applied to the state machine; divergence
  // surfaces as drift in the links view and the one audit trail. The
  // provider-native translation layer (below) feeds this path.
  const processInboundEvent = async (
    conn: typeof pmConnections.$inferSelect,
    body: NormalizedInboundEvent,
  ): Promise<{ matched: false } | { matched: true; drift: boolean }> => {
    // ADR-0107 (F01): (connection_id, external_id) is NOT the unique index —
    // that one is (connection_id, object_type, object_id, node_id) — so two
    // RegulAIt objects linked to the SAME external work item both match, and
    // which one an inbound webhook was attributed to was arbitrary. Oldest
    // wins: the first object bound to that work item owns the inbound event.
    const [link] = await db
      .select()
      .from(pmLinks)
      .where(and(eq(pmLinks.connectionId, conn.id), eq(pmLinks.externalId, body.externalId)))
      .orderBy(asc(pmLinks.createdAt), asc(pmLinks.id))
      .limit(1);
    await db.insert(pmSyncEvents).values({
      connectionId: conn.id,
      linkId: link?.id ?? null,
      externalId: body.externalId,
      kind: body.event,
      payload: {
        provider: conn.provider,
        ...(body.state ? { state: body.state } : {}),
        ...(body.fields ? { fields: body.fields } : {}),
      },
    });
    if (!link) return { matched: false };

    // attribute inbound audit rows to the parent object's initiator
    const ownerOf = async (): Promise<string | null> => {
      if (link.objectType === "run_node" || link.objectType === "run") {
        const [run] = await db
          .select({ owner: orchestrationRuns.initiatingUserId })
          .from(orchestrationRuns)
          .where(eq(orchestrationRuns.id, link.objectId));
        return run?.owner ?? null;
      }
      if (link.objectType === "workflow_instance") {
        const [instance] = await db
          .select({ owner: workflowInstances.initiatorUserId })
          .from(workflowInstances)
          .where(eq(workflowInstances.id, link.objectId));
        return instance?.owner ?? null;
      }
      return null;
    };

    let drift = false;
    if (body.event === "deleted") {
      await db.update(pmLinks).set({ orphanedAt: new Date() }).where(eq(pmLinks.id, link.id));
      const owner = await ownerOf();
      if (owner) {
        await db.insert(auditLog).values({
          userId: owner,
          objectType: "pm_work_item",
          objectId: link.objectId,
          detail: {
            externalId: link.externalId,
            linkType: link.objectType,
            event: "deleted",
            provider: conn.provider,
          },
          effect: "allow",
          ruleId: "pm-link-orphaned",
          ruleChain: [],
          reason: `work item '${link.externalId}' was deleted in the PM tool; link marked orphaned`,
        });
      }
    } else if (body.event === "updated" && body.state) {
      await db
        .update(pmLinks)
        .set({ inboundState: body.state, inboundAt: new Date() })
        .where(eq(pmLinks.id, link.id));
      // Drift (run nodes only — status ownership is RegulAIt's): the reported
      // state disagrees with the mapped state for the node's current status.
      if (link.objectType === "run_node" && link.nodeId) {
        const [run] = await db
          .select()
          .from(orchestrationRuns)
          .where(eq(orchestrationRuns.id, link.objectId));
        if (run) {
          const nodeStatus = (run.state as RunState).nodeStatuses[link.nodeId];
          const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
          const expected = nodeStatus ? resolveStatus(mapping, nodeStatus) : null;
          // O7: a state this connection already ADOPTED (prefer_pm) is no
          // longer a divergence — re-reports of it are quiet.
          if (expected !== null && body.state !== expected && body.state !== link.adoptedState) {
            drift = true;
            const auditDrift = async (extra: Record<string, unknown>, reason: string) =>
              db.insert(auditLog).values({
                userId: run.initiatingUserId,
                objectType: "pm_work_item",
                objectId: link.objectId,
                detail: {
                  nodeId: link.nodeId,
                  externalId: link.externalId,
                  reportedState: body.state,
                  expectedState: expected,
                  provider: conn.provider,
                  ...extra,
                },
                effect: "allow",
                ruleId: extra.resolution ? "pm-drift-auto-resolved" : "pm-drift-detected",
                ruleChain: [],
                reason,
              });
            // O7 (ADR-0027): per-connection drift policy. 'manual' (default =
            // today) surfaces only. The two auto modes resolve in the DECLARED
            // direction, audited with before/after; anything that cannot be
            // safely auto-resolved falls back to the surfaced manual path.
            if (conn.driftResolution === "prefer_regulait" && opts.dataKey) {
              try {
                // push RegulAIt's expected state back to the PM tool —
                // status ownership is RegulAIt's, so this direction is safe
                const drifted = await providerFor(db, conn, opts.dataKey, {
                  detail: { op: "drift_resolution", resolution: "prefer_regulait" },
                });
                await drifted.transitionState(conn.project, link.externalId, expected);
                await db
                  .update(pmLinks)
                  .set({ lastSyncedAt: new Date() })
                  .where(eq(pmLinks.id, link.id));
                drift = false;
                await auditDrift(
                  { resolution: "prefer_regulait", before: body.state, after: expected },
                  `PM tool reported '${body.state}' for node '${link.nodeId}' but RegulAIt's status maps to '${expected}' — auto-resolved prefer_regulait: work item transitioned back to '${expected}'`,
                );
              } catch (err) {
                // the push failed — the drift stays SURFACED, never hidden
                await auditDrift(
                  { autoResolveFailed: errMessage(err) },
                  `PM tool reports '${body.state}' for node '${link.nodeId}' but RegulAIt's status maps to '${expected}' — prefer_regulait push FAILED (${errMessage(err)}); drift stays surfaced, state machine untouched`,
                );
              }
            } else if (conn.driftResolution === "prefer_pm") {
              // adopt the PM tool's state as authoritative FOR THE LINK. The
              // run state machine is never driven from outside (that would
              // not be safe — e.g. a PM 'Done' cannot complete a running
              // node), so adoption records the declared source of truth and
              // stops flagging this state as drift.
              await db
                .update(pmLinks)
                .set({ adoptedState: body.state })
                .where(eq(pmLinks.id, link.id));
              drift = false;
              await auditDrift(
                { resolution: "prefer_pm", before: expected, after: body.state },
                `PM tool reports '${body.state}' for node '${link.nodeId}' (RegulAIt maps to '${expected}') — auto-resolved prefer_pm: the PM state is adopted as authoritative for this item; the run state machine stays untouched`,
              );
            } else {
              await auditDrift(
                {},
                `PM tool reports '${body.state}' for node '${link.nodeId}' but RegulAIt's status maps to '${expected}' — drift surfaced, state machine untouched`,
              );
            }
          }
        }
      }
    }
    return { matched: true, drift };
  };

  // ADR-0010 inbound + pillar-8 depth: PROVIDER-NATIVE webhooks. The route is
  // authenticated by the per-connection secret using whatever mechanism the
  // tool can actually send (HMAC signature, URL token, basic auth; S-03
  // removed the static shared-secret header) — NOT by a bearer token; the global auth
  // hook exempts exactly this route. Translation to the normalized shape is
  // @regulait/pm-provider's parseInboundWebhook; the downstream processing
  // above is unchanged.
  //
  // Encapsulated scope: HMAC verification needs the EXACT raw body bytes, so
  // this route — and only this route — swaps the JSON body parser for a
  // raw-string capture (plus a catch-all for handshakes that arrive with an
  // empty or unlabelled body). Global JSON parsing is untouched.
  app.register(async (scope) => {
    const keepRaw = (
      _req: unknown,
      body: string,
      done: (err: Error | null, result?: unknown) => void,
    ) => done(null, body);
    scope.addContentTypeParser("application/json", { parseAs: "string" }, keepRaw);
    scope.addContentTypeParser("*", { parseAs: "string" }, keepRaw);

    scope.post("/v1/pm/webhooks/:connectionName", async (req, reply) => {
      const { connectionName } = z
        .object({ connectionName: z.string().min(1) })
        .parse(req.params);
      const [conn] = await db
        .select()
        .from(pmConnections)
        .where(eq(pmConnections.name, connectionName));
      // ADR-0010: a connection with no secret rejects all webhook traffic
      if (!conn || !conn.webhookSecretHash) {
        return reply.status(401).send({ error: "unauthenticated" });
      }

      const rawBody = typeof req.body === "string" ? req.body : "";
      const headers: Record<string, string | undefined> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        headers[k] = Array.isArray(v) ? v[0] : v;
      }
      const query = (req.query ?? {}) as Record<string, string | undefined>;

      // The parsers verify against the PLAINTEXT secret (HMACs cannot be
      // keyed by a hash): decrypt the stored ciphertext. S-03 (ADR-0180, no
      // grandfathering): there is no other path. The legacy compare of a
      // presented `x-regulait-webhook-secret` against the stored hash, used
      // when the ciphertext or the data key was missing, is removed, so such
      // a connection (or a gateway without its data key) refuses all traffic.
      if (!conn.webhookSecretCiphertext || !opts.dataKey) {
        return reply.status(401).send({ error: "unauthenticated" });
      }
      const dataKey = opts.dataKey;
      // ADR-0207 (G6): during a rotation's grace window (database clock) the previous secret is accepted too, tried
      // only after the current one fails verification; once the window closes it is never read. It follows the same
      // S-03 rule: only a stored ciphertext is ever used, never a presented-header compare against its hash
      const [previous] = await db
        .select({ ciphertext: pmConnections.previousWebhookSecretCiphertext })
        .from(pmConnections)
        .where(and(eq(pmConnections.id, conn.id), sql`${pmConnections.previousWebhookSecretValidUntil} > now()`));
      const secrets = [
        decryptSecret(dataKey, conn.webhookSecretCiphertext),
        previous?.ciphertext ? decryptSecret(dataKey, previous.ciphertext) : null,
      ].filter((v): v is string => v !== null);

      let result: ReturnType<typeof parseInboundWebhook> | undefined;
      // the secret that verified this delivery; the S-03 replay key below is derived with it
      let secret = secrets[0]!;
      let failure: unknown = null;
      for (const candidate of secrets) {
        try {
          result = parseInboundWebhook(conn.provider, {
            headers,
            query,
            rawBody,
            secret: candidate,
            connectionProject: conn.project,
          });
          secret = candidate;
          failure = null;
          break;
        } catch (err) {
          failure = err;
          // a verification failure tries the next accepted secret; anything else (malformed, a bug) stops here
          if (!(err instanceof PmProviderError) || err.status === 400) break;
        }
      }
      if (failure !== null || result === undefined) {
        const err = failure;
        if (err instanceof PmProviderError) {
          // 400 = verified but malformed; anything else = verification
          // failure. Neither response carries secret material.
          return err.status === 400
            ? reply.status(400).send({ error: "invalid_payload", detail: err.message })
            : reply.status(401).send({ error: "unauthenticated" });
        }
        throw err; // zod normalized-shape errors → 400 via the app error handler
      }

      if (result.kind === "handshake") {
        // provider verification challenge — answered, never processed
        if (result.headers) void reply.headers(result.headers);
        return reply.status(result.statusCode ?? 200).send(result.response);
      }
      if (result.kind === "ignored") {
        // valid-but-irrelevant traffic must 200: senders auto-disable
        // webhooks that error on payloads they legitimately deliver
        return reply.status(200).send({ ok: true, ignored: result.reason });
      }
      // S-03: record the delivery ONCE before processing it. A second delivery with the same body or the same
      // provider delivery id is a replay (or a provider retry of one already handled): acknowledged 200 so the
      // sender does not retry or disable the hook, audited, and not processed. If processing then fails, the
      // record is removed so the provider's retry is processed.
      const key = inboundDeliveryKey(conn.provider, { headers, query, rawBody, secret, connectionProject: conn.project });
      const [recorded] = await db
        .insert(pmWebhookDeliveries)
        .values({ connectionId: conn.id, contentSha256: key.contentSha256, deliveryId: key.deliveryId })
        .onConflictDoNothing()
        .returning({ id: pmWebhookDeliveries.id });
      if (!recorded) {
        await db.insert(auditLog).values({
          userId: SYSTEM_IDENTITY,
          objectType: "pm_connection",
          objectId: conn.id,
          detail: {
            phase: "webhook-duplicate",
            connection: conn.name,
            provider: conn.provider,
            contentSha256: key.contentSha256,
            deliveryId: key.deliveryId,
          },
          effect: "deny",
          ruleId: "pm-webhook-duplicate",
          ruleChain: [],
          reason: `PM connection '${conn.name}': a webhook delivery already received was presented again; acknowledged and not processed`,
        });
        return reply.status(200).send({ ok: true, duplicate: true });
      }
      const results: Array<{ matched: false } | { matched: true; drift: boolean }> = [];
      try {
        for (const event of result.events) {
          results.push(await processInboundEvent(conn, event));
        }
      } catch (err) {
        // Known limits (review of #717, findings 4 and 5), accepted and recorded in the ADR-0010 amendment:
        //  - a multi-event batch (Asana) that fails at event N has applied events 1..N-1; the provider's retry applies
        //    them again. Each is a state report (inbound state, orphan, drift audit), so a repeat re-records the same
        //    facts rather than inventing new ones.
        //  - a concurrent duplicate that arrived while this attempt ran was already answered 200 and dropped. With the
        //    record gone, the event is processed again only if the provider retries THIS attempt's 5xx, which every
        //    supported provider does.
        await db.delete(pmWebhookDeliveries).where(eq(pmWebhookDeliveries.id, recorded.id));
        throw err;
      }
      // ADR-0356: the trigger signals of this verified, recorded delivery (work handed to RegulAIt from the PM tool).
      // Each trigger records and audits its own outcome; a database failure propagates like the drift processing's
      // (the record is released so the provider retries) — the open-trigger index keeps a retry from starting twice.
      let triggers: unknown[] = [];
      try {
        triggers = opts.triggers ? await opts.triggers(conn, { rawBody, query, contentSha256: key.contentSha256 }) : [];
      } catch (err) {
        await db.delete(pmWebhookDeliveries).where(eq(pmWebhookDeliveries.id, recorded.id));
        throw err;
      }
      // single-event payloads keep the original ADR-0010 response shape;
      // multi-event payloads (asana batches) report per-event outcomes
      if (triggers.length > 0) {
        return reply.status(202).send({ received: results.length, results, triggers });
      }
      return reply
        .status(202)
        .send(results.length === 1 ? results[0] : { received: results.length, results });
    });
  });

  // §4: first-class decision records. Recorded locally ALWAYS; mirrored to
  // the PM tool as a linked work item of the mapped Decision-like type, or a
  // tagged comment on the parent item when no type is mapped — never dropped.
  app.post("/v1/decisions", async (req, reply) => {
    const pm = pmStatements("pm.route.decision-create");
    const body = createDecisionSchema.parse(req.body);
    const userId = req.authCtx.userId;
    if (!userId) return reply.status(403).send({ error: "bootstrap_cannot_decide" });

    // access: the parent object's initiator (or admin)
    let ownerUserId: string | null = null;
    let objectLabel: string | null = null;
    if (body.objectType === "run") {
      const [run] = await db
        .select({ owner: orchestrationRuns.initiatingUserId, name: orchestrationRuns.name })
        .from(orchestrationRuns)
        .where(eq(orchestrationRuns.id, body.objectId));
      ownerUserId = run?.owner ?? null;
      objectLabel = run?.name ?? null;
    } else {
      const [instance] = await db
        .select({ owner: workflowInstances.initiatorUserId, change: workflowInstances.change })
        .from(workflowInstances)
        .where(eq(workflowInstances.id, body.objectId));
      ownerUserId = instance?.owner ?? null;
      objectLabel = (instance?.change as { description?: string } | null)?.description ?? null;
    }
    if (!ownerUserId) return reply.status(404).send({ error: "unavailable" });
    if (!req.authCtx.isAdmin && userId !== ownerUserId) {
      return reply.status(404).send({ error: "unavailable" });
    }

    const [row] = await db
      .insert(decisions)
      .values({
        objectType: body.objectType,
        objectId: body.objectId,
        decision: body.decision,
        rationale: body.rationale ?? null,
        decisionMakerUserId: userId,
      })
      .returning();
    await db.insert(auditLog).values({
      userId,
      objectType: "decision",
      objectId: row!.id,
      detail: { parentType: body.objectType, parentId: body.objectId },
      effect: "allow",
      ruleId: "decision-recorded",
      ruleChain: [],
      // named in prose, id truncated — the full id lives in detail.parentId
      reason: `decision recorded on ${body.objectType} ${
        objectLabel ? `'${objectLabel}' (${body.objectId.slice(0, 8)}…)` : `'${body.objectId}'`
      }`,
    });

    // §4 mirror — best-effort, surfaced, never blocking the local record.
    let pmMirror: { ok: boolean; action?: string; externalId?: string; error?: string } | null = null;
    // ADR-0107 (F01): connection-blind; see `mirrorNodeStatus`. Oldest wins.
    const [parentLink] = await pm(() =>
      db
        .select()
        .from(pmLinks)
        .where(
          and(
            eq(pmLinks.objectType, body.objectType === "run" ? "run" : "workflow_instance"),
            eq(pmLinks.objectId, body.objectId),
            isNull(pmLinks.nodeId),
            isNull(pmLinks.orphanedAt),
          ),
        )
        .orderBy(asc(pmLinks.createdAt), asc(pmLinks.id))
        .limit(1),
    );
    if (parentLink && opts.dataKey) {
      const [conn] = await pm(() =>
        db.select().from(pmConnections).where(eq(pmConnections.id, parentLink.connectionId)),
      );
      if (conn) {
        try {
          const provider = await providerFor(db, conn, opts.dataKey, {
            userId,
            detail: { op: "decision_mirror" },
          });
          const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
          const [maker] = await db.select({ email: users.email }).from(users).where(eq(users.id, userId));
          const action = resolveDecisionAction(mapping, {
            decision: body.decision,
            rationale: body.rationale ?? null,
            decisionMaker: maker?.email ?? userId,
          });
          if (action.kind === "work_item") {
            const ref = await provider.createWorkItem(conn.project, action.type, action.fields);
            await pm(() =>
              db.insert(pmLinks).values({
                connectionId: conn.id,
                objectType: "decision",
                objectId: row!.id,
                nodeId: null,
                externalId: ref.id,
                externalUrl: ref.url,
                lastSyncedAt: new Date(),
              }),
            );
            // §6 traceability: the parent item points at the decision record
            await provider.addComment(
              conn.project,
              parentLink.externalId,
              `[RegulAIt] decision recorded as ${action.type} '${ref.id}': ${body.decision}`,
            );
            pmMirror = { ok: true, action: "work_item", externalId: ref.id };
          } else {
            await provider.addComment(
              conn.project,
              parentLink.externalId,
              `[RegulAIt] decision by ${maker?.email ?? userId}: ${body.decision}` +
                (body.rationale ? ` — rationale: ${body.rationale}` : ""),
            );
            pmMirror = { ok: true, action: "comment" };
          }
          await db.insert(auditLog).values({
            userId,
            objectType: "pm_work_item",
            objectId: row!.id,
            detail: { parentExternalId: parentLink.externalId, action: pmMirror.action },
            effect: "allow",
            ruleId: "pm-decision-mirrored",
            ruleChain: [],
            reason: `decision mirrored as ${pmMirror.action}`,
          });
        } catch (err) {
          pmMirror = { ok: false, error: errMessage(err) };
        }
      }
    }
    return reply.status(201).send({ ...row, ...(pmMirror ? { pmMirror } : {}) });
  });

  app.get("/v1/decisions", async (req, reply) => {
    const pm = pmStatements("pm.route.decision-list");
    const q = z
      .object({ objectType: z.enum(["run", "workflow_instance"]), objectId: z.string().uuid() })
      .parse(req.query);
    let ownerUserId: string | null = null;
    if (q.objectType === "run") {
      const [run] = await db
        .select({ owner: orchestrationRuns.initiatingUserId })
        .from(orchestrationRuns)
        .where(eq(orchestrationRuns.id, q.objectId));
      ownerUserId = run?.owner ?? null;
    } else {
      const [instance] = await db
        .select({ owner: workflowInstances.initiatorUserId })
        .from(workflowInstances)
        .where(eq(workflowInstances.id, q.objectId));
      ownerUserId = instance?.owner ?? null;
    }
    if (!ownerUserId) return reply.status(404).send({ error: "unavailable" });
    if (!req.authCtx.isAdmin && req.authCtx.userId !== ownerUserId) {
      const widened = await isPendingApproverOn(
        req.authCtx.userId,
        q.objectType === "run" ? { runId: q.objectId } : { instanceId: q.objectId },
      );
      if (!widened) return reply.status(404).send({ error: "unavailable" });
    }
    const rows = await db
      .select()
      .from(decisions)
      .where(and(eq(decisions.objectType, q.objectType), eq(decisions.objectId, q.objectId)))
      .orderBy(desc(decisions.createdAt));
    // Display enrichment, purely additive (same discipline as approvals):
    // the maker's name, and the PM mirror when the decision was materialized
    // as a linked Decision-typed work item. A comment-mirror leaves no link
    // row — those render as plain recorded decisions.
    const makerIds = [...new Set(rows.map((r) => r.decisionMakerUserId))];
    const [makerRows, mirrorLinks] = await Promise.all([
      makerIds.length
        ? db
            .select({ id: users.id, displayName: users.displayName, email: users.email })
            .from(users)
            .where(inArray(users.id, makerIds))
        : [],
      rows.length
        ? pm(() =>
            db
              .select()
              .from(pmLinks)
              .where(
                and(
                  eq(pmLinks.objectType, "decision"),
                  inArray(
                    pmLinks.objectId,
                    rows.map((r) => r.id),
                  ),
                ),
              ),
          )
        : [],
    ]);
    const nameOf = new Map(makerRows.map((u) => [u.id, u.displayName || u.email]));
    const mirrorOf = new Map(mirrorLinks.map((l) => [l.objectId, l]));
    return {
      decisions: rows.map((r) => {
        const mirror = mirrorOf.get(r.id);
        return {
          ...r,
          decisionMakerName: nameOf.get(r.decisionMakerUserId) ?? null,
          pmMirror: mirror
            ? { externalId: mirror.externalId, externalUrl: mirror.externalUrl }
            : null,
        };
      }),
    };
  });

  // §3 read-through: RegulAIt stores only the linkage. live=true resolves the
  // PM-authoritative fields (priority/description/…) from the tool right now —
  // there is no cached copy to serve stale. Scoped to ONE parent object:
  // exactly one of runId (the run's node links plus its run-level parent
  // item) or instanceId (the workflow instance's single item). Each link
  // carries its connection's NAME so a caller can drive the matching
  // pm-sync endpoint without the admin-only connections list.
  app.get("/v1/pm/links", async (req, reply) => {
    const pm = pmStatements("pm.route.links");
    const q = z
      .object({
        runId: z.string().uuid().optional(),
        instanceId: z.string().uuid().optional(),
        live: z.coerce.boolean().default(false),
      })
      .refine((v) => Boolean(v.runId) !== Boolean(v.instanceId), {
        message: "exactly one of runId or instanceId is required",
      })
      .parse(req.query);
    let rawLinks: (typeof pmLinks.$inferSelect)[];
    let runState: RunState | null = null;
    if (q.runId) {
      const [run] = await db.select().from(orchestrationRuns).where(eq(orchestrationRuns.id, q.runId));
      if (!run) return reply.status(404).send({ error: "unavailable" });
      if (
        !req.authCtx.isAdmin &&
        req.authCtx.userId !== run.initiatingUserId &&
        !(await isPendingApproverOn(req.authCtx.userId, { runId: q.runId }))
      ) {
        return reply.status(404).send({ error: "unavailable" });
      }
      runState = run.state as RunState;
      const runId = q.runId;
      rawLinks = await pm(() =>
        db
          .select()
          .from(pmLinks)
          .where(and(inArray(pmLinks.objectType, ["run", "run_node"]), eq(pmLinks.objectId, runId))),
      );
    } else {
      const [instance] = await db
        .select()
        .from(workflowInstances)
        .where(eq(workflowInstances.id, q.instanceId!));
      if (!instance) return reply.status(404).send({ error: "unavailable" });
      if (
        !req.authCtx.isAdmin &&
        req.authCtx.userId !== instance.initiatorUserId &&
        !(await isPendingApproverOn(req.authCtx.userId, { instanceId: q.instanceId! }))
      ) {
        return reply.status(404).send({ error: "unavailable" });
      }
      rawLinks = await pm(() =>
        db
          .select()
          .from(pmLinks)
          .where(and(eq(pmLinks.objectType, "workflow_instance"), eq(pmLinks.objectId, q.instanceId!))),
      );
    }
    const connIds = [...new Set(rawLinks.map((l) => l.connectionId))];
    const connRows = connIds.length
      ? await pm(() => db.select().from(pmConnections).where(inArray(pmConnections.id, connIds)))
      : [];
    const connById = new Map(connRows.map((c) => [c.id, c]));
    // ADR-0010: drift annotation (run nodes only — status ownership is
    // RegulAIt's) — the PM tool's last reported state vs the mapped state for
    // the node's current status. Surfaced, never auto-fixed.
    const links = rawLinks.map((link) => {
      const conn = connById.get(link.connectionId);
      let drift = false;
      if (runState && conn && link.inboundState && link.nodeId) {
        const nodeStatus = runState.nodeStatuses[link.nodeId];
        const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
        const expected = nodeStatus ? resolveStatus(mapping, nodeStatus) : null;
        // O7: a prefer_pm-ADOPTED state is the declared truth for this item —
        // it no longer counts as drift.
        drift =
          expected !== null &&
          link.inboundState !== expected &&
          link.inboundState !== link.adoptedState;
      }
      return { ...link, connectionName: conn?.name ?? null, drift };
    });
    if (!q.live || links.length === 0) return { links };
    if (!opts.dataKey) return reply.status(503).send({ error: "pm_connections_require_data_key" });
    const live = await Promise.all(
      links.map(async (link) => {
        const conn = connById.get(link.connectionId);
        if (!conn) return { ...link, live: null, liveError: "connection no longer exists" };
        try {
          const liveProvider = await providerFor(db, conn, opts.dataKey!, {
            userId: req.authCtx.userId ?? null,
            detail: { op: "links_live_read" },
          });
          const item = await liveProvider.getWorkItem(conn.project, link.externalId);
          return { ...link, live: { state: item.state, fields: item.fields, comments: item.comments } };
        } catch (err) {
          return { ...link, live: null, liveError: errMessage(err) };
        }
      }),
    );
    return { links: live };
  });
}

// ===========================================================================
// ADR-0182 (ADR-0175 batch D4) S5 — ONE PM WORK ITEM PER GOVERNANCE ALERT
// EPISODE (PathForward PF-14). Called by `alert-ownership.ts` (the admin's
// `POST /v1/governance/alerts/:alertId/ticket`, and `alert_ticket_mode =
// auto_high` for a new high episode). Lives here because the provider, the
// egress guard and the link table are this module's.
//
// IDEMPOTENT PER EPISODE, across connections: the link is
// `pm_links.object_type = 'governance_alert'` (the column has no DB CHECK),
// and a transaction-scoped advisory lock on the episode serialises two
// concurrent requests, so the second finds the first's link and files nothing.
// No audit row is written inside the locked transaction before the provider
// call (the egress guard audits on its own connection).
// ===========================================================================

/** `pm_links.object_type` for a governance alert episode. The column has no
 * DB CHECK; schema.ts's TS enum does not list it yet (integrator line). */
export const GOVERNANCE_ALERT_PM_OBJECT = "governance_alert" as unknown as (typeof pmLinks.$inferInsert)["objectType"];

export type AlertTicketOutcome =
  | { outcome: "created" | "existing"; connectionId: string; connectionName: string; externalId: string; externalUrl: string }
  | { outcome: "refused"; status: number; error: string; detail: string };

/** the episode's work item, if one was filed (oldest wins) */
async function governanceAlertTicketInScope(db: Db, alertId: string) {
  const [link] = await db
    .select({
      connectionId: pmLinks.connectionId,
      connectionName: pmConnections.name,
      provider: pmConnections.provider,
      externalId: pmLinks.externalId,
      externalUrl: pmLinks.externalUrl,
      createdAt: pmLinks.createdAt,
    })
    .from(pmLinks)
    .innerJoin(pmConnections, eq(pmConnections.id, pmLinks.connectionId))
    .where(and(eq(pmLinks.objectType, GOVERNANCE_ALERT_PM_OBJECT), eq(pmLinks.objectId, alertId)))
    .orderBy(asc(pmLinks.createdAt), asc(pmLinks.id))
    .limit(1);
  return link ?? null;
}

/** the work items of many episodes in one query (oldest per episode wins) */
async function governanceAlertTicketsInScope(db: Db, alertIds: readonly string[]) {
  const out = new Map<string, NonNullable<Awaited<ReturnType<typeof governanceAlertTicketInScope>>>>();
  if (alertIds.length === 0) return out;
  const rows = await db
    .select({
      alertId: pmLinks.objectId,
      connectionId: pmLinks.connectionId,
      connectionName: pmConnections.name,
      provider: pmConnections.provider,
      externalId: pmLinks.externalId,
      externalUrl: pmLinks.externalUrl,
      createdAt: pmLinks.createdAt,
    })
    .from(pmLinks)
    .innerJoin(pmConnections, eq(pmConnections.id, pmLinks.connectionId))
    .where(and(eq(pmLinks.objectType, GOVERNANCE_ALERT_PM_OBJECT), inArray(pmLinks.objectId, [...alertIds])))
    .orderBy(asc(pmLinks.createdAt), asc(pmLinks.id));
  for (const { alertId, ...link } of rows) if (!out.has(alertId)) out.set(alertId, link);
  return out;
}

async function fileGovernanceAlertTicketInScope(
  db: Db,
  dataKey: string,
  input: {
    alertId: string;
    connectionId: string;
    actorUserId: string | null;
    trigger: "manual" | "auto_high";
    text: { title: string; description: string };
  },
): Promise<AlertTicketOutcome> {
  return db.transaction(async (tx) => {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${`pm_link:governance_alert:${input.alertId}`}))`);
    const existing = await governanceAlertTicketInScope(tx as unknown as Db, input.alertId);
    if (existing) {
      return {
        outcome: "existing" as const,
        connectionId: existing.connectionId,
        connectionName: existing.connectionName,
        externalId: existing.externalId,
        externalUrl: existing.externalUrl,
      };
    }
    const [conn] = await tx.select().from(pmConnections).where(eq(pmConnections.id, input.connectionId));
    if (!conn) return { outcome: "refused" as const, status: 404, error: "unknown_connection", detail: "no PM connection has that id" };
    let provider;
    try {
      provider = await providerFor(db, conn, dataKey, {
        userId: input.actorUserId,
        detail: { op: "governance_alert_ticket", alertId: input.alertId, trigger: input.trigger },
      });
    } catch (err) {
      if (err instanceof ConnectionEgressBlockedError || err instanceof CompiledDefaultEgressBlockedError) {
        return { outcome: "refused" as const, status: 403, error: "egress_blocked", detail: err.decision.reason };
      }
      if (err instanceof PmProviderError) {
        return { outcome: "refused" as const, status: 422, error: "unsupported_pm_provider", detail: err.message };
      }
      throw err;
    }
    const mapping = mappingFor(conn.provider, conn.mapping ?? undefined);
    let ref: { id: string; url: string };
    try {
      ref = await provider.createWorkItem(conn.project, mapping.task.workItemType, resolveTaskFields(mapping, input.text));
    } catch (err) {
      if (err instanceof ExternalEffectBlockedError) {
        return { outcome: "refused" as const, status: 409, error: "external_writes_paused", detail: err.message };
      }
      if (err instanceof PmProviderError) {
        return { outcome: "refused" as const, status: 502, error: "pm_provider_failed", detail: providerErrorText(err) };
      }
      throw err;
    }
    await tx.insert(pmLinks).values({
      connectionId: conn.id,
      objectType: GOVERNANCE_ALERT_PM_OBJECT,
      objectId: input.alertId,
      nodeId: null,
      externalId: ref.id,
      externalUrl: ref.url,
      lastSyncedAt: new Date(),
    });
    await tx.insert(auditLog).values({
      userId: input.actorUserId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "pm_work_item",
      objectId: input.alertId,
      detail: { externalId: ref.id, connection: conn.name, phase: "create", subject: "governance_alert", trigger: input.trigger },
      effect: "allow",
      ruleId: "pm-work-item-created",
      ruleChain: [],
      reason: `governance alert ${input.alertId} linked to ${conn.provider} work item '${ref.id}' (${input.trigger === "manual" ? "filed by a person" : "filed automatically: alert_ticket_mode = auto_high"})`,
    });
    return { outcome: "created" as const, connectionId: conn.id, connectionName: conn.name, externalId: ref.id, externalUrl: ref.url };
  });
}

/** S-03: how long a delivery record is kept. Far longer than the 300 s signed-timestamp window, and longer than any
 * provider's retry schedule (Asana retries for 24 h, Linear for 6 h), so a replay inside it is always recognised. */
export const PM_WEBHOOK_DELIVERY_RETENTION_DAYS = 30;

/** S-03: drop delivery records past the retention, on the database clock. Hygiene, not enforcement: within the
 * retention a replay is refused by the record; past it, by the signed-timestamp window (Linear, generic) or by the
 * in-body creation-time limit (PM_UNSIGNED_DELIVERY_MAX_AGE_DAYS, shorter than the retention) for the rest. */
export async function prunePmWebhookDeliveries(
  db: Db,
  retentionDays: number = PM_WEBHOOK_DELIVERY_RETENTION_DAYS,
): Promise<number> {
  const res = await db.execute(
    sql`delete from pm_webhook_deliveries where received_at < now() - make_interval(days => ${retentionDays})`,
  );
  return (res as unknown as { rowCount?: number }).rowCount ?? 0;
}

// ---------------------------------------------------------------------------------------------------------------
// ADR-0234 PM batch (#828 review): every PM table is under row-level security. An admin request reaches them as an
// admin; the PM webhook (approval_maintenance), scheduler jobs and boot timers (system_task) through their own
// scope. The mirror and link work a request does for a principal who need not be an admin enters `pm_sync` as a
// principal step, so the principal still writes its own audit rows. In any other scope it runs unchanged.
// ---------------------------------------------------------------------------------------------------------------
export function asPmSync<T>(path: string, fn: () => T): T {
  return runAsPrincipalStepIfScoped("pm_sync", path, fn);
}

export const mirrorNodeStatus = (...args: Parameters<typeof mirrorNodeStatusInScope>) =>
  asPmSync("pm.mirror-node-status", () => mirrorNodeStatusInScope(...args));
export const mirrorApprovalDecision = (...args: Parameters<typeof mirrorApprovalDecisionInScope>) =>
  asPmSync("pm.mirror-approval-decision", () => mirrorApprovalDecisionInScope(...args));
export const governanceAlertTicket = (...args: Parameters<typeof governanceAlertTicketInScope>) =>
  asPmSync("pm.alert-ticket", () => governanceAlertTicketInScope(...args));
export const governanceAlertTickets = (...args: Parameters<typeof governanceAlertTicketsInScope>) =>
  asPmSync("pm.alert-tickets", () => governanceAlertTicketsInScope(...args));
export const fileGovernanceAlertTicket = (...args: Parameters<typeof fileGovernanceAlertTicketInScope>) =>
  asPmSync("pm.alert-ticket-file", () => fileGovernanceAlertTicketInScope(...args));
