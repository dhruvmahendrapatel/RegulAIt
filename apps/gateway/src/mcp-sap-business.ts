/**
 * ADR-0230 slice A2 (gateway part) — SAP BUSINESS MCP SERVERS: every SAP write is approve-first.
 *
 * The SAP business tools live in the ABAP MCP server (ADR-0230 §1); the gateway decides who may call them. This module
 * owns the gateway's part of §5:
 *
 *   1. MARKING. `POST /v1/servers/:serverId/system-class` marks a server `sap_business` and, in the same transaction
 *      and audited, seeds the strict defaults as ordinary rows the admin can see and change:
 *        - a fleet approval rule on the server's WRITE tools (every tool under `sapReadsApproveFirst`): the org's quorum
 *          (`sapApprovalQuorum`, default 2, never below 1), bound to the exact arguments, approvers the
 *          marking admin plus a role the admin must name (the requester is never in the pool, ADR-0186 A);
 *        - a fleet rate limit on the server's WRITE tools: `sapWriteRatePerHour` calls per user per hour (default 10) (`rate_limits.write_only`, so one
 *          row covers write tools discovered later and never counts reads).
 *      Marking tightens, so it needs no step-up. Relaxing a seeded row goes through the ordinary rule paths, which
 *      already need the settings_relax step-up (rule-loosening.ts, DELETE /v1/rules). The tools stay unassigned: no
 *      person can call one until an admin grants it (the existing default-deny).
 *   2. UNMARKING (`DELETE`) drops the project requirement below: a settings_relax step-up bound to the server, audited.
 *      The seeded rows stay; they are ordinary rules.
 *   3. THE PROJECT REQUIREMENT (`sapWriteRefusal`, called by the proxy after the entitlement decision): a write to an SAP
 *      business server must be attributed to a live project with a budget. Unattributed, unknown, archived or
 *      unbudgeted is refused (`sap-write-needs-project`); unattributed runs only under `sapUnattributedWritesAllowed`
 *      (owner decision 2026-11-15, a stepped-up relaxation), audited, and not costed. The existing project budget gate
 *      then applies to the attributed call as to any other.
 *
 * On an SAP business server every tool is a write (the proxy ignores the upstream's `readOnlyHint`, review #798), so
 * the rule, the limit and the requirement below cannot be skipped by a manifest that calls a posting tool read-only.
 * The one exception is the server's READ ALLOW-LIST (`PUT /v1/servers/:serverId/system-class/read-tools/:toolName`):
 * an admin confirms a tool as a read behind a settings_relax step-up, bound to the definition confirmed; a manifest
 * sync that serves another definition drops the confirmation, and a fresh mark clears the list.
 *
 * An unmarked server whose name, URL or tools look like SAP business tools carries a hint (`sapBusinessHint`) on its
 * registration response and its system-class GET, so it is not left unmarked by oversight (security review #798).
 *
 * Out of this slice (ADR-0230 A2, blocked on slice A0): identity release, subject-token retention and the
 * confirm-by-fresh-step-up execution state.
 */
import { createHash, createHmac, hkdfSync } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { and, approvalRules, auditLog, eq, inArray, mcpServers, mcpTools, projects, rateLimits, requestIdempotencyKeys, sapBusinessReadTools, sql, type Db } from "@regulait/db";
import { canonicalMcpAudience, createApprovalRuleSchema } from "@regulait/shared";
import { pairwiseSubject } from "./delegated-token.js";
import { identitySecretsFor } from "./oauth/common.js";
import { seedServerPolicyTemplate, type ServerPolicyTemplateMatch } from "./rule-creates.js";
import { loadOrgSettings } from "./org-settings.js";
import { claimRequestKey } from "./request-idempotency.js";
import { requireStepUp } from "./step-up.js";
import { sapToolDefinitionDigest } from "./sap-tool-kind.js";

const NIL_USER = "00000000-0000-0000-0000-000000000000";

export const SAP_BUSINESS_RULE_IDS = {
  marked: "mcp-server-sap-business",
  unmarked: "mcp-server-sap-business-unmarked",
  needsProject: "sap-write-needs-project",
  keyRequired: "sap-idempotency-key-required",
  keyUnavailable: "sap-idempotency-key-unavailable",
  keyReused: "sap-idempotency-key-reused",
  outcome: "sap-business-outcome",
  readConfirmed: "sap-business-read-tool-confirmed",
  readRevoked: "sap-business-read-tool-revoked",
  readDropped: "sap-business-read-tool-definition-changed",
} as const;

/**
 * ADR-0230 §5's shipped defaults (owner decision 2026-11-15: kept as the defaults, each one an org setting). They are
 * the column defaults of `org_settings.sap_*`; `sapBusinessSettings` reads what the org has set.
 */
export const SAP_BUSINESS_DEFAULTS = {
  quorum: 2,
  maxCalls: 10,
  windowSeconds: 3600,
  unattributedWritesAllowed: false,
  readsApproveFirst: false,
} as const;

export interface SapBusinessSettings {
  /** the approval quorum a mark seeds: at least 1 (CHECK), and the requester never counts towards it */
  quorum: number;
  /** SAP writes per user per `windowSeconds` on the seeded write-only limit */
  maxCalls: number;
  windowSeconds: number;
  /** true = an SAP write with no project runs unattributed (a relaxation); a named project must still be live and budgeted */
  unattributedWritesAllowed: boolean;
  /** true = the seeded approval rule covers every tool on the server, not only writes (a tightening) */
  readsApproveFirst: boolean;
}

/** The org's SAP business settings (owner decision 2026-11-15), relaxed only through the stepped-up settings PUT. */
export async function sapBusinessSettings(db: Db): Promise<SapBusinessSettings> {
  const org = await loadOrgSettings(db);
  return {
    // belt and braces: the CHECK already holds it at 1 or more
    quorum: Math.max(1, org.sapApprovalQuorum),
    maxCalls: org.sapWriteRatePerHour,
    windowSeconds: SAP_BUSINESS_DEFAULTS.windowSeconds,
    unattributedWritesAllowed: org.sapUnattributedWritesAllowed,
    readsApproveFirst: org.sapReadsApproveFirst,
  };
}

export interface SapWriteRefusal {
  ruleId: string;
  reason: string;
}

/**
 * THE PROJECT REQUIREMENT. Null = not an SAP business server, a read tool, or a write attributed to a live budgeted
 * project (the call goes on to the kernel and the budget gate). A refusal writes its own audit row and is never costed.
 */
export async function sapWriteRefusal(
  db: Db,
  call: {
    userId: string;
    serverId: string;
    serverName: string;
    systemClass: string | null;
    toolName: string;
    toolKind: "read" | "write";
    projectId: string | null;
  },
): Promise<SapWriteRefusal | null> {
  if (call.systemClass !== "sap_business" || call.toolKind !== "write") return null;
  let why: string | null = null;
  if (!call.projectId) {
    // owner decision 2026-11-15: an org may allow unattributed SAP writes (a stepped-up, audited relaxation)
    if ((await sapBusinessSettings(db)).unattributedWritesAllowed) return null;
    why = "it is not attributed to a project";
  } else {
    const [project] = await db
      .select({ budgetUsd: projects.budgetUsd, archivedAt: projects.archivedAt })
      .from(projects)
      .where(eq(projects.id, call.projectId));
    if (!project) why = "its project does not exist";
    else if (project.archivedAt) why = "its project is archived";
    else if (project.budgetUsd == null) why = "its project has no budget";
  }
  if (!why) return null;
  const refusal: SapWriteRefusal = {
    ruleId: SAP_BUSINESS_RULE_IDS.needsProject,
    reason: `write tool '${call.toolName}' on SAP business server '${call.serverName}' refused: ${why}; an SAP write must be attributed to a project with an active budget`,
  };
  await db.insert(auditLog).values({
    userId: call.userId,
    serverId: call.serverId,
    toolName: call.toolName,
    detail: { phase: "sap-business", toolKind: call.toolKind, projectId: call.projectId, receiptClass: "decision" },
    effect: "deny",
    ruleId: refusal.ruleId,
    ruleChain: [],
    reason: refusal.reason,
  });
  return refusal;
}

/**
 * The rows the marks of this server SEEDED and that still exist (code review #798): read from the marks' own audit
 * rows, so a rule or limit an admin created by hand on the same server (a high-risk template rule, say) is never
 * reported as a seeded default.
 */
async function seededDefaults(db: Db, serverId: string): Promise<{ approvalRuleIds: string[]; rateLimitIds: string[] }> {
  const marks = await db
    .select({ ruleId: sql<string | null>`${auditLog.detail}->>'approvalRuleId'`, limitId: sql<string | null>`${auditLog.detail}->>'rateLimitId'` })
    .from(auditLog)
    .where(and(eq(auditLog.ruleId, SAP_BUSINESS_RULE_IDS.marked), eq(auditLog.serverId, serverId)))
    .limit(100);
  const ruleIds = [...new Set(marks.map((m) => m.ruleId).filter((x): x is string => !!x))];
  const limitIds = [...new Set(marks.map((m) => m.limitId).filter((x): x is string => !!x))];
  const rules = ruleIds.length ? await db.select({ id: approvalRules.id }).from(approvalRules).where(inArray(approvalRules.id, ruleIds)) : [];
  const limits = limitIds.length ? await db.select({ id: rateLimits.id }).from(rateLimits).where(inArray(rateLimits.id, limitIds)) : [];
  return { approvalRuleIds: rules.map((r) => r.id), rateLimitIds: limits.map((l) => l.id) };
}

/**
 * What a re-mark may reuse (review #798): rows at least as strict as the org's current settings, not scoped to a
 * deploy mode, and (for the rule) naming the approver pool this request names. Anything else is not reused, so a new
 * seeded row applies beside it (strictest wins). The shared template finder (rule-creates.ts) does the matching.
 */
function sapTemplateMatch(
  serverId: string,
  approvers: { approverUserId: string; approverRoleId: string },
  settings: SapBusinessSettings,
): ServerPolicyTemplateMatch {
  return {
    serverId,
    // a rule covering every tool is at least as strict as a write-only one; under readsApproveFirst only it is
    ruleCovers: settings.readsApproveFirst ? "all" : "writes",
    minQuorum: settings.quorum,
    actionScoped: true,
    approvers,
    limitCovers: "writes",
    maxCalls: settings.maxCalls,
    minWindowSeconds: settings.windowSeconds,
  };
}

// ---------------------------------------------------------------------------
// Review #798: the admin-confirmed read allow-list, and the hint on an unmarked server that looks like SAP
// ---------------------------------------------------------------------------

/** A manifest sync served another definition of a confirmed read: the confirmation goes, audited (the tool is a write). */
export async function dropSapReadConfirmation(tx: Db, serverId: string, toolName: string, trigger: string): Promise<void> {
  const [tool] = await tx.select({ id: mcpTools.id }).from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, toolName)));
  if (!tool) return;
  const gone = await tx.delete(sapBusinessReadTools).where(eq(sapBusinessReadTools.toolId, tool.id)).returning({ toolId: sapBusinessReadTools.toolId });
  if (gone.length === 0) return;
  await tx.insert(auditLog).values({
    userId: NIL_USER,
    serverId,
    toolName,
    objectType: "mcp_server",
    objectId: serverId,
    detail: { receiptClass: "configuration", phase: "sap-business", trigger },
    effect: "deny",
    ruleId: SAP_BUSINESS_RULE_IDS.readDropped,
    ruleChain: [],
    reason: `tool '${toolName}' on an SAP business server changed its definition since an admin confirmed it as a read; it is a write again until re-confirmed`,
  });
}

/** Tool names SAP's business APIs are served under: a known business tool, an OData service or an SAP entity set. */
const SAP_TOOL_SIGNS: readonly RegExp[] = [
  /\bAPI_[A-Z0-9_]+_SRV\b/,
  /\bA_[A-Z][a-z]+[A-Z][A-Za-z]*\b/,
  /\bBAPI_[A-Z0-9_]+\b/,
  /\bS\/?4\s?HANA\b/i,
  /\bSAP\b/,
];
const SAP_SERVER_SIGNS: readonly RegExp[] = [/\bSAP\b/i, /\bS\/?4\s?HANA\b/i, /\/sap\/(?:opu|bc)\//i];

export interface SapBusinessHint {
  code: "looks_like_sap_business";
  detail: string;
  /** what matched: at most five tool names, or 'name' / 'url' */
  matched: string[];
}

/**
 * Security review #798: a server that looks like it serves SAP business APIs but is not marked has none of the SAP
 * defaults (approve-first writes, the write-only limit, the project requirement). This hint says so; it changes
 * nothing, because marking is the admin's call. Pure: the server's name and URL, and its stored tools when known.
 */
export function sapBusinessHint(
  server: { name: string; url: string; systemClass: string | null },
  tools: ReadonlyArray<{ name: string; description: string | null }> = [],
): SapBusinessHint | null {
  if (server.systemClass === "sap_business") return null;
  const matched: string[] = [];
  if (SAP_SERVER_SIGNS.some((re) => re.test(server.name))) matched.push("name");
  let path = "";
  try {
    path = new URL(server.url).pathname;
  } catch {
    // not a URL (a stdio server): only the name and the tools speak
  }
  if (path && SAP_SERVER_SIGNS.some((re) => re.test(path))) matched.push("url");
  for (const t of tools) {
    if (matched.length >= 5) break;
    if (KNOWN_SAP_TOOLS[t.name] || SAP_TOOL_SIGNS.some((re) => re.test(t.name) || (t.description ? re.test(t.description) : false))) matched.push(t.name);
  }
  if (matched.length === 0) return null;
  return {
    code: "looks_like_sap_business",
    matched,
    detail:
      "this server looks like it serves SAP business APIs but is not marked SAP business, so its writes are not approve-first " +
      "and need no budgeted project. Mark it with POST /v1/servers/:serverId/system-class if it does.",
  };
}

const readToolParam = z.object({ serverId: z.string().uuid(), toolName: z.string().min(1).max(200) }).strict();

class NotSapBusiness extends Error {}
class UnknownTool extends Error {}

const serverParam = z.object({ serverId: z.string().uuid() }).strict();
export const markSapBusinessSchema = z
  .object({
    systemClass: z.literal("sap_business"),
    /** the approver role the marking admin must name (ADR-0230 §5.1); the admin is the named approver */
    approverRoleId: z.string().uuid(),
  })
  .strict();

class AlreadyMarked extends Error {}

export function registerMcpSapBusinessRoutes(app: FastifyInstance, db: Db): void {
  app.get("/v1/servers/:serverId/system-class", async (req, reply) => {
    const { serverId } = serverParam.parse(req.params);
    const [server] = await db.select({ name: mcpServers.name, url: mcpServers.url, systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId));
    if (!server) return reply.status(404).send({ error: "unknown_server" });
    const tools = await db.select({ name: mcpTools.name, description: mcpTools.description }).from(mcpTools).where(eq(mcpTools.serverId, serverId)).limit(500);
    const readTools =
      server.systemClass === "sap_business"
        ? await db
            .select({ toolName: mcpTools.name, confirmedByUserId: sapBusinessReadTools.confirmedByUserId, confirmedAt: sapBusinessReadTools.confirmedAt })
            .from(sapBusinessReadTools)
            .innerJoin(mcpTools, eq(mcpTools.id, sapBusinessReadTools.toolId))
            .where(eq(mcpTools.serverId, serverId))
            .orderBy(mcpTools.name)
            .limit(500)
        : [];
    return {
      serverId,
      name: server.name,
      systemClass: server.systemClass,
      ...(await seededDefaults(db, serverId)),
      readTools,
      sapBusinessHint: sapBusinessHint(server, tools),
    };
  });

  /** Mark a server SAP business and seed the defaults, in one transaction with its audit row. Tightens: no step-up. */
  app.post("/v1/servers/:serverId/system-class", async (req, reply) => {
    const { serverId } = serverParam.parse(req.params);
    const body = markSapBusinessSchema.parse(req.body);
    const adminId = req.authCtx.userId;
    if (!adminId) {
      return reply.status(400).send({ error: "approver_required", detail: "marking a server SAP business names the marking admin as an approver; sign in as a person. Nothing was changed." });
    }
    // owner decision 2026-11-15: the seeded values are the org's settings (defaults: quorum 2, 10 writes an hour)
    const settings = await sapBusinessSettings(db);
    const rule = createApprovalRuleSchema.parse({
      scope: "fleet",
      serverScope: "server",
      serverId,
      toolName: null,
      writeOnly: !settings.readsApproveFirst,
      approvalScope: "action",
      approverUserId: adminId,
      approverRoleId: body.approverRoleId,
      quorum: settings.quorum,
    });
    try {
      const out = await db.transaction(async (rawTx) => {
        const tx = rawTx as unknown as Db;
        // the server row's lock serialises two concurrent marks: the second sees the first's class and stops
        const [server] = await tx
          .select({ name: mcpServers.name, systemClass: mcpServers.systemClass })
          .from(mcpServers)
          .where(eq(mcpServers.id, serverId))
          .for("update");
        if (!server) return null;
        if (server.systemClass === "sap_business") throw new AlreadyMarked(server.name);
        await tx.update(mcpServers).set({ systemClass: "sap_business" }).where(eq(mcpServers.id, serverId));
        // security review #798: every stored tool kind on the server becomes 'write' with the mark, in the same
        // transaction, so no reader of mcp_tools.kind sees an upstream-claimed read
        // review #798: a fresh mark starts with every tool a write, so a read allow-list from an earlier mark goes
        await tx
          .delete(sapBusinessReadTools)
          .where(inArray(sapBusinessReadTools.toolId, tx.select({ id: mcpTools.id }).from(mcpTools).where(eq(mcpTools.serverId, serverId))));
        await tx.update(mcpTools).set({ kind: "write" }).where(eq(mcpTools.serverId, serverId));
        // review #798: a re-mark (mark, unmark, mark) reuses the rows the first mark seeded while they still hold the
        // settings, instead of seeding a second pair; one shared template seed with the ADR-0246 high-risk policy
        const seeded = await seedServerPolicyTemplate(
          tx,
          { rule, limit: { serverId, writeOnly: true, maxCalls: settings.maxCalls, windowSeconds: settings.windowSeconds } },
          sapTemplateMatch(serverId, { approverUserId: adminId, approverRoleId: body.approverRoleId }, settings),
        );
        const approval = seeded.approvalRule;
        const limit = seeded.rateLimit;
        const kept = { approvalRule: seeded.approvalRuleReused ? approval : null, rateLimit: seeded.rateLimitReused ? limit : null };
        await tx.insert(auditLog).values({
          userId: adminId,
          serverId,
          objectType: "mcp_server",
          objectId: serverId,
          detail: {
            receiptClass: "configuration",
            phase: "sap-business",
            via: req.authCtx.via,
            systemClass: "sap_business",
            approvalRuleId: approval.id,
            approvalRuleReused: kept.approvalRule !== null,
            rateLimitReused: kept.rateLimit !== null,
            // the approver pool of the rule actually in force (reused only when it matches this request)
            approverUserId: approval.approverUserId,
            approverRoleId: approval.approverRoleId,
            rateLimitId: limit.id,
            // the values of the rows in force (a reused row may be stricter than the settings)
            quorum: approval.quorum,
            writeOnly: approval.writeOnly,
            maxCalls: limit.maxCalls,
            windowSeconds: limit.windowSeconds,
            unattributedWritesAllowed: settings.unattributedWritesAllowed,
          },
          effect: "allow",
          ruleId: SAP_BUSINESS_RULE_IDS.marked,
          ruleChain: [],
          reason:
            `MCP server '${server.name}' marked SAP business: every ${approval.writeOnly ? "write " : ""}tool needs ${approval.quorum} approval(s) ` +
            `(requester excluded), at most ${limit.maxCalls} write calls per user per hour, and ` +
            (settings.unattributedWritesAllowed ? "a live, budgeted project when one is named" : "a budgeted project"),
        });
        return { approvalRule: approval, rateLimit: limit! };
      });
      if (!out) return reply.status(404).send({ error: "unknown_server" });
      return reply.status(201).send({ serverId, systemClass: "sap_business" as const, ...out });
    } catch (err) {
      if (err instanceof AlreadyMarked) {
        return reply.status(409).send({ error: "already_sap_business", detail: `MCP server '${err.message}' is already marked SAP business. Nothing was changed.` });
      }
      throw err;
    }
  });

  /** Unmarking drops the project requirement: a relaxation, so a settings_relax step-up bound to the server. */
  app.delete("/v1/servers/:serverId/system-class", async (req, reply) => {
    const { serverId } = serverParam.parse(req.params);
    const [server] = await db.select({ name: mcpServers.name, systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId));
    if (!server) return reply.status(404).send({ error: "unknown_server" });
    if (server.systemClass === null) return reply.status(409).send({ error: "not_classified", detail: `MCP server '${server.name}' has no system class. Nothing was changed.` });
    const su = await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { serverId, values: { mcpSystemClass: null } } });
    if (!su.ok) return reply;
    const changed = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      const [row] = await tx
        .update(mcpServers)
        .set({ systemClass: null })
        .where(and(eq(mcpServers.id, serverId), eq(mcpServers.systemClass, "sap_business")))
        .returning({ id: mcpServers.id });
      if (!row) return false;
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NIL_USER,
        serverId,
        objectType: "mcp_server",
        objectId: serverId,
        detail: { receiptClass: "configuration", phase: "sap-business", via: req.authCtx.via, systemClass: null, previous: "sap_business", stepUp: su.method },
        effect: "allow",
        ruleId: SAP_BUSINESS_RULE_IDS.unmarked,
        ruleChain: [],
        reason:
          `MCP server '${server.name}' is no longer marked SAP business: its writes no longer need a budgeted project. ` +
          `The seeded approval rule and rate limit stay until an admin changes them.`,
      });
      return true;
    });
    if (!changed) return reply.status(409).send({ error: "not_classified", detail: "the server's class changed meanwhile. Nothing was changed." });
    return reply.status(200).send({ serverId, systemClass: null });
  });

  /**
   * Review #798: confirm a tool of an SAP business server as a READ. A relaxation (the tool leaves the approval rule's
   * write coverage, the write-only limit and the project requirement), so a settings_relax step-up bound to the server
   * and the tool, audited. The confirmation binds the definition the admin sees now.
   */
  app.put("/v1/servers/:serverId/system-class/read-tools/:toolName", async (req, reply) => {
    const { serverId, toolName } = readToolParam.parse(req.params);
    const adminId = req.authCtx.userId;
    if (!adminId) return reply.status(400).send({ error: "person_required", detail: "confirming a read names the confirming admin; sign in as a person. Nothing was changed." });
    const [server] = await db.select({ name: mcpServers.name, systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId));
    if (!server) return reply.status(404).send({ error: "unknown_server" });
    if (server.systemClass !== "sap_business") {
      return reply.status(409).send({ error: "not_sap_business", detail: `MCP server '${server.name}' is not marked SAP business: its tools keep their own kinds. Nothing was changed.` });
    }
    const [tool] = await db.select({ id: mcpTools.id }).from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, toolName)));
    if (!tool) return reply.status(404).send({ error: "unknown_tool", detail: `MCP server '${server.name}' has no tool '${toolName}' in its inventory. Nothing was changed.` });
    const su = await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { serverId, values: { sapReadTool: toolName } } });
    if (!su.ok) return reply;
    try {
      const out = await db.transaction(async (rawTx) => {
        const tx = rawTx as unknown as Db;
        // the server row's lock serialises with a mark, an unmark and a manifest sync (which reads it FOR SHARE)
        const [locked] = await tx.select({ systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId)).for("update");
        if (locked?.systemClass !== "sap_business") throw new NotSapBusiness(server.name);
        const [current] = await tx
          .select({ id: mcpTools.id, description: mcpTools.description, inputSchema: mcpTools.inputSchema })
          .from(mcpTools)
          .where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, toolName)));
        if (!current) throw new UnknownTool(toolName);
        const definitionDigest = sapToolDefinitionDigest(current);
        const [row] = await tx
          .insert(sapBusinessReadTools)
          .values({ toolId: current.id, definitionDigest, confirmedByUserId: adminId })
          .onConflictDoUpdate({ target: sapBusinessReadTools.toolId, set: { definitionDigest, confirmedByUserId: adminId, confirmedAt: new Date() } })
          .returning();
        await tx.update(mcpTools).set({ kind: "read" }).where(eq(mcpTools.id, current.id));
        await tx.insert(auditLog).values({
          userId: adminId,
          serverId,
          toolName,
          objectType: "mcp_server",
          objectId: serverId,
          detail: { receiptClass: "configuration", phase: "sap-business", via: req.authCtx.via, relaxation: true, stepUp: su.method, definitionDigest },
          effect: "allow",
          ruleId: SAP_BUSINESS_RULE_IDS.readConfirmed,
          ruleChain: [],
          reason:
            `tool '${toolName}' on SAP business server '${server.name}' confirmed as a read: it no longer needs the write approval, ` +
            `the write-only limit or a budgeted project, until its definition changes or an admin revokes it`,
        });
        return row!;
      });
      return reply.status(200).send({ serverId, toolName, confirmedByUserId: out.confirmedByUserId, confirmedAt: out.confirmedAt });
    } catch (err) {
      if (err instanceof NotSapBusiness) return reply.status(409).send({ error: "not_sap_business", detail: "the server's class changed meanwhile. Nothing was changed." });
      if (err instanceof UnknownTool) return reply.status(404).send({ error: "unknown_tool", detail: "the tool left the inventory meanwhile. Nothing was changed." });
      throw err;
    }
  });

  /** Revoke a confirmed read: the tool is a write again. Tightens, so no step-up; audited. */
  app.delete("/v1/servers/:serverId/system-class/read-tools/:toolName", async (req, reply) => {
    const { serverId, toolName } = readToolParam.parse(req.params);
    const out = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      const [server] = await tx.select({ name: mcpServers.name, systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId)).for("update");
      if (!server) return "unknown_server" as const;
      const [tool] = await tx.select({ id: mcpTools.id }).from(mcpTools).where(and(eq(mcpTools.serverId, serverId), eq(mcpTools.name, toolName)));
      if (!tool) return "not_confirmed" as const;
      const gone = await tx.delete(sapBusinessReadTools).where(eq(sapBusinessReadTools.toolId, tool.id)).returning({ toolId: sapBusinessReadTools.toolId });
      if (gone.length === 0) return "not_confirmed" as const;
      if (server.systemClass === "sap_business") await tx.update(mcpTools).set({ kind: "write" }).where(eq(mcpTools.id, tool.id));
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? NIL_USER,
        serverId,
        toolName,
        objectType: "mcp_server",
        objectId: serverId,
        detail: { receiptClass: "configuration", phase: "sap-business", via: req.authCtx.via },
        effect: "allow",
        ruleId: SAP_BUSINESS_RULE_IDS.readRevoked,
        ruleChain: [],
        reason: `tool '${toolName}' on SAP business server '${server.name}' is no longer a confirmed read: it is a write again`,
      });
      return "revoked" as const;
    });
    if (out === "unknown_server") return reply.status(404).send({ error: "unknown_server" });
    if (out === "not_confirmed") return reply.status(404).send({ error: "not_confirmed", detail: `tool '${toolName}' is not a confirmed read on this server. Nothing was changed.` });
    return reply.status(200).send({ serverId, toolName, kind: "write" as const });
  });
}

// ---------------------------------------------------------------------------
// ADR-0230 A3 (with A2's HMAC key): the idempotency key, the approval binding, and the audit and usage detail
// ---------------------------------------------------------------------------

/** The ADR-0179 request-store scope an SAP business server's stored keys are claimed under. */
export const sapClaimScope = (serverId: string): string => `mcp-sap:${serverId}`;

/** The argument an SAP business write carries its caller-chosen key in (ADR-0230 §2). */
export const SAP_IDEMPOTENCY_ARGUMENT = "idempotencyKey";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The business object a known tool writes; a tool not listed here may name its own in its result (validated). */
const KNOWN_SAP_TOOLS: Readonly<Record<string, { service: string; entitySet: string }>> = {
  create_sales_order: { service: "API_SALES_ORDER_SRV", entitySet: "A_SalesOrder" },
};

// one entry, keyed by a hash of the data key, so the raw key is never retained as a map key (code review #882)
let hkdfCache: { id: string; base: Buffer } | null = null;
function sapKeyBase(dataKey: string): Buffer {
  const id = createHash("sha256").update(dataKey, "utf8").digest("hex");
  if (hkdfCache?.id !== id) {
    hkdfCache = { id, base: Buffer.from(hkdfSync("sha256", Buffer.from(dataKey, "utf8"), Buffer.alloc(0), "regulait/adr0230/sap-idempotency/v1", 32)) };
  }
  return hkdfCache.base;
}

/**
 * THE STORED KEY (ADR-0230 §2, "Squatting"): HMAC-SHA256(per-server secret, tenant ‖ pairwise sub ‖ caller key). The
 * per-server secret is derived from the data key (domain-separated, so it never equals the pairwise or nonce keys);
 * the tenant is this deployment, which the data key already names; the pairwise `sub` is the one the server's identity
 * assertion carries for this person. Two people with the same caller key get different stored keys, so one cannot
 * claim the other's. Formatted as a GUID so the server can send it to SAP as `RequestID`. Null without a data key.
 */
export function deriveSapIdempotencyKey(
  dataKey: string | undefined,
  server: { id: string; url: string },
  userId: string,
  callerKey: string,
): string | null {
  const secrets = identitySecretsFor(dataKey);
  if (!secrets || !dataKey) return null;
  const serverSecret = createHmac("sha256", sapKeyBase(dataKey)).update(`server\u0000${server.id}`).digest();
  const sub = pairwiseSubject(secrets.pairwiseKey, canonicalMcpAudience(server.url) ?? `mcp-server:${server.id}`, userId);
  const h = createHmac("sha256", serverSecret).update(`deployment\u0000${sub}\u0000${callerKey.toLowerCase()}`).digest("hex").slice(0, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/** What the audit and usage rows record about an SAP business call: identifiers only, never prices or addresses. */
export interface SapCallFacts {
  service: string | null;
  entitySet: string | null;
  /** the STORED (derived) key, never the caller's */
  idempotencyKey: string;
}

export type SapWritePreparation =
  | { kind: "not_sap" }
  | { kind: "prepared"; arguments: Record<string, unknown>; facts: SapCallFacts }
  | { kind: "refused"; ruleId: string; reason: string; detail: Record<string, unknown> };

/** The audit row of a held SAP preparation refusal, written when it is the call's answer. */
export async function recordSapRefusal(
  db: Db,
  call: { userId: string; serverId: string; toolName: string; toolKind: "read" | "write"; projectId: string | null },
  refusal: { ruleId: string; reason: string; detail: Record<string, unknown> },
): Promise<void> {
  await db.insert(auditLog).values({
    userId: call.userId,
    serverId: call.serverId,
    toolName: call.toolName,
    detail: { phase: "sap-business", toolKind: call.toolKind, projectId: call.projectId, receiptClass: "decision", ...refusal.detail },
    effect: "deny",
    ruleId: refusal.ruleId,
    ruleChain: [],
    reason: refusal.reason,
  });
}

/**
 * Before the decision: an SAP business write must carry a UUID `idempotencyKey`. The gateway replaces it with the
 * stored key, so the approval's payload binding (ADR-0104) covers the stored key and the upstream never sees the
 * caller's. A stored key used before (within the retention) with OTHER arguments is refused. A refusal is returned for
 * the proxy to hold until after the entitlement decision, then audited (`recordSapRefusal`).
 */
export async function prepareSapWrite(
  db: Db,
  dataKey: string | undefined,
  call: {
    userId: string;
    server: { id: string; url: string; name: string; systemClass: string | null };
    toolName: string;
    toolKind: "read" | "write";
    projectId: string | null;
    arguments: Record<string, unknown> | undefined;
    argumentsDigestOf: (args: Record<string, unknown>) => string;
  },
): Promise<SapWritePreparation> {
  if (call.server.systemClass !== "sap_business" || call.toolKind !== "write") return { kind: "not_sap" };
  // the refusal is returned, not audited: the proxy holds it until after the entitlement decision (review #798) and
  // audits it with `recordSapRefusal` only if it is the call's answer
  const refuse = async (ruleId: string, reason: string, extra: Record<string, unknown> = {}): Promise<SapWritePreparation> => ({
    kind: "refused",
    ruleId,
    reason,
    detail: extra,
  });
  const callerKey = call.arguments?.[SAP_IDEMPOTENCY_ARGUMENT];
  if (typeof callerKey !== "string" || !UUID_RE.test(callerKey)) {
    return refuse(
      SAP_BUSINESS_RULE_IDS.keyRequired,
      `write tool '${call.toolName}' on SAP business server '${call.server.name}' refused: it must carry '${SAP_IDEMPOTENCY_ARGUMENT}', a UUID chosen by the caller`,
    );
  }
  const stored = deriveSapIdempotencyKey(dataKey, call.server, call.userId, callerKey);
  if (!stored) {
    return refuse(
      SAP_BUSINESS_RULE_IDS.keyUnavailable,
      `write tool '${call.toolName}' on SAP business server '${call.server.name}' refused: the gateway data key is not configured, so the idempotency key cannot be derived`,
    );
  }
  const args = { ...call.arguments, [SAP_IDEMPOTENCY_ARGUMENT]: stored };
  const digest = call.argumentsDigestOf(args);
  const known = KNOWN_SAP_TOOLS[call.toolName];
  const facts: SapCallFacts = { service: known?.service ?? null, entitySet: known?.entitySet ?? null, idempotencyKey: stored };
  // code review #882: the ADR-0179 request store claims the stored key, bound to these arguments. The unique
  // (user, scope, key) index serialises concurrent first uses, so two calls with one key and different fields cannot
  // both pass; the 30-day window and the idempotency-key sweep are the store's own
  const claim = await claimRequestKey(db, { userId: call.userId, scope: sapClaimScope(call.server.id), key: stored, requestDigest: digest });
  if (claim === "reused") {
    return refuse(
      SAP_BUSINESS_RULE_IDS.keyReused,
      `write tool '${call.toolName}' on SAP business server '${call.server.name}' refused: this idempotency key was already used with other arguments; choose a new key`,
      { sap: facts },
    );
  }
  return { kind: "prepared", arguments: args, facts };
}

const SAP_IDENT_RE = /^[A-Za-z0-9_]{1,64}$/;
const SAP_DOC_RE = /^[A-Za-z0-9_-]{1,40}$/;
const businessDocumentSchema = z
  .object({
    service: z.string().regex(SAP_IDENT_RE).optional(),
    entitySet: z.string().regex(SAP_IDENT_RE).optional(),
    documentNumber: z.string().regex(SAP_DOC_RE).optional(),
    replayed: z.boolean().optional(),
    errorCode: z.string().regex(SAP_IDENT_RE).optional(),
  })
  .passthrough();

export interface SapOutcome extends SapCallFacts {
  documentNumber: string | null;
  /** an idempotent replay the gateway verified against the stored key's claim (code review #882): charged 0 */
  replayed: boolean;
  /** the server said `replayed: true`, but the stored key's claim records no earlier run: charged as a run */
  replayUnverified: boolean;
  errorCode: string | null;
}

/**
 * Read the server's result contract (`structuredContent.businessDocument`, ADR-0230 §2's result): the document number,
 * whether it was an idempotent replay, and on an SAP error its code. Each value is shape-checked and anything else is
 * dropped, because the result is the upstream's text: SAP's error text, prices and partner data never reach the audit.
 */
export function readSapOutcome(facts: SapCallFacts, result: unknown): SapOutcome {
  const raw = (result as { structuredContent?: { businessDocument?: unknown } } | null)?.structuredContent?.businessDocument;
  const parsed = businessDocumentSchema.safeParse(raw);
  const doc = parsed.success ? parsed.data : {};
  return {
    service: facts.service ?? doc.service ?? null,
    entitySet: facts.entitySet ?? doc.entitySet ?? null,
    idempotencyKey: facts.idempotencyKey,
    documentNumber: doc.documentNumber ?? null,
    replayed: doc.replayed === true,
    replayUnverified: false,
    errorCode: doc.errorCode ?? null,
  };
}

/**
 * Code review #882: the server's `replayed: true` is its own claim, so it is checked against the stored key's claim in
 * the ADR-0179 store before it zeroes the charge. A replay is honoured only when an earlier call under this stored key
 * ran and did the work (marked on the claim below); otherwise it is charged as a run and recorded as unverified. A run
 * that did the work (not a replay, no SAP error, no tool error) marks its claim, identifiers only. The claim's 30-day
 * window is the store's: a replay after the sweep is charged, the conservative reading.
 */
export async function settleSapOutcome(
  db: Db,
  call: { userId: string; serverId: string; toolError: boolean },
  outcome: SapOutcome,
): Promise<SapOutcome> {
  const where = and(
    eq(requestIdempotencyKeys.userId, call.userId),
    eq(requestIdempotencyKeys.scope, sapClaimScope(call.serverId)),
    eq(requestIdempotencyKeys.key, outcome.idempotencyKey),
  );
  if (outcome.replayed) {
    const [claim] = await db.select({ response: requestIdempotencyKeys.response }).from(requestIdempotencyKeys).where(where);
    if (claim?.response?.sapExecuted === true) return outcome;
    return { ...outcome, replayed: false, replayUnverified: true };
  }
  if (!outcome.errorCode && !call.toolError) {
    await db
      .update(requestIdempotencyKeys)
      .set({ response: { sapExecuted: true, ...(outcome.documentNumber ? { documentNumber: outcome.documentNumber } : {}) } })
      .where(where);
  }
  return outcome;
}

/** The outcome row: what the reviewer needs about the business call, beside the decision row. */
export async function recordSapOutcome(
  db: Db,
  call: { userId: string; serverId: string; toolName: string; projectId: string | null; approvalId: string | null; decisionAuditId: string },
  outcome: SapOutcome,
): Promise<void> {
  await db.insert(auditLog).values({
    userId: call.userId,
    serverId: call.serverId,
    toolName: call.toolName,
    detail: {
      phase: "sap-business",
      receiptClass: "excluded",
      projectId: call.projectId,
      decisionAuditId: call.decisionAuditId,
      approvalId: call.approvalId,
      sap: outcome,
    },
    effect: "allow",
    ruleId: SAP_BUSINESS_RULE_IDS.outcome,
    ruleChain: [],
    reason: outcome.errorCode
      ? `SAP business call '${call.toolName}' failed upstream with SAP error code ${outcome.errorCode}`
      : outcome.replayed
        ? `SAP business call '${call.toolName}' replayed an earlier result for its idempotency key${outcome.documentNumber ? ` (document ${outcome.documentNumber})` : ""}; not charged`
        : outcome.replayUnverified
          ? `SAP business call '${call.toolName}' was reported as a replay, but its idempotency key has no earlier run on record; charged as a run`
          : `SAP business call '${call.toolName}' ran${outcome.documentNumber ? `, document ${outcome.documentNumber}` : ""}`,
  });
}
