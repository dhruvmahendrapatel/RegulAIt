/**
 * ADR-0347 slice 2 — AGENT MEMORY QUARANTINE AND ADMIN CONTROLS.
 *
 * Slice 1 refused a memory write the scan flagged. Slice 2 holds it instead (memory-governance.ts writes the
 * `agent_memory_quarantine` row and names it in the 422): the row is the finding an admin reviews. Nothing in
 * quarantine is ever supplied to a model; no reader queries the table, and row-level security lets only an admin (or
 * the sweep) read it.
 *
 * Routes (admin-only by the default admin gate; API-only, KNOWN_UI_GAPS against #453):
 *   GET  /v1/agent-memory/quarantine                         findings, newest first, without the held text
 *   GET  /v1/agent-memory/quarantine/:quarantineId           one finding with its held text (the read is audited)
 *   POST /v1/agent-memory/quarantine/:quarantineId/release   writes the text into its store as its original writer,
 *                                                            through every check but the scan (settings_relax step-up)
 *   POST /v1/agent-memory/quarantine/:quarantineId/purge     destroys the held text (settings_relax step-up; refused
 *                                                            while an incident not yet closed covers the agent)
 *   GET  /v1/agent-memory/items                              stored memory with provenance and expiry
 *   POST /v1/agent-memory/items/:store/:itemId/expire        expires one item now (audited)
 *   POST /v1/agent-memory/items/:store/:itemId/purge         deletes one item (settings_relax step-up; the same hold)
 *
 * Every state change of a finding is a conditional UPDATE on `AGENT_MEMORY_QUARANTINE_MACHINE.sourcesOf(event)`
 * (ADR-0348) under a row lock, and the database guard refuses any other move. Audit rows carry ids and counts, never
 * the text. The expiry sweep that deletes expired memory and closes undecided findings is in memory-retention.ts.
 */
import { z } from "zod";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  agentMemoryQuarantine,
  and,
  auditLog,
  builderAgentMemory,
  builderAgents,
  count,
  desc,
  eq,
  lt,
  projectContextItems,
  sql,
  users,
  type Db,
} from "@regulait/db";
import { AGENT_MEMORY_QUARANTINE_MACHINE, AGENT_MEMORY_QUARANTINE_STATUSES, AGENT_MEMORY_STORES, BUILDER_LIMITS } from "@regulait/shared";
import { requireStepUp } from "./step-up.js";
import { EVIDENCE_HOLD_REFUSED, lockEvidenceHoldsShared, withAgentEvidenceHold } from "./agent-evidence-hold.js";
import { agentMemoryIsHeld } from "./memory-retention.js";
import { contextReleaseWriters, expiresAtSql, governMemoryWrite, supersedeOlderRevisionsSql } from "./memory-governance.js";
import { whereFrom } from "./state-transition.js";
import { databaseNow } from "./db-clock.js";

const NIL = "00000000-0000-0000-0000-000000000000";
const PAGE_MAX = 100;

/** stable rule ids: the strings an operator greps the audit log for */
export const AGENT_MEMORY_RULE_IDS = {
  quarantineViewed: "agent-memory-quarantine-viewed",
  released: "agent-memory-quarantine-released",
  purged: "agent-memory-quarantine-purged",
  expired: "agent-memory-quarantine-expired",
  itemExpired: "agent-memory-item-expired",
  itemPurged: "agent-memory-item-purged",
  purgeHeld: "agent-memory-purge-refused-incident-hold",
} as const;

type Row = typeof agentMemoryQuarantine.$inferSelect;
type Store = (typeof AGENT_MEMORY_STORES)[number];

const idParam = z.object({ quarantineId: z.string().uuid() });
const itemParam = z.object({ store: z.enum(AGENT_MEMORY_STORES), itemId: z.string().uuid() });
const quarantineQuery = z.object({
  status: z.enum(AGENT_MEMORY_QUARANTINE_STATUSES).optional(),
  store: z.enum(AGENT_MEMORY_STORES).optional(),
  limit: z.coerce.number().int().min(1).max(PAGE_MAX).default(50),
  before: z.string().datetime({ offset: true }).optional(),
});
const itemsQuery = z.object({
  store: z.enum(AGENT_MEMORY_STORES),
  projectId: z.string().uuid().optional(),
  agentId: z.string().uuid().optional(),
  includeExpired: z.enum(["true", "false"]).default("false"),
  limit: z.coerce.number().int().min(1).max(PAGE_MAX).default(50),
  before: z.string().datetime({ offset: true }).optional(),
});

const actorOf = (req: FastifyRequest): string | null => req.authCtx.userId ?? null;

async function audit(
  db: Db,
  userId: string | null,
  objectId: string,
  ruleId: string,
  reason: string,
  detail: Record<string, unknown>,
  effect: "allow" | "deny" = "allow",
): Promise<void> {
  await db.insert(auditLog).values({
    userId: userId ?? NIL,
    objectType: "agent_memory",
    objectId,
    detail: { subsystem: "agent-memory", ...detail },
    effect,
    ruleId,
    ruleChain: [],
    reason,
  });
}

/** a finding without its text: what the list shows */
function findingView(r: Row) {
  return {
    id: r.id,
    store: r.store,
    projectId: r.projectId,
    builderAgentId: r.builderAgentId,
    contextKey: r.contextKey,
    baseRevision: r.baseRevision,
    requestedTtlHours: r.requestedTtlHours,
    scanHits: r.scanHits,
    scanVersion: r.scanVersion,
    status: r.status,
    provenance: {
      writtenByUserId: r.writtenByUserId,
      writtenByTeamId: r.writtenByTeamId,
      sourceArtifactId: r.sourceArtifactId,
      producedByRunId: r.producedByRunId,
      producedByNodeId: r.producedByNodeId,
      producedByAgentId: r.producedByAgentId,
    },
    heldUntil: r.heldUntil.toISOString(),
    decidedByUserId: r.decidedByUserId,
    decidedAt: r.decidedAt?.toISOString() ?? null,
    releasedItemId: r.releasedItemId,
    createdAt: r.createdAt.toISOString(),
    lifecycle: AGENT_MEMORY_QUARANTINE_MACHINE.describe(r.status),
  };
}

export function registerAgentMemoryQuarantineRoutes(app: FastifyInstance, db: Db): void {
  const notFound = (reply: FastifyReply) => reply.status(404).send({ error: "unknown_quarantine_item" });
  const notHeld = (reply: FastifyReply, r: Row) =>
    reply.status(409).send({ error: "quarantine_item_final", status: r.status, lifecycle: AGENT_MEMORY_QUARANTINE_MACHINE.describe(r.status) });

  // ---- findings -----------------------------------------------------------------------------------------------
  app.get("/v1/agent-memory/quarantine", async (req, reply) => {
    const q = quarantineQuery.safeParse(req.query ?? {});
    if (!q.success) return reply.status(400).send({ error: "invalid_query", issues: q.error.issues });
    const rows = await db
      .select()
      .from(agentMemoryQuarantine)
      .where(
        and(
          q.data.status ? eq(agentMemoryQuarantine.status, q.data.status) : undefined,
          q.data.store ? eq(agentMemoryQuarantine.store, q.data.store) : undefined,
          q.data.before ? lt(agentMemoryQuarantine.createdAt, new Date(q.data.before)) : undefined,
        ),
      )
      .orderBy(desc(agentMemoryQuarantine.createdAt), desc(agentMemoryQuarantine.id))
      .limit(q.data.limit + 1);
    const page = rows.slice(0, q.data.limit);
    return {
      items: page.map(findingView),
      next: rows.length > q.data.limit ? page[page.length - 1]!.createdAt.toISOString() : null,
      machine: AGENT_MEMORY_QUARANTINE_MACHINE.toJSON(),
    };
  });

  app.get("/v1/agent-memory/quarantine/:quarantineId", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return notFound(reply);
    const [row] = await db.select().from(agentMemoryQuarantine).where(eq(agentMemoryQuarantine.id, p.data.quarantineId));
    if (!row) return notFound(reply);
    // the held text may be a secret or PII: who read it is evidence
    if (row.content !== null) {
      await audit(db, actorOf(req), row.id, AGENT_MEMORY_RULE_IDS.quarantineViewed, "an admin read a quarantined memory write", {
        store: row.store,
      });
    }
    return { ...findingView(row), content: row.content };
  });

  app.post("/v1/agent-memory/quarantine/:quarantineId/release", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return notFound(reply);
    const id = p.data.quarantineId;
    const [peek] = await db.select().from(agentMemoryQuarantine).where(eq(agentMemoryQuarantine.id, id));
    if (!peek) return notFound(reply);
    if (peek.status !== "held") return notHeld(reply, peek);
    // releasing lets text the scan flagged reach a model's prompt: a relaxation, bound to this finding
    const su = await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { agentMemoryQuarantineId: id, values: { released: true } } });
    if (!su.ok) return reply;

    type Out = { status: number; body: unknown } | typeof EVIDENCE_HOLD_REFUSED;
    // The row lock serialises release, purge and the sweep for this finding; the store write runs on its own
    // connection through the store's own path, and the finding moves only if that write landed.
    const out: Out = await db.transaction(async (rawTx): Promise<Out> => {
      const tx = rawTx as unknown as Db;
      const [row] = await tx.select().from(agentMemoryQuarantine).where(eq(agentMemoryQuarantine.id, id)).for("update");
      if (!row) return { status: 404, body: { error: "unknown_quarantine_item" } };
      if (row.status !== "held") return { status: 409, body: { error: "quarantine_item_final", status: row.status } };
      if (!row.writtenByUserId) return { status: 409, body: { error: "writer_gone", detail: "the user who wrote this no longer exists; purge it instead" } };
      const written =
        row.store === "project_context" ? await releaseContext(app, db, row, row.writtenByUserId) : await releaseBuilderMemory(db, req, reply, row, row.writtenByUserId);
      if (written === EVIDENCE_HOLD_REFUSED) return written;
      if (written.status !== 201) return written;
      const itemId = (written.body as { id: string }).id;
      const [moved] = await tx
        .update(agentMemoryQuarantine)
        .set({ status: "released", content: null, decidedByUserId: actorOf(req), decidedAt: sql`now()`, releasedItemId: itemId })
        .where(and(eq(agentMemoryQuarantine.id, id), whereFrom(agentMemoryQuarantine.status, AGENT_MEMORY_QUARANTINE_MACHINE, "release")))
        .returning({ id: agentMemoryQuarantine.id });
      if (!moved) throw new Error("a locked held quarantine row did not move"); // the lock makes this unreachable
      await audit(tx, actorOf(req), id, AGENT_MEMORY_RULE_IDS.released, `an admin released a quarantined ${row.store} write into its store`, {
        store: row.store,
        releasedItemId: itemId,
        writtenByUserId: row.writtenByUserId,
        scanHits: row.scanHits,
        stepUp: su.method ?? null,
      });
      return { status: 200, body: { id, status: "released", releasedItemId: itemId, written: written.body } };
    });
    if (out === EVIDENCE_HOLD_REFUSED) return reply;
    return reply.status(out.status).send(out.body);
  });

  app.post("/v1/agent-memory/quarantine/:quarantineId/purge", async (req, reply) => {
    const p = idParam.safeParse(req.params);
    if (!p.success) return notFound(reply);
    const id = p.data.quarantineId;
    const [peek] = await db.select().from(agentMemoryQuarantine).where(eq(agentMemoryQuarantine.id, id));
    if (!peek) return notFound(reply);
    if (peek.status !== "held") return notHeld(reply, peek);
    // a purge destroys evidence: the same step-up class as a relaxation
    const su = await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { agentMemoryQuarantineId: id, values: { purged: true } } });
    if (!su.ok) return reply;
    const agentId = peek.builderAgentId ?? peek.producedByAgentId;
    const out = await underRetentionHold(db, agentId, async (tx) => {
      const [moved] = await tx
        .update(agentMemoryQuarantine)
        .set({ status: "purged", content: null, decidedByUserId: actorOf(req), decidedAt: sql`now()` })
        .where(and(eq(agentMemoryQuarantine.id, id), whereFrom(agentMemoryQuarantine.status, AGENT_MEMORY_QUARANTINE_MACHINE, "purge")))
        .returning({ id: agentMemoryQuarantine.id, store: agentMemoryQuarantine.store });
      if (moved) {
        await audit(tx, actorOf(req), id, AGENT_MEMORY_RULE_IDS.purged, `an admin purged a quarantined ${moved.store} write`, {
          store: moved.store,
          stepUp: su.method ?? null,
        });
      }
      return moved ?? null;
    });
    if (out === HELD) return refuseHeld(db, req, reply, id, agentId!);
    if (!out) {
      const [now] = await db.select().from(agentMemoryQuarantine).where(eq(agentMemoryQuarantine.id, id));
      return now ? notHeld(reply, now) : notFound(reply);
    }
    return reply.status(200).send({ id, status: "purged" });
  });

  // ---- stored memory ------------------------------------------------------------------------------------------
  app.get("/v1/agent-memory/items", async (req, reply) => {
    const q = itemsQuery.safeParse(req.query ?? {});
    if (!q.success) return reply.status(400).send({ error: "invalid_query", issues: q.error.issues });
    const now = await databaseNow(db);
    const live = q.data.includeExpired === "false";
    const before = q.data.before ? new Date(q.data.before) : null;
    if (q.data.store === "builder_agent_memory") {
      const rows = await db
        .select()
        .from(builderAgentMemory)
        .where(
          and(
            q.data.agentId ? eq(builderAgentMemory.agentId, q.data.agentId) : undefined,
            live ? sql`${builderAgentMemory.expiresAt} > now()` : undefined,
            before ? lt(builderAgentMemory.createdAt, before) : undefined,
          ),
        )
        .orderBy(desc(builderAgentMemory.createdAt), desc(builderAgentMemory.id))
        .limit(q.data.limit + 1);
      const page = rows.slice(0, q.data.limit);
      return {
        items: page.map((r) => ({
          store: "builder_agent_memory" as const,
          id: r.id,
          agentId: r.agentId,
          content: r.content,
          provenance: { createdByUserId: r.createdByUserId },
          createdAt: r.createdAt.toISOString(),
          expiresAt: r.expiresAt.toISOString(),
          expired: r.expiresAt <= now,
        })),
        next: rows.length > q.data.limit ? page[page.length - 1]!.createdAt.toISOString() : null,
      };
    }
    const rows = await db
      .select()
      .from(projectContextItems)
      .where(
        and(
          q.data.projectId ? eq(projectContextItems.projectId, q.data.projectId) : undefined,
          live ? sql`${projectContextItems.expiresAt} > now()` : undefined,
          before ? lt(projectContextItems.createdAt, before) : undefined,
        ),
      )
      .orderBy(desc(projectContextItems.createdAt), desc(projectContextItems.id))
      .limit(q.data.limit + 1);
    const page = rows.slice(0, q.data.limit);
    return {
      items: page.map((r) => ({
        store: "project_context" as const,
        id: r.id,
        projectId: r.projectId,
        key: r.key,
        revision: r.revision,
        accepted: r.accepted,
        content: r.content,
        provenance: {
          contributedByUserId: r.contributedByUserId,
          contributedByTeamId: r.contributedByTeamId,
          sourceArtifactId: r.sourceArtifactId,
          producedByRunId: r.producedByRunId,
          producedByNodeId: r.producedByNodeId,
          producedByAgentId: r.producedByAgentId,
        },
        createdAt: r.createdAt.toISOString(),
        expiresAt: r.expiresAt.toISOString(),
        expired: r.expiresAt <= now,
      })),
      next: rows.length > q.data.limit ? page[page.length - 1]!.createdAt.toISOString() : null,
    };
  });

  app.post("/v1/agent-memory/items/:store/:itemId/expire", async (req, reply) => {
    const p = itemParam.safeParse(req.params);
    if (!p.success) return reply.status(404).send({ error: "unknown_memory_item" });
    const { store, itemId } = p.data;
    const out = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      // one statement per store, named: the previous expiry is read in the same statement that moves it
      const res =
        store === "builder_agent_memory"
          ? await tx.execute(sql`UPDATE ${builderAgentMemory} m SET "expires_at" = now()
              FROM (SELECT "id", "expires_at" FROM ${builderAgentMemory} WHERE "id" = ${itemId}::uuid FOR UPDATE) prev
              WHERE m."id" = prev."id" AND prev."expires_at" > now()
              RETURNING m."expires_at" AS "expiresAt", prev."expires_at" AS "previous"`)
          : await tx.execute(sql`UPDATE ${projectContextItems} m SET "expires_at" = now()
              FROM (SELECT "id", "expires_at" FROM ${projectContextItems} WHERE "id" = ${itemId}::uuid FOR UPDATE) prev
              WHERE m."id" = prev."id" AND prev."expires_at" > now()
              RETURNING m."expires_at" AS "expiresAt", prev."expires_at" AS "previous"`);
      type Moved = { expiresAt: Date | string; previous: Date | string };
      const [moved] = (res as unknown as { rows?: Moved[] }).rows ?? (res as unknown as Moved[]);
      if (!moved) {
        const target = await memoryItemTarget(tx, store, itemId);
        return target ? { status: 409, body: { error: "already_expired" } } : { status: 404, body: { error: "unknown_memory_item" } };
      }
      const iso = (d: Date | string) => new Date(d).toISOString();
      await audit(tx, actorOf(req), itemId, AGENT_MEMORY_RULE_IDS.itemExpired, `an admin expired a ${store} item now`, {
        store,
        previousExpiresAt: iso(moved.previous),
      });
      return { status: 200, body: { store, id: itemId, expiresAt: iso(moved.expiresAt) } };
    });
    return reply.status(out.status).send(out.body);
  });

  app.post("/v1/agent-memory/items/:store/:itemId/purge", async (req, reply) => {
    const p = itemParam.safeParse(req.params);
    if (!p.success) return reply.status(404).send({ error: "unknown_memory_item" });
    const { store, itemId } = p.data;
    const target = await memoryItemTarget(db, store, itemId);
    if (!target) return reply.status(404).send({ error: "unknown_memory_item" });
    const su = await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { agentMemoryItem: { store, itemId }, values: { purged: true } } });
    if (!su.ok) return reply;
    const out = await underRetentionHold(db, target.agentId, async (tx) => {
      let superseded = 0;
      let deleted = false;
      if (store === "builder_agent_memory") {
        deleted = (await tx.delete(builderAgentMemory).where(eq(builderAgentMemory.id, itemId)).returning({ id: builderAgentMemory.id })).length > 0;
      } else {
        const res = await tx.execute(sql`
          WITH gone AS (
            DELETE FROM "project_context_items" WHERE "id" = ${itemId}::uuid
            RETURNING "id", "project_id", "key", "revision", "accepted"
          ), older AS (${supersedeOlderRevisionsSql("gone")})
          SELECT (SELECT count(*) FROM gone)::int AS deleted, (SELECT count(*) FROM older)::int AS superseded`);
        type Counts = { deleted: number; superseded: number };
        const r = ((res as unknown as { rows?: Counts[] }).rows ?? (res as unknown as Counts[]))[0];
        deleted = (r?.deleted ?? 0) > 0;
        superseded = r?.superseded ?? 0;
      }
      if (deleted) {
        await audit(tx, actorOf(req), itemId, AGENT_MEMORY_RULE_IDS.itemPurged, `an admin purged a ${store} item`, {
          store,
          ...(target.agentId ? { agentId: target.agentId } : {}),
          ...(target.projectId ? { projectId: target.projectId } : {}),
          olderRevisionsExpired: superseded,
          stepUp: su.method ?? null,
        });
      }
      return { deleted, superseded };
    });
    if (out === HELD) return refuseHeld(db, req, reply, itemId, target.agentId!);
    if (!out.deleted) return reply.status(404).send({ error: "unknown_memory_item" });
    return reply.status(200).send({ store, id: itemId, purged: true, olderRevisionsExpired: out.superseded });
  });
}

const HELD: unique symbol = Symbol("memory-evidence-held");

/**
 * A purge destroys memory, so it keeps the retention sweeps' hold (memory-retention.ts): nothing an incident not yet
 * closed holds as evidence is deleted, whatever the D4 hold toggle says. The hold lock is the transaction's first
 * statement (B3S-03), so an incident opened meanwhile is seen.
 */
async function underRetentionHold<T>(db: Db, agentId: string | null, write: (tx: Db) => Promise<T>): Promise<T | typeof HELD> {
  return db.transaction(async (rawTx) => {
    const tx = rawTx as unknown as Db;
    await lockEvidenceHoldsShared(tx);
    if (agentId && (await agentMemoryIsHeld(tx, agentId))) return HELD;
    return write(tx);
  });
}

async function refuseHeld(db: Db, req: FastifyRequest, reply: FastifyReply, objectId: string, agentId: string) {
  await audit(db, actorOf(req), objectId, AGENT_MEMORY_RULE_IDS.purgeHeld, "a memory purge was refused: an incident not yet closed covers the agent", { agentId }, "deny");
  return reply.status(409).send({ error: "incident_evidence_hold", detail: "an incident not yet closed holds this agent's memory as evidence", agentId });
}

/** whose evidence a memory item is: the agent an incident hold is checked against (its writer agent) */
async function memoryItemTarget(
  db: Db,
  store: Store,
  itemId: string,
): Promise<{ agentId: string | null; projectId: string | null } | null> {
  if (store === "builder_agent_memory") {
    const [r] = await db.select({ agentId: builderAgentMemory.agentId }).from(builderAgentMemory).where(eq(builderAgentMemory.id, itemId));
    return r ? { agentId: r.agentId, projectId: null } : null;
  }
  const [r] = await db
    .select({ agentId: projectContextItems.producedByAgentId, projectId: projectContextItems.projectId })
    .from(projectContextItems)
    .where(eq(projectContextItems.id, itemId));
  return r ?? null;
}

/** finish a quarantined context write through the store's own path, as its original writer */
async function releaseContext(app: FastifyInstance, db: Db, row: Row, writerId: string): Promise<{ status: number; body: unknown }> {
  const write = contextReleaseWriters.get(app);
  if (!write) throw new Error("the context store's routes are not registered on this app");
  const [writer] = await db.select({ isAdmin: users.isAdmin }).from(users).where(eq(users.id, writerId));
  return write({ userId: writerId, isAdmin: Boolean(writer?.isAdmin) }, row.projectId!, {
    key: row.contextKey!,
    content: row.content!,
    baseRevision: row.baseRevision ?? undefined,
    teamId: row.writtenByTeamId,
    sourceArtifactId: row.sourceArtifactId,
    producedByRunId: row.producedByRunId ?? undefined,
    producedByNodeId: row.producedByNodeId ?? undefined,
    expiresInHours: row.requestedTtlHours ?? undefined,
    releasingQuarantineId: row.id,
  });
}

/** finish a quarantined builder-memory write: the agent's cap, the expiry policy and the evidence hold still apply */
async function releaseBuilderMemory(
  db: Db,
  req: FastifyRequest,
  reply: FastifyReply,
  row: Row,
  writerId: string,
): Promise<{ status: number; body: unknown } | typeof EVIDENCE_HOLD_REFUSED> {
  const agentId = row.builderAgentId!;
  const [agent] = await db.select({ archivedAt: builderAgents.archivedAt, name: builderAgents.name }).from(builderAgents).where(eq(builderAgents.id, agentId));
  if (!agent || agent.archivedAt) return { status: 409, body: { error: "agent_archived" } };
  const [held] = await db
    .select({ n: count() })
    .from(builderAgentMemory)
    .where(and(eq(builderAgentMemory.agentId, agentId), sql`${builderAgentMemory.expiresAt} > now()`));
  if (Number(held?.n ?? 0) >= BUILDER_LIMITS.memoryPerAgent) {
    return { status: 422, body: { error: "memory_limit_reached", limit: BUILDER_LIMITS.memoryPerAgent } };
  }
  const gate = await governMemoryWrite(db, {
    store: "builder_agent_memory",
    text: row.content!,
    classificationTtlHours: null,
    requestedHours: row.requestedTtlHours ?? undefined,
    userId: writerId,
    objectType: "builder_agent",
    objectId: agentId,
    quarantine: { store: "builder_agent_memory", builderAgentId: agentId, content: row.content! },
    releasingQuarantineId: row.id,
  });
  if (!gate.ok) return { status: gate.status, body: gate.body };
  const written = await withAgentEvidenceHold(db, req, reply, agentId, "memory (release from quarantine)", async (tx) => {
    const [item] = await tx
      .insert(builderAgentMemory)
      .values({ agentId, content: row.content!, createdByUserId: writerId, expiresAt: expiresAtSql(gate.ttlHours) })
      .returning();
    await tx.insert(auditLog).values({
      userId: writerId,
      objectType: "builder_agent",
      objectId: agentId,
      detail: { memoryId: item!.id, ttlHours: gate.ttlHours, expiresAt: item!.expiresAt, releasedFromQuarantineId: row.id, releasedByUserId: actorOf(req) },
      effect: "allow",
      ruleId: "builder-agent-memory-added",
      ruleChain: [],
      reason: `memory added to '${agent.name}' (released from quarantine by an admin)`,
    });
    return item!;
  });
  if (written === EVIDENCE_HOLD_REFUSED) return written;
  return { status: 201, body: { id: written.id, expiresAt: written.expiresAt.toISOString() } };
}
