/**
 * ADR-0185 I3 — MEMORY RETENTION THAT RUNS.
 *
 * Two stores held what people asked and what agents answered, and neither was
 * ever deleted: the semantic cache filtered expired rows at read time only,
 * and conversations had no retention at all. This module deletes them.
 *
 *   job  semantic-cache-purge-sweep    hourly: deletes cache rows older than
 *                                      `semantic_cache_ttl_seconds` (strict
 *                                      3600). One summary audit row per pass.
 *   job  conversation-retention-sweep  daily: deletes conversations whose last
 *                                      message is older than
 *                                      `conversation_retention_days` (strict
 *                                      30); their messages cascade. One audit
 *                                      row per conversation, no content.
 *
 * Both walk OLDEST FIRST, in bounded batches (at most `PURGE_BATCH` ×
 * `PURGE_MAX_BATCHES` rows per pass, the rest on the next pass), and are
 * idempotent: a second pass over the same state deletes nothing.
 *
 * THE INCIDENT HOLD. Nothing that is evidence in an incident not yet closed is
 * deleted, whatever its age and whatever the D4 hold toggle says (as the D4
 * feedback sweep does): a conversation is held when such an incident LINKS it
 * (object type `conversation`) or COVERS its agent; a cache row is held when
 * such an incident covers its agent. "Covers" is `incidentCoversAgent`, the
 * one predicate the D4 evidence hold and the steward's read access already
 * share. The predicate is applied when selecting AND re-checked inside the
 * DELETE, so an incident opened between the two still holds the row (the
 * `feedback.ts` pattern).
 *
 * B3S-03 — AND THE DELETE IS SERIALISED WITH HOLD CREATION. Under READ
 * COMMITTED the re-check inside a DELETE reads the statement's snapshot, so an
 * incident (or a link) committing while the DELETE ran was not seen and the
 * row went. Every DELETE here (a person's own conversation, both sweeps) now
 * runs in a transaction whose FIRST statement takes `EVIDENCE_HOLD_LOCK_KEY`
 * shared (X15-H01's key; incident create / link / update take it exclusive):
 * a DELETE that starts while a hold is being created waits for it to commit,
 * and its re-check — a later statement, so a later snapshot — sees it.
 *
 * READ TIME too, so a missed pass never extends what a person can see:
 * `conversationRetentionState` says whether a conversation is past retention
 * and whether it is held; `conversations.ts` answers 404
 * `conversation_expired` for an expired, unheld one, refuses to continue an
 * expired one, and refuses a user's DELETE of a held one (409
 * `incident_evidence_hold`). The cache's lookup already filters on the TTL.
 *
 * `incidents.ts` is imported LAZILY: it reaches `conversations.ts` through
 * `use-cases.ts` → `agents-connectors.ts`, so a static import here would close
 * a module cycle (M-070).
 */
import {
  agentMemoryQuarantine,
  aiIncidentLinks,
  aiIncidents,
  and,
  approvals,
  asc,
  auditLog,
  builderAgentMemory,
  conversations,
  count,
  desc,
  eq,
  inArray,
  lt,
  projectContextItems,
  schedulerRuns,
  semanticCache,
  sql,
  type Db,
  type SQL,
} from "@regulait/db";
import type { SchedulerJobDefinition } from "./scheduler.js";
import { loadOrgSettings } from "./org-settings.js";
import { lockEvidenceHoldsShared } from "./agent-evidence-hold.js";
import { AGENT_MEMORY_EXPIRED_GRACE_HOURS, AGENT_MEMORY_QUARANTINE_MACHINE } from "@regulait/shared";
import { whereFrom } from "./state-transition.js";
import { supersedeOlderRevisionsSql } from "./memory-governance.js";

export const MEMORY_RETENTION_JOB_NAMES = {
  semanticCachePurge: "semantic-cache-purge-sweep",
  conversationRetention: "conversation-retention-sweep",
  /** ADR-0347 slice 2: expired agent memory and undecided quarantine */
  agentMemoryExpiry: "agent-memory-expiry-sweep",
} as const;

/** stable rule ids — the strings an operator greps the audit log for */
export const MEMORY_RETENTION_RULE_IDS = {
  semanticCachePurged: "semantic-cache-purged",
  conversationPurged: "conversation-retention-purged",
  /** a person's DELETE of a conversation an incident holds (409) */
  conversationDeleteHeld: "conversation-delete-refused-incident-hold",
  agentMemoryPurged: "agent-memory-expired-purged",
  agentMemoryQuarantineExpired: "agent-memory-quarantine-expired",
} as const;

const NIL = "00000000-0000-0000-0000-000000000000";
const DAY_MS = 86_400_000;
/** rows per DELETE */
export const PURGE_BATCH = 500;
/** batches per pass: a pass deletes at most PURGE_BATCH × this, the rest next pass */
export const PURGE_MAX_BATCHES = 20;

/** `audit_log.object_type` values this module writes (schema.ts enum, type-only) */
const OBJECT_CONVERSATION = "conversation" as const;
const OBJECT_SEMANTIC_CACHE = "semantic_cache" as const;
const OBJECT_AGENT_MEMORY = "agent_memory" as const;
/** projects.ts' conflict stage prefix (`CONTEXT_CONFLICT_PREFIX`), restated: importing projects.ts here closes a cycle */
const CONTEXT_CONFLICT_STAGE_PREFIX = "__context_conflict__:";

// ---------------------------------------------------------------------------
// the hold predicates
// ---------------------------------------------------------------------------

/**
 * A not-closed incident covers the agent `agentIdText` (an SQL expression
 * yielding the id), or — for a conversation — links `conversationIdText`.
 * Correlated to whatever row is in scope; safe inside SELECT, UPDATE and
 * DELETE (every column renders qualified).
 */
async function heldByOpenIncident(agentIdText: SQL, conversationIdText?: SQL): Promise<SQL> {
  const { incidentCoversAgent } = await import("./incidents.js");
  const linked = conversationIdText
    ? sql`EXISTS (SELECT 1 FROM ${aiIncidentLinks} WHERE ${aiIncidentLinks.incidentId} = ${aiIncidents.id}
        AND ${aiIncidentLinks.objectType} = 'conversation' AND ${aiIncidentLinks.objectId} = (${conversationIdText})::text) OR `
    : sql``;
  return sql`EXISTS (SELECT 1 FROM ${aiIncidents} WHERE ${aiIncidents.status} <> 'closed'
    AND (${linked}${incidentCoversAgent(agentIdText)}))`;
}

/** the hold for the conversation row in scope */
export function conversationHeldSql(): Promise<SQL> {
  return heldByOpenIncident(sql`${conversations.agentId}`, sql`${conversations.id}`);
}

/** the hold for the semantic-cache row in scope */
export function semanticCacheHeldSql(): Promise<SQL> {
  return heldByOpenIncident(sql`${semanticCache.agentId}`);
}

/** the hold for an agent-memory row: an open incident covers the agent it belongs to, or the agent that wrote it */
function agentMemoryHeldSql(agentIdText: SQL): Promise<SQL> {
  return heldByOpenIncident(agentIdText);
}

/**
 * Is this agent's memory evidence an incident not yet closed holds? The same hold the sweep applies, for an admin's
 * purge (memory-quarantine.ts): call it inside the purge's transaction after `lockEvidenceHoldsShared`.
 */
export async function agentMemoryIsHeld(tx: Db, agentId: string): Promise<boolean> {
  const held = await agentMemoryHeldSql(sql`${agentId}::uuid`);
  const res = await tx.execute(sql`SELECT ${held} AS held`);
  const rows = (res as unknown as { rows?: Array<{ held: boolean }> }).rows ?? (res as unknown as Array<{ held: boolean }>);
  return rows[0]?.held === true;
}

/** the instant before which a conversation's last activity means it has expired */
export function conversationRetentionCutoff(now: Date, retentionDays: number): Date {
  return new Date(now.getTime() - retentionDays * DAY_MS);
}

export interface ConversationRetentionState {
  /** last activity is older than the org's retention */
  expired: boolean;
  /** an incident not yet closed holds it (only computed when expired) */
  held: boolean;
  retentionDays: number;
}

/** READ-TIME enforcement: is this conversation past retention, and is it held? */
export async function conversationRetentionState(
  db: Db,
  conversation: { id: string; updatedAt: Date },
  now: Date = new Date(),
): Promise<ConversationRetentionState> {
  const { conversationRetentionDays: retentionDays } = await loadOrgSettings(db);
  const expired = conversation.updatedAt.getTime() < conversationRetentionCutoff(now, retentionDays).getTime();
  if (!expired) return { expired, held: false, retentionDays };
  return { expired, held: await conversationIsHeld(db, conversation.id), retentionDays };
}

/** is this conversation held by an incident not yet closed? */
export async function conversationIsHeld(db: Db, conversationId: string): Promise<boolean> {
  const held = await conversationHeldSql();
  const [row] = await db
    .select({ held: sql<boolean>`${held}` })
    .from(conversations)
    .where(eq(conversations.id, conversationId));
  return Boolean(row?.held);
}

/**
 * A person's DELETE of their own conversation, with the hold re-checked inside
 * the statement. `deleted` false + `held` true = an incident holds it (409).
 */
export async function deleteOwnConversation(
  db: Db,
  conversationId: string,
  userId: string,
): Promise<{ deleted: boolean; held: boolean }> {
  const held = await conversationHeldSql();
  // B3S-03: the hold lock (shared) first, then the re-check inside the DELETE
  const rows = await db.transaction(async (rawTx) => {
    const tx = rawTx as unknown as Db;
    await lockEvidenceHoldsShared(tx);
    return tx
      .delete(conversations)
      .where(and(eq(conversations.id, conversationId), eq(conversations.userId, userId), sql`NOT ${held}`))
      .returning({ id: conversations.id });
  });
  if (rows.length > 0) return { deleted: true, held: false };
  return { deleted: false, held: await conversationIsHeld(db, conversationId) };
}

// ---------------------------------------------------------------------------
// the sweeps
// ---------------------------------------------------------------------------

export interface SweepOptions {
  batch?: number;
  maxBatches?: number;
  /** TEST SEAM: runs between selecting a batch and deleting it, so a test can
   * open an incident in that gap and prove the DELETE re-checks the hold */
  onBatchSelected?: (ids: string[]) => Promise<void>;
}

export interface SemanticCachePurgeResult {
  purged: number;
  ttlSeconds: number;
  /** expired rows kept because an incident holds them (counted up to one batch) */
  held: number;
  /** the batch cap was reached: more expired rows remain for the next pass */
  more: boolean;
}

/**
 * `semantic-cache-purge-sweep`: delete cache rows older than the TTL, oldest
 * first, the hold re-checked in the DELETE. One summary audit row per pass
 * that deleted anything (counts and times only — never a prompt or answer).
 */
export async function runSemanticCachePurgeSweep(
  db: Db,
  now: Date,
  actorUserId: string | null = null,
  opts: SweepOptions = {},
): Promise<SemanticCachePurgeResult> {
  const batch = opts.batch ?? PURGE_BATCH;
  const maxBatches = opts.maxBatches ?? PURGE_MAX_BATCHES;
  const { semanticCacheTtlSeconds: ttlSeconds } = await loadOrgSettings(db);
  const cutoff = new Date(now.getTime() - ttlSeconds * 1000);
  const held = await semanticCacheHeldSql();
  const expired = lt(semanticCache.createdAt, cutoff);
  let purged = 0;
  let more = false;
  let oldest: Date | null = null;
  let newest: Date | null = null;
  const users = new Set<string>();
  const agentIds = new Set<string>();
  for (let i = 0; i < maxBatches; i++) {
    const due = await db
      .select({ id: semanticCache.id })
      .from(semanticCache)
      .where(and(expired, sql`NOT ${held}`))
      .orderBy(asc(semanticCache.createdAt), asc(semanticCache.id))
      .limit(batch);
    if (due.length === 0) break;
    await opts.onBatchSelected?.(due.map((d) => d.id));
    // B3S-03: the hold lock (shared) first, then the re-check inside the DELETE
    const rows = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      await lockEvidenceHoldsShared(tx);
      return tx
        .delete(semanticCache)
        .where(
          and(
            inArray(
              semanticCache.id,
              due.map((d) => d.id),
            ),
            expired,
            sql`NOT ${held}`,
          ),
        )
        .returning({ userId: semanticCache.userId, agentId: semanticCache.agentId, createdAt: semanticCache.createdAt });
    });
    purged += rows.length;
    for (const r of rows) {
      users.add(r.userId);
      agentIds.add(r.agentId);
      if (!oldest || r.createdAt < oldest) oldest = r.createdAt;
      if (!newest || r.createdAt > newest) newest = r.createdAt;
    }
    if (due.length < batch) break;
    if (i === maxBatches - 1) more = true;
  }
  const [{ n: heldCount } = { n: 0 }] = await db
    .select({ n: count() })
    .from(
      db
        .select({ id: semanticCache.id })
        .from(semanticCache)
        .where(and(expired, held))
        .limit(batch)
        .as("held_rows"),
    );
  if (purged > 0) {
    await db.insert(auditLog).values({
      userId: actorUserId ?? NIL,
      objectType: OBJECT_SEMANTIC_CACHE,
      objectId: null,
      detail: {
        subsystem: "memory-retention",
        job: MEMORY_RETENTION_JOB_NAMES.semanticCachePurge,
        purged,
        ttlSeconds,
        held: heldCount,
        more,
        users: users.size,
        agents: agentIds.size,
        oldestCreatedAt: oldest?.toISOString() ?? null,
        newestCreatedAt: newest?.toISOString() ?? null,
      },
      effect: "allow",
      ruleId: MEMORY_RETENTION_RULE_IDS.semanticCachePurged,
      ruleChain: [],
      reason:
        `semantic cache: ${purged} cached answer(s) older than ${ttlSeconds} s deleted` +
        (heldCount > 0 ? `; ${heldCount} kept as evidence for an incident not yet closed` : ""),
    });
  }
  return { purged, ttlSeconds, held: heldCount, more };
}

export interface ConversationRetentionResult {
  purged: number;
  retentionDays: number;
  /** expired conversations kept because an incident holds them (up to one batch) */
  held: number;
  heldIds: string[];
  more: boolean;
}

/**
 * `conversation-retention-sweep`: delete conversations whose last message is
 * older than the retention, oldest first, the hold re-checked in the DELETE;
 * messages cascade. One audit row per conversation: who, which agent, when —
 * never the title or a message.
 */
export async function runConversationRetentionSweep(
  db: Db,
  now: Date,
  actorUserId: string | null = null,
  opts: SweepOptions = {},
): Promise<ConversationRetentionResult> {
  const batch = opts.batch ?? PURGE_BATCH;
  const maxBatches = opts.maxBatches ?? PURGE_MAX_BATCHES;
  const { conversationRetentionDays: retentionDays } = await loadOrgSettings(db);
  const cutoff = conversationRetentionCutoff(now, retentionDays);
  const held = await conversationHeldSql();
  const expired = lt(conversations.updatedAt, cutoff);
  let purged = 0;
  let more = false;
  for (let i = 0; i < maxBatches; i++) {
    const due = await db
      .select({ id: conversations.id })
      .from(conversations)
      .where(and(expired, sql`NOT ${held}`))
      .orderBy(asc(conversations.updatedAt), asc(conversations.id))
      .limit(batch);
    if (due.length === 0) break;
    await opts.onBatchSelected?.(due.map((d) => d.id));
    const n = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      // B3S-03: the hold lock (shared) is this transaction's FIRST statement
      await lockEvidenceHoldsShared(tx);
      const rows = await tx
        .delete(conversations)
        .where(
          and(
            inArray(
              conversations.id,
              due.map((d) => d.id),
            ),
            expired,
            sql`NOT ${held}`,
          ),
        )
        .returning({
          id: conversations.id,
          userId: conversations.userId,
          agentId: conversations.agentId,
          projectId: conversations.projectId,
          createdAt: conversations.createdAt,
          updatedAt: conversations.updatedAt,
          // qualified by hand: drizzle renders RETURNING columns unqualified,
          // and an unqualified "id" here would bind to the message's own id
          messages: sql<number>`(SELECT count(*) FROM conversation_messages m WHERE m.conversation_id = "conversations"."id")`.mapWith(
            Number,
          ),
        });
      if (rows.length > 0) {
        await tx.insert(auditLog).values(
          rows.map((r) => ({
            userId: actorUserId ?? NIL,
            objectType: OBJECT_CONVERSATION,
            objectId: r.id,
            detail: {
              subsystem: "memory-retention",
              job: MEMORY_RETENTION_JOB_NAMES.conversationRetention,
              ownerUserId: r.userId,
              agentId: r.agentId,
              projectId: r.projectId,
              messages: r.messages,
              retentionDays,
              createdAt: r.createdAt.toISOString(),
              lastActivityAt: r.updatedAt.toISOString(),
            },
            effect: "allow" as const,
            ruleId: MEMORY_RETENTION_RULE_IDS.conversationPurged,
            ruleChain: [],
            reason: `conversation ${r.id}: deleted with its ${r.messages} message(s), ${retentionDays} days after its last activity`,
          })),
        );
      }
      return rows.length;
    });
    purged += n;
    if (due.length < batch) break;
    if (i === maxBatches - 1) more = true;
  }
  const heldRows = await db
    .select({ id: conversations.id })
    .from(conversations)
    .where(and(expired, held))
    .orderBy(asc(conversations.updatedAt))
    .limit(batch);
  return { purged, retentionDays, held: heldRows.length, heldIds: heldRows.map((r) => r.id), more };
}

export interface AgentMemoryExpiryResult {
  builderMemoryPurged: number;
  contextPurged: number;
  /** older context revisions expired because their accepted head was deleted (never resurrected) */
  contextSuperseded: number;
  quarantineExpired: number;
  /** past their time but kept because an incident not yet closed holds them (up to one batch each) */
  held: number;
  more: boolean;
}

/**
 * `agent-memory-expiry-sweep` (ADR-0347 slice 2): readers stop at `expires_at`; this deletes the row once it has also
 * been visible in history for AGENT_MEMORY_EXPIRED_GRACE_HOURS, and closes a quarantined write nobody decided by its
 * `held_until` (its text cleared, status `expired`). Database clock throughout. Held: a row whose agent (the builder
 * agent it belongs to, or the agent that wrote it) an incident not yet closed covers, whatever the D4 hold toggle says
 * (as the other sweeps). A
 * context revision a pending conflict approval names is kept for its arbiter. Deleting an accepted context revision
 * expires that key's older revisions in the same statement, so an older revision is never supplied in its place.
 */
export async function runAgentMemoryExpirySweep(
  db: Db,
  actorUserId: string | null = null,
  opts: Omit<SweepOptions, "onBatchSelected"> = {},
): Promise<AgentMemoryExpiryResult> {
  const batch = opts.batch ?? PURGE_BATCH;
  const maxBatches = opts.maxBatches ?? PURGE_MAX_BATCHES;
  const cutoff = sql`now() - make_interval(hours => ${AGENT_MEMORY_EXPIRED_GRACE_HOURS})`;
  const bamHeld = await agentMemoryHeldSql(sql`${builderAgentMemory.agentId}`);
  const pciHeld = await agentMemoryHeldSql(sql`${projectContextItems.producedByAgentId}`);
  const qHeld = await agentMemoryHeldSql(sql`coalesce(${agentMemoryQuarantine.builderAgentId}, ${agentMemoryQuarantine.producedByAgentId})`);
  const pendingConflict = sql`EXISTS (SELECT 1 FROM ${approvals} WHERE ${approvals.stageId} = ${CONTEXT_CONFLICT_STAGE_PREFIX} || ${projectContextItems.id}::text
    AND ${approvals.status} = 'pending')`;
  const out: AgentMemoryExpiryResult = { builderMemoryPurged: 0, contextPurged: 0, contextSuperseded: 0, quarantineExpired: 0, held: 0, more: false };

  for (let i = 0; i < maxBatches; i++) {
    const n = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      await lockEvidenceHoldsShared(tx);
      const due = tx
        .select({ id: builderAgentMemory.id })
        .from(builderAgentMemory)
        .where(and(sql`${builderAgentMemory.expiresAt} < ${cutoff}`, sql`NOT ${bamHeld}`))
        .orderBy(asc(builderAgentMemory.expiresAt))
        .limit(batch);
      const rows = await tx.delete(builderAgentMemory).where(inArray(builderAgentMemory.id, due)).returning({ agentId: builderAgentMemory.agentId });
      if (rows.length > 0) {
        await tx.insert(auditLog).values({
          userId: actorUserId ?? NIL,
          objectType: OBJECT_AGENT_MEMORY,
          objectId: null,
          detail: { subsystem: "memory-retention", job: MEMORY_RETENTION_JOB_NAMES.agentMemoryExpiry, store: "builder_agent_memory", purged: rows.length, agents: new Set(rows.map((r) => r.agentId)).size, graceHours: AGENT_MEMORY_EXPIRED_GRACE_HOURS },
          effect: "allow",
          ruleId: MEMORY_RETENTION_RULE_IDS.agentMemoryPurged,
          ruleChain: [],
          reason: `builder agent memory: ${rows.length} item(s) deleted ${AGENT_MEMORY_EXPIRED_GRACE_HOURS} h after they expired`,
        });
      }
      return rows.length;
    });
    out.builderMemoryPurged += n;
    if (n < batch) break;
    if (i === maxBatches - 1) out.more = true;
  }

  for (let i = 0; i < maxBatches; i++) {
    const r = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      await lockEvidenceHoldsShared(tx);
      const res = await tx.execute(sql`
        WITH gone AS (
          DELETE FROM ${projectContextItems} WHERE ${projectContextItems.id} IN (
            SELECT ${projectContextItems.id} FROM ${projectContextItems}
             WHERE ${projectContextItems.expiresAt} < ${cutoff} AND NOT ${pciHeld} AND NOT ${pendingConflict}
             ORDER BY ${projectContextItems.expiresAt} LIMIT ${batch})
            AND NOT ${pciHeld}
          RETURNING "id", "project_id", "key", "revision", "accepted"
        ), older AS (${supersedeOlderRevisionsSql("gone")})
        SELECT (SELECT count(*) FROM gone)::int AS purged, (SELECT count(DISTINCT "project_id") FROM gone)::int AS projects,
               (SELECT count(*) FROM older)::int AS superseded`);
      type Counts = { purged: number; projects: number; superseded: number };
      const rows = (res as unknown as { rows?: Counts[] }).rows ?? (res as unknown as Counts[]);
      const row = rows[0] ?? { purged: 0, projects: 0, superseded: 0 };
      if (row.purged > 0) {
        await tx.insert(auditLog).values({
          userId: actorUserId ?? NIL,
          objectType: OBJECT_AGENT_MEMORY,
          objectId: null,
          detail: { subsystem: "memory-retention", job: MEMORY_RETENTION_JOB_NAMES.agentMemoryExpiry, store: "project_context", ...row, graceHours: AGENT_MEMORY_EXPIRED_GRACE_HOURS },
          effect: "allow",
          ruleId: MEMORY_RETENTION_RULE_IDS.agentMemoryPurged,
          ruleChain: [],
          reason: `shared context: ${row.purged} revision(s) deleted ${AGENT_MEMORY_EXPIRED_GRACE_HOURS} h after they expired` +
            (row.superseded > 0 ? `; ${row.superseded} older revision(s) of the same keys expired with them` : ""),
        });
      }
      return row;
    });
    out.contextPurged += r.purged;
    out.contextSuperseded += r.superseded;
    if (r.purged < batch) break;
    if (i === maxBatches - 1) out.more = true;
  }

  for (let i = 0; i < maxBatches; i++) {
    const n = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      await lockEvidenceHoldsShared(tx);
      const due = tx
        .select({ id: agentMemoryQuarantine.id })
        .from(agentMemoryQuarantine)
        .where(and(eq(agentMemoryQuarantine.status, "held"), sql`${agentMemoryQuarantine.heldUntil} < now()`, sql`NOT ${qHeld}`))
        .orderBy(asc(agentMemoryQuarantine.heldUntil))
        .limit(batch);
      const rows = await tx
        .update(agentMemoryQuarantine)
        .set({ status: "expired", content: null, decidedAt: sql`now()` })
        .where(
          and(
            inArray(agentMemoryQuarantine.id, due),
            whereFrom(agentMemoryQuarantine.status, AGENT_MEMORY_QUARANTINE_MACHINE, "expire"),
            sql`NOT ${qHeld}`,
          ),
        )
        .returning({ id: agentMemoryQuarantine.id, store: agentMemoryQuarantine.store, heldUntil: agentMemoryQuarantine.heldUntil });
      if (rows.length > 0) {
        await tx.insert(auditLog).values(
          rows.map((r) => ({
            userId: actorUserId ?? NIL,
            objectType: OBJECT_AGENT_MEMORY,
            objectId: r.id,
            detail: { subsystem: "memory-retention", job: MEMORY_RETENTION_JOB_NAMES.agentMemoryExpiry, store: r.store, heldUntil: r.heldUntil.toISOString() },
            effect: "allow" as const,
            ruleId: MEMORY_RETENTION_RULE_IDS.agentMemoryQuarantineExpired,
            ruleChain: [],
            reason: `a quarantined ${r.store} write nobody released or purged by ${r.heldUntil.toISOString()} was closed; its text is cleared`,
          })),
        );
      }
      return rows.length;
    });
    out.quarantineExpired += n;
    if (n < batch) break;
    if (i === maxBatches - 1) out.more = true;
  }

  const [[a], [b], [c]] = await Promise.all([
    db.select({ n: count() }).from(builderAgentMemory).where(and(sql`${builderAgentMemory.expiresAt} < ${cutoff}`, bamHeld)),
    db.select({ n: count() }).from(projectContextItems).where(and(sql`${projectContextItems.expiresAt} < ${cutoff}`, pciHeld)),
    db.select({ n: count() }).from(agentMemoryQuarantine).where(and(eq(agentMemoryQuarantine.status, "held"), sql`${agentMemoryQuarantine.heldUntil} < now()`, qHeld)),
  ]);
  out.held = Number(a?.n ?? 0) + Number(b?.n ?? 0) + Number(c?.n ?? 0);
  return out;
}

/** The scheduler jobs this slice owns (spread by scheduler-jobs.ts). */
export function memoryRetentionJobDefinitions(): SchedulerJobDefinition[] {
  return [
    {
      name: MEMORY_RETENTION_JOB_NAMES.semanticCachePurge,
      description:
        "ADR-0185 I3: deletes semantic-cache answers older than the org's cache lifetime, oldest first. A row whose " +
        "agent an incident not yet closed covers is kept until the incident closes.",
      adr: "ADR-0185",
      defaultIntervalSeconds: 3600,
      run: async (ctx) => {
        const out = await runSemanticCachePurgeSweep(ctx.db, ctx.now, ctx.actorUserId);
        return { itemsProcessed: out.purged, detail: { ...out } };
      },
    },
    {
      name: MEMORY_RETENTION_JOB_NAMES.conversationRetention,
      description:
        "ADR-0185 I3: deletes conversations (and their messages) whose last activity is older than the org's " +
        "conversation retention, oldest first. One linked to, or whose agent is covered by, an incident not yet " +
        "closed is kept until the incident closes.",
      adr: "ADR-0185",
      defaultIntervalSeconds: 24 * 3600,
      run: async (ctx) => {
        const out = await runConversationRetentionSweep(ctx.db, ctx.now, ctx.actorUserId);
        return { itemsProcessed: out.purged, detail: { ...out, heldIds: out.heldIds.slice(0, 50) } };
      },
    },
    {
      name: MEMORY_RETENTION_JOB_NAMES.agentMemoryExpiry,
      description:
        "ADR-0347 slice 2: deletes shared context and builder agent memory a day after it expired (an accepted " +
        "revision's older revisions are expired with it, never resurrected), and closes quarantined memory writes " +
        "nobody decided in time. A row whose agent an incident not yet closed covers is kept until it closes.",
      adr: "ADR-0347",
      defaultIntervalSeconds: 3600,
      run: async (ctx) => {
        const out = await runAgentMemoryExpirySweep(ctx.db, ctx.actorUserId);
        return { itemsProcessed: out.builderMemoryPurged + out.contextPurged + out.quarantineExpired, detail: { ...out } };
      },
    },
  ];
}

// ---------------------------------------------------------------------------
// the memory-store inventory (counts only, never content)
// ---------------------------------------------------------------------------

export const MEMORY_STORE_KINDS = ["semantic_cache", "conversations", "builder_agent_memory", "project_context_items"] as const;
export type MemoryStoreKind = (typeof MEMORY_STORE_KINDS)[number];

export interface MemoryStoreView {
  kind: MemoryStoreKind;
  rows: number;
  oldestAt: string | null;
  isolation: string;
  retention: {
    setting: "semanticCacheTtlSeconds" | "conversationRetentionDays" | "agentMemoryTtlHours" | null;
    value: number | null;
    /** the job that deletes past the setting; null = nothing deletes this store yet */
    enforcedBy: string | null;
    lastRunAt: string | null;
  };
  /** past retention but kept because an incident holds it; null where no sweep runs */
  held: number | null;
  owner: { kind: "org" };
}

async function lastOkRun(db: Db, jobName: string): Promise<string | null> {
  const [r] = await db
    .select({ at: schedulerRuns.finishedAt })
    .from(schedulerRuns)
    .where(and(eq(schedulerRuns.jobName, jobName), eq(schedulerRuns.outcome, "ok")))
    .orderBy(desc(schedulerRuns.startedAt))
    .limit(1);
  return r?.at?.toISOString() ?? null;
}

/** `GET /v1/inventory/memory-stores`: one entry per store — counts, oldest
 * row, isolation, the retention that applies and who enforces it. */
export async function memoryStoreInventory(db: Db, now: Date = new Date()): Promise<{ stores: MemoryStoreView[] }> {
  const settings = await loadOrgSettings(db);
  const cacheCutoff = new Date(now.getTime() - settings.semanticCacheTtlSeconds * 1000);
  const convCutoff = conversationRetentionCutoff(now, settings.conversationRetentionDays);
  const [cacheHeld, convHeld] = await Promise.all([semanticCacheHeldSql(), conversationHeldSql()]);
  const iso = (d: Date | string | null | undefined): string | null => (d ? new Date(d).toISOString() : null);
  const memCutoff = sql`now() - make_interval(hours => ${AGENT_MEMORY_EXPIRED_GRACE_HOURS})`;
  const [bamHeld, pciHeld] = await Promise.all([
    agentMemoryHeldSql(sql`${builderAgentMemory.agentId}`),
    agentMemoryHeldSql(sql`${projectContextItems.producedByAgentId}`),
  ]);
  const [[cache], [cacheHeldN], [conv], [convHeldN], [bam], [pci], cacheRun, convRun, [bamHeldN], [pciHeldN], memRun] = await Promise.all([
    db.select({ n: count(), oldest: sql<Date | string | null>`min(${semanticCache.createdAt})` }).from(semanticCache),
    db.select({ n: count() }).from(semanticCache).where(and(lt(semanticCache.createdAt, cacheCutoff), cacheHeld)),
    db.select({ n: count(), oldest: sql<Date | string | null>`min(${conversations.updatedAt})` }).from(conversations),
    db.select({ n: count() }).from(conversations).where(and(lt(conversations.updatedAt, convCutoff), convHeld)),
    db.select({ n: count(), oldest: sql<Date | string | null>`min(${builderAgentMemory.createdAt})` }).from(builderAgentMemory),
    db.select({ n: count(), oldest: sql<Date | string | null>`min(${projectContextItems.createdAt})` }).from(projectContextItems),
    lastOkRun(db, MEMORY_RETENTION_JOB_NAMES.semanticCachePurge),
    lastOkRun(db, MEMORY_RETENTION_JOB_NAMES.conversationRetention),
    db.select({ n: count() }).from(builderAgentMemory).where(and(sql`${builderAgentMemory.expiresAt} < ${memCutoff}`, bamHeld)),
    db.select({ n: count() }).from(projectContextItems).where(and(sql`${projectContextItems.expiresAt} < ${memCutoff}`, pciHeld)),
    lastOkRun(db, MEMORY_RETENTION_JOB_NAMES.agentMemoryExpiry),
  ]);
  // ADR-0347: readers stop at each row's expiry; the sweep deletes it a grace period later
  const memorySweep = {
    setting: "agentMemoryTtlHours" as const,
    value: settings.agentMemoryTtlHours,
    enforcedBy: MEMORY_RETENTION_JOB_NAMES.agentMemoryExpiry,
    lastRunAt: memRun,
  };
  return {
    stores: [
      {
        kind: "semantic_cache",
        rows: cache?.n ?? 0,
        oldestAt: iso(cache?.oldest),
        isolation: "per user+agent",
        retention: {
          setting: "semanticCacheTtlSeconds",
          value: settings.semanticCacheTtlSeconds,
          enforcedBy: MEMORY_RETENTION_JOB_NAMES.semanticCachePurge,
          lastRunAt: cacheRun,
        },
        held: cacheHeldN?.n ?? 0,
        owner: { kind: "org" },
      },
      {
        kind: "conversations",
        rows: conv?.n ?? 0,
        // a conversation's age for retention is its last activity
        oldestAt: iso(conv?.oldest),
        isolation: "per user",
        retention: {
          setting: "conversationRetentionDays",
          value: settings.conversationRetentionDays,
          enforcedBy: MEMORY_RETENTION_JOB_NAMES.conversationRetention,
          lastRunAt: convRun,
        },
        held: convHeldN?.n ?? 0,
        owner: { kind: "org" },
      },
      {
        kind: "builder_agent_memory",
        rows: bam?.n ?? 0,
        oldestAt: iso(bam?.oldest),
        isolation: "per builder agent",
        retention: memorySweep,
        held: bamHeldN?.n ?? 0,
        owner: { kind: "org" },
      },
      {
        kind: "project_context_items",
        rows: pci?.n ?? 0,
        oldestAt: iso(pci?.oldest),
        isolation: "per project",
        retention: memorySweep,
        held: pciHeldN?.n ?? 0,
        owner: { kind: "org" },
      },
    ],
  };
}
