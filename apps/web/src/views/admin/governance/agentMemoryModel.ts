/**
 * ADR-0347 slice 2 — the agent memory screens: vocabularies, labels, URL builders and the small checks the page uses.
 *
 * The SPA does not import `@regulait/shared` at runtime, so the lifecycle and store vocabularies are mirrored here and
 * `agentMemoryModel.test.ts` imports the shared source and fails on drift. The gateway stays the authority: every
 * filter and id is checked there again, and release and purge ask the admin to confirm it is them.
 */
import type { Tone } from "../../../ui/kit";

export const AGENT_MEMORY_QUARANTINE_STATUSES = ["held", "released", "purged", "expired"] as const;
export type QuarantineStatus = (typeof AGENT_MEMORY_QUARANTINE_STATUSES)[number];
export const AGENT_MEMORY_STORES = ["project_context", "builder_agent_memory"] as const;
export type MemoryStore = (typeof AGENT_MEMORY_STORES)[number];
/** hours a held write waits for a decision, mirrored from AGENT_MEMORY_QUARANTINE_HOLD_HOURS */
export const QUARANTINE_HOLD_HOURS = 72;
export const PAGE_SIZE = 50;

export const STATUS_LABEL: Record<QuarantineStatus, string> = {
  held: "Waiting for review",
  released: "Released",
  purged: "Purged",
  expired: "Closed, not decided",
};
export const STATUS_TONE: Record<QuarantineStatus, Tone> = { held: "warn", released: "ok", purged: "neutral", expired: "neutral" };
export const STATUS_HELP: Record<QuarantineStatus, string> = {
  held: "Held where no agent can read it. Release it into its store, or purge it.",
  released: "An admin judged it safe and wrote it into its store. Every check ran again except the scan.",
  purged: "An admin destroyed the held text. The record of the finding is kept.",
  expired: `Nobody decided within ${QUARANTINE_HOLD_HOURS} hours, so the held text was cleared.`,
};
export const STORE_LABEL: Record<MemoryStore, string> = {
  project_context: "Shared project context",
  builder_agent_memory: "Builder agent memory",
};

/** the scan's detector codes, in words; anything new falls back to the code itself (shown as mono text) */
const DETECTOR_LABEL: Record<string, string> = {
  prompt_injection: "Instruction to an agent",
  jailbreak: "Jailbreak attempt",
  semantic_dlp: "Secret or credential",
  pii: "Personal data",
};
export interface ScanHit {
  detector: string;
  category: string;
  count: number;
}
export function detectorLabel(detector: string): string {
  return DETECTOR_LABEL[detector] ?? detector;
}
/** "Instruction to an agent, Personal data (2)": one entry per detector, counts summed */
export function hitsSentence(hits: ScanHit[]): string {
  const by = new Map<string, number>();
  for (const h of hits) by.set(h.detector, (by.get(h.detector) ?? 0) + h.count);
  if (by.size === 0) return "—";
  return [...by].map(([d, n]) => (n > 1 ? `${detectorLabel(d)} (${n})` : detectorLabel(d))).join(", ");
}

export interface LifecycleTransition {
  event: string;
  to: string;
  allowed: boolean;
  reason?: string;
}
export interface Finding {
  id: string;
  store: MemoryStore;
  projectId: string | null;
  builderAgentId: string | null;
  contextKey: string | null;
  baseRevision: number | null;
  requestedTtlHours: number | null;
  scanHits: ScanHit[];
  scanVersion: string;
  status: QuarantineStatus;
  provenance: {
    writtenByUserId: string | null;
    writtenByTeamId: string | null;
    sourceArtifactId: string | null;
    producedByRunId: string | null;
    producedByNodeId: string | null;
    producedByAgentId: string | null;
  };
  heldUntil: string;
  decidedByUserId: string | null;
  decidedAt: string | null;
  releasedItemId: string | null;
  createdAt: string;
  lifecycle: { state: string; transitions: LifecycleTransition[] };
}
export interface FindingDetail extends Finding {
  content: string | null;
}
export interface FindingPage {
  items: Finding[];
  next: string | null;
}

interface ItemBase {
  id: string;
  content: string;
  createdAt: string;
  expiresAt: string;
  expired: boolean;
}
export interface ContextItem extends ItemBase {
  store: "project_context";
  projectId: string;
  key: string;
  revision: number;
  accepted: boolean;
  provenance: {
    contributedByUserId: string | null;
    contributedByTeamId: string | null;
    sourceArtifactId: string | null;
    producedByRunId: string | null;
    producedByNodeId: string | null;
    producedByAgentId: string | null;
  };
}
export interface BuilderItem extends ItemBase {
  store: "builder_agent_memory";
  agentId: string;
  provenance: { createdByUserId: string | null };
}
export type MemoryItem = ContextItem | BuilderItem;
export interface ItemPage {
  items: MemoryItem[];
  next: string | null;
}

// ---- URLs --------------------------------------------------------------------------------------------------------

export interface FindingFilter {
  status: QuarantineStatus | "";
  store: MemoryStore | "";
}
export function findingsUrl(f: FindingFilter, before?: string | null): string {
  const q = new URLSearchParams({ limit: String(PAGE_SIZE) });
  if (f.status) q.set("status", f.status);
  if (f.store) q.set("store", f.store);
  if (before) q.set("before", before);
  return `/v1/agent-memory/quarantine?${q}`;
}
export function findingUrl(id: string): string {
  return `/v1/agent-memory/quarantine/${encodeURIComponent(id)}`;
}
export function releaseUrl(id: string): string {
  return `/v1/agent-memory/quarantine/${encodeURIComponent(id)}/release`;
}
export function purgeFindingUrl(id: string): string {
  return `/v1/agent-memory/quarantine/${encodeURIComponent(id)}/purge`;
}

export interface ItemFilter {
  store: MemoryStore;
  /** a project id (shared context) or a builder agent id (agent memory); blank for all */
  scopeId: string;
  includeExpired: boolean;
}
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** a courtesy check before the request; the gateway refuses a malformed id too */
export function scopeError(f: ItemFilter): string | null {
  const s = f.scopeId.trim();
  if (!s || UUID.test(s)) return null;
  return f.store === "project_context" ? "Enter a full project ID, or leave it blank for every project." : "Enter a full agent ID, or leave it blank for every agent.";
}
export function itemsUrl(f: ItemFilter, before?: string | null): string {
  const q = new URLSearchParams({ store: f.store, limit: String(PAGE_SIZE), includeExpired: f.includeExpired ? "true" : "false" });
  const s = f.scopeId.trim();
  if (s && UUID.test(s)) q.set(f.store === "project_context" ? "projectId" : "agentId", s);
  if (before) q.set("before", before);
  return `/v1/agent-memory/items?${q}`;
}
export function expireItemUrl(store: MemoryStore, id: string): string {
  return `/v1/agent-memory/items/${store}/${encodeURIComponent(id)}/expire`;
}
export function purgeItemUrl(store: MemoryStore, id: string): string {
  return `/v1/agent-memory/items/${store}/${encodeURIComponent(id)}/purge`;
}

// ---- small helpers -------------------------------------------------------------------------------------------------

/** a disabled lifecycle event's reason, from the gateway's own lifecycle view */
export function whyNot(f: Finding, event: "release" | "purge"): string | null {
  const t = f.lifecycle.transitions.find((x) => x.event === event);
  if (t?.allowed) return null;
  return t?.reason ?? STATUS_HELP[f.status];
}
/** the first line of stored text, for a table cell; the full text is shown in the row's detail */
export function preview(text: string, max = 120): string {
  const line = text.split("\n").find((l) => l.trim()) ?? "";
  return line.length > max ? `${line.slice(0, max - 1)}…` : line;
}
/** what a target is, in words: "Shared project context, key release-notes" */
export function targetSentence(f: Finding): string {
  return f.store === "project_context" ? `${STORE_LABEL.project_context}, key ${f.contextKey ?? "—"}` : STORE_LABEL.builder_agent_memory;
}
