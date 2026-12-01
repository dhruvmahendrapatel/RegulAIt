/**
 * ADR-0356 (lane N-PM): the view model for a PM connection's work triggers (`GET /v1/pm/triggers`). Labels, tones and
 * the item-mirror reading live here so the page only renders (ADR-0200 #2).
 *
 * Two lifecycles are shown, both declared on the server (ADR-0348) and sent as data:
 *  - the hand-over (`state`, PM_WORK_TRIGGER_MACHINE): received → accepted → running → written back, or denied / failed;
 *  - what the work item has been told of its workflow (`itemMirror`, PM_ITEM_MIRROR_MACHINE): `describe(state)`, so the
 *    allowed next moves come from the server, never from a copy of the table here.
 */
import type { Tone } from "../../../ui/kit";

export type PmTriggerState = "received" | "accepted" | "denied" | "running" | "written_back" | "failed";
export type PmTriggerMechanism = "assignment" | "mention" | "rule";

export interface ItemMirrorTransition {
  event: string;
  to: string;
  allowed: boolean;
  reason?: string;
  summary: string;
}

/** the server's `PM_ITEM_MIRROR_MACHINE.describe(state)` */
export interface ItemMirror {
  machine: string;
  state: string;
  terminal: boolean;
  transitions: ItemMirrorTransition[];
}

export interface PmTrigger {
  id: string;
  externalId: string;
  mechanism: PmTriggerMechanism;
  actorPmUserId: string | null;
  userId: string | null;
  state: PmTriggerState;
  outcomeCode: string | null;
  outcomeDetail: string | null;
  instanceId: string | null;
  createdAt: string;
  updatedAt: string;
  /** null until the start was written back to the item */
  itemMirror: ItemMirror | null;
}

export interface PmTriggersPage {
  triggers: PmTrigger[];
  nextBefore: string | null;
}

export const TRIGGER_STATE_LABEL: Record<PmTriggerState, string> = {
  received: "Received",
  accepted: "Accepted",
  denied: "Not started",
  running: "Running",
  written_back: "Done, item told",
  failed: "Failed",
};

export const TRIGGER_STATE_TONE: Record<PmTriggerState, Tone> = {
  received: "neutral",
  accepted: "info",
  denied: "warn",
  running: "info",
  written_back: "ok",
  failed: "danger",
};

export const MECHANISM_LABEL: Record<PmTriggerMechanism, string> = {
  assignment: "Assigned to the agent",
  mention: "Agent mentioned",
  rule: "Automation rule",
};

const MIRROR_STATE_LABEL: Record<string, string> = {
  started: "Told it started",
  compensating: "Told it is undoing its steps",
  completed: "Told it completed",
  aborted: "Told it was aborted",
  denied: "Told it was denied",
  rolled_back: "Told it was rolled back",
};

const MIRROR_STATE_TONE: Record<string, Tone> = {
  started: "info",
  compensating: "warn",
  completed: "ok",
  aborted: "neutral",
  denied: "warn",
  rolled_back: "warn",
};

/** a label for any state the server names; an unknown one is shown in words, never as a raw code */
export function mirrorStateLabel(state: string): string {
  return MIRROR_STATE_LABEL[state] ?? `Told: ${state.replace(/_/g, " ")}`;
}

export function mirrorStateTone(state: string): Tone {
  return MIRROR_STATE_TONE[state] ?? "neutral";
}

/** the lines under the item's state: what it can be told next, from the server's declared moves */
export function mirrorNextText(mirror: ItemMirror): string {
  if (mirror.terminal) return "Final: the item is told nothing more.";
  const next = mirror.transitions.filter((t) => t.allowed).map((t) => MIRROR_STATE_LABEL[t.to]?.replace(/^Told /, "") ?? t.to.replace(/_/g, " "));
  return next.length ? `Next it can be told: ${next.join(", ")}.` : "Nothing more is expected.";
}

/** the outcome code in words, for the secondary line; the server's own sentence (`outcomeDetail`) is the main text */
export function outcomeCodeLabel(code: string): string {
  const words = code.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** `GET /v1/pm/triggers` for one connection, the next page after `before` */
export function triggersQuery(connectionName: string, before: string | null | undefined): string {
  const q = new URLSearchParams({ connectionName });
  if (before) q.set("before", before);
  return q.toString();
}
