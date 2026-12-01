/**
 * ADR-0360 (lane E41): the types and wording behind the endpoint fleet screens (staged agent update rollouts, per-group
 * self-update, one-line enrolment, per-device update attempts). Pure, so the sentences, tones and rules are tested
 * without a browser. The rollout lifecycle is the gateway's declared machine (ADR-0348): the screen offers only what
 * `lifecycle.transitions` says is allowed, and shows the gateway's own reason for the rest.
 */
import type { Tone } from "../../../ui/kit";

/** the gateway's accepted release version (ENDPOINT_AGENT_RELEASE_VERSION in @regulait/shared) */
export const RELEASE_VERSION = /^(?=.{1,32}$)[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]{1,30})?$/;
export const ROLLOUT_MAX_STAGES = 20;
export const ENROL_DEFAULT_MINUTES = 15;
export const ENROL_MAX_MINUTES = 60;

export interface Transition {
  event: string;
  to: string;
  allowed: boolean;
  reason?: string;
  by: string[];
  summary: string;
}
export interface Lifecycle {
  machine: string;
  state: string;
  terminal: boolean;
  transitions: Transition[];
}
export interface RolloutStage {
  ordinal: number;
  groupId: string | null;
  groupName: string;
  state: string;
  startedAt: string | null;
  completedAt: string | null;
}
export interface Rollout {
  id: string;
  sourceId: string;
  targetVersion: string;
  state: string;
  haltThreshold: { value: number; min: number; max: number; strict: number };
  approval: { requestedBy: string | null; requestedAt: string | null; decidedBy: string | null };
  createdAt: string;
  updatedAt: string;
  stages: RolloutStage[];
  lifecycle: Lifecycle;
}
export interface Attempt {
  id: string;
  deviceId: string;
  state: string;
  code: string | null;
  fromVersion: string;
  os: string;
  arch: string;
  expiresAt: string;
  reportedAt: string | null;
  createdAt: string;
  updatedAt: string;
  lifecycle: Lifecycle;
}
export interface DeviceGroup {
  id: string;
  name: string;
  description: string | null;
  deviceIds: string[];
}
export interface FleetSettings {
  groupId: string;
  groupName: string;
  selfUpdate: boolean;
  strict: { selfUpdate: boolean };
  updatedAt: string | null;
}
export interface Enrolment {
  token: { id: string; label: string; singleUse: boolean; deviceGroupId: string | null; createdAt: string; expiresAt: string };
  enrolment: { schema: string; issuer: string; token: string; expiresAt: string; command: string };
}
export interface AgentSource {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
}

export const ROLLOUT_STATE_LABEL: Record<string, string> = {
  draft: "Draft",
  start_requested: "Start requested",
  running: "Running",
  paused: "Paused",
  halted: "Halted",
  resume_requested: "Resume requested",
  completed: "Completed",
  aborted: "Aborted",
};
export const ROLLOUT_STATE_TONE: Record<string, Tone> = {
  draft: "neutral",
  start_requested: "info",
  running: "primary",
  paused: "warn",
  halted: "danger",
  resume_requested: "info",
  completed: "ok",
  aborted: "neutral",
};
export const STAGE_STATE_LABEL: Record<string, string> = { pending: "Pending", active: "Active", done: "Done" };

/** the admin events a person can take, in the order their buttons read; the system's events are never a button */
export const ADMIN_EVENTS = ["request_start", "approve_start", "reject_start", "advance", "complete", "pause", "request_resume", "approve_resume", "reject_resume", "abort"] as const;
export type AdminEvent = (typeof ADMIN_EVENTS)[number];
export const EVENT_LABEL: Record<AdminEvent, string> = {
  request_start: "Request start",
  approve_start: "Approve start",
  reject_start: "Reject start",
  advance: "Advance to next stage",
  complete: "Complete",
  pause: "Pause",
  request_resume: "Request resume",
  approve_resume: "Approve resume",
  reject_resume: "Reject resume",
  abort: "Abort",
};
/** events that cannot be taken back: confirmed before they are sent */
export const CONFIRM_EVENTS: readonly AdminEvent[] = ["abort", "complete"];
/** the two-person decisions: the gateway asks for a fresh step-up bound to each */
export const DECISION_EVENTS: readonly AdminEvent[] = ["approve_start", "reject_start", "approve_resume", "reject_resume"];

/**
 * The transitions to show as buttons. A transition that is legal from the state shows (enabled or, with the gateway's
 * reason, disabled); one the machine never allows from here is left out, so the buttons say what could happen next.
 * A terminal rollout has none.
 */
export function visibleTransitions(l: Lifecycle): Array<Transition & { event: AdminEvent }> {
  if (l.terminal) return [];
  const order = new Map<string, number>(ADMIN_EVENTS.map((e, i) => [e, i]));
  return l.transitions
    .filter((t): t is Transition & { event: AdminEvent } => order.has(t.event) && (t.allowed || isLegalButBlocked(t)))
    .sort((a, b) => order.get(a.event)! - order.get(b.event)!);
}
/** a blocked transition the machine does allow from this state carries a reason that is about the situation, not the state */
function isLegalButBlocked(t: Transition): boolean {
  const r = t.reason ?? "";
  return r !== "" && !/not allowed from|only from|illegal/i.test(r);
}

export type ThresholdChange = "same" | "tighten" | "loosen";
/** raising the halt threshold lets more devices fail before the update stops: a relaxation (step-up); lowering is free */
export function thresholdChange(current: number, want: number): ThresholdChange {
  return want === current ? "same" : want > current ? "loosen" : "tighten";
}
export function thresholdValid(want: number, b: { min: number; max: number }): boolean {
  return Number.isInteger(want) && want >= b.min && want <= b.max;
}

/** the create form's problems, in words; an empty list means it can be sent */
export function rolloutProblems(version: string, stages: readonly string[]): string[] {
  const out: string[] = [];
  if (!RELEASE_VERSION.test(version.trim())) out.push("Target version must look like 1.4.2 (optionally 1.4.2-rc.1).");
  if (stages.length === 0) out.push("Choose at least one device group as the first stage.");
  if (stages.length > ROLLOUT_MAX_STAGES) out.push(`At most ${ROLLOUT_MAX_STAGES} stages.`);
  if (new Set(stages).size !== stages.length) out.push("A device group can be a stage only once.");
  return out;
}

export function enrolProblems(label: string, minutes: number): string[] {
  const out: string[] = [];
  if (label.trim() === "") out.push("Give the enrolment a label.");
  if (label.trim().length > 100) out.push("The label is at most 100 characters.");
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > ENROL_MAX_MINUTES) out.push(`Valid for 1 to ${ENROL_MAX_MINUTES} minutes.`);
  return out;
}

export const ATTEMPT_STATE_TONE: Record<string, Tone> = { succeeded: "ok", failed: "danger", rolled_back: "danger", expired: "warn" };
export const attemptTone = (state: string): Tone => ATTEMPT_STATE_TONE[state] ?? "neutral";
/** "rolled_back" -> "Rolled back" */
export function humanState(s: string): string {
  const w = s.replace(/[_-]+/g, " ").trim();
  return w ? w.charAt(0).toUpperCase() + w.slice(1) : s;
}

/** the list routes' cursor query (page size 25, keyset cursor) */
export function pageUrl(path: string, cursor: string | null): string {
  const q = new URLSearchParams({ limit: "25" });
  if (cursor) q.set("cursor", cursor);
  return `${path}?${q.toString()}`;
}

/** only the first stage of a rollout is a group the reader can still change; this names the groups in order */
export function stageSummary(stages: readonly RolloutStage[]): string {
  return stages.map((s) => (s.groupId ? s.groupName : `${s.groupName} (deleted)`)).join(" → ");
}
