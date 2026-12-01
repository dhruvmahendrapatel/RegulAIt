/**
 * ADR-0342 slice 2 — the approval queue's priority and due-date controls: the vocabulary, the labels and the checks.
 *
 * The SPA does not import `@regulait/shared` at runtime, so the vocabulary and the loosening rule are mirrored here and
 * `taskScheduleModel.test.ts` imports the shared source and fails on drift. The checks are a courtesy (they save a round
 * trip and say up front that a change needs a confirmation); the gateway repeats every one and stays the authority.
 * The escalation policy is not offered here: it is left unchanged (the route reads an absent field as "unchanged").
 */
import type { Tone } from "../../../ui/kit";

export const TASK_PRIORITIES = ["low", "normal", "high", "urgent"] as const;
export type TaskPriority = (typeof TASK_PRIORITIES)[number];

export const PRIORITY_LABEL: Record<TaskPriority, string> = { low: "Low", normal: "Normal", high: "High", urgent: "Urgent" };
export const PRIORITY_TONE: Record<TaskPriority, Tone> = { low: "neutral", normal: "neutral", high: "warn", urgent: "danger" };

/** a task's schedule as the queue returns it (ISO times, null = none) */
export interface TaskSchedule {
  priority: TaskPriority;
  dueAt: string | null;
  warnAt: string | null;
}

/** what the form holds: a `datetime-local` value ("" = none) */
export interface ScheduleDraft {
  priority: TaskPriority;
  due: string;
  warn: string;
}

/** the body of `PUT /v1/approvals/:approvalId/schedule`: only what changed */
export interface ScheduleBody {
  priority?: TaskPriority;
  dueAt?: string | null;
  warnAt?: string | null;
}

export const RELAXATION_LABEL: Record<string, string> = {
  due_later: "a later due time",
  due_removed: "no due time",
  warn_later: "a later warn time",
  warn_removed: "no warn time",
  priority_lowered: "a lower priority",
};

/** the priority the queue shows: a task with no assignment, or an unknown value, reads as normal */
export const priorityOf = (value: string | null | undefined): TaskPriority =>
  (TASK_PRIORITIES as readonly string[]).includes(value ?? "") ? (value as TaskPriority) : "normal";

const pad = (n: number) => String(n).padStart(2, "0");

/** an ISO time as a `datetime-local` value in the viewer's zone, to the minute ("" when none) */
export function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export const draftOf = (current: TaskSchedule): ScheduleDraft => ({
  priority: current.priority,
  due: toLocalInput(current.dueAt),
  warn: toLocalInput(current.warnAt),
});

/** the time a draft field means: unchanged fields keep the stored time exactly (the input drops seconds) */
function timeOf(iso: string | null, stored: string, draft: string): Date | null | "invalid" {
  if (draft === stored) return iso ? new Date(iso) : null;
  if (draft === "") return null;
  const d = new Date(draft);
  return Number.isNaN(d.getTime()) ? "invalid" : d;
}

/**
 * Which loosenings does moving `current` to `draft` make? The same rule as `taskScheduleRelaxations` in @regulait/shared
 * (a later or removed due or warn time, a lower priority), without the escalation policy, which is not changed here.
 */
export function relaxationsOf(current: TaskSchedule, draft: ScheduleDraft): string[] {
  const due = timeOf(current.dueAt, toLocalInput(current.dueAt), draft.due);
  const warn = timeOf(current.warnAt, toLocalInput(current.warnAt), draft.warn);
  if (due === "invalid" || warn === "invalid") return [];
  const out: string[] = [];
  const was = (iso: string | null) => (iso ? new Date(iso) : null);
  const later = (a: Date | null, b: Date | null) => (a !== null && b === null) || (a !== null && b !== null && b.getTime() > a.getTime());
  if (later(was(current.dueAt), due)) out.push(due ? "due_later" : "due_removed");
  if (later(was(current.warnAt), warn)) out.push(warn ? "warn_later" : "warn_removed");
  if (TASK_PRIORITIES.indexOf(draft.priority) < TASK_PRIORITIES.indexOf(current.priority)) out.push("priority_lowered");
  return out;
}

export type ScheduleCheck = { body: ScheduleBody } | { error: string; field: "priority" | "due" | "warn" | "form" };

/** the request for a draft, or the first thing to fix; the gateway's own rules, in the same order */
export function scheduleBody(current: TaskSchedule, draft: ScheduleDraft, now: Date): ScheduleCheck {
  const dueNow = toLocalInput(current.dueAt);
  const warnNow = toLocalInput(current.warnAt);
  const due = timeOf(current.dueAt, dueNow, draft.due);
  const warn = timeOf(current.warnAt, warnNow, draft.warn);
  if (due === "invalid") return { error: "Enter the due time as a date and time.", field: "due" };
  if (warn === "invalid") return { error: "Enter the warn time as a date and time.", field: "warn" };
  // a warn time the admin just typed needs a due time; one merely carried over goes with a removed due time (as the
  // gateway does), so removing the due time never silently drops something the admin entered
  if (!due && draft.warn !== "" && draft.warn !== warnNow) return { error: "A warn time needs a due time.", field: "warn" };
  const nextWarn = due ? warn : null;
  if (nextWarn && due && nextWarn.getTime() > due.getTime()) return { error: "The warn time must not be after the due time.", field: "warn" };
  const dueChanged = draft.due !== dueNow;
  if (dueChanged && due && due.getTime() <= now.getTime()) return { error: "A new due time must be in the future.", field: "due" };
  const body: ScheduleBody = {};
  if (draft.priority !== current.priority) body.priority = draft.priority;
  if (dueChanged) body.dueAt = due ? due.toISOString() : null;
  if (draft.warn !== warnNow && !(body.dueAt === null)) body.warnAt = nextWarn ? nextWarn.toISOString() : null;
  if (Object.keys(body).length === 0) return { error: "Nothing changed.", field: "form" };
  return { body };
}

/** the loosenings of a change as words, for the notice that a confirmation will be asked */
export function relaxationSentence(relaxations: string[]): string {
  return relaxations.map((r) => RELAXATION_LABEL[r] ?? r).join(", ");
}
