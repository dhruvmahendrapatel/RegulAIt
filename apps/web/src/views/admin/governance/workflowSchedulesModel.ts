/**
 * Workflow schedules model (ADR-0349, lane E30): the shapes the schedules routes answer, the words for each state,
 * overlap policy and fire outcome, and the form-to-request mapping with its inline checks. Pure, so the page only
 * renders and the tests pin it. The gateway validates the cron calendar and decides everything else; the checks here
 * only catch what a person can fix before sending.
 */
export type OverlapPolicy = "skip" | "buffer_one" | "allow";
export const OVERLAP_POLICIES: readonly OverlapPolicy[] = ["skip", "buffer_one", "allow"];

export interface ScheduleChange {
  description: string;
  paths: string[];
  changeType: string;
  environment: string;
  targetSystem?: string;
}

export interface Schedule {
  id: string;
  name: string;
  templateId: string;
  cronExpression: string;
  timeZone: string;
  change: ScheduleChange;
  projectId: string | null;
  workItem: string | null;
  runAsUserId: string | null;
  overlapPolicy: OverlapPolicy;
  catchupWindowSeconds: number;
  jitterSeconds: number;
  state: "active" | "paused";
  nextFireAt: string | null;
  pausedAt: string | null;
  pauseNote: string | null;
  updatedAt: string;
}

export interface ScheduleRun {
  id: string;
  fireAt: string;
  trigger: "scheduled" | "buffered" | "backfill";
  outcome: string;
  instanceId: string | null;
  refusal: string | null;
}

export interface SchedulePage {
  schedules: Schedule[];
  next: string | null;
}

export const OVERLAP_LABEL: Record<OverlapPolicy, string> = {
  skip: "Skip the new run",
  buffer_one: "Keep one waiting run",
  allow: "Start another run",
};

export const OVERLAP_HELP: Record<OverlapPolicy, string> = {
  skip: "If the last run is still open when the next one is due, the new run is skipped. This is the safe default.",
  buffer_one: "If the last run is still open, one new run waits and starts when it ends. This needs a fresh confirmation of your identity.",
  allow: "A new run starts even if the last is still open, so runs can overlap. This needs a fresh confirmation of your identity.",
};

/** a relaxed overlap policy is a step-up; the safe one is not */
export const needsStepUp = (p: OverlapPolicy) => p !== "skip";

export const OUTCOME_LABEL: Record<string, string> = {
  starting: "Starting",
  started: "Started a workflow",
  reused: "Reused an open workflow",
  skipped_overlap: "Skipped: the last run was still open",
  buffered: "Waiting for the last run to end",
  skipped_missed: "Skipped: it was missed",
  refused: "Refused",
};
export const TRIGGER_LABEL: Record<ScheduleRun["trigger"], string> = { scheduled: "On schedule", buffered: "From the waiting slot", backfill: "Backfill" };

export const outcomeTone = (o: string): "ok" | "warn" | "danger" | "neutral" =>
  o === "started" || o === "reused" ? "ok" : o === "refused" ? "danger" : o === "starting" ? "neutral" : "warn";

export interface ScheduleForm {
  name: string;
  templateId: string;
  cronExpression: string;
  timeZone: string;
  description: string;
  paths: string;
  changeType: string;
  environment: string;
  targetSystem: string;
  projectId: string;
  workItem: string;
  overlapPolicy: OverlapPolicy;
  catchupMinutes: string;
  jitterSeconds: string;
}

export const MAX_CATCHUP_MINUTES = 10_080;
export const MAX_JITTER_SECONDS = 3600;

export const emptyForm = (): ScheduleForm => ({
  name: "",
  templateId: "",
  cronExpression: "",
  timeZone: "UTC",
  description: "",
  paths: "src/",
  changeType: "",
  environment: "staging",
  targetSystem: "",
  projectId: "",
  workItem: "",
  overlapPolicy: "skip",
  catchupMinutes: "0",
  jitterSeconds: "0",
});

export const formOf = (s: Schedule): ScheduleForm => ({
  name: s.name,
  templateId: s.templateId,
  cronExpression: s.cronExpression,
  timeZone: s.timeZone,
  description: s.change.description,
  paths: s.change.paths.join(", "),
  changeType: s.change.changeType,
  environment: s.change.environment,
  targetSystem: s.change.targetSystem ?? "",
  projectId: s.projectId ?? "",
  workItem: s.workItem ?? "",
  overlapPolicy: s.overlapPolicy,
  catchupMinutes: String(Math.round(s.catchupWindowSeconds / 60)),
  jitterSeconds: String(s.jitterSeconds),
});

const wholeNumber = (v: string) => /^\d+$/.test(v.trim());

/** inline problems, by field, in plain words; empty when the form can be sent */
export function formProblems(f: ScheduleForm, editing: boolean): Partial<Record<keyof ScheduleForm, string>> {
  const p: Partial<Record<keyof ScheduleForm, string>> = {};
  if (!f.name.trim()) p.name = "Give the schedule a name.";
  if (!editing && !f.templateId) p.templateId = "Choose the workflow template to start.";
  if (f.cronExpression.trim().length < 9) p.cronExpression = "Write a cron calendar with five fields, for example 0 6 * * 1 (Mondays at 06:00).";
  if (!f.timeZone.trim()) p.timeZone = "Name a time zone, for example Europe/London or UTC.";
  if (!f.description.trim()) p.description = "Describe the change each run starts.";
  if (!f.changeType.trim()) p.changeType = "Choose the change type.";
  if (!f.environment.trim()) p.environment = "Name the environment.";
  if (splitPaths(f.paths).length === 0) p.paths = "List at least one path, separated by commas.";
  if (!wholeNumber(f.catchupMinutes) || Number(f.catchupMinutes) > MAX_CATCHUP_MINUTES) p.catchupMinutes = `Use a whole number of minutes from 0 to ${MAX_CATCHUP_MINUTES}.`;
  if (!wholeNumber(f.jitterSeconds) || Number(f.jitterSeconds) > MAX_JITTER_SECONDS) p.jitterSeconds = `Use a whole number of seconds from 0 to ${MAX_JITTER_SECONDS}.`;
  const w = f.workItem;
  if (w && (w.trim() !== w || w.length > 200)) p.workItem = "Use up to 200 characters, with no space at the start or end.";
  return p;
}

export const splitPaths = (v: string) => v.split(",").map((x) => x.trim()).filter(Boolean);

/** the request body for create (with `templateId`) or edit (without: a template cannot be changed) */
export function scheduleBody(f: ScheduleForm, editing: boolean): Record<string, unknown> {
  const body: Record<string, unknown> = {
    name: f.name.trim(),
    cronExpression: f.cronExpression.trim(),
    timeZone: f.timeZone.trim(),
    change: {
      description: f.description.trim(),
      paths: splitPaths(f.paths),
      changeType: f.changeType.trim(),
      environment: f.environment.trim(),
      ...(f.targetSystem.trim() ? { targetSystem: f.targetSystem.trim() } : {}),
    },
    projectId: f.projectId || null,
    workItem: f.workItem || null,
    overlapPolicy: f.overlapPolicy,
    catchupWindowSeconds: Number(f.catchupMinutes) * 60,
    jitterSeconds: Number(f.jitterSeconds),
  };
  if (!editing) body.templateId = f.templateId;
  return body;
}

export function normaliseSchedulePage(raw: unknown): SchedulePage {
  const o = (raw ?? {}) as { schedules?: unknown; next?: unknown };
  return { schedules: Array.isArray(o.schedules) ? (o.schedules as Schedule[]) : [], next: typeof o.next === "string" ? o.next : null };
}

/** a backfill range: in the past, from before to, ISO strings for the gateway */
export function backfillRange(from: string, to: string, now: Date): { body: { from: string; to: string } | null; problem: string | null } {
  const f = Date.parse(from);
  const t = Date.parse(to);
  if (!Number.isFinite(f) || !Number.isFinite(t)) return { body: null, problem: "Choose a start and an end." };
  if (!(f < t)) return { body: null, problem: "The start must be before the end." };
  if (t > now.getTime()) return { body: null, problem: "Backfill a range in the past: the end can be no later than now." };
  return { body: { from: new Date(f).toISOString(), to: new Date(t).toISOString() }, problem: null };
}

export const catchupText = (seconds: number) => (seconds === 0 ? "No catch-up" : `Catch up within ${Math.round(seconds / 60)} min`);

/** where the change-type suggestions come from: the assignment rules (a cheap read the templates page also uses) */
export const CHANGE_TYPES_PATH = "/v1/workflows/assignment-rules";

/** the distinct change types any assignment rule routes, sorted */
export function changeTypesOf(raw: unknown): string[] {
  const rules = (raw as { rules?: Array<{ changeType?: string | null }> } | null | undefined)?.rules;
  if (!Array.isArray(rules)) return [];
  return [...new Set(rules.map((r) => r.changeType).filter((t): t is string => typeof t === "string" && t.length > 0))].sort();
}

export interface SweepResult {
  due: number;
  fired: number;
  skippedMissed: number;
  buffered: number;
}

/** what the "Run due schedules now" sweep did, in a sentence (never a fixed string) */
export function sweepText(raw: unknown): string {
  const r = (raw ?? {}) as Partial<SweepResult>;
  if (typeof r.due !== "number" || typeof r.fired !== "number") return "Due schedules checked";
  if (r.due === 0 && r.fired === 0) return "No schedule was due";
  const parts = [`${r.fired} started`];
  if (r.skippedMissed) parts.push(`${r.skippedMissed} skipped as missed`);
  if (r.buffered) parts.push(`${r.buffered} waiting`);
  return `${r.due} due: ${parts.join(", ")}`;
}

export const RECENT_RUNS_NOTE = "Showing the latest 50 fire times.";
