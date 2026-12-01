/**
 * Incident console model (ADR-0349, lane E30): the shapes `GET /v1/workflows/incidents` answers, the words for each
 * incident kind and action, and the request each action sends. Pure, so the page only renders and the tests pin it.
 * The gateway decides which actions are allowed and why not; the SPA only shows that verdict (never re-derives it).
 */
export type IncidentKind = "failed_stage" | "check_failed" | "deploy_handoff" | "stuck_claim";
export type IncidentAction = "retry" | "skip" | "cancel";
export const INCIDENT_ACTIONS: readonly IncidentAction[] = ["retry", "skip", "cancel"];

export interface IncidentActionView {
  action: IncidentAction;
  allowed: boolean;
  reason?: string;
  stepUp?: string;
}

export interface Incident {
  incident: IncidentKind;
  instanceId: string;
  status: string;
  detail: string;
  currentStage: { id: string; type: string; index: number } | null;
  lastError: string | null;
  actions: IncidentActionView[];
}

export interface IncidentPage {
  incidents: Incident[];
  next: string | null;
}

export const KIND_LABEL: Record<IncidentKind, string> = {
  failed_stage: "A stage failed",
  check_failed: "A required check failed",
  deploy_handoff: "A deploy waits for a handoff",
  stuck_claim: "An executor stopped responding",
};

export const ACTION_LABEL: Record<IncidentAction, string> = { retry: "Retry stage", skip: "Skip check", cancel: "Cancel workflow" };

export const ACTION_EFFECT: Record<IncidentAction, string> = {
  retry: "Runs the stuck or failed stage again (a failed check is rechecked).",
  skip: "Passes a check stage the template marks skippable. The workflow runs on and stops at the next sign-off. This needs a fresh confirmation of your identity.",
  cancel: "Stops the workflow for good. Pending sign-offs are withdrawn and anything it already changed is not undone.",
};

/** the gateway's verdict for one action, or "not offered" when an older gateway sends none */
export function verdictOf(i: Incident, action: IncidentAction): IncidentActionView {
  return i.actions.find((a) => a.action === action) ?? { action, allowed: false, reason: "The gateway did not offer this action." };
}

/** the body of one action; skip also names the stage it passes, so a stage that moved on is refused */
export function actionBody(i: Incident, action: IncidentAction, note: string): Record<string, unknown> {
  const body: Record<string, unknown> = { note: note.trim() };
  if (action === "skip") body.stageId = i.currentStage?.id ?? "";
  return body;
}

/** a note is required for every action (audited); the gateway allows 1 to 1000 characters */
export const NOTE_MAX = 1000;
export function noteProblem(note: string): string | null {
  const n = note.trim();
  if (!n) return "Say why you are doing this. The note is kept in the audit trail.";
  if (n.length > NOTE_MAX) return `Keep the note under ${NOTE_MAX} characters.`;
  return null;
}

export function normaliseIncidentPage(raw: unknown): IncidentPage {
  const o = (raw ?? {}) as { incidents?: unknown; next?: unknown };
  return {
    incidents: Array.isArray(o.incidents) ? (o.incidents as Incident[]) : [],
    next: typeof o.next === "string" ? o.next : null,
  };
}
