/**
 * Starting a workflow for a work item (ADR-0349 slice 2, lane E30): the pure model behind the start form on the
 * Workflows page. A start may name the project tool's key for the work item it is for. At most one OPEN workflow can
 * exist per template, target system and work item, so the gateway answers a second start either with 409
 * `workflow_start_conflict` (the strict default; the open workflow is named only to someone who may read it) or, when an
 * admin relaxed the org policy, with the open workflow itself (200, `reused: true`).
 */
import { ApiError } from "../../api/client";

/** the field is optional; the gateway checks the rest (printable text, no padding) */
export const workItemProblem = (raw: string): string | null => (raw.trim().length > 200 ? "Use up to 200 characters." : null);

export interface StartConflict {
  /** set only when the caller may read the open workflow */
  existingId: string | null;
}

/** the 409 for a work item that already has an open workflow, or null for any other failure */
export function startConflictOf(err: unknown): StartConflict | null {
  if (!(err instanceof ApiError) || err.status !== 409 || err.payload.error !== "workflow_start_conflict") return null;
  const id = (err.payload as { existingInstanceId?: unknown }).existingInstanceId;
  return { existingId: typeof id === "string" ? id : null };
}
