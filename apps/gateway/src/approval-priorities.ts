/**
 * ADR-0342 addendum (#1007): the first-party approval task-widget projection.
 *
 * Priority is the ADR-0342 slice 2 task priority on the approval's assignment (`approval_assignments.priority`);
 * no assignment reads as normal. This module never writes it: the one write path is
 * `PUT /v1/approvals/:approvalId/schedule`, which audits every change and requires a settings_relax step-up to
 * loosen. The widget only links to that route for admins on pending items.
 */
import { APPROVAL_TASK_PRIORITY_ORDER, type TaskPriority } from "@regulait/shared";
import type { ApprovalListRow } from "./approvals-list.js";

type WidgetRow = ApprovalListRow & {
  assignment?: {
    assigneeKind?: string;
    assigneeId?: string;
    claimedByUserId?: string | null;
    priority?: string | null;
    slaState?: string;
    warnAt?: Date | string | null;
    dueAt?: Date | string | null;
    breachedAt?: Date | string | null;
    escalatedAt?: Date | string | null;
  };
};

const priorityOf = (row: WidgetRow): TaskPriority => {
  const p = row.assignment?.priority;
  return p && (APPROVAL_TASK_PRIORITY_ORDER as readonly string[]).includes(p) ? (p as TaskPriority) : "normal";
};

/** An allowlist, not a spread: no names, previews, arguments, labels, context or decision reasons. */
export function taskWidgetItem(row: WidgetRow, isAdmin: boolean) {
  const priority = priorityOf(row);
  const a = row.assignment;
  const pending = row.status === "pending";
  // Scheduling acts on the assignment; with none there is nothing to schedule (the schedule route answers 409).
  const scheduleBlocked = !isAdmin
    ? "Only an administrator may change a task's priority."
    : !pending
      ? "Only pending approvals may change priority."
      : !a
        ? "This approval has no assignment to schedule."
        : null;
  return {
    id: row.id,
    kind: row.objectType,
    status: row.status,
    priority,
    requestedAt: row.requestedAt,
    assignment: a
      ? { kind: a.assigneeKind ?? null, id: a.assigneeId ?? null, claimedByUserId: a.claimedByUserId ?? null }
      : null,
    deadlines: {
      assignment: a
        ? {
            source: "approval_assignment",
            state: a.slaState ?? null,
            warnAt: a.warnAt ?? null,
            dueAt: a.dueAt ?? null,
            breachedAt: a.breachedAt ?? null,
            escalatedAt: a.escalatedAt ?? null,
          }
        : null,
      workflowStage: { available: false, reason: "Current stage-entry deadline projection awaits the workflow SLA contract." },
    },
    actions: {
      schedule: { allowed: scheduleBlocked === null, reason: scheduleBlocked },
    },
    links: {
      // The host opens the existing decision UI; the widget grants no decision authority.
      review: "/inbox",
      // ADR-0342's one write path: audited, and lowering a priority needs a settings_relax step-up.
      schedule: scheduleBlocked === null ? { method: "PUT", href: `/v1/approvals/${row.id}/schedule`, stepUpToLoosen: true } : null,
    },
  };
}
