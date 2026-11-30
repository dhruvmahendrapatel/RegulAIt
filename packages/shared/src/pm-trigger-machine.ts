/**
 * ADR-0356 (lane E37): `pm_work_triggers.state`, a work item handed to RegulAIt from a PM tool. Declared with the
 * ADR-0348 helper so the server's guarded UPDATE, the database trigger and an agent read one table. The migration's
 * CHECK and BEFORE UPDATE trigger hold the same states and moves.
 */
import { defineMachine } from "./state-machine.js";

export const PM_WORK_TRIGGER_MACHINE = defineMachine({
  id: "pm_work_trigger",
  stored: "pm_work_triggers.state",
  states: ["received", "accepted", "denied", "running", "written_back", "failed"],
  initial: ["received"],
  terminal: ["written_back", "failed"],
  transitions: {
    accept: {
      from: ["received"],
      to: "accepted",
      by: ["system"],
      summary: "The person who handed the item over is linked to a RegulAIt user who is entitled to the connection's agent.",
    },
    deny: {
      from: ["received"],
      to: "denied",
      by: ["system"],
      summary: "The person is not linked, is disabled, or is not entitled; nothing is started.",
    },
    start: {
      from: ["accepted"],
      to: "running",
      by: ["system"],
      summary: "The assigned workflow started as that person and is linked to the item.",
    },
    write_back: {
      from: ["running", "denied"],
      to: "written_back",
      by: ["system"],
      summary: "The item was told the outcome (the final workflow status, or why nothing started).",
    },
    fail: {
      from: ["received", "accepted", "running", "denied"],
      to: "failed",
      by: ["system"],
      summary: "The hand-over could not be completed (an error, no assigned workflow, an unreadable item, or a reason that could not be posted).",
    },
  },
});

/**
 * E21 (3), ADR-0356 amendment: what a PM-triggered workflow's work item has been TOLD about the workflow's lifecycle.
 * Derived, not stored in a status column: each state is the last of the write-backs recorded once each in
 * `pm_write_backs` (`started`, `compensating`, `outcome`), so it is not in `STATE_MACHINES` (whose entries match a
 * CHECK-constrained column). The write-back (apps/gateway/src/pm-write-back.ts) writes a move only when `can` allows it
 * from the state the ledger records, and the triggers listing reports `describe(state)` for each trigger.
 *
 * `compensating` is the ADR-0340 saga: a cancel or a denial is undoing the steps already done. The instance's own
 * status there is the compensation stage's resting status (`awaiting_execution` or `awaiting_trigger`); the item is
 * told "compensating" instead, then the final outcome (`aborted` or `denied`, the saga's cause) once it ends.
 */
export const PM_ITEM_MIRROR_MACHINE = defineMachine({
  id: "pm_item_mirror",
  stored: "derived: pm_write_backs (started, compensating, outcome) of the item's pm_work_triggers row",
  states: ["started", "compensating", "completed", "aborted", "denied", "rolled_back"],
  initial: ["started"],
  terminal: ["completed", "aborted", "denied", "rolled_back"],
  transitions: {
    compensate: {
      from: ["started"],
      to: "compensating",
      by: ["system"],
      summary: "The workflow was cancelled or denied and is undoing the steps it already took; the item is told so.",
    },
    complete: {
      from: ["started"],
      to: "completed",
      by: ["system"],
      summary: "The workflow completed; the item is told the outcome.",
    },
    abort: {
      from: ["started", "compensating"],
      to: "aborted",
      by: ["system"],
      summary: "The workflow was aborted (after its compensations, if it had any); the item is told the outcome.",
    },
    deny: {
      from: ["started", "compensating"],
      to: "denied",
      by: ["system"],
      summary: "A sign-off denied the workflow (after its compensations, if it had any); the item is told the outcome.",
    },
    roll_back: {
      from: ["started"],
      to: "rolled_back",
      by: ["system"],
      summary: "A post-deploy check rolled the change back; the item is told the outcome.",
    },
  },
});
