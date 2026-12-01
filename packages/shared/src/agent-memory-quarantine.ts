/**
 * ADR-0347 slice 2: the lifecycle of a quarantined agent-memory write (`agent_memory_quarantine.status`).
 *
 * A write that the memory scan flags is held here instead of being stored where readers look. Nothing in quarantine
 * is ever supplied to a model. An admin releases it into its store (a step-up) or purges it (a step-up, refused under
 * an open incident's evidence hold); the expiry sweep closes one nobody decided in time. Every final state clears the
 * held text, so the row stays as the finding's record without the content.
 */
import { defineMachine } from "./state-machine.js";

export const AGENT_MEMORY_QUARANTINE_STATUSES = ["held", "released", "purged", "expired"] as const;
export type AgentMemoryQuarantineStatus = (typeof AGENT_MEMORY_QUARANTINE_STATUSES)[number];

/** the stores a quarantined write was headed for (ADR-0347: there is no second memory store) */
export const AGENT_MEMORY_STORES = ["project_context", "builder_agent_memory"] as const;
export type AgentMemoryStore = (typeof AGENT_MEMORY_STORES)[number];

/** how long a quarantined write waits for an admin before the sweep closes it, in hours */
export const AGENT_MEMORY_QUARANTINE_HOLD_HOURS = 72;

/** how long an expired memory row stays readable in history before the sweep deletes it, in hours */
export const AGENT_MEMORY_EXPIRED_GRACE_HOURS = 24;

export const AGENT_MEMORY_QUARANTINE_MACHINE = defineMachine({
  id: "agent_memory_quarantine",
  stored: "agent_memory_quarantine.status",
  states: AGENT_MEMORY_QUARANTINE_STATUSES,
  initial: ["held"],
  terminal: ["released", "purged", "expired"],
  transitions: {
    release: {
      from: ["held"],
      to: "released",
      by: ["admin"],
      summary:
        "An admin judged the flagged text safe and, with a step-up, wrote it into its store through the same checks a write runs, the scan excepted.",
    },
    purge: {
      from: ["held"],
      to: "purged",
      by: ["admin"],
      summary: "An admin destroyed the held text with a step-up; refused while an open incident holds the agent as evidence.",
    },
    expire: {
      from: ["held"],
      to: "expired",
      by: ["system"],
      summary: "Nobody decided within the hold period; the sweep cleared the text unless an open incident holds it.",
    },
  },
});
