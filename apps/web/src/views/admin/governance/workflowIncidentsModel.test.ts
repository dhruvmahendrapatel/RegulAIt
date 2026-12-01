/** ADR-0349 incident console: the model's words, requests and note rule (the page only renders them). */
import { describe, expect, it } from "vitest";
import {
  ACTION_LABEL,
  INCIDENT_ACTIONS,
  KIND_LABEL,
  NOTE_MAX,
  actionBody,
  noteProblem,
  normaliseIncidentPage,
  verdictOf,
  type Incident,
} from "./workflowIncidentsModel";

const incident: Incident = {
  incident: "check_failed",
  instanceId: "0b8f6c1e-0000-4000-8000-000000000001",
  status: "blocked_on_check",
  detail: "a required check failed",
  currentStage: { id: "lint", type: "automated_check", index: 2 },
  lastError: null,
  actions: [
    { action: "retry", allowed: true },
    { action: "skip", allowed: false, reason: "the template does not allow this stage to be skipped", stepUp: "settings_relax" },
    { action: "cancel", allowed: true },
  ],
};

describe("incident console model", () => {
  it("has a plain label for every kind and action", () => {
    expect(Object.values(KIND_LABEL).every((l) => /^[A-Z]/.test(l) && !l.includes("_"))).toBe(true);
    expect(INCIDENT_ACTIONS.map((a) => ACTION_LABEL[a])).toEqual(["Retry stage", "Skip check", "Cancel workflow"]);
  });

  it("shows the gateway's verdict, and refuses an action the gateway did not offer", () => {
    expect(verdictOf(incident, "retry").allowed).toBe(true);
    expect(verdictOf(incident, "skip")).toMatchObject({ allowed: false, reason: expect.stringContaining("skipped") });
    expect(verdictOf({ ...incident, actions: [] }, "cancel").allowed).toBe(false);
  });

  it("builds each body; skip names the stage and every note is trimmed", () => {
    expect(actionBody(incident, "retry", "  re-run  ")).toEqual({ note: "re-run" });
    expect(actionBody(incident, "skip", "known flake")).toEqual({ note: "known flake", stageId: "lint" });
    expect(actionBody(incident, "cancel", "n")).toEqual({ note: "n" });
  });

  it("requires a note of 1 to 1000 characters", () => {
    expect(noteProblem("   ")).toMatch(/audit trail/);
    expect(noteProblem("ok")).toBeNull();
    expect(noteProblem("x".repeat(NOTE_MAX + 1))).toMatch(/1000/);
  });

  it("reads a page and its cursor, and an empty or malformed body as no incidents", () => {
    expect(normaliseIncidentPage({ incidents: [incident], next: "abc" })).toEqual({ incidents: [incident], next: "abc" });
    expect(normaliseIncidentPage(undefined)).toEqual({ incidents: [], next: null });
  });
});
