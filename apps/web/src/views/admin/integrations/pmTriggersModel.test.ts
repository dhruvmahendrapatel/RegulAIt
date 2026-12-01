import { describe, expect, it } from "vitest";
import {
  MECHANISM_LABEL,
  TRIGGER_STATE_LABEL,
  TRIGGER_STATE_TONE,
  mirrorNextText,
  mirrorStateLabel,
  mirrorStateTone,
  outcomeCodeLabel,
  triggersQuery,
  type ItemMirror,
} from "./pmTriggersModel";

const t = (event: string, to: string, allowed: boolean) => ({ event, to, allowed, summary: "", ...(allowed ? {} : { reason: "no" }) });

describe("pmTriggersModel", () => {
  it("labels every hand-over state and mechanism in words", () => {
    for (const s of ["received", "accepted", "denied", "running", "written_back", "failed"] as const) {
      expect(TRIGGER_STATE_LABEL[s]).toMatch(/^[A-Z][a-z]/);
      expect(TRIGGER_STATE_LABEL[s]).not.toContain("_");
      expect(TRIGGER_STATE_TONE[s]).toBeTruthy();
    }
    expect(Object.values(MECHANISM_LABEL).every((l) => !l.includes("_"))).toBe(true);
  });

  it("reads the item mirror's state and its next moves from the server's description", () => {
    const compensating: ItemMirror = {
      machine: "pm_item_mirror",
      state: "compensating",
      terminal: false,
      transitions: [t("compensate", "compensating", false), t("complete", "completed", false), t("abort", "aborted", true), t("deny", "denied", true), t("roll_back", "rolled_back", false)],
    };
    expect(mirrorStateLabel("compensating")).toBe("Told it is undoing its steps");
    expect(mirrorStateTone("compensating")).toBe("warn");
    expect(mirrorNextText(compensating)).toBe("Next it can be told: it was aborted, it was denied.");
    expect(mirrorNextText({ ...compensating, state: "aborted", terminal: true, transitions: compensating.transitions.map((x) => ({ ...x, allowed: false })) })).toBe(
      "Final: the item is told nothing more.",
    );
  });

  it("never shows an unknown state as a raw code", () => {
    expect(mirrorStateLabel("on_hold")).toBe("Told: on hold");
    expect(mirrorStateTone("on_hold")).toBe("neutral");
    expect(outcomeCodeLabel("not_entitled")).toBe("Not entitled");
  });

  it("builds the page query with the connection and the keyset cursor", () => {
    expect(triggersQuery("live jira", null)).toBe("connectionName=live+jira");
    expect(triggersQuery("jira", "2026-12-01T10:00:00.000Z")).toBe("connectionName=jira&before=2026-12-01T10%3A00%3A00.000Z");
  });
});
