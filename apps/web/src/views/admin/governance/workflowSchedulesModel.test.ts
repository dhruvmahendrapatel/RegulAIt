/** ADR-0349 workflow schedules: the model's checks, request bodies and words (the page only renders them). */
import { describe, expect, it } from "vitest";
import {
  OUTCOME_LABEL,
  backfillRange,
  CHANGE_TYPES_PATH,
  catchupText,
  changeTypesOf,
  emptyForm,
  formOf,
  formProblems,
  needsStepUp,
  normaliseSchedulePage,
  outcomeTone,
  scheduleBody,
  sweepText,
  type Schedule,
} from "./workflowSchedulesModel";

const filled = () => ({
  ...emptyForm(),
  name: "Weekly check",
  templateId: "11111111-1111-4111-8111-111111111111",
  cronExpression: "0 6 * * 1",
  description: "Run the weekly dependency check",
  changeType: "maintenance",
  paths: "src/, docs/",
  catchupMinutes: "30",
  jitterSeconds: "15",
});

describe("workflow schedules model", () => {
  it("accepts a complete form and names each missing or bad field in words", () => {
    expect(formProblems(filled(), false)).toEqual({});
    const p = formProblems({ ...emptyForm(), catchupMinutes: "x", jitterSeconds: "9999" }, false);
    expect(Object.keys(p).sort()).toEqual(["cronExpression", "changeType", "catchupMinutes", "description", "jitterSeconds", "name", "templateId"].sort());
    expect(p.cronExpression).toMatch(/five fields/);
    expect(formProblems({ ...filled(), templateId: "" }, true).templateId).toBeUndefined();
  });

  it("sends seconds, a null project and work item when empty, and the template only on create", () => {
    const b = scheduleBody(filled(), false);
    expect(b).toMatchObject({ templateId: filled().templateId, projectId: null, workItem: null, catchupWindowSeconds: 1800, jitterSeconds: 15, overlapPolicy: "skip" });
    expect((b.change as { paths: string[] }).paths).toEqual(["src/", "docs/"]);
    expect(scheduleBody(filled(), true)).not.toHaveProperty("templateId");
  });

  it("round-trips a schedule through the form", () => {
    const s = {
      id: "i", name: "n", templateId: "t", cronExpression: "0 6 * * 1", timeZone: "UTC", projectId: "p", workItem: "JIRA-1", runAsUserId: null,
      change: { description: "d", paths: ["a", "b"], changeType: "c", environment: "e", targetSystem: "svc" },
      overlapPolicy: "buffer_one", catchupWindowSeconds: 600, jitterSeconds: 5, state: "active", nextFireAt: null, pausedAt: null, pauseNote: null, updatedAt: "x",
    } as Schedule;
    const f = formOf(s);
    expect(f).toMatchObject({ paths: "a, b", catchupMinutes: "10", projectId: "p", workItem: "JIRA-1", targetSystem: "svc" });
    expect(scheduleBody(f, true)).toMatchObject({ catchupWindowSeconds: 600, projectId: "p", workItem: "JIRA-1" });
  });

  it("asks for the step-up only on a relaxed overlap policy", () => {
    expect(needsStepUp("skip")).toBe(false);
    expect(needsStepUp("buffer_one") && needsStepUp("allow")).toBe(true);
  });

  it("checks a backfill range is in the past and ordered", () => {
    const now = new Date("2026-12-01T12:00:00Z");
    expect(backfillRange("2026-11-01T00:00", "2026-11-02T00:00", now).body).not.toBeNull();
    expect(backfillRange("2026-11-02T00:00", "2026-11-01T00:00", now).problem).toMatch(/before/);
    expect(backfillRange("2026-11-01T00:00", "2027-01-01T00:00", now).problem).toMatch(/past/);
    expect(backfillRange("", "", now).problem).toMatch(/Choose/);
  });

  it("words every fire outcome and tones them", () => {
    for (const o of ["starting", "started", "reused", "skipped_overlap", "buffered", "skipped_missed", "refused"]) expect(OUTCOME_LABEL[o]).toBeTruthy();
    expect(outcomeTone("refused")).toBe("danger");
    expect(outcomeTone("started")).toBe("ok");
    expect(catchupText(0)).toBe("No catch-up");
    expect(catchupText(1800)).toBe("Catch up within 30 min");
  });

  it("reads a page and an empty body", () => {
    expect(normaliseSchedulePage({ schedules: [{ id: "a" }], next: "n" }).next).toBe("n");
    expect(normaliseSchedulePage(undefined)).toEqual({ schedules: [], next: null });
  });

  it("reads change types from the assignment rules, not the instance list (which refuses unknown query keys)", () => {
    expect(CHANGE_TYPES_PATH).toBe("/v1/workflows/assignment-rules");
    expect(changeTypesOf({ rules: [{ changeType: "feature" }, { changeType: null }, { changeType: "bugfix" }, { changeType: "feature" }, {}] })).toEqual(["bugfix", "feature"]);
    expect(changeTypesOf(undefined)).toEqual([]);
  });

  it("says what the sweep did", () => {
    expect(sweepText({ due: 0, fired: 0, skippedMissed: 0, buffered: 0 })).toBe("No schedule was due");
    expect(sweepText({ due: 3, fired: 2, skippedMissed: 1, buffered: 0 })).toBe("3 due: 2 started, 1 skipped as missed");
    expect(sweepText("x")).toBe("Due schedules checked");
  });
});
