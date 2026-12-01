/**
 * ADR-0342 slice 2 — the task schedule model. The SPA mirrors the shared vocabulary and the loosening rule (it does not
 * import @regulait/shared at runtime), so these tests import the shared source and fail on drift.
 */
import { describe, expect, it } from "vitest";
import * as m from "./taskScheduleModel";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const shared = async (file: string): Promise<Any> => import(/* @vite-ignore */ new URL(`../../../../../../packages/shared/src/${file}`, import.meta.url).pathname);

const NOW = new Date(2026, 11, 1, 12, 0, 0);
const at = (h: number, min = 0) => new Date(2026, 11, 2, h, min, 0).toISOString();
const cur = (over: Partial<m.TaskSchedule> = {}): m.TaskSchedule => ({ priority: "normal", dueAt: at(10), warnAt: at(9), ...over });

describe("the mirrored vocabulary matches @regulait/shared", () => {
  it("priorities, in order, each with words", async () => {
    const s = await shared("workbench.ts");
    expect(m.TASK_PRIORITIES).toEqual(s.APPROVAL_TASK_PRIORITY_ORDER);
    for (const p of m.TASK_PRIORITIES) expect(m.PRIORITY_LABEL[p] && m.PRIORITY_TONE[p]).toBeTruthy();
  });

  it("loosenings agree with taskScheduleRelaxations on every combination of due, warn and priority", async () => {
    const s = await shared("workbench.ts");
    const times: Array<string | null> = [null, at(8), at(10), at(14)];
    for (const priority of m.TASK_PRIORITIES) {
      for (const nextPriority of m.TASK_PRIORITIES) {
        for (const dueAt of times) {
          for (const nextDue of times) {
            const current: m.TaskSchedule = { priority, dueAt, warnAt: null };
            const draft: m.ScheduleDraft = { priority: nextPriority, due: m.toLocalInput(nextDue), warn: "" };
            const fromShared = s.taskScheduleRelaxations(
              { priority, dueAt: dueAt ? new Date(dueAt) : null, warnAt: null, slaPolicyId: null },
              { priority: nextPriority, dueAt: nextDue ? new Date(nextDue) : null, warnAt: null, slaPolicyId: null },
            );
            expect(m.relaxationsOf(current, draft), `${priority}->${nextPriority} due ${dueAt}->${nextDue}`).toEqual(fromShared);
          }
        }
      }
    }
  });

  it("a warn time moved later or removed is a loosening, as in the shared rule", async () => {
    const s = await shared("workbench.ts");
    const current = cur();
    const later = { ...m.draftOf(current), warn: m.toLocalInput(at(9, 30)) };
    expect(m.relaxationsOf(current, later)).toEqual(
      s.taskScheduleRelaxations(
        { priority: "normal", dueAt: new Date(at(10)), warnAt: new Date(at(9)), slaPolicyId: null },
        { priority: "normal", dueAt: new Date(at(10)), warnAt: new Date(m.toLocalInput(at(9, 30))), slaPolicyId: null },
      ),
    );
    expect(m.relaxationsOf(current, { ...m.draftOf(current), warn: "" })).toEqual(["warn_removed"]);
  });
});

describe("scheduleBody", () => {
  it("sends only what changed", () => {
    const c = cur();
    expect(m.scheduleBody(c, { ...m.draftOf(c), priority: "urgent" }, NOW)).toEqual({ body: { priority: "urgent" } });
    const r = m.scheduleBody(c, { ...m.draftOf(c), due: m.toLocalInput(at(8, 30)), warn: m.toLocalInput(at(8)) }, NOW);
    expect(r).toEqual({ body: { dueAt: new Date(m.toLocalInput(at(8, 30))).toISOString(), warnAt: new Date(m.toLocalInput(at(8))).toISOString() } });
  });

  it("an untouched draft is nothing changed, even though the input drops seconds", () => {
    const withSeconds = cur({ dueAt: new Date(2026, 11, 2, 10, 0, 42).toISOString() });
    expect(m.scheduleBody(withSeconds, m.draftOf(withSeconds), NOW)).toMatchObject({ field: "form", error: "Nothing changed." });
  });

  it("removing the due time removes the warn time with it, without sending one", () => {
    const c = cur();
    expect(m.scheduleBody(c, { ...m.draftOf(c), due: "", warn: "" }, NOW)).toEqual({ body: { dueAt: null } });
    expect(m.scheduleBody(c, { ...m.draftOf(c), due: "" }, NOW)).toEqual({ body: { dueAt: null } });
  });

  it("a warn time typed while the due time is removed is refused, not silently dropped", () => {
    const c = cur();
    expect(m.scheduleBody(c, { ...m.draftOf(c), due: "", warn: m.toLocalInput(at(9, 30)) }, NOW)).toMatchObject({ field: "warn", error: "A warn time needs a due time." });
  });

  it("names the first thing to fix, with the gateway's own rules", () => {
    const c = cur({ dueAt: null, warnAt: null });
    expect(m.scheduleBody(c, { ...m.draftOf(c), warn: m.toLocalInput(at(9)) }, NOW)).toMatchObject({ field: "warn", error: "A warn time needs a due time." });
    expect(m.scheduleBody(c, { ...m.draftOf(c), due: m.toLocalInput(at(9)), warn: m.toLocalInput(at(10)) }, NOW)).toMatchObject({ field: "warn", error: "The warn time must not be after the due time." });
    expect(m.scheduleBody(c, { ...m.draftOf(c), due: "2026-12-01T11:00" }, NOW)).toMatchObject({ field: "due", error: "A new due time must be in the future." });
    expect(m.scheduleBody(c, { ...m.draftOf(c), due: "not a date" }, NOW)).toMatchObject({ field: "due" });
  });

  it("an unchanged due time already passed is not refused (only a new one must be in the future)", () => {
    const c = cur({ dueAt: new Date(2026, 11, 1, 9, 0, 0).toISOString(), warnAt: null });
    expect(m.scheduleBody(c, { ...m.draftOf(c), priority: "high" }, NOW)).toEqual({ body: { priority: "high" } });
  });
});

describe("small helpers", () => {
  it("an unknown or absent priority reads as normal", () => {
    expect(m.priorityOf(undefined)).toBe("normal");
    expect(m.priorityOf("urgent")).toBe("urgent");
    expect(m.priorityOf("nonsense")).toBe("normal");
  });
  it("words for a loosening", () => {
    expect(m.relaxationSentence(["due_later", "priority_lowered"])).toBe("a later due time, a lower priority");
  });
});
