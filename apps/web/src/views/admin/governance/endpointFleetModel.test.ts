import { describe, expect, it } from "vitest";
import { enrolProblems, humanState, pageUrl, rolloutProblems, stageSummary, thresholdChange, thresholdValid, visibleTransitions, type Lifecycle } from "./endpointFleetModel";

const t = (event: string, allowed: boolean, reason?: string) => ({ event, to: "x", allowed, reason, by: ["admin"], summary: event });
const life = (state: string, transitions: ReturnType<typeof t>[], terminal = false): Lifecycle => ({ machine: "m", state, terminal, transitions });

describe("endpoint fleet model", () => {
  it("offers only the admin events legal from the state, blocked ones with the gateway's reason", () => {
    const l = life("running", [
      t("advance", true),
      t("complete", false, "stages remain; advance to the next stage first"),
      t("pause", true),
      t("request_start", false, "request_start is not allowed from running (only from draft)"),
      t("halt", false, "only failed installs reaching the halt threshold halt a rollout"),
      t("abort", true),
    ]);
    expect(visibleTransitions(l).map((x) => x.event)).toEqual(["advance", "complete", "pause", "abort"]);
    expect(visibleTransitions(l).find((x) => x.event === "complete")?.allowed).toBe(false);
  });
  it("offers nothing for a terminal rollout", () => {
    expect(visibleTransitions(life("completed", [t("abort", true)], true))).toEqual([]);
  });
  it("raising the halt threshold is a loosening that needs a step-up; lowering is free", () => {
    expect(thresholdChange(1, 3)).toBe("loosen");
    expect(thresholdChange(3, 1)).toBe("tighten");
    expect(thresholdChange(2, 2)).toBe("same");
    expect(thresholdValid(0, { min: 1, max: 10 })).toBe(false);
    expect(thresholdValid(10, { min: 1, max: 10 })).toBe(true);
    expect(thresholdValid(2.5, { min: 1, max: 10 })).toBe(false);
  });
  it("checks the rollout form before it is sent", () => {
    expect(rolloutProblems("1.4.2", ["a"])).toEqual([]);
    expect(rolloutProblems("1.4.2-rc.1", ["a", "b"])).toEqual([]);
    expect(rolloutProblems("latest", [])).toHaveLength(2);
    expect(rolloutProblems("1.4.2", ["a", "a"])).toEqual(["A device group can be a stage only once."]);
    expect(rolloutProblems("1.4.2", Array.from({ length: 21 }, (_, i) => String(i)))).toEqual(["At most 20 stages."]);
  });
  it("checks the enrolment form", () => {
    expect(enrolProblems("laptop 4", 15)).toEqual([]);
    expect(enrolProblems(" ", 15)).toEqual(["Give the enrolment a label."]);
    expect(enrolProblems("x", 61)).toEqual(["Valid for 1 to 60 minutes."]);
    expect(enrolProblems("x", 0)).toHaveLength(1);
  });
  it("words states, pages and stages", () => {
    expect(humanState("rolled_back")).toBe("Rolled back");
    expect(pageUrl("/v1/x", null)).toBe("/v1/x?limit=25");
    expect(pageUrl("/v1/x", "c1")).toBe("/v1/x?limit=25&cursor=c1");
    const s = (n: number, g: string | null) => ({ ordinal: n, groupId: g, groupName: `g${n}`, state: "pending", startedAt: null, completedAt: null });
    expect(stageSummary([s(1, "a"), s(2, null)])).toBe("g1 → g2 (deleted)");
  });
});
