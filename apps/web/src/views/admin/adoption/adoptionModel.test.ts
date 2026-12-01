import { describe, expect, it } from "vitest";
import { adoptionPath, countText, dayBucketAllowed, policyBody, policyChangeIsRelaxation, utilisationText, windowQuery } from "./adoptionModel";

describe("adoption model (ADR-0358)", () => {
  it("builds a query string without empty values", () => {
    expect(adoptionPath("seats", { vendor: "", groupBy: "team", limit: 50, offset: 0 })).toBe("/v1/adoption/seats?groupBy=team&limit=50&offset=0");
    expect(adoptionPath("people", {})).toBe("/v1/adoption/people");
  });
  it("windows end now and start `days` earlier", () => {
    const w = windowQuery(30, new Date("2026-12-01T00:00:00Z"));
    expect(w).toEqual({ from: "2026-11-01T00:00:00.000Z", to: "2026-12-01T00:00:00.000Z" });
  });
  it("windows are floored to the minute, so a revisit hits the cache", () => {
    expect(windowQuery(7, new Date("2026-12-01T10:15:42.900Z"))).toEqual(windowQuery(7, new Date("2026-12-01T10:15:01.000Z")));
  });
  it("a day bucket is allowed up to 92 days only", () => {
    expect(dayBucketAllowed(90)).toBe(true);
    expect(dayBucketAllowed(365)).toBe(false);
  });
  it("a suppressed count reads as fewer than k, never 0", () => {
    expect(countText(null, 5)).toBe("fewer than 5");
    expect(countText(0, 5)).toBe("0");
    expect(countText(1234, 5)).toBe("1,234");
  });
  it("utilisation says why it has no number", () => {
    expect(utilisationText({ utilisation: 0.5, activityKnown: true, suppressed: false, licensed: 10 })).toBe("50.0%");
    expect(utilisationText({ utilisation: null, activityKnown: false, suppressed: false, licensed: 10 })).toBe("no usage evidence");
    expect(utilisationText({ utilisation: null, activityKnown: true, suppressed: true, licensed: null })).toBe("suppressed");
    expect(utilisationText({ utilisation: null, activityKnown: true, suppressed: false, licensed: 0 })).toBe("no seats");
  });
  it("only loosening is a relaxation", () => {
    const cur = { perPersonRanking: false, minCohortSize: 5 };
    expect(policyChangeIsRelaxation({ perPersonRanking: true }, cur)).toBe(true);
    expect(policyChangeIsRelaxation({ minCohortSize: 3 }, cur)).toBe(true);
    expect(policyChangeIsRelaxation({ minCohortSize: 8 }, cur)).toBe(false);
    expect(policyChangeIsRelaxation({ perPersonRanking: false, minCohortSize: 5 }, cur)).toBe(false);
    expect(policyChangeIsRelaxation({ minCohortSize: 4 }, { perPersonRanking: false, minCohortSize: 3 })).toBe(false);
  });
  it("policy body carries only what changed, and a reason", () => {
    const cur = { perPersonRanking: false, minCohortSize: 5 };
    expect(policyBody({ perPersonRanking: false, minCohortSize: "8", reason: " tighter " }, cur)).toEqual({ ok: true, body: { reason: "tighter", minCohortSize: 8 } });
    expect(policyBody({ perPersonRanking: true, minCohortSize: "5", reason: "pilot" }, cur)).toEqual({ ok: true, body: { reason: "pilot", perPersonRanking: true } });
    expect(policyBody({ perPersonRanking: false, minCohortSize: "5", reason: "x" }, cur).ok).toBe(false);
    expect(policyBody({ perPersonRanking: true, minCohortSize: "5", reason: " " }, cur).ok).toBe(false);
    expect(policyBody({ perPersonRanking: true, minCohortSize: "0", reason: "x" }, cur).ok).toBe(false);
    expect(policyBody({ perPersonRanking: true, minCohortSize: "2.5", reason: "x" }, cur).ok).toBe(false);
    expect(policyBody({ perPersonRanking: true, minCohortSize: "5", reason: "x".repeat(501) }, cur).ok).toBe(false);
  });
});
