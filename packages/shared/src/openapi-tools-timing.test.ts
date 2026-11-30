import { describe, expect, it } from "vitest";
import { OPENAPI_MAX_EXPANDED_NODES, openApiExpandedNodeCount } from "./openapi-tools.js";

// ADR-0353: counting an exponential $ref fan-out is linear (memoised), so a 2^60-node document is refused at once.
// In TIMING_FILES (vitest.config.ts): it bounds elapsed wall time.
describe("openApiExpandedNodeCount timing", () => {
  it("counts a 2^60 fan-out to the limit well inside a second", () => {
    const schemas: Record<string, unknown> = { S60: { type: "string" } };
    for (let i = 0; i < 60; i++) schemas[`S${i}`] = { a: { $ref: `#/schemas/S${i + 1}` }, b: { $ref: `#/schemas/S${i + 1}` } };
    const started = performance.now();
    expect(openApiExpandedNodeCount({ schemas }, OPENAPI_MAX_EXPANDED_NODES)).toBe(OPENAPI_MAX_EXPANDED_NODES + 1);
    expect(performance.now() - started).toBeLessThan(1_000);
  });
});
