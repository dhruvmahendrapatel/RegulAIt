import { describe, expect, it } from "vitest";
import { bundleMatchText, bypassBadge, filesNeedingAttention, findingsText, type ManagedFileRow } from "./endpointDecisionsModel";
import { COVERAGE_LABEL, driftCountText, driftHeadline, driftUrl, NO_DRIFT_FILTERS, riskLabel } from "./managedSettingsDriftModel";

describe("endpoint decisions model", () => {
  it("never reads an unreported permission mode as safe", () => {
    expect(bypassBadge({ permissionBypass: null }).label).toBe("Not reported");
    expect(bypassBadge({ permissionBypass: null }).tone).toBe("neutral");
    expect(bypassBadge({ permissionBypass: true }).tone).toBe("danger");
    expect(bypassBadge({ permissionBypass: false }).tone).toBe("ok");
  });
  it("words findings and bundle matches", () => {
    expect(findingsText(0)).toBe("No findings");
    expect(findingsText(1)).toBe("1 finding");
    expect(findingsText(3)).toBe("3 findings");
    expect(bundleMatchText(undefined)).toBe("Not compared");
    expect(bundleMatchText(null)).toBe("Not compared");
    expect(bundleMatchText("none")).toBe("Matches no exported bundle");
    expect(bundleMatchText({ bundleId: "b", version: 4 })).toBe("Matches bundle version 4");
  });
  it("lists only files with a finding, by name", () => {
    const f = (file: string, finding: boolean): ManagedFileRow => ({ file, status: finding ? "changed" : "intact", finding });
    expect(filesNeedingAttention([f("b", true), f("a", true), f("c", false)]).map((x) => x.file)).toEqual(["a", "b"]);
  });
});

describe("managed-settings drift model", () => {
  it("shows unknown, not zero, for an unmeasured tool", () => {
    expect(driftCountText({ driftServers: null })).toBe("Unknown");
    expect(driftCountText({ driftServers: 0 })).toBe("0");
    expect(COVERAGE_LABEL.not_collected).toBe("Not measured");
  });
  it("says no drift only when every tool is measured", () => {
    expect(driftHeadline({ driftServers: 0, devices: 0, complete: true })).toBe("No drift found on any device.");
    expect(driftHeadline({ driftServers: 0, devices: 0, complete: false })).toContain("not fully measured");
    expect(driftHeadline({ driftServers: 1, devices: 1, complete: true })).toBe("1 server on 1 device sits outside the managed allowlist.");
    expect(driftHeadline({ driftServers: 2, devices: 1, complete: false })).toContain("there may be more");
  });
  it("humanises risk flags", () => {
    expect(riskLabel("shell_command")).toBe("Shell command");
    expect(riskLabel("unpinned-package")).toBe("Unpinned package");
  });
  it("builds the query with filters and cursor", () => {
    expect(driftUrl(NO_DRIFT_FILTERS, null)).toBe("/v1/managed-settings/drift?limit=50");
    expect(driftUrl({ vendor: "cursor", deviceId: "d1" }, "c1")).toBe("/v1/managed-settings/drift?limit=50&vendor=cursor&deviceId=d1&cursor=c1");
  });
});
