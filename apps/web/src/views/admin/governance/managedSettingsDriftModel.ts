/**
 * ADR-0310 slice 2 (lane E1): the types and wording for the managed-settings drift screen, from
 * `GET /v1/managed-settings/drift`. Pure, so it is tested without a browser.
 *
 * Drift is per device and identity, never per named user (ADR-0195). A vendor the endpoint agent does not read is
 * "not measured": its drift is unknown, never a reassuring zero (ADR-0180).
 */
import type { Tone } from "../../../ui/kit";

export const DRIFT_VENDORS = ["claude-code", "github-copilot", "openai-codex", "cursor"] as const;
export type DriftVendor = (typeof DRIFT_VENDORS)[number];

/** the vendor's slug is the label: product copy names no AI vendor or tool (F31); a slug is an identifier, not copy */
export const VENDOR_LABEL: Record<DriftVendor, string> = {
  "claude-code": "claude-code",
  "github-copilot": "github-copilot",
  "openai-codex": "openai-codex",
  cursor: "cursor",
};

export type CoverageStatus = "collected" | "partial" | "not_collected";

export interface DriftCoverage {
  vendor: DriftVendor;
  status: CoverageStatus;
  /** null when the vendor is not measured */
  driftServers: number | null;
  missingPaths?: string[];
  repoScopedPaths?: string[];
}

export interface DriftItem {
  id: string;
  deviceId: string;
  devicePseudonym: string;
  vendor: DriftVendor | null;
  config: { root: string; path: string };
  serverName: string;
  transport: string;
  identity: { kind: string; value: string };
  risks: string[];
  secretTypes: string[];
  reportedAfterLatestExport: boolean;
  verdict: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface DriftPage {
  latestBundle: { id: string; createdAt: string };
  gatewayHost: string;
  summary: { driftServers: number; devices: number; complete: boolean };
  coverage: DriftCoverage[];
  collectionEnabled: boolean;
  coverageNote: string;
  items: DriftItem[];
  nextCursor: string | null;
}

export interface DriftFilters {
  vendor: "" | DriftVendor;
  deviceId: string | null;
}
export const NO_DRIFT_FILTERS: DriftFilters = { vendor: "", deviceId: null };

export function driftUrl(f: DriftFilters, cursor: string | null): string {
  const q = new URLSearchParams({ limit: "50" });
  if (f.vendor) q.set("vendor", f.vendor);
  if (f.deviceId) q.set("deviceId", f.deviceId);
  if (cursor) q.set("cursor", cursor);
  return `/v1/managed-settings/drift?${q.toString()}`;
}

export const COVERAGE_LABEL: Record<CoverageStatus, string> = {
  collected: "Measured",
  partial: "Partly measured",
  not_collected: "Not measured",
};
export const COVERAGE_TONE: Record<CoverageStatus, Tone> = { collected: "ok", partial: "warn", not_collected: "warn" };

/** the drift count for a vendor card: a number only where the vendor is measured, otherwise "Unknown" */
export function driftCountText(c: Pick<DriftCoverage, "driftServers">): string {
  return c.driftServers === null ? "Unknown" : String(c.driftServers);
}

/** the headline above the list; "none found" is said only when every vendor is measured */
export function driftHeadline(s: DriftPage["summary"]): string {
  if (s.driftServers === 0) return s.complete ? "No drift found on any device." : "No drift found in the config files that are read. Some vendors are not fully measured.";
  const n = `${s.driftServers} ${s.driftServers === 1 ? "server" : "servers"} on ${s.devices} ${s.devices === 1 ? "device" : "devices"} ${s.driftServers === 1 ? "sits" : "sit"} outside the managed allowlist.`;
  return s.complete ? n : `${n} Some vendors are not fully measured, so there may be more.`;
}

/** readable wording for the discovery risk flags the gateway reports (unknown flags are humanised, never hidden) */
export function riskLabel(flag: string): string {
  const w = flag.replace(/[_-]+/g, " ").trim();
  return w ? w.charAt(0).toUpperCase() + w.slice(1) : flag;
}
