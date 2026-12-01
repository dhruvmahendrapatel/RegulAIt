/**
 * ADR-0310 addendum (lane E1): the types and wording behind the endpoint decision screens. Pure, so the sentences and
 * tones are tested without a browser. Rows come from `GET /v1/endpoint-decisions/sessions` and `/tamper`.
 *
 * Unknown is never shown as fine (ADR-0180): an agent that does not report its permission mode reads "not reported".
 */
import type { Tone } from "../../../ui/kit";

export const HOOK_AGENTS = ["claude-code", "codex", "cursor", "copilot-cli"] as const;
export type HookAgent = (typeof HOOK_AGENTS)[number];

/**
 * The agent's slug is the label: product copy names no AI vendor or tool (F31, scripts/copy-vendor-names.mjs), and a
 * slug is an identifier, not copy. A friendlier name would be an owner-reviewed exception to that guard.
 */
export const AGENT_LABEL: Record<HookAgent, string> = {
  "claude-code": "claude-code",
  codex: "codex",
  cursor: "cursor",
  "copilot-cli": "copilot-cli",
};

export interface CodingSessionRow {
  id: string;
  agent: HookAgent;
  sessionIdentified: boolean;
  device: { id: string; pseudonym: string; userPseudonym: string };
  firstSeenAt: string;
  lastSeenAt: string;
  counts: { decisions: number; denies: number; asks: number; wouldDenies: number; wouldAsks: number };
  permissionModeReported: boolean;
  permissionModes: Array<{ mode: string; firstSeenAt: string; lastSeenAt: string }>;
  /** null: the agent does not report its mode, so a bypass cannot be seen (never "not bypassed") */
  permissionBypass: boolean | null;
  finding: "permission_bypass" | null;
}

export type BypassFilter = "" | "true" | "false";

/** the badge for a session's permission mode */
export function bypassBadge(r: Pick<CodingSessionRow, "permissionBypass">): { tone: Tone; label: string; title: string } {
  if (r.permissionBypass === null) {
    return { tone: "neutral", label: "Not reported", title: "This agent does not report its permission mode to hooks, so a permission bypass cannot be seen. Its decisions are still audited." };
  }
  return r.permissionBypass
    ? { tone: "danger", label: "Permission bypass", title: "This session ran with its permission prompts switched off (--dangerously-skip-permissions or --yolo)." }
    : { tone: "ok", label: "Prompts on", title: "This agent reported its permission mode and none was a bypass." };
}

export type FileStatus = "intact" | "changed" | "hook_missing" | "hook_weakened" | "file_missing" | "unreadable" | "not_system_owned" | "not_reported";

export const FILE_STATUS_LABEL: Record<FileStatus, string> = {
  intact: "Intact",
  changed: "Changed",
  hook_missing: "Hook missing",
  hook_weakened: "Hook weakened",
  file_missing: "File missing",
  unreadable: "Unreadable",
  not_system_owned: "Not system-owned",
  not_reported: "Not reported",
};

export const FILE_STATUS_TONE: Record<FileStatus, Tone> = {
  intact: "ok",
  changed: "danger",
  hook_missing: "danger",
  hook_weakened: "danger",
  file_missing: "warn",
  unreadable: "warn",
  not_system_owned: "warn",
  not_reported: "neutral",
};

export interface ManagedFileRow {
  file: string;
  status: FileStatus;
  finding: boolean;
  state?: string;
  sha256?: string | null;
  hookStatus?: string | null;
  lastSeenAt?: string;
  firstReportedAt?: string;
  statesSeen?: number;
  /** a bundle that exported these exact bytes; "none" when the device's bytes match no exported bundle */
  bundleMatch?: { bundleId: string; version: number | string } | "none" | null;
}

export interface ManagedFilesRow {
  identityId: string;
  device: { id: string; pseudonym: string; userPseudonym: string };
  findings: number;
  files: ManagedFileRow[];
}

/** "2 findings" / "No findings", for the Findings cell */
export function findingsText(n: number): string {
  return n === 0 ? "No findings" : `${n} ${n === 1 ? "finding" : "findings"}`;
}

/** the files of a device that need attention, worst first (findings before the rest, then by name) */
export function filesNeedingAttention(files: ManagedFileRow[]): ManagedFileRow[] {
  return files.filter((f) => f.finding).sort((a, b) => a.file.localeCompare(b.file));
}

/** the one-line reading of a managed file's bundle match */
export function bundleMatchText(m: ManagedFileRow["bundleMatch"]): string {
  if (m === undefined || m === null) return "Not compared";
  return m === "none" ? "Matches no exported bundle" : `Matches bundle version ${m.version}`;
}
