/**
 * ADR-0361 — AI SaaS monitoring and remediation: the vocabularies, labels and form rules the two screens share.
 *
 * The SPA does not import `@regulait/shared` at runtime, so the vocabularies are mirrored here and
 * `aiSaasModel.test.ts` imports the shared source and fails on drift.
 */
import type { Tone } from "../../../ui/kit";

export const AI_SAAS_VENDORS = ["m365_copilot", "chatgpt_enterprise", "claude_enterprise"] as const;
export type AiSaasVendor = (typeof AI_SAAS_VENDORS)[number];
export const M365_APP_CLASSES = [
  "IPM.SkypeTeams.Message.Copilot.Word",
  "IPM.SkypeTeams.Message.Copilot.Excel",
  "IPM.SkypeTeams.Message.Copilot.Teams",
  "IPM.SkypeTeams.Message.Copilot.BizChat",
  "IPM.SkypeTeams.Message.Copilot.WebChat",
  "IPM.SkypeTeams.Message.Copilot.CoworkChat",
] as const;
export const AI_SAAS_CONTENT_CAPTURE_MODES = ["none", "redacted"] as const;
export type ContentCapture = (typeof AI_SAAS_CONTENT_CAPTURE_MODES)[number];
export const AI_SAAS_REMEDIATION_STATUSES = ["requested", "approved", "executing", "unknown", "succeeded", "failed", "denied", "cancelled"] as const;
export type RemediationStatus = (typeof AI_SAAS_REMEDIATION_STATUSES)[number];
export const AI_SAAS_RUN_STATUSES = ["running", "succeeded", "failed", "refused"] as const;
export type RunStatus = (typeof AI_SAAS_RUN_STATUSES)[number];
export const AI_SAAS_ERROR_CODES = [
  "disabled",
  "air_gapped",
  "no_credential",
  "credential_refused",
  "data_key_unavailable",
  "egress_refused",
  "token_failed",
  "missing_permission",
  "unauthorized",
  "forbidden",
  "rate_limited",
  "http_error",
  "bad_response",
  "response_too_large",
  "network_error",
  "page_limit",
  "interaction_limit",
  "in_progress",
  "internal",
] as const;
export const AI_SAAS_MAX_BACKFILL_DAYS = 30;
export const AI_SAAS_MAX_USERS = 1000;

// ---- the wire shapes the screens read --------------------------------------------------------------------------------

export interface CatalogueEntry {
  vendor: AiSaasVendor;
  label: string;
  hosts: string[];
  permissions: string[];
  scopeCheck: string;
  scopeVerifiable: boolean;
  remediation: "none" | "delete";
  docs: string;
  built: boolean;
}
export interface MonitorPolicy {
  enabled: boolean;
  contentCapture: ContentCapture;
  remediationEnabled: boolean;
  deployMode: string;
  airGapped: boolean;
}
export interface CredentialView {
  id: string;
  scopePosture: "unverified" | "read_only" | "refused";
  storedAt: string;
  verifiedAt: string | null;
}
export interface ConnectorView {
  id: string;
  vendor: AiSaasVendor;
  name: string;
  enabled: boolean;
  config: Record<string, unknown>;
  complianceTags: string[];
  monitoredThrough: string | null;
  credential: CredentialView | null;
  remediation: "none" | "delete";
  createdAt: string;
}
export interface PostureResponse {
  policy: MonitorPolicy;
  statement: string;
  catalogue: CatalogueEntry[];
  connectors: ConnectorView[];
}
export interface RunView {
  id: string;
  trigger: "schedule" | "manual";
  status: RunStatus;
  startedAt: string;
  finishedAt: string | null;
  window: { start: string; end: string } | null;
  usersRead: number;
  pages: number;
  interactionsSeen: number;
  interactionsNew: number;
  findingsCreated: number;
  errorCode: string | null;
  errorDetail: string | null;
}
export interface RunsPage {
  runs: RunView[];
  nextBefore: string | null;
}
export interface InteractionFinding {
  detector: string;
  category: string;
  hitCount: number;
  action: "block" | "warn" | "log";
}
export interface InteractionView {
  id: string;
  vendorInteractionId: string;
  conversationRef: string | null;
  kind: "prompt" | "response" | "other";
  occurredAt: string;
  actorRef: string | null;
  appRef: string | null;
  contentSha256: string | null;
  contentChars: number | null;
  truncated: boolean;
  redactedContent: string | null;
  findings: InteractionFinding[];
  receivedAt: string;
}
export interface InteractionsPage {
  interactions: InteractionView[];
  nextBefore: string | null;
}
export interface SetupStep {
  id: string;
  title: string;
  detail: string;
  state: "done" | "to_do" | "failed" | "unknown";
  link?: string;
}
export interface SetupGuide {
  vendor: AiSaasVendor;
  adminConsentUrl: string | null;
  steps: SetupStep[];
  next: string | null;
}
export interface LifecycleTransition {
  event: string;
  to: string;
  allowed: boolean;
  reason?: string;
  by: string[];
  summary: string;
}
export interface RemediationView {
  id: string;
  connectorId: string;
  interactionId: string | null;
  action: "delete_conversation";
  conversationRef: string;
  status: RemediationStatus;
  approvalId: string | null;
  requestedBy: string;
  outcomeCode: string | null;
  vendorStatus: number | null;
  createdAt: string;
  updatedAt: string;
  finishedAt: string | null;
  lifecycle: { machine: string; state: RemediationStatus; terminal: boolean; transitions: LifecycleTransition[] };
}
export interface RemediationsPage {
  remediations: RemediationView[];
  nextBefore: string | null;
}

// ---- words -----------------------------------------------------------------------------------------------------------

/**
 * The vendor names come from the gateway's catalogue, never from this file: product copy names no AI vendor (owner
 * decision F31), and the catalogue is data. The parenthetical (what the export is called) is left for the setup card.
 */
export function vendorLabels(catalogue: ReadonlyArray<Pick<CatalogueEntry, "vendor" | "label">>): (vendor: AiSaasVendor) => string {
  const by = new Map(catalogue.map((c) => [c.vendor, c.label.replace(/\s*\(.*\)\s*$/, "").trim()]));
  return (vendor) => by.get(vendor) ?? vendor.replace(/_/g, " ");
}
export const CAPTURE_LABEL: Record<ContentCapture, string> = {
  none: "Scan in memory only (nothing kept)",
  redacted: "Keep a redacted copy of each scanned message",
};
export const POSTURE_LABEL: Record<CredentialView["scopePosture"], string> = {
  read_only: "Read-only, verified",
  unverified: "Stored, read-only not verified",
  refused: "Refused: it can write",
};
export const POSTURE_TONE: Record<CredentialView["scopePosture"], Tone> = { read_only: "ok", unverified: "warn", refused: "danger" };
export const RUN_STATUS_LABEL: Record<RunStatus, string> = { running: "Running", succeeded: "Finished", failed: "Failed", refused: "Not started" };
export const RUN_STATUS_TONE: Record<RunStatus, Tone> = { running: "info", succeeded: "ok", failed: "danger", refused: "warn" };
export const RUN_TRIGGER_LABEL: Record<RunView["trigger"], string> = { schedule: "Hourly sweep", manual: "Run by an admin" };
export const ERROR_LABEL: Record<(typeof AI_SAAS_ERROR_CODES)[number], string> = {
  disabled: "Monitoring or the connector is off",
  air_gapped: "This deployment is air-gapped",
  no_credential: "No credential stored",
  credential_refused: "The stored credential can write, so it was refused",
  data_key_unavailable: "The data key is not configured",
  egress_refused: "A vendor host is not on the egress allow-list",
  token_failed: "The vendor refused to issue a token",
  missing_permission: "The credential lacks the read permission",
  unauthorized: "The vendor did not accept the credential",
  forbidden: "The vendor refused access",
  rate_limited: "The vendor asked us to slow down",
  http_error: "The vendor returned an error",
  bad_response: "The vendor's answer was not in the documented shape",
  response_too_large: "The vendor's answer was too large",
  network_error: "The vendor could not be reached",
  page_limit: "The window held too many pages",
  interaction_limit: "The window held too many interactions",
  in_progress: "Another run is already in progress",
  internal: "RegulAIt could not finish the run",
};
export const errorLabel = (code: string | null): string => (code && (ERROR_LABEL as Record<string, string>)[code]) || (code ? "The run stopped" : "—");
/** what a run did, in a sentence for the toast or the refusal line */
export function runSentence(run: Pick<RunView, "status" | "interactionsNew" | "interactionsSeen" | "findingsCreated" | "errorCode" | "errorDetail">): string {
  if (run.status === "succeeded") {
    return `Run finished: ${run.interactionsNew.toLocaleString()} new of ${run.interactionsSeen.toLocaleString()} ${run.interactionsSeen === 1 ? "interaction" : "interactions"} read, ${run.findingsCreated.toLocaleString()} ${run.findingsCreated === 1 ? "finding" : "findings"}.`;
  }
  const why = errorLabel(run.errorCode);
  const detail = run.errorDetail ? ` ${run.errorDetail.trim().replace(/[.!?]?$/, ".")}` : "";
  return `${run.status === "refused" ? "The run did not start" : "The run failed"}: ${why}.${detail}`;
}
export const KIND_LABEL: Record<InteractionView["kind"], string> = { prompt: "Prompt", response: "Response", other: "Other" };
export const FINDING_ACTION_LABEL: Record<InteractionFinding["action"], string> = { block: "Would block", warn: "Warning", log: "Logged" };
export const FINDING_ACTION_TONE: Record<InteractionFinding["action"], Tone> = { block: "danger", warn: "warn", log: "neutral" };
export const SETUP_STATE_LABEL: Record<SetupStep["state"], string> = { done: "Done", to_do: "To do", failed: "Needs fixing", unknown: "Not checkable yet" };
export const SETUP_STATE_TONE: Record<SetupStep["state"], Tone> = { done: "ok", to_do: "neutral", failed: "danger", unknown: "info" };

export const REMEDIATION_LABEL: Record<RemediationStatus, string> = {
  requested: "Waiting for approval",
  approved: "Approved, not run yet",
  executing: "Running",
  unknown: "Outcome unknown",
  succeeded: "Deleted",
  failed: "Failed",
  denied: "Denied",
  cancelled: "Withdrawn",
};
export const REMEDIATION_TONE: Record<RemediationStatus, Tone> = {
  requested: "warn",
  approved: "info",
  executing: "info",
  unknown: "danger",
  succeeded: "ok",
  failed: "danger",
  denied: "neutral",
  cancelled: "neutral",
};
/** what each outcome code the gateway records means, in one sentence */
export const OUTCOME_LABEL: Record<string, string> = {
  deleted: "The vendor deleted the conversation.",
  already_absent: "The conversation was already gone at the vendor.",
  verified_absent: "Reading the vendor again confirmed the conversation is gone.",
  not_applied: "Reading the vendor again showed the conversation is still there.",
  not_found_at_vendor: "The vendor reported no such conversation.",
  outcome_unknown: "The vendor did not answer in time, so the result is not known.",
  settle_unreadable: "The vendor could not be read, so the result is still not known.",
  lease_expired: "The run stopped before it finished, so the result is not known.",
  execution_mode_blocked: "An incident switch stopped the vendor call, so nothing was sent.",
  no_remediation_credential: "No delete credential is stored for the connector.",
  vendor_unauthorized: "The vendor did not accept the delete credential.",
  vendor_forbidden: "The vendor refused the delete credential.",
  vendor_http_error: "The vendor returned an error.",
  unusable_vendor_ref: "The stored conversation or user id could not be used safely.",
  approval_denied: "An approver refused it.",
  approval_expired: "The approval ran out before the deletion ran.",
  withdrawn: "It was withdrawn before it ran.",
};
export const outcomeSentence = (code: string | null): string => (code ? (OUTCOME_LABEL[code] ?? "The action ended.") : "");

// ---- connector configuration forms -----------------------------------------------------------------------------------

export interface ConfigForm {
  // Microsoft 365 Copilot
  tenantId: string;
  clientId: string;
  usersMode: "listed" | "all";
  userIds: string;
  appClasses: string[];
  // ChatGPT Enterprise
  principal: "workspace" | "organization";
  principalId: string;
  // Claude Enterprise
  organizationIds: string;
  // every vendor
  backfillDays: string;
}

export const EMPTY_CONFIG_FORM: ConfigForm = {
  tenantId: "",
  clientId: "",
  usersMode: "listed",
  userIds: "",
  appClasses: [],
  principal: "workspace",
  principalId: "",
  organizationIds: "",
  backfillDays: "7",
};

const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const VENDOR_ID = /^[A-Za-z0-9_-]{1,100}$/;

/** a list typed one per line, or separated by commas or spaces */
export const splitList = (text: string): string[] => [...new Set(text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean))];

/** the form for a stored configuration (a vendor's public configuration document) */
export function formFromConfig(vendor: AiSaasVendor, config: Record<string, unknown>): ConfigForm {
  const f: ConfigForm = { ...EMPTY_CONFIG_FORM, backfillDays: String(typeof config.backfillDays === "number" ? config.backfillDays : 7) };
  if (vendor === "m365_copilot") {
    const users = config.users as { mode?: string; ids?: string[] } | undefined;
    return {
      ...f,
      tenantId: String(config.tenantId ?? ""),
      clientId: String(config.clientId ?? ""),
      usersMode: users?.mode === "all" ? "all" : "listed",
      userIds: (users?.ids ?? []).join("\n"),
      appClasses: Array.isArray(config.appClasses) ? (config.appClasses as string[]) : [],
    };
  }
  if (vendor === "chatgpt_enterprise") {
    return { ...f, principal: config.principal === "organization" ? "organization" : "workspace", principalId: String(config.principalId ?? "") };
  }
  return { ...f, organizationIds: (Array.isArray(config.organizationIds) ? (config.organizationIds as string[]) : []).join("\n") };
}

/** the first thing wrong with the form, as a sentence, or null. The gateway checks the same rules and decides. */
export function configFormProblem(vendor: AiSaasVendor, f: ConfigForm): string | null {
  const days = Number(f.backfillDays);
  if (!Number.isInteger(days) || days < 1 || days > AI_SAAS_MAX_BACKFILL_DAYS) return `Backfill must be a whole number of days from 1 to ${AI_SAAS_MAX_BACKFILL_DAYS}.`;
  if (vendor === "m365_copilot") {
    if (!GUID.test(f.tenantId.trim())) return "The directory (tenant) ID must be a GUID.";
    if (!GUID.test(f.clientId.trim())) return "The application (client) ID must be a GUID.";
    if (f.usersMode === "listed") {
      const ids = splitList(f.userIds);
      if (ids.length === 0) return "List at least one user's object ID, or choose every user.";
      if (ids.length > AI_SAAS_MAX_USERS) return `List at most ${AI_SAAS_MAX_USERS} users.`;
      const bad = ids.find((id) => !GUID.test(id));
      if (bad) return `"${bad.slice(0, 40)}" is not a GUID.`;
    }
  } else if (vendor === "chatgpt_enterprise") {
    if (!VENDOR_ID.test(f.principalId.trim())) return "The workspace or organisation ID may hold letters, digits, '_' and '-' only.";
  } else {
    const ids = splitList(f.organizationIds);
    if (ids.length > 20) return "Name at most 20 child organisations.";
    const bad = ids.find((id) => !VENDOR_ID.test(id));
    if (bad) return `"${bad.slice(0, 40)}" is not a valid organisation ID.`;
  }
  return null;
}

/** the configuration document the gateway validates (it lower-cases GUIDs and fills defaults itself) */
export function configFromForm(vendor: AiSaasVendor, f: ConfigForm): Record<string, unknown> {
  const backfillDays = Number(f.backfillDays);
  if (vendor === "m365_copilot") {
    return {
      tenantId: f.tenantId.trim(),
      clientId: f.clientId.trim(),
      users: f.usersMode === "all" ? { mode: "all" } : { mode: "listed", ids: splitList(f.userIds) },
      appClasses: f.appClasses,
      backfillDays,
    };
  }
  if (vendor === "chatgpt_enterprise") return { principal: f.principal, principalId: f.principalId.trim(), backfillDays };
  return { organizationIds: splitList(f.organizationIds), backfillDays };
}

/** a one-line summary of what a connector reads, for the list */
export function scopeSummary(vendor: AiSaasVendor, config: Record<string, unknown>): string {
  if (vendor === "m365_copilot") {
    const users = config.users as { mode?: string; ids?: string[] } | undefined;
    return users?.mode === "all" ? "Every user in the tenant" : `${users?.ids?.length ?? 0} listed ${users?.ids?.length === 1 ? "user" : "users"}`;
  }
  if (vendor === "chatgpt_enterprise") return config.principal === "organization" ? "One API organisation" : "One workspace";
  const n = Array.isArray(config.organizationIds) ? config.organizationIds.length : 0;
  return n === 0 ? "The whole organisation" : `${n} child ${n === 1 ? "organisation" : "organisations"}`;
}

// ---- remediation: what the buttons may do ---------------------------------------------------------------------------

export type RemediationEventName = "execute" | "cancel" | "succeed";

/** whether the lifecycle the server returned allows an event now, and its reason when not */
export function eventState(r: RemediationView, event: RemediationEventName): { allowed: boolean; reason: string | null } {
  const t = r.lifecycle.transitions.find((x) => x.event === event);
  return { allowed: t?.allowed === true, reason: t?.allowed ? null : (t?.reason ?? null) };
}

/** what happened to a deletion, in a sentence for the toast: the outcome the gateway recorded, in words */
export function remediationSentence(r: Pick<RemediationView, "status" | "outcomeCode">): string {
  const why = outcomeSentence(r.outcomeCode);
  if (r.status === "succeeded") return why || "The conversation is deleted.";
  if (r.status === "unknown") return `The result is not known yet. ${why ? `${why} ` : ""}Settle it to read the vendor again.`.replace("  ", " ");
  if (r.status === "failed") return `The deletion failed. ${why}`.trim();
  return why || REMEDIATION_LABEL[r.status];
}

/** the vendor's id, shortened for a table cell; the whole id is in the detail */
export const shortRef = (ref: string): string => (ref.length > 14 ? `${ref.slice(0, 8)}…${ref.slice(-4)}` : ref);

export function nextPageUrl(path: string, before: string | null | undefined, extra: Record<string, string | undefined> = {}): string {
  const q = new URLSearchParams();
  if (before) q.set("before", before);
  for (const [k, v] of Object.entries(extra)) if (v) q.set(k, v);
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}

/** the query key of the posture read, and the path of one connector's page: shared by the three screens */
export const POSTURE_KEY = ["admin", "ai-saas", "posture"] as const;
export const connectorPath = (id: string): string => `/admin/ai-saas-monitoring/${id}`;
