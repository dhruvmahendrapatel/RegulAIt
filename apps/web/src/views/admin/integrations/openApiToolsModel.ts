/**
 * ADR-0353 — the OpenAPI tool source screens: the vocabularies, the labels and the checks the pages use.
 *
 * The SPA does not import `@regulait/shared` at runtime, so the vocabularies and limits are mirrored here and
 * `openApiToolsModel.test.ts` imports the shared source and fails on drift. The checks below are a courtesy (they save
 * a round trip); the gateway repeats every one and stays the authority.
 */
import type { Tone } from "../../../ui/kit";

export const OPENAPI_OPERATION_STATES = ["staged", "approved", "drifted", "rejected", "withdrawn"] as const;
export type OperationState = (typeof OPENAPI_OPERATION_STATES)[number];
export const OPENAPI_OPERATION_ADMIN_EVENTS = ["approve", "reject", "revoke"] as const;
export type AdminEvent = (typeof OPENAPI_OPERATION_ADMIN_EVENTS)[number];
export const OPENAPI_MAX_SPEC_BYTES = 2 * 1024 * 1024;
/** mirrors `OPENAPI_SOURCE_NAME` in @regulait/shared */
export const SOURCE_NAME = /^[a-z0-9][a-z0-9-]{1,62}$/;

export const STATE_LABEL: Record<OperationState, string> = {
  staged: "Waiting for review",
  approved: "Served",
  drifted: "Changed, withheld",
  rejected: "Rejected",
  withdrawn: "Revoked or gone",
};
export const STATE_TONE: Record<OperationState, Tone> = { staged: "info", approved: "ok", drifted: "warn", rejected: "neutral", withdrawn: "neutral" };
export const STATE_HELP: Record<OperationState, string> = {
  staged: "Imported but not served. Nothing can call it until an admin approves exactly the definition shown.",
  approved: "Served to agents as a governed tool, exactly as approved.",
  drifted: "The API document changed after approval. The last approved version is not served either, until the new definition is approved.",
  rejected: "Turned down by an admin. Not served.",
  withdrawn: "Revoked by an admin, or no longer in the API document. Not served.",
};
export const EVENT_LABEL: Record<AdminEvent, string> = { approve: "Approve", reject: "Reject", revoke: "Revoke" };

export interface LifecycleTransition {
  event: string;
  to: string;
  allowed: boolean;
  reason?: string;
}
export interface OperationDefinition {
  tool: { name: string; title?: string; description: string; inputSchema: Record<string, unknown> };
  request: { method: string; path: string; mapper: Array<{ inputKey: string; type: string; key: string }> };
}
export interface Operation {
  id: string;
  operationKey: string;
  toolName: string;
  state: OperationState;
  served: boolean;
  allowedEvents: AdminEvent[];
  lifecycle: { transitions: LifecycleTransition[] };
  importedDigest: string;
  approvedDigest: string | null;
  imported: OperationDefinition;
  approved: OperationDefinition | null;
  decidedAt: string | null;
  stateChangedAt: string;
}
export interface SkippedOperation {
  operationKey: string;
  reason: string;
}
export interface SourceRow {
  id: string;
  serverId: string;
  serverName: string;
  baseUrl: string;
  sourceKind: "openapi" | "rest_endpoints";
  specTitle: string | null;
  specVersion: string | null;
  importedAt: string;
  operationsByState: Partial<Record<OperationState, number>>;
}
export interface SourcePage {
  sources: SourceRow[];
  hasMore: boolean;
}
export interface SourceDetail extends Omit<SourceRow, "serverName" | "operationsByState"> {
  operations: Operation[];
}
export interface ImportResult extends SourceDetail {
  skipped: SkippedOperation[];
}
export interface ReimportResult {
  sourceId: string;
  transitions: Array<{ operationKey: string; event: string; from: string | null; to: string }>;
  unchanged: number;
  skipped: SkippedOperation[];
}

export const PAGE_SIZE = 50;
export const sourcesUrl = (offset: number) => `/v1/openapi-tool-sources?limit=${PAGE_SIZE}&offset=${offset}`;
export const sourcePath = (id: string) => `/admin/openapi-tools/${id}`;
export const operationUrl = (sourceId: string, operationId: string, event: AdminEvent) =>
  `/v1/openapi-tool-sources/${sourceId}/operations/${operationId}/${event}`;

/** "3 waiting · 2 served" for a source's row */
export function countsSentence(by: Partial<Record<OperationState, number>>): string {
  const parts = OPENAPI_OPERATION_STATES.filter((s) => (by[s] ?? 0) > 0).map((s) => `${by[s]} ${STATE_LABEL[s].toLowerCase()}`);
  return parts.length ? parts.join(" · ") : "No operations";
}

/** why an event is not offered on this operation, from the server's own lifecycle description */
export function whyNot(op: Operation, event: AdminEvent): string | null {
  if (op.allowedEvents.includes(event)) return null;
  return op.lifecycle.transitions.find((t) => t.event === event)?.reason ?? `An operation that is ${STATE_LABEL[op.state].toLowerCase()} cannot be ${event}d.`;
}

export type InputMode = "spec" | "endpoints" | "url";
export interface ImportDraft {
  name: string;
  baseUrl: string;
  mode: InputMode;
  text: string;
  /** "" inherits the organisation default; "yes" asks for private ranges (a stepped-up relaxation) */
  privateRanges: "" | "yes";
}
export const EMPTY_DRAFT: ImportDraft = { name: "", baseUrl: "", mode: "spec", text: "", privateRanges: "" };

const byteLength = (s: string) => new TextEncoder().encode(s).length;

/** the spec or endpoints part of a request, or the sentence that says what to fix */
export function inputBody(mode: InputMode, text: string): { body: { spec: string } | { endpoints: unknown[] } | { specUrl: string } } | { error: string } {
  const t = text.trim();
  // ADR-0353 follow-up (b): the gateway fetches the document itself, through its egress guard, if the org allows it
  if (mode === "url") {
    let url: URL | null = null;
    try {
      url = new URL(t);
    } catch {
      url = null;
    }
    if (!url || (url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password || t.length > 2048) {
      return { error: "Enter the document's address, starting with https:// (or http://), with no user name or password in it." };
    }
    return { body: { specUrl: t } };
  }
  if (t.length < 2) return { error: mode === "spec" ? "Paste or choose an OpenAPI document." : "Paste the endpoint list as a JSON array." };
  if (byteLength(t) > OPENAPI_MAX_SPEC_BYTES) return { error: "That is over 2 MiB. Split the API, or remove what no agent needs." };
  if (mode === "spec") return { body: { spec: t } };
  let parsed: unknown;
  try {
    parsed = JSON.parse(t);
  } catch {
    return { error: "The endpoint list is not valid JSON." };
  }
  if (!Array.isArray(parsed) || parsed.length === 0) return { error: "The endpoint list is a JSON array with at least one endpoint." };
  return { body: { endpoints: parsed } };
}

/** the import request, or the first thing to fix (name, then address, then the document) */
export function importBody(d: ImportDraft): { body: Record<string, unknown> } | { error: string; field: "name" | "baseUrl" | "text" } {
  if (!SOURCE_NAME.test(d.name.trim())) return { error: "Use 2 to 63 lower-case letters, digits or '-', starting with a letter or digit.", field: "name" };
  let url: URL | null = null;
  try {
    url = new URL(d.baseUrl.trim());
  } catch {
    url = null;
  }
  if (!url || (url.protocol !== "https:" && url.protocol !== "http:") || d.baseUrl.trim().length > 2048) {
    return { error: "Enter the API's address, starting with https:// (or http://).", field: "baseUrl" };
  }
  const input = inputBody(d.mode, d.text);
  if ("error" in input) return { error: input.error, field: "text" };
  return {
    body: { name: d.name.trim(), baseUrl: d.baseUrl.trim(), ...input.body, ...(d.privateRanges === "yes" ? { allowPrivateRanges: true } : {}) },
  };
}

/** what a re-import did, in one sentence */
export function reimportSentence(r: ReimportResult): string {
  const moved = r.transitions.filter((t) => t.event !== "import");
  const added = r.transitions.length - moved.length;
  const drifted = moved.filter((t) => t.to === "drifted").length;
  const bits = [`${added} new`, `${moved.length} changed state`, `${r.unchanged} unchanged`];
  const tail = drifted ? ` ${drifted} approved ${drifted === 1 ? "operation changed and is" : "operations changed and are"} withheld until approved again.` : "";
  return `Re-imported: ${bits.join(", ")}.${tail}`;
}

/** the request line an operation sends: "GET /orders/{id}" */
export const requestLine = (def: OperationDefinition | null | undefined) => (def ? `${def.request.method.toUpperCase()} ${def.request.path}` : "—");
/** the input names an agent fills in */
export const inputNames = (def: OperationDefinition): string[] => def.request.mapper.map((m) => m.inputKey);
export const shortDigest = (d: string | null) => (d ? d.slice(0, 12) : "—");
export const pretty = (v: unknown) => JSON.stringify(v, null, 2);
