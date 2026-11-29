/**
 * ADR-0363 (E44 follow-up) — customer sensitivity labels on MCP results.
 *
 * The model-dispatch gate (`labelDispatchGate`) reads labels on files a caller attaches. A file can also reach a model
 * or a user as an MCP result: a tool result, a `resources/read` answer, a prompt, or a relayed notification. This module
 * reads those files with the same `readEmbeddedLabels` and decides them with the same `decideLabels` and the same org
 * policy (`loadLabelPolicy`), so one mapping governs both paths.
 *
 * What is read. Every base64 payload an MCP result can carry a file in:
 *   - `blob` on resource contents (`resources/read`, an embedded `resource` block), anywhere in the result;
 *   - `data` on an `image` or `audio` content block.
 * The bytes are sniffed by `readEmbeddedLabels` (OOXML, PDF, OLE), never trusted by the declared `mimeType`, so a PDF
 * sent as `image/png` is still read. A result with none of these reads nothing and costs nothing (no database read).
 *
 * Strict defaults (ADR-0180), unchanged from the dispatch gate: an unmapped label, an encrypted (OLE) file and an
 * unreadable payload are decided by the org's fallbacks, which default to `block`. A payload that is not valid base64,
 * or a result nested too deep to walk, is `unreadable`. If the policy cannot be loaded the result is withheld.
 *
 * Effects. `block` withholds the whole result (the tool already ran, so it is bill-and-withhold, like the PII output
 * rule); `redact` replaces each affected payload with a text marker; a label mapped to a compliance profile returns that
 * profile's PII mode as a floor for the output scans that follow, so a label can only raise it.
 *
 * Audit: one row per result that carried a label or an unreadable or protected payload, with label ids, actions and
 * JSON paths only, never content.
 */
import { auditLog, type Db } from "@regulait/db";
import {
  decideLabels,
  readEmbeddedLabels,
  stricterAction,
  LABEL_DATA_SENSITIVITIES,
  type EmbeddedLabelRead,
  type LabelAction,
  type LabelDataSensitivity,
  type LabelDecision,
} from "@regulait/shared";
import { complianceProfilesForTags, effectiveCompliancePolicy, type PiiMode } from "./projects.js";
import { loadLabelPolicy, type LoadedLabelPolicy } from "./sensitivity-labels.js";

export const MCP_LABEL_REDACTED_MARKER = "[content withheld: its sensitivity label does not allow it to be released]";
export const MCP_LABEL_WITHHELD_MARKER = "[output withheld: a sensitivity label (or content that cannot be read for one) does not allow this result to be released]";

/** deeper than this, the walk stops and the result counts as unreadable (the same bound as `decodeMcpBlobs`) */
const MAX_DEPTH = 64;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
/** audit bounds: object keys come from the upstream, so a path is capped, and so is the number of payloads listed */
const MAX_PATH = 256;
const MAX_AUDITED_PAYLOADS = 100;
const capPath = (p: string) => (p.length > MAX_PATH ? `${p.slice(0, MAX_PATH)}…` : p);

/** one payload the walk read, for the audit row (a JSON path, never content) */
export interface McpLabelItem {
  path: string;
  field: "blob" | "data";
  read: EmbeddedLabelRead["kind"];
  decision: LabelDecision;
}

export interface McpLabelOutcome {
  action: LabelAction;
  sensitivity: LabelDataSensitivity | null;
  /** compliance tags the mapped labels pull in */
  complianceTags: string[];
  /** every payload read, including the ones that carried no label */
  items: McpLabelItem[];
  /** the value to release when the action is not `block`: payloads decided `redact` replaced by a marker */
  value: unknown;
}

const isPayloadBlock = (o: Record<string, unknown>) => (o.type === "image" || o.type === "audio") && typeof o.data === "string";

/** true when the value carries at least one payload the label walk reads (or is too deep to walk) */
export function mcpCarriesFile(value: unknown): boolean {
  const walk = (v: unknown, depth: number): boolean => {
    if (depth > MAX_DEPTH) return true;
    if (Array.isArray(v)) return v.some((x) => walk(x, depth + 1));
    if (v && typeof v === "object") {
      const o = v as Record<string, unknown>;
      if (Object.prototype.hasOwnProperty.call(o, "blob") || isPayloadBlock(o)) return true;
      return Object.values(o).some((x) => walk(x, depth + 1));
    }
    return false;
  };
  return walk(value, 0);
}

/** strict base64 → bytes, or null (a lenient decode would read garbage as an empty, label-free file) */
function decodeStrict(s: unknown): Uint8Array | null {
  if (typeof s !== "string" || s.length % 4 !== 0 || !BASE64_RE.test(s)) return null;
  return new Uint8Array(Buffer.from(s, "base64"));
}

const rank = (s: LabelDataSensitivity) => LABEL_DATA_SENSITIVITIES.indexOf(s);

/**
 * The pure decision over one MCP value: every payload read and decided, the strictest action and highest sensitivity
 * over all of them, and the value with `redact` payloads replaced.
 */
export function labelMcpValue(value: unknown, policy: LoadedLabelPolicy): McpLabelOutcome {
  const items: McpLabelItem[] = [];
  // `as`: both are assigned inside the closures below, which control-flow narrowing does not see
  let action = "allow" as LabelAction;
  let sensitivity = null as LabelDataSensitivity | null;
  const tags = new Set<string>();

  const record = (path: string, field: "blob" | "data", read: EmbeddedLabelRead): LabelDecision => {
    const decision = decideLabels(read, policy);
    items.push({ path: capPath(path), field, read: read.kind, decision });
    action = stricterAction(action, decision.action);
    if (decision.sensitivity && (!sensitivity || rank(decision.sensitivity) > rank(sensitivity))) sensitivity = decision.sensitivity;
    for (const r of decision.reasons) {
      if (r.kind !== "mapped") continue;
      const tag = policy.complianceTags.get(`${r.provider}:${r.labelId}`);
      if (tag) tags.add(tag);
    }
    return decision;
  };

  const walk = (v: unknown, path: string, depth: number): unknown => {
    if (depth > MAX_DEPTH) {
      record(path, "blob", { kind: "unreadable", reason: "corrupt" });
      return v;
    }
    if (Array.isArray(v)) return v.map((x, i) => walk(x, path.length > MAX_PATH ? path : `${path}[${i}]`, depth + 1));
    if (!v || typeof v !== "object") return v;
    const o = v as Record<string, unknown>;
    const field = Object.prototype.hasOwnProperty.call(o, "blob") ? "blob" : isPayloadBlock(o) ? "data" : null;
    if (field) {
      const bytes = decodeStrict(o[field]);
      const mediaType = typeof o.mimeType === "string" ? o.mimeType : null;
      const read: EmbeddedLabelRead = bytes ? readEmbeddedLabels(bytes, mediaType) : { kind: "unreadable", reason: "corrupt" };
      const decision = record(`${path}.${field}`, field, read);
      if (decision.action === "redact") {
        // a content block becomes a text block; resource contents become text resource contents (same uri)
        return typeof o.type === "string"
          ? { type: "text", text: MCP_LABEL_REDACTED_MARKER }
          : { ...(typeof o.uri === "string" ? { uri: o.uri } : {}), mimeType: "text/plain", text: MCP_LABEL_REDACTED_MARKER };
      }
      // still walk the rest of the object: a payload can sit beside nested content (`_meta`, an embedded resource)
    }
    const out: Record<string, unknown> = {};
    // the path stops growing once capped (a hostile upstream could send very long keys)
    for (const [k, x] of Object.entries(o)) out[k] = k === field ? x : walk(x, path.length > MAX_PATH ? path : `${path}.${k}`, depth + 1);
    return out;
  };

  const released = walk(value, "$", 0);
  return { action, sensitivity, complianceTags: [...tags].sort(), items, value: action === "redact" ? released : value };
}

export type McpLabelGateResult =
  | { kind: "none" }
  | {
      kind: "proceed";
      /** the result to release (redacted payloads replaced), the input value itself when nothing was redacted */
      value: unknown;
      redacted: boolean;
      sensitivity: LabelDataSensitivity | null;
      complianceTags: string[];
      /** the strictest PII mode the labels' compliance profiles require, or null */
      piiFloor: PiiMode | null;
      auditLogId: string | null;
    }
  | { kind: "withhold"; reason: string; auditLogId: string | null };

/**
 * The gate on one MCP result, before every other output scan and before the result reaches a model or the caller.
 * `toolName` is the tool, or the protocol grant (`mcp:resources`, `mcp:prompts`) on a protocol method.
 */
export async function mcpResultLabelGate(
  db: Db,
  ctx: { userId: string; serverId: string; toolName: string; method: string; projectId: string | null },
  value: unknown,
): Promise<McpLabelGateResult> {
  if (!mcpCarriesFile(value)) return { kind: "none" };
  let outcome: McpLabelOutcome;
  try {
    outcome = labelMcpValue(value, await loadLabelPolicy(db));
  } catch {
    // fail closed: a result whose labels could not be checked is not released
    return { kind: "withhold", reason: "sensitivity labels could not be checked", auditLogId: null };
  }
  const notable = outcome.items.filter((i) => i.read !== "none");
  if (notable.length === 0) return { kind: "none" };

  const blocked = outcome.action === "block";
  const reason = blocked
    ? `output withheld: ${notable.filter((i) => i.decision.action === "block").length} payload(s) in the MCP result carry a sensitivity label (or cannot be read for one) that may not be released`
    : `sensitivity labels read on ${notable.length} payload(s) in the MCP result: ${outcome.action}`;
  const [row] = await db
    .insert(auditLog)
    .values({
      userId: ctx.userId,
      serverId: ctx.serverId,
      toolName: ctx.toolName,
      detail: {
        receiptClass: "decision",
        phase: "sensitivity_label",
        method: ctx.method,
        sensitivityLabels: {
          action: outcome.action,
          sensitivity: outcome.sensitivity,
          complianceTags: outcome.complianceTags,
          payloadCount: notable.length,
          payloads: notable
            .slice(0, MAX_AUDITED_PAYLOADS)
            .map((i) => ({ path: i.path, field: i.field, read: i.read, action: i.decision.action, reasons: i.decision.reasons })),
        },
        ...(ctx.projectId ? { projectId: ctx.projectId } : {}),
      },
      effect: blocked ? "deny" : "allow",
      ruleId: blocked ? "sensitivity-label-blocked" : "sensitivity-label-read",
      ruleChain: [],
      reason,
    })
    .returning({ id: auditLog.id });
  const auditLogId = row?.id ?? null;
  if (blocked) return { kind: "withhold", reason, auditLogId };
  const piiFloor = outcome.complianceTags.length
    ? effectiveCompliancePolicy(await complianceProfilesForTags(db, outcome.complianceTags)).piiMode
    : null;
  return {
    kind: "proceed",
    value: outcome.value,
    redacted: outcome.action === "redact",
    sensitivity: outcome.sensitivity,
    complianceTags: outcome.complianceTags,
    piiFloor,
    auditLogId,
  };
}

/**
 * A relayed notification (`notifications/message`, `notifications/progress`): no audit row per message, the same as the
 * relay's PII and guardrail drops. `null` = drop it. The policy is loaded at most once per relayed call.
 */
export async function labelRelayedValue(value: unknown, policy: () => Promise<LoadedLabelPolicy>): Promise<unknown | null> {
  if (!mcpCarriesFile(value)) return value;
  try {
    const outcome = labelMcpValue(value, await policy());
    return outcome.action === "block" ? null : outcome.value;
  } catch {
    return null;
  }
}

/** a once-per-call policy loader for `labelRelayedValue` */
export function lazyLabelPolicy(db: Db): () => Promise<LoadedLabelPolicy> {
  let p: Promise<LoadedLabelPolicy> | null = null;
  return () => (p ??= loadLabelPolicy(db));
}
