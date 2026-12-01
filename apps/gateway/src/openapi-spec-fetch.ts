/**
 * ADR-0353 follow-up (b) — an OpenAPI tool import (or re-import) that names its document by URL.
 *
 * Open source first (ADR-0176): no new code fetches anything. The document is read with the gateway's own guarded fetch
 * (`createGuardedFetch`, ADR-0043/ADR-0034: the destination is checked before any socket, the connection is pinned to
 * the validated addresses, redirects are refused, the body is capped as it streams), under the same private-range
 * posture as the MCP server the import makes. What this module adds is only the governance around it:
 *
 *  1. OFF BY DEFAULT (ADR-0180). While `org_settings.openapi_spec_url_fetch_enabled` is false, a `specUrl` is refused
 *     before any DNS lookup, and the refusal is audited. The document can still be sent in the request body.
 *  2. BOUNDED. At most `OPENAPI_MAX_SPEC_BYTES` (the pasted-document limit) and `OPENAPI_SPEC_FETCH_TIMEOUT_MS`.
 *  3. AUDITED, WITHOUT SECRETS. A refusal or a failed fetch writes one deny row; a successful fetch is recorded on the
 *     import's own audit row. The URL is recorded without its query string or fragment (a token there never reaches
 *     the audit log), and nothing of the upstream's body or error text is repeated.
 *
 * The fetched text then goes through exactly the same generator and limits as a pasted document.
 */
import { auditLog, type Db } from "@regulait/db";
import { OPENAPI_MAX_SPEC_BYTES, OPENAPI_SPEC_FETCH_TIMEOUT_MS } from "@regulait/shared";
import {
  createGuardedFetch,
  EgressBlockedError,
  egressRedirectRefused,
  egressResponseTooLarge,
  type EgressDenied,
  type EgressResolver,
} from "./egress-guard.js";
import { auditMcpEgressDenied, checkMcpServerUrl } from "./mcp-egress.js";
import { loadOrgSettings } from "./org-settings.js";

const NIL_USER = "00000000-0000-0000-0000-000000000000";

export const OPENAPI_SPEC_FETCH_RULE_IDS = {
  disabled: "openapi-spec-url-disabled",
  failed: "openapi-spec-fetch-failed",
} as const;

export interface OpenApiSpecFetchDeps {
  /** tests only: an unpinned fetch (the egress decision still runs first) */
  fetchImpl?: typeof fetch;
  /** tests only: a DNS resolver */
  resolve?: EgressResolver;
}

/** what the audit keeps of the URL: scheme, host, port and path; never the query or fragment */
export function auditableSpecUrl(raw: string): string {
  const u = new URL(raw);
  return `${u.protocol}//${u.host}${u.pathname}`;
}

export type OpenApiSpecFetchResult =
  | { ok: true; spec: string; fetched: { specUrl: string; bytes: number } }
  | { ok: false; status: number; body: { error: string; detail: string; code?: string } };

export async function fetchOpenApiSpec(
  db: Db,
  args: {
    url: string;
    allowPrivateRanges: boolean | null | undefined;
    actor: string | null;
    serverId?: string | null;
    phase: "registration" | "update";
    /** names the source in refusals, e.g. "MCP server 'orders'" */
    label: string;
    deps?: OpenApiSpecFetchDeps;
  },
): Promise<OpenApiSpecFetchResult> {
  const specUrl = auditableSpecUrl(args.url);
  const deny = async (ruleId: string, reason: string, detail: Record<string, unknown>) => {
    await db.insert(auditLog).values({
      userId: args.actor ?? NIL_USER,
      ...(args.serverId ? { serverId: args.serverId } : {}),
      objectType: "mcp_server",
      objectId: args.serverId ?? null,
      detail: { receiptClass: "configuration", phase: args.phase, transport: "openapi", specUrl, ...detail },
      effect: "deny",
      ruleId,
      ruleChain: [],
      reason,
    });
  };

  // 1. the switch, before any lookup
  const org = await loadOrgSettings(db);
  if (!org.openapiSpecUrlFetchEnabled) {
    const detail =
      `${args.label}: fetching an OpenAPI document from a URL is turned off for this organisation. Send the document ` +
      `in the request body, or an admin turns on openapiSpecUrlFetchEnabled in Organisation settings. Nothing was fetched.`;
    await deny(OPENAPI_SPEC_FETCH_RULE_IDS.disabled, detail, {});
    return { ok: false, status: 409, body: { error: "openapi_spec_url_disabled", detail } };
  }

  // 2. the destination, under the server's private-range posture (the same decision its base URL got)
  const { decision, posture } = await checkMcpServerUrl(db, args.url, args.allowPrivateRanges, args.deps?.resolve ? { resolve: args.deps.resolve } : {});
  if (!decision.ok) {
    const denied = decision as EgressDenied;
    const detail = `${args.label} document URL refused: ${denied.reason}. Nothing was fetched.`;
    await auditMcpEgressDenied(db, {
      userId: args.actor,
      ...(args.serverId ? { serverId: args.serverId } : {}),
      url: specUrl,
      phase: args.phase,
      decision: denied,
      reason: detail,
      openByDefault: posture.openByDefault,
    });
    return { ok: false, status: 400, body: { error: "egress_blocked", code: denied.code, detail } };
  }

  // 3. one bounded GET through the guard (re-checked and pinned at connect; redirects refused)
  const guarded = createGuardedFetch({
    allowList: posture.allowList,
    privateLan: { openByDefault: posture.openByDefault },
    maxResponseBytes: OPENAPI_MAX_SPEC_BYTES,
    ...(args.deps?.resolve ? { resolve: args.deps.resolve } : {}),
    ...(args.deps?.fetchImpl ? { fetchImpl: args.deps.fetchImpl } : {}),
  });
  let cause: string;
  try {
    const res = await guarded(args.url, {
      method: "GET",
      headers: { accept: "application/json, application/yaml, application/x-yaml, text/yaml, text/plain;q=0.5" },
      signal: AbortSignal.timeout(OPENAPI_SPEC_FETCH_TIMEOUT_MS),
    });
    if (res.ok) {
      const spec = await res.text();
      return { ok: true, spec, fetched: { specUrl, bytes: Buffer.byteLength(spec, "utf8") } };
    }
    void res.body?.cancel().catch(() => {});
    cause = `the server answered HTTP ${res.status}`;
  } catch (err) {
    cause = fetchFailureCause(err);
  }
  const detail = `${args.label}: the OpenAPI document could not be fetched (${cause}). Nothing was saved.`;
  await deny(OPENAPI_SPEC_FETCH_RULE_IDS.failed, detail, { cause });
  return { ok: false, status: 502, body: { error: "openapi_spec_fetch_failed", detail } };
}

/** a fixed sentence per kind of failure: nothing of the upstream's own error text is repeated */
function fetchFailureCause(err: unknown): string {
  if (err instanceof EgressBlockedError) return `the egress guard refused the address it resolved to: ${err.decision.reason}`;
  if (egressRedirectRefused(err)) return "the server answered with a redirect, and redirects are refused";
  if (egressResponseTooLarge(err)) return `the document is larger than ${OPENAPI_MAX_SPEC_BYTES} bytes`;
  const name = (err as { name?: unknown } | null)?.name;
  if (name === "TimeoutError" || name === "AbortError") return `no complete answer within ${OPENAPI_SPEC_FETCH_TIMEOUT_MS / 1000} s`;
  return "the connection failed";
}
