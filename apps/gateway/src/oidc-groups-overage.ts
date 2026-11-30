/**
 * ADR-0038 amendment (2026-11-29, lane N-OIDC; PILOT_READINESS G0-3, PENDING §0 E11-6): the OIDC groups OVERAGE.
 *
 * Microsoft Entra ID stops listing a user's groups in a JWT once they are in more than 200 of them. The `groups`
 * claim is then left out and the token carries an overage marker instead:
 *
 *     "_claim_names":   { "groups": "src1" },
 *     "_claim_sources": { "src1": { "endpoint": "<a graph.windows.net URL>" } }
 *
 * (or `hasgroups: true` from the implicit flow). Before this module the callback read that token as "no group
 * signal" (ADR-0038 §2) and left the user's earlier group-derived roles in place, though the IdP had said plainly
 * that the user IS in groups, just too many to list. Stale roles survived every later login.
 *
 * THE DOCUMENTED SOURCE. Microsoft documents the endpoint in `_claim_sources` as a legacy Azure AD Graph URL that
 * services should NOT rely on; they should build a Microsoft Graph request instead (Entra "Access token claims
 * reference", groups overage note). We do exactly that and never fetch the URL the token names:
 *   - `POST https://graph.microsoft.com/v1.0/me/getMemberObjects` with `{"securityEnabledOnly": true}` and the
 *     access token from the same code exchange (delegated `User.Read`, the least privilege Graph lists for "the
 *     signed-in user's memberships"). The login asks Entra for `User.Read` for that reason
 *     (`oidcLoginScope`).
 *   - `securityEnabledOnly: true` returns security groups only. A token's `groups` claim configured for "All"
 *     would also carry distribution lists, so at overage a mapping on a distribution list grants nothing: the
 *     direction of the error is fewer roles, never more.
 *   - Only for a token whose validated issuer is an Entra v2.0 tenant issuer on the global cloud, with a matching
 *     `tid` (the same rule as ADR-0326's `xms_edov`). Any other issuer that signals an overage has no documented
 *     source here and fails closed.
 *   - Through the guarded fetch (ADR-0034/0043): `graph.microsoft.com` must be on the default-deny egress allow
 *     list like any other destination, DNS is pinned, redirects are refused and the body is bounded.
 *
 * FAIL CLOSED. Anything short of a well-formed answer (no access token, host not allow-listed, a timeout, a
 * non-200, a malformed body, a body over the bound) resolves to "member of no groups": the caller reconciles to
 * ZERO group-derived roles and audits why. An overage is not the "claim absent" case of ADR-0038 §2: the IdP did
 * assert membership, so keeping yesterday's roles would trust a set we can no longer check. Direct role
 * assignments are never touched (the reconciler only manages `origin = 'group'` rows).
 */
import { z } from "zod";
import { createGuardedFetch, egressRefusal, type EgressAllowEntry } from "./egress-guard.js";
import { errMessage } from "./err-serializer.js";

/** the same issuer rule as `oidc-email-verified.ts`: an Entra v2.0 tenant issuer on the global cloud */
const ENTRA_V2_ISSUER = /^https:\/\/login\.microsoftonline\.com\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/v2\.0$/;

export const GRAPH_MEMBER_OBJECTS_URL = "https://graph.microsoft.com/v1.0/me/getMemberObjects";
/** the delegated permission `me/getMemberObjects` needs (least privileged, per the Graph reference) */
export const GRAPH_USER_READ_SCOPE = "User.Read";
/** ~25,000 GUIDs; far above any real membership, small enough that a hostile body cannot exhaust memory */
export const GRAPH_MAX_RESPONSE_BYTES = 1024 * 1024;
const GRAPH_TIMEOUT_MS = 5_000;

export type OverageSignal = "claim_sources" | "hasgroups";

/**
 * Does this id_token say "groups exist but were not listed"? Only asked when the configured claim is ABSENT: a
 * present claim is authoritative (ADR-0038 §2) and an overage marker beside it is ignored.
 */
export function detectGroupsOverage(claims: Record<string, unknown>, groupsClaim: string): OverageSignal | null {
  if (claims[groupsClaim] !== undefined && claims[groupsClaim] !== null) return null;
  const names = claims._claim_names;
  if (names && typeof names === "object" && !Array.isArray(names)) {
    const src = (names as Record<string, unknown>)[groupsClaim];
    if (typeof src === "string" && src.length > 0) return "claim_sources";
  }
  if (groupsClaim === "groups" && claims.hasgroups === true) return "hasgroups";
  return null;
}

/** is this token from an issuer whose overage we know how to resolve? (global-cloud Entra v2.0, matching tid) */
export function isEntraTenantToken(claims: Record<string, unknown>): boolean {
  const m = ENTRA_V2_ISSUER.exec(typeof claims.iss === "string" ? claims.iss : "");
  return m !== null && claims.tid === m[1];
}

/** an issuer URL that is an Entra v2.0 tenant issuer (used before a token exists, to choose the login scope) */
export function isEntraTenantIssuer(issuerUrl: string): boolean {
  return ENTRA_V2_ISSUER.test(issuerUrl.replace(/\/+$/, ""));
}

/**
 * The scope the login asks for. Unchanged for every provider except an Entra tenant whose provider maps groups:
 * that one also asks for `User.Read`, so an overage can be resolved from Microsoft Graph.
 */
export function oidcLoginScope(provider: { issuerUrl: string; groupsClaim: string | null }): string {
  const base = "openid email profile";
  return provider.groupsClaim && isEntraTenantIssuer(provider.issuerUrl) ? `${base} ${GRAPH_USER_READ_SCOPE}` : base;
}

export type OverageUnresolvedReason =
  | "issuer_not_supported"
  | "no_access_token"
  | "egress_blocked"
  | "graph_error"
  | "graph_unreachable"
  | "malformed_response";

export type OverageResolution =
  | { ok: true; groups: string[] }
  | { ok: false; reason: OverageUnresolvedReason; detail: string };

const graphAnswer = z.object({ value: z.array(z.string().min(1).max(256)) });

export interface ResolveOverageDeps {
  allowList: EgressAllowEntry[];
  /** TEST SEAM ONLY, passed straight to `createGuardedFetch` (see its note: an injected fetch is not pinned) */
  fetchImpl?: typeof fetch;
  /** TEST SEAM ONLY: the guard's resolver */
  resolve?: (host: string) => Promise<Array<{ address: string; family: number }>>;
}

/** Resolve an overage from Microsoft Graph. Never throws; any failure is a fail-closed `{ ok: false }`. */
export async function resolveGroupsOverage(
  claims: Record<string, unknown>,
  accessToken: string | undefined,
  deps: ResolveOverageDeps,
): Promise<OverageResolution> {
  if (!isEntraTenantToken(claims)) {
    return { ok: false, reason: "issuer_not_supported", detail: "the issuer is not an Entra ID tenant, so there is no documented source for its overage" };
  }
  if (!accessToken) {
    return { ok: false, reason: "no_access_token", detail: "the token response carried no access token to call Microsoft Graph with" };
  }
  const guarded = createGuardedFetch({
    allowList: deps.allowList,
    maxResponseBytes: GRAPH_MAX_RESPONSE_BYTES,
    ...(deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {}),
    ...(deps.resolve ? { resolve: deps.resolve } : {}),
  });
  let res: Response;
  try {
    res = await guarded(GRAPH_MEMBER_OBJECTS_URL, {
      method: "POST",
      headers: { authorization: `Bearer ${accessToken}`, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ securityEnabledOnly: true }),
      signal: AbortSignal.timeout(GRAPH_TIMEOUT_MS),
    });
  } catch (err) {
    const refusal = egressRefusal(err);
    if (refusal) return { ok: false, reason: "egress_blocked", detail: refusal };
    return { ok: false, reason: "graph_unreachable", detail: errMessage(err) };
  }
  if (res.status !== 200) {
    void res.body?.cancel().catch(() => {});
    return { ok: false, reason: "graph_error", detail: `Microsoft Graph answered ${res.status}` };
  }
  let body: unknown;
  try {
    body = await res.json();
  } catch (err) {
    // an over-bound body lands here too: refused, never truncated into a partial membership
    return { ok: false, reason: "malformed_response", detail: errMessage(err) };
  }
  const parsed = graphAnswer.safeParse(body);
  if (!parsed.success) {
    return { ok: false, reason: "malformed_response", detail: "Microsoft Graph's answer had no list of object ids" };
  }
  return { ok: true, groups: parsed.data.value };
}
