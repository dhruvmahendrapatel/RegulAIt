/**
 * ADR-0334 (lane E16): the gateway side of the managed browser extension, PURE PART (no database, no routes).
 *
 *  - Device authentication is NOT here: an extension is a workload identity of kind `browser_extension` and reaches
 *    the gateway with an S7 DPoP-bound self token (oauth/), the endpoint agent's pattern (ADR-0195 SD4b).
 *  - `buildBrowserPolicy`: the per-user decision for each catalogue site, deterministic, fail closed. The order is the
 *    governed core's (ADR-0251): a person who is not a recognised, active RegulAIt user gets nothing (an unmatched or
 *    empty account is `account_not_recognised`, #1028, reversing owner decision B1; a disabled one `user_disabled`);
 *    the execution posture (the kernel's
 *    `executionGate`, the same kill switch every governed call obeys) can only remove access; then the admin's site
 *    rule, where no rule means deny. Account domains are carried for the extension to check against the profile.
 *  - Signing is the shared device-policy signer's (`device-policy-signer.ts`, owner decision B4).
 *
 * No model is called anywhere here: every permission and governance decision is a data check.
 */
import { createHmac } from "node:crypto";
import { executionGate, type ExecutionPosture } from "@regulait/policy-kernel";
import {
  BROWSER_DLP_RULE_IDS,
  BROWSER_POLICY_SCHEMA,
  BROWSER_POLICY_TTL_SECONDS,
  BROWSER_SITE_CATALOGUE,
  browserPolicySchema,
  type BrowserDenyReason,
  type BrowserLabelPolicy,
  type LabelPolicy,
  type BrowserPolicy,
  type BrowserPolicyMode,
  type BrowserPolicySite,
  type BrowserSiteId,
} from "@regulait/shared";

// ---------------------------------------------------------------------------
// Keyed references
// ---------------------------------------------------------------------------

/**
 * The conversation a governed page belongs to, as a keyed hash of the site and its path (no query, no fragment).
 * The path itself is never stored. `key` is the deployment's pseudonym key (ADR-0195 decision 20).
 */
export function conversationRef(key: Buffer, siteId: string, sitePath: string): string {
  return `cnv:${createHmac("sha256", key).update(`browser-conversation\u0000${siteId}\u0000${sitePath}`).digest("hex").slice(0, 32)}`;
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

export interface SiteRuleInput {
  siteId: string;
  decision: "allow" | "deny";
  accountDomains: readonly string[];
}

export interface BuildPolicyInput {
  deviceId: string;
  subject: string;
  profileEmail: string;
  mode: BrowserPolicyMode;
  promptCaptureEnabled: boolean;
  /** the org user the profile account matched, and whether they may act at all */
  user: { id: string; disabled: boolean } | null;
  /** the deployment's execution posture (the governed core's kill switch) */
  posture: ExecutionPosture;
  rules: readonly SiteRuleInput[];
  /** ADR-0363 (E44): the org's label policy, in browser form (`browserLabelPolicy`) */
  labels: BrowserLabelPolicy;
  nowSeconds: number;
}

/**
 * ADR-0363 (E44): the org's label policy as the extension applies it to an attached file. The page uploads a file
 * itself, so there is nothing to redact it to: a `redact` mapping travels as `block` (the stricter). Only the ids and
 * actions travel, never a label name or a compliance profile.
 */
export function browserLabelPolicy(policy: LabelPolicy): BrowserLabelPolicy {
  const strict = (a: "allow" | "redact" | "block") => (a === "allow" ? "allow" : "block");
  const rules = new Map<string, BrowserLabelPolicy["rules"][number]>();
  for (const r of policy.rules) {
    const labelId = r.labelId.toLowerCase();
    const key = `${r.provider}:${labelId}`;
    const action = strict(r.action);
    // a label mapped twice keeps the stricter action
    const prev = rules.get(key);
    rules.set(key, { provider: r.provider, labelId, action: prev?.action === "block" ? "block" : action });
  }
  return {
    trustedTenantIds: [...new Set(policy.trustedTenantIds.map((t) => t.toLowerCase()))].sort(),
    rules: [...rules.values()].sort((a, b) => (a.labelId < b.labelId ? -1 : a.labelId > b.labelId ? 1 : 0)),
    unmappedAction: strict(policy.unmappedAction),
    protectedAction: strict(policy.protectedAction),
    unreadableAction: strict(policy.unreadableAction),
  };
}

/** The per-user policy. Every catalogue site appears once; anything not explicitly allowed is a deny with its reason. */
export function buildBrowserPolicy(input: BuildPolicyInput): BrowserPolicy {
  // #1028 (owner decision 2026-11-21, reversing B1): only a recognised, active RegulAIt user gets any site. A profile
  // account that matches no user, or no account at all, gets nothing: otherwise a disabled person could sign a new
  // browser in with a personal account and get the org-wide rules. Fail closed.
  const userDeny: BrowserDenyReason | null = !input.user ? "account_not_recognised" : input.user.disabled ? "user_disabled" : null;
  // a prompt to an AI site sends data out: a write for the read-only dial, and no per-call approval queue exists here
  const stop = executionGate(input.posture, true, "an AI assistant site in the browser", false);
  const postureDeny: BrowserDenyReason | null = stop && stop.effect !== "allow" ? "execution_posture" : null;
  const sites: BrowserPolicySite[] = BROWSER_SITE_CATALOGUE.map((site) => {
    const rule = input.rules.find((r) => r.siteId === site.siteId);
    const denyReason: BrowserDenyReason | null = userDeny ?? postureDeny ?? (!rule ? "no_site_rule" : rule.decision === "deny" ? "site_denied" : null);
    return {
      siteId: site.siteId as BrowserSiteId,
      decision: denyReason ? "deny" : "allow",
      denyReason,
      accountDomains: denyReason ? [] : [...(rule?.accountDomains ?? [])].sort(),
    };
  });
  const policy: BrowserPolicy = {
    schema: BROWSER_POLICY_SCHEMA,
    deviceId: input.deviceId,
    subject: input.subject,
    profileEmail: input.profileEmail,
    mode: input.mode,
    issuedAt: input.nowSeconds,
    notAfter: input.nowSeconds + BROWSER_POLICY_TTL_SECONDS,
    sites,
    // every shared credential rule is on; turning one off is a later, audited relaxation (ADR-0334 follow-ups)
    dlp: { ruleIds: [...BROWSER_DLP_RULE_IDS] },
    promptCapture: { enabled: input.promptCaptureEnabled },
    labels: input.labels,
  };
  // the same schema the extension parses: a policy the extension would refuse is never signed
  return browserPolicySchema.parse(policy);
}
