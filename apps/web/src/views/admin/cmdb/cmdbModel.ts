/**
 * ADR-0358 (lane E39): the CMDB connector screen's pure model. The rules below repeat the gateway's (packages/shared
 * cmdb-sync.ts) so the form refuses what the gateway would, before the round trip; the gateway stays the authority.
 */

export const ASSET_KINDS = ["agent", "mcp_server", "model", "endpoint"] as const;
export type AssetKind = (typeof ASSET_KINDS)[number];
export const ASSET_KIND_LABEL: Record<AssetKind, string> = { agent: "Agents", mcp_server: "MCP servers", model: "Models", endpoint: "Endpoints" };
export const DEFAULT_CI_CLASS = "cmdb_ci_appl";
export const DEFAULT_SOURCE_NAME = "RegulAIt";
export const REASON_MAX = 500;
export const PAGE_SIZE = 50;

export type CiClasses = Record<AssetKind, string>;

export interface SyncRun {
  id: string;
  trigger: string;
  status: string;
  errorCode: string | null;
  startedAt: string;
  finishedAt: string | null;
  itemsExamined: number;
  itemsPushed: number;
  itemsUnchanged: number;
  itemsFailed: number;
  ownershipRead: number;
}
export interface CmdbConnector {
  id: string;
  name: string;
  kind: string;
  instanceUrl: string;
  sourceName: string;
  ciClasses: CiClasses;
  enabled: boolean;
  readBackOwnership: boolean;
  credential: { id: string; username: string; createdAt: string } | null;
  posture: { exportOnly: boolean; airGapped: boolean; egressAllowed: boolean; canRun: boolean; setup: string[] };
  lastRun: SyncRun | null;
  createdAt: string;
  updatedAt: string;
}
export interface CiLink {
  assetKind: string;
  sourceKey: string;
  ci: { class: string; sysId: string };
  lastPushedAt: string | null;
  cmdbOwnership: { email: string | null; matchedUserId: string | null; readAt: string } | null;
}
export interface Paged<T> {
  items: T[];
  nextOffset: number | null;
}

const CI_CLASS = /^[a-z][a-z0-9_]{1,79}$/;
const SOURCE_NAME = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$/;

/** an https origin only: no path, query, fragment or credentials (the gateway's own rule) */
export function instanceUrlProblem(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return "Enter the instance address, such as https://example.service-now.com.";
  }
  if (u.protocol !== "https:") return "The instance address must start with https://.";
  if (u.username || u.password) return "The instance address must not carry a user name or password.";
  if ((u.pathname !== "/" && u.pathname !== "") || u.search || u.hash) return "Give the instance origin only, with no path, query or fragment.";
  return null;
}
export const sameOrigin = (a: string, b: string): boolean => {
  try {
    return new URL(a).origin === new URL(b).origin;
  } catch {
    return a === b;
  }
};
export const sourceNameProblem = (s: string): string | null => (SOURCE_NAME.test(s) ? null : "1 to 40 letters, digits, spaces, '_', '.' or '-', starting with a letter or digit.");
export const ciClassProblem = (s: string): string | null => (CI_CLASS.test(s) ? null : "A CMDB table name: lowercase letters, digits and '_', starting with a letter.");
export function reasonProblem(reason: string): string | null {
  const r = reason.trim();
  if (!r) return "A reason is required; it is written to the audit log.";
  return r.length > REASON_MAX ? `The reason is at most ${REASON_MAX} characters.` : null;
}

export interface CreateDraft {
  name: string;
  instanceUrl: string;
  sourceName: string;
  ciClasses: CiClasses;
}
export const emptyCreateDraft = (): CreateDraft => ({
  name: "",
  instanceUrl: "",
  sourceName: DEFAULT_SOURCE_NAME,
  ciClasses: { agent: DEFAULT_CI_CLASS, mcp_server: DEFAULT_CI_CLASS, model: DEFAULT_CI_CLASS, endpoint: DEFAULT_CI_CLASS },
});

export type Built = { ok: true; body: Record<string, unknown> } | { ok: false; error: string };

export function createBody(d: CreateDraft): Built {
  const name = d.name.trim();
  if (!name || name.length > 120) return { ok: false, error: "A name of 1 to 120 characters is required." };
  const url = instanceUrlProblem(d.instanceUrl);
  if (url) return { ok: false, error: url };
  const src = sourceNameProblem(d.sourceName);
  if (src) return { ok: false, error: `Source name: ${src}` };
  for (const k of ASSET_KINDS) {
    const p = ciClassProblem(d.ciClasses[k]);
    if (p) return { ok: false, error: `${ASSET_KIND_LABEL[k]} class: ${p}` };
  }
  return { ok: true, body: { name, kind: "servicenow", instanceUrl: d.instanceUrl.trim(), sourceName: d.sourceName, ciClasses: d.ciClasses } };
}

export interface ConfigDraft {
  instanceUrl: string;
  sourceName: string;
  ciClasses: CiClasses;
  readBackOwnership: boolean;
  reason: string;
}
export const configDraftOf = (c: CmdbConnector): ConfigDraft => ({
  instanceUrl: c.instanceUrl,
  sourceName: c.sourceName,
  ciClasses: { ...c.ciClasses },
  readBackOwnership: c.readBackOwnership,
  reason: "",
});

/** what moving the instance does: the gateway revokes the credential, disables the connector and clears the CI links */
export const configMoves = (d: ConfigDraft, c: CmdbConnector): boolean => !sameOrigin(d.instanceUrl.trim(), c.instanceUrl);
/** turning the read-back on loosens the export-only default: a step-up */
export const configRelaxes = (d: ConfigDraft, c: CmdbConnector): boolean => d.readBackOwnership && !c.readBackOwnership;

/** only what changed, and a reason */
export function configBody(d: ConfigDraft, c: CmdbConnector): Built {
  const reason = reasonProblem(d.reason);
  if (reason) return { ok: false, error: reason };
  const body: Record<string, unknown> = { reason: d.reason.trim() };
  if (d.instanceUrl.trim() !== c.instanceUrl) {
    const p = instanceUrlProblem(d.instanceUrl);
    if (p) return { ok: false, error: p };
    if (!sameOrigin(d.instanceUrl.trim(), c.instanceUrl)) body.instanceUrl = d.instanceUrl.trim();
  }
  if (d.sourceName !== c.sourceName) {
    const p = sourceNameProblem(d.sourceName);
    if (p) return { ok: false, error: `Source name: ${p}` };
    body.sourceName = d.sourceName;
  }
  const classes: Partial<CiClasses> = {};
  for (const k of ASSET_KINDS) {
    if (d.ciClasses[k] === c.ciClasses[k]) continue;
    const p = ciClassProblem(d.ciClasses[k]);
    if (p) return { ok: false, error: `${ASSET_KIND_LABEL[k]} class: ${p}` };
    classes[k] = d.ciClasses[k];
  }
  if (Object.keys(classes).length) body.ciClasses = classes;
  if (d.readBackOwnership !== c.readBackOwnership) body.readBackOwnership = d.readBackOwnership;
  if (Object.keys(body).length === 1) return { ok: false, error: "Nothing changed: edit a field first." };
  return { ok: true, body };
}

/** compare-and-set: the live credential being replaced, or null when there is none */
export function credentialBody(d: { username: string; password: string; reason: string }, c: Pick<CmdbConnector, "credential">): Built {
  const username = d.username.trim();
  if (!username || username.length > 200) return { ok: false, error: "A user name of 1 to 200 characters is required." };
  if (!d.password || d.password.length > 1000) return { ok: false, error: "A password of 1 to 1000 characters is required." };
  const reason = reasonProblem(d.reason);
  if (reason) return { ok: false, error: reason };
  return { ok: true, body: { username, password: d.password, replacesCredentialId: c.credential?.id ?? null, reason: d.reason.trim() } };
}

/** why the connector cannot be turned on yet, or null */
export function enableBlocker(c: CmdbConnector): string | null {
  if (c.enabled) return null;
  if (c.posture.airGapped) return "An air-gapped deployment cannot send the inventory to a CMDB.";
  if (!c.credential) return "Store a credential first.";
  return null;
}

/** the run-state words; a refused run never reads as a failure of the CMDB */
export const RUN_TONE: Record<string, "ok" | "danger" | "warn" | "info"> = { succeeded: "ok", failed: "danger", refused: "warn", running: "info" };
export const runSummary = (r: SyncRun): string =>
  `${r.itemsPushed} sent, ${r.itemsUnchanged} unchanged, ${r.itemsFailed} failed of ${r.itemsExamined}`;
