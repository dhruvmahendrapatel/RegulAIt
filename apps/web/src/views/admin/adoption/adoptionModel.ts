/**
 * ADR-0358 (lane E39): the adoption analytics screen's pure model. The gateway suppresses small cohorts and answers
 * `null` for them; this file only builds the query strings and words the numbers, so a suppressed figure is never
 * shown as zero.
 */

export const ADOPTION_BUCKETS = ["day", "week", "month"] as const;
export type AdoptionBucket = (typeof ADOPTION_BUCKETS)[number];
export const ADOPTION_TOOL_KINDS = ["agent", "connector", "mcp_server", "a2a_agent"] as const;
export type AdoptionToolKind = (typeof ADOPTION_TOOL_KINDS)[number];
export const ADOPTION_PAGE_SIZE = 50;
/** the gateway's own limits (packages/shared adoption-analytics.ts), repeated so the form can refuse before the call */
export const MAX_DAY_BUCKET_WINDOW_DAYS = 92;
export const MIN_COHORT_RANGE = { min: 1, max: 50 } as const;
export const STRICT_MIN_COHORT = 5;
export const REASON_MAX = 500;

export const WINDOW_CHOICES = [
  { days: 7, label: "Last 7 days" },
  { days: 30, label: "Last 30 days" },
  { days: 90, label: "Last 90 days" },
  { days: 365, label: "Last 365 days" },
] as const;

export const TOOL_KIND_LABEL: Record<AdoptionToolKind, string> = {
  agent: "Agent",
  connector: "Connector",
  mcp_server: "MCP server",
  a2a_agent: "A2A agent",
};

export interface ToolRef {
  kind: string;
  id: string;
  name: string | null;
}
export interface AdoptionWindow {
  from: string;
  to: string;
}
export interface ActiveUsersRow {
  bucketStart: string;
  tool: ToolRef;
  group: { kind: string; id: string | null; name: string | null } | null;
  activeUsers: number | null;
  calls: number | null;
  suppressed: boolean;
}
export interface ActiveUsersPage {
  sourceNote: string;
  window: AdoptionWindow;
  bucket: AdoptionBucket;
  groupBy: string;
  minCohortSize: number;
  items: ActiveUsersRow[];
  nextOffset: number | null;
}
export interface TopToolRow {
  rank: number;
  tool: ToolRef;
  activeUsers: number | null;
  calls: number | null;
  suppressed: boolean;
}
export interface TopToolsPage {
  window: AdoptionWindow;
  minCohortSize: number;
  metered: { sourceNote: string; items: TopToolRow[]; nextOffset: number | null };
  imported: {
    sourceNote: string;
    items: Array<{ rank: number; vendor: string; activeAccounts: number | null; suppressed: boolean }>;
    truncated: boolean;
  };
}
export interface SeatRow {
  vendor: string;
  team: { id: string | null; name: string | null } | null;
  licensed: number | null;
  activeLicensed: number | null;
  idleLicensed: number | null;
  activeWithoutSeat: number | null;
  activityKnown: boolean;
  utilisation: number | null;
  suppressed: boolean;
}
export interface SeatsPage {
  sourceNote: string;
  window: AdoptionWindow;
  groupBy: string;
  minCohortSize: number;
  items: SeatRow[];
  nextOffset: number | null;
}
export interface PeopleRow {
  rank: number;
  user: { id: string; name: string | null };
  tool: ToolRef;
  calls: number;
  activeDays: number;
}
export interface PeoplePage {
  sourceNote: string;
  window: AdoptionWindow;
  items: PeopleRow[];
  nextOffset: number | null;
}
export interface AdoptionPolicyView {
  perPersonRanking: boolean;
  minCohortSize: number;
  defaults: { perPersonRanking: boolean; minCohortSize: number };
  strictDefault: boolean;
  updatedAt: string | null;
}

/** the window the pickers send: the last `days` days ending now (to the minute) */
export function windowQuery(days: number, at: Date): AdoptionWindow {
  // floored to the minute so a tab revisited within the minute reuses its cached read
  const now = new Date(Math.floor(at.getTime() / 60_000) * 60_000);
  return { from: new Date(now.getTime() - days * 86_400_000).toISOString(), to: now.toISOString() };
}

/** a day bucket is refused by the gateway above 92 days: the form offers week or month instead */
export const dayBucketAllowed = (days: number): boolean => days <= MAX_DAY_BUCKET_WINDOW_DAYS;

export function adoptionPath(
  route: "active-users" | "top-tools" | "seats" | "people",
  q: Record<string, string | number | undefined | null>,
): string {
  const p = new URLSearchParams();
  for (const [k, val] of Object.entries(q)) if (val !== undefined && val !== null && val !== "") p.set(k, String(val));
  const s = p.toString();
  return `/v1/adoption/${route}${s ? `?${s}` : ""}`;
}

/** a suppressed count is "fewer than k", never 0 and never blank */
export const countText = (n: number | null | undefined, k: number): string =>
  n === null || n === undefined ? `fewer than ${k}` : n.toLocaleString("en-GB");

export const toolName = (t: ToolRef): string => t.name ?? `${t.kind} ${t.id.slice(0, 8)}`;

export function utilisationText(row: Pick<SeatRow, "utilisation" | "activityKnown" | "suppressed" | "licensed">): string {
  if (row.suppressed && row.utilisation === null) return "suppressed";
  if (!row.activityKnown) return "no usage evidence";
  if (row.utilisation === null) return row.licensed === 0 ? "no seats" : "n/a";
  return `${(row.utilisation * 100).toFixed(1)}%`;
}

/** tightening is free; the gateway asks a step-up for anything below the strict default (ADR-0358) */
export function policyChangeIsRelaxation(
  next: { perPersonRanking?: boolean; minCohortSize?: number },
  current: { perPersonRanking: boolean; minCohortSize: number },
): boolean {
  if (next.perPersonRanking === true && !current.perPersonRanking) return true;
  return next.minCohortSize !== undefined && next.minCohortSize < STRICT_MIN_COHORT && next.minCohortSize < current.minCohortSize;
}

/** the body of PUT /v1/adoption/policy, or the sentence that says why it cannot be sent */
export function policyBody(
  draft: { perPersonRanking: boolean; minCohortSize: string; reason: string },
  current: { perPersonRanking: boolean; minCohortSize: number },
): { ok: true; body: Record<string, unknown> } | { ok: false; error: string } {
  const k = Number(draft.minCohortSize);
  if (!Number.isInteger(k) || k < MIN_COHORT_RANGE.min || k > MIN_COHORT_RANGE.max) {
    return { ok: false, error: `The minimum cohort size is a whole number from ${MIN_COHORT_RANGE.min} to ${MIN_COHORT_RANGE.max}.` };
  }
  const reason = draft.reason.trim();
  if (!reason) return { ok: false, error: "A reason is required; it is written to the audit log." };
  if (reason.length > REASON_MAX) return { ok: false, error: `The reason is at most ${REASON_MAX} characters.` };
  const body: Record<string, unknown> = { reason };
  if (draft.perPersonRanking !== current.perPersonRanking) body.perPersonRanking = draft.perPersonRanking;
  if (k !== current.minCohortSize) body.minCohortSize = k;
  if (Object.keys(body).length === 1) return { ok: false, error: "Nothing changed: edit the ranking switch or the cohort size first." };
  return { ok: true, body };
}
