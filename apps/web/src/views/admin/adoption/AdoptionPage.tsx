/**
 * Adoption analytics (ADR-0358, lane E39; #453): who uses which AI tools, over time. Metered usage and imported vendor
 * lines are two different sources and are labelled apart, never added. Small cohorts are suppressed by the gateway; the
 * screen says "fewer than k", never 0. The per-person ranking is off by default (a privacy setting), and turning it on
 * is a step-up and a reason; the page sends the save through `withStepUp`, which asks the admin to confirm and resends it once.
 */
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { ApiError, api } from "../../../api/client";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { PageHeader } from "../../../shell/AppShell";
import { Badge, Button, Card, EmptyState, Field, Input, Select, Switch, Table, Tabs, tabIds, type Column } from "../../../ui/kit";
import { OutcomePanel, QueryGate, useApiAction } from "../adminKit";
import v from "../../views.module.css";
import {
  ADOPTION_BUCKETS,
  ADOPTION_PAGE_SIZE,
  ADOPTION_TOOL_KINDS,
  MIN_COHORT_RANGE,
  REASON_MAX,
  TOOL_KIND_LABEL,
  WINDOW_CHOICES,
  adoptionPath,
  countText,
  dayBucketAllowed,
  policyBody,
  policyChangeIsRelaxation,
  toolName,
  utilisationText,
  windowQuery,
  type ActiveUsersPage,
  type ActiveUsersRow,
  type AdoptionBucket,
  type AdoptionPolicyView,
  type PeoplePage,
  type PeopleRow,
  type SeatRow,
  type SeatsPage,
  type TopToolsPage,
} from "./adoptionModel";

const TABS = ["active", "tools", "seats", "people", "policy"] as const;
type TabId = (typeof TABS)[number];
const TAB_LABEL: Record<TabId, string> = {
  active: "Active users",
  tools: "Top tools",
  seats: "Seat utilisation",
  people: "People",
  policy: "Privacy policy",
};
const POLICY_KEY = ["admin", "adoption", "policy"] as const;

interface Scope {
  days: number;
  toolKind: string;
}

/**
 * One "Load more" list over an offset-paged adoption route. Built on `useQuery` (not `useInfiniteQuery`, which would add a
 * shared chunk to first paint, ADR-0344): the pages read so far are kept per query key and the next offset is fetched on demand.
 */
function usePagedAdoption<P extends { nextOffset: number | null }>(key: readonly unknown[], route: Parameters<typeof adoptionPath>[0], q: Record<string, string | number | undefined>) {
  const scopeKey = JSON.stringify([key, q]);
  const [state, setState] = useState<{ scope: string; offset: number; pages: P[] }>({ scope: scopeKey, offset: 0, pages: [] });
  const live = state.scope === scopeKey ? state : { scope: scopeKey, offset: 0, pages: [] as P[] };
  const query = useQuery({
    queryKey: ["admin", "adoption", ...key, q, live.offset],
    retry: false,
    queryFn: () => api.get<P>(adoptionPath(route, { ...q, limit: ADOPTION_PAGE_SIZE, offset: live.offset })),
  });
  const data = query.data;
  const pages = data && !live.pages.includes(data) ? [...live.pages.filter((_, i) => i < live.offset / ADOPTION_PAGE_SIZE), data] : live.pages;
  const last = pages[pages.length - 1];
  const next = last?.nextOffset ?? null;
  return {
    data: pages.length ? { pages } : undefined,
    error: query.error,
    isLoading: query.isLoading && pages.length === 0,
    isFetchingNextPage: query.isFetching && live.offset > 0 && query.data === undefined,
    hasNextPage: next !== null,
    fetchNextPage: () => setState({ scope: scopeKey, offset: next ?? 0, pages }),
    refetch: () => query.refetch(),
  };
}

function LoadMore(props: { q: { hasNextPage: boolean; isFetchingNextPage: boolean; fetchNextPage: () => unknown } }) {
  if (!props.q.hasNextPage) return null;
  return (
    <div>
      <Button size="sm" disabled={props.q.isFetchingNextPage} onClick={() => void props.q.fetchNextPage()}>
        {props.q.isFetchingNextPage ? "Loading…" : "Load more"}
      </Button>
    </div>
  );
}

const Suppressed = (props: { k: number }) => <span title={`a group smaller than ${props.k} is not shown`}>fewer than {props.k}</span>;

function ActiveUsersPanel({ scope }: { scope: Scope }) {
  const [bucket, setBucket] = useState<AdoptionBucket>("week");
  const [groupBy, setGroupBy] = useState("none");
  const dayOk = dayBucketAllowed(scope.days);
  const effective = bucket === "day" && !dayOk ? "week" : bucket;
  const win = useMemo(() => windowQuery(scope.days, new Date()), [scope.days]);
  const q = usePagedAdoption<ActiveUsersPage>(["active"], "active-users", { ...win, bucket: effective, groupBy, toolKind: scope.toolKind || undefined });
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];
  const meta = q.data?.pages[0];
  const k = meta?.minCohortSize ?? 5;
  const columns: Array<Column<ActiveUsersRow>> = [
    { key: "b", header: effective === "month" ? "Month" : effective === "week" ? "Week of" : "Day", render: (r) => r.bucketStart, primary: true },
    { key: "tool", header: "Tool", render: (r) => <>{toolName(r.tool)} <span className={v.faint}>{TOOL_KIND_LABEL[r.tool.kind as keyof typeof TOOL_KIND_LABEL] ?? r.tool.kind}</span></> },
    ...(groupBy === "none" ? [] : [{ key: "g", header: groupBy === "team" ? "Team" : "Project", render: (r: ActiveUsersRow) => r.group?.name ?? r.group?.id ?? "no group" }]),
    { key: "u", header: "Active users", align: "right", render: (r) => (r.suppressed ? <Suppressed k={k} /> : countText(r.activeUsers, k)) },
    { key: "c", header: "Calls", align: "right", render: (r) => (r.calls === null ? "hidden with the count" : countText(r.calls, k)) },
  ];
  return (
    <Card title="Active users per tool" info={<p>Distinct people with at least one metered call to the tool in each period. A group below the minimum cohort size is not shown.</p>}>
      <div className={v.stack}>
        <div className={v.row}>
          <Field label="Period">
            <Select value={effective} onChange={(e) => setBucket(e.target.value as AdoptionBucket)}>
              {ADOPTION_BUCKETS.map((b) => (
                <option key={b} value={b} disabled={b === "day" && !dayOk}>
                  {b === "day" && !dayOk ? "day (window over 92 days)" : b}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Group by">
            <Select value={groupBy} onChange={(e) => setGroupBy(e.target.value)}>
              <option value="none">no grouping</option>
              <option value="team">team</option>
              <option value="project">project</option>
            </Select>
          </Field>
        </div>
        <QueryGate loading={q.isLoading} error={q.error} onRetry={() => void q.refetch()}>
          {meta && <p className={v.faint}>{meta.sourceNote}</p>}
          <Table<ActiveUsersRow>
            columns={columns}
            rows={rows}
            rowKey={(r) => `${r.bucketStart}|${r.tool.kind}|${r.tool.id}|${r.group?.id ?? ""}`}
            empty={<EmptyState title="No metered activity in this window" body="Calls through the gateway appear here as people make them." />}
          />
          <LoadMore q={q} />
        </QueryGate>
      </div>
    </Card>
  );
}

function TopToolsPanel({ scope }: { scope: Scope }) {
  const win = useMemo(() => windowQuery(scope.days, new Date()), [scope.days]);
  const q = useQuery({
    queryKey: ["admin", "adoption", "tools", win, scope.toolKind],
    retry: false,
    queryFn: () => api.get<TopToolsPage>(adoptionPath("top-tools", { ...win, toolKind: scope.toolKind || undefined, limit: ADOPTION_PAGE_SIZE })),
  });
  const d = q.data;
  const k = d?.minCohortSize ?? 5;
  return (
    <QueryGate loading={q.isLoading} error={q.error} onRetry={() => void q.refetch()}>
      <div className={v.stack}>
        <Card title="Metered tools" info={<p>Ranked by distinct active users. This is what the gateway saw.</p>}>
          <div className={v.stack}>
            {d && <p className={v.faint}>{d.metered.sourceNote}</p>}
            <Table
              columns={[
                { key: "rank", header: "#", render: (r) => r.rank, align: "right" },
                { key: "tool", header: "Tool", primary: true, render: (r) => <>{toolName(r.tool)} <span className={v.faint}>{TOOL_KIND_LABEL[r.tool.kind as keyof typeof TOOL_KIND_LABEL] ?? r.tool.kind}</span></> },
                { key: "u", header: "Active users", align: "right", render: (r) => (r.suppressed ? <Suppressed k={k} /> : countText(r.activeUsers, k)) },
                { key: "c", header: "Calls", align: "right", render: (r) => (r.calls === null ? "hidden with the count" : countText(r.calls, k)) },
              ]}
              rows={d?.metered.items}
              rowKey={(r) => `${r.tool.kind}:${r.tool.id}`}
              empty={<EmptyState title="No metered activity in this window" />}
            />
            {d?.metered.nextOffset != null && <p className={v.faint}>The list shows the top {ADOPTION_PAGE_SIZE}; narrow the tool kind to see others.</p>}
          </div>
        </Card>
        <Card title="Imported vendors" info={<p>Vendors seen only in imported usage lines (a coding-assistant invoice, say). Reporting-only; never added to the metered figures.</p>}>
          <div className={v.stack}>
            {d && <p className={v.faint}>{d.imported.sourceNote}</p>}
            <Table
              columns={[
                { key: "rank", header: "#", render: (r) => r.rank, align: "right" },
                { key: "vendor", header: "Vendor", primary: true, render: (r) => r.vendor },
                { key: "a", header: "Active accounts", align: "right", render: (r) => (r.suppressed ? <Suppressed k={k} /> : countText(r.activeAccounts, k)) },
              ]}
              rows={d?.imported.items}
              rowKey={(r) => r.vendor}
              empty={<EmptyState title="No imported usage in this window" body="Import a vendor export on the cross-vendor consolidation screen." />}
            />
            {d?.imported.truncated && <p className={v.faint}>Only the busiest vendors are listed.</p>}
          </div>
        </Card>
      </div>
    </QueryGate>
  );
}

function SeatsPanel({ scope }: { scope: Scope }) {
  const [groupBy, setGroupBy] = useState("none");
  const [vendor, setVendor] = useState("");
  const win = useMemo(() => windowQuery(scope.days, new Date()), [scope.days]);
  const q = usePagedAdoption<SeatsPage>(["seats"], "seats", { ...win, groupBy, vendor: vendor.trim() || undefined });
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];
  const k = q.data?.pages[0]?.minCohortSize ?? 5;
  const cell = (n: number | null) => (n === null ? <Suppressed k={k} /> : n.toLocaleString("en-GB"));
  const columns: Array<Column<SeatRow>> = [
    { key: "vendor", header: "Vendor", primary: true, render: (r) => r.vendor },
    ...(groupBy === "team" ? [{ key: "team", header: "Team", render: (r: SeatRow) => r.team?.name ?? (r.team?.id ? r.team.id.slice(0, 8) : "no team") }] : []),
    { key: "lic", header: "Licensed", align: "right", render: (r) => cell(r.licensed) },
    { key: "act", header: "Active", align: "right", render: (r) => cell(r.activeLicensed) },
    { key: "idle", header: "Idle", align: "right", render: (r) => cell(r.idleLicensed) },
    { key: "noseat", header: "Active without a seat", align: "right", render: (r) => cell(r.activeWithoutSeat) },
    {
      key: "util",
      header: "Utilisation",
      align: "right",
      render: (r) => (r.activityKnown ? utilisationText(r) : <Badge tone="warn" title="the vendor's lines carry no usage, so unused seats cannot be told from unmeasured ones">no usage evidence</Badge>),
    },
  ];
  return (
    <Card title="Seat utilisation" info={<p>Licensed seats against seats with usage, from imported vendor lines. A vendor whose lines carry no usage shows "no usage evidence", not 0%.</p>}>
      <div className={v.stack}>
        <div className={v.row}>
          <Field label="Vendor">
            <Input value={vendor} maxLength={100} placeholder="any vendor" onChange={(e) => setVendor(e.target.value)} />
          </Field>
          <Field label="Group by">
            <Select value={groupBy} onChange={(e) => setGroupBy(e.target.value)}>
              <option value="none">no grouping</option>
              <option value="team">team</option>
            </Select>
          </Field>
        </div>
        <QueryGate loading={q.isLoading} error={q.error} onRetry={() => void q.refetch()}>
          {q.data?.pages[0] && <p className={v.faint}>{q.data.pages[0].sourceNote}</p>}
          <Table<SeatRow>
            columns={columns}
            rows={rows}
            rowKey={(r) => `${r.vendor}|${r.team?.id ?? ""}`}
            empty={<EmptyState title="No seat lines in this window" body="Seats come from imported vendor lines." />}
          />
          <LoadMore q={q} />
        </QueryGate>
      </div>
    </Card>
  );
}

function PeoplePanel({ scope, onOpenPolicy }: { scope: Scope; onOpenPolicy: () => void }) {
  // the policy read is not audited; the named list is, so it is read only after an explicit "Show people"
  const policy = useQuery({ queryKey: POLICY_KEY, queryFn: () => api.get<AdoptionPolicyView>("/v1/adoption/policy") });
  const [armed, setArmed] = useState<string | null>(null);
  const scopeKey = `${scope.days}|${scope.toolKind}`;
  if (policy.data && !policy.data.perPersonRanking) {
    return (
      <Card title="Per-person ranking is off">
        <EmptyState
          title="Named adoption figures are not available"
          body="Ranking individuals is off by default, so no one is shown by name. An administrator can turn it on in the privacy policy, with a step-up and a reason; every read of this list is then written to the audit log."
          action={<Button onClick={onOpenPolicy}>Open the privacy policy</Button>}
        />
      </Card>
    );
  }
  return (
    <QueryGate query={policy}>
      {armed === scopeKey ? (
        <PeopleList scope={scope} onOpenPolicy={onOpenPolicy} />
      ) : (
        <Card title="People" info={<p>Named, per-person use. Each time this list is read, who read it, the window and the number of people shown are written to the audit log.</p>}>
          <div className={v.stack}>
            <Badge tone="warn">Reading this list is audited</Badge>
            <p>Showing named people writes an audit entry for this window. Choose the window and tool kind first.</p>
            <div>
              <Button variant="primary" onClick={() => setArmed(scopeKey)}>
                Show people
              </Button>
            </div>
          </div>
        </Card>
      )}
    </QueryGate>
  );
}

function PeopleList({ scope, onOpenPolicy }: { scope: Scope; onOpenPolicy: () => void }) {
  const win = useMemo(() => windowQuery(scope.days, new Date()), [scope.days]);
  const q = usePagedAdoption<PeoplePage>(["people"], "people", { ...win, toolKind: scope.toolKind || undefined });
  // the policy can be switched off between the policy read and this one: the gateway then refuses
  const off = q.error instanceof ApiError && q.error.payload.error === "per_person_ranking_disabled";
  const rows: PeopleRow[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  if (off) {
    return (
      <Card title="Per-person ranking is off">
        <EmptyState title="Named adoption figures are not available" body="Ranking individuals was turned off." action={<Button onClick={onOpenPolicy}>Open the privacy policy</Button>} />
      </Card>
    );
  }
  return (
    <Card title="People" info={<p>Named, per-person use. This read was written to the audit log.</p>}>
      <QueryGate loading={q.isLoading} error={q.error} onRetry={() => void q.refetch()}>
        <div className={v.stack}>
          <Badge tone="warn">This read is audited</Badge>
          <Table<PeopleRow>
            columns={[
              { key: "rank", header: "#", align: "right", render: (r) => r.rank },
              { key: "who", header: "Person", primary: true, render: (r) => r.user.name ?? r.user.id.slice(0, 8) },
              { key: "tool", header: "Tool", render: (r) => toolName(r.tool) },
              { key: "calls", header: "Calls", align: "right", render: (r) => r.calls.toLocaleString("en-GB") },
              { key: "days", header: "Active days", align: "right", render: (r) => r.activeDays.toLocaleString("en-GB") },
            ]}
            rows={rows}
            rowKey={(r) => `${r.user.id}|${r.tool.kind}|${r.tool.id}`}
            empty={<EmptyState title="No metered activity in this window" />}
          />
          <LoadMore q={q} />
        </div>
      </QueryGate>
    </Card>
  );
}

function PolicyPanel() {
  const qc = useQueryClient();
  const act = useApiAction();
  const q = useQuery({ queryKey: POLICY_KEY, queryFn: () => api.get<AdoptionPolicyView>("/v1/adoption/policy") });
  return (
    <QueryGate query={q}>
      {q.data && (
        <PolicyForm
          key={`${q.data.perPersonRanking}|${q.data.minCohortSize}|${q.data.updatedAt}`}
          policy={q.data}
          act={act}
          onSaved={() => {
            void qc.invalidateQueries({ queryKey: ["admin", "adoption"] });
          }}
        />
      )}
    </QueryGate>
  );
}

function PolicyForm({ policy, act, onSaved }: { policy: AdoptionPolicyView; act: ReturnType<typeof useApiAction>; onSaved: () => void }) {
  const [ranking, setRanking] = useState(policy.perPersonRanking);
  const [k, setK] = useState(String(policy.minCohortSize));
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const draft = { perPersonRanking: ranking, minCohortSize: k, reason };
  const relaxes = policyChangeIsRelaxation({ perPersonRanking: ranking, minCohortSize: Number(k) }, policy);
  const save = async () => {
    const built = policyBody(draft, policy);
    if (!built.ok) return setErr(built.error);
    setErr(null);
    const ok = await act.run(() => withStepUp((h) => stepUpApi.put("/v1/adoption/policy", built.body, h)), "Adoption privacy policy saved.");
    if (ok) onSaved();
  };
  return (
    <div className={v.stack}>
      <OutcomePanel outcome={act.outcome} testId="adoption-policy-outcome" />
      <Card title="Privacy policy" info={<p>The strict defaults protect individuals: no per-person ranking, and any group smaller than the minimum cohort size is hidden. Loosening either is audited and needs a step-up and a reason; tightening does not.</p>}>
        <div className={v.stack}>
          <div className={v.row}>
            <Badge tone={policy.strictDefault ? "ok" : "warn"}>{policy.strictDefault ? "Strict defaults in force" : "Relaxed from the strict defaults"}</Badge>
            <span className={v.faint}>Default: ranking {policy.defaults.perPersonRanking ? "on" : "off"}, minimum cohort {policy.defaults.minCohortSize}.</span>
          </div>
          <Field label="Per-person ranking">
            <Switch checked={ranking} onChange={setRanking} label="Allow ranking individuals by name" />
          </Field>
          <Field label="Minimum cohort size" help={`Groups smaller than this are hidden. ${MIN_COHORT_RANGE.min} to ${MIN_COHORT_RANGE.max}; below ${policy.defaults.minCohortSize} is a relaxation.`}>
            <Input type="number" min={MIN_COHORT_RANGE.min} max={MIN_COHORT_RANGE.max} value={k} onChange={(e) => setK(e.target.value)} />
          </Field>
          <Field label="Reason (audited)" error={err}>
            <Input value={reason} maxLength={REASON_MAX} onChange={(e) => setReason(e.target.value)} placeholder="Why is this changing?" />
          </Field>
          {relaxes && <p className={v.faint}>This loosens a privacy setting, so you will be asked to confirm with a second factor.</p>}
          <div>
            <Button variant="primary" disabled={act.busy} onClick={() => void save()}>
              Save policy
            </Button>
          </div>
        </div>
      </Card>
    </div>
  );
}

export default function AdoptionPage() {
  const [params, setParams] = useSearchParams();
  const raw = params.get("tab");
  const tab: TabId = (TABS as readonly string[]).includes(raw ?? "") ? (raw as TabId) : "active";
  const setTab = (id: string) =>
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      if (id === "active") next.delete("tab");
      else next.set("tab", id);
      return next;
    });
  const [days, setDays] = useState(30);
  const [toolKind, setToolKind] = useState("");
  const scope: Scope = { days, toolKind };
  const ids = tabIds("adopt", tab);
  const scoped = tab !== "policy";
  return (
    <>
      <PageHeader
        title="Adoption analytics"
        sub="Who uses which AI tools, and whether the seats you pay for are used."
        info={<p>Metered usage (what the gateway saw) and imported vendor lines (what an invoice said) are shown apart and never added. Small groups are hidden so no one can be picked out.</p>}
      />
      <div className={v.stack}>
        {scoped && (
          <div className={v.row}>
            <Field label="Window">
              <Select value={days} onChange={(e) => setDays(Number(e.target.value))}>
                {WINDOW_CHOICES.map((w) => (
                  <option key={w.days} value={w.days}>
                    {w.label}
                  </option>
                ))}
              </Select>
            </Field>
            {tab !== "seats" && (
              <Field label="Tool kind">
                <Select value={toolKind} onChange={(e) => setToolKind(e.target.value)}>
                  <option value="">all kinds</option>
                  {ADOPTION_TOOL_KINDS.map((t) => (
                    <option key={t} value={t}>
                      {TOOL_KIND_LABEL[t]}
                    </option>
                  ))}
                </Select>
              </Field>
            )}
          </div>
        )}
        <Tabs tabs={TABS.map((id) => ({ id, label: TAB_LABEL[id] }))} active={tab} idPrefix="adopt" label="Adoption sections" onChange={setTab} />
        <div role="tabpanel" id={ids.panel} aria-labelledby={ids.tab} className={v.stack}>
          {tab === "active" && <ActiveUsersPanel scope={scope} />}
          {tab === "tools" && <TopToolsPanel scope={scope} />}
          {tab === "seats" && <SeatsPanel scope={scope} />}
          {tab === "people" && <PeoplePanel scope={scope} onOpenPolicy={() => setTab("policy")} />}
          {tab === "policy" && <PolicyPanel />}
        </div>
      </div>
    </>
  );
}
