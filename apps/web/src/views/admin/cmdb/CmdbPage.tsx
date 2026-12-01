/**
 * CMDB connectors (ADR-0358, lane E39; #453): export the AI asset inventory to a ServiceNow CMDB. Everything defaults
 * to the strict side: a new connector is disabled and export-only, enabling it, storing a credential and reading
 * ownership back are step-up writes (the page sends them through `withStepUp`), and every write carries an audited
 * reason. The secret is never shown back: only the user name and when it was stored.
 */
import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { api } from "../../../api/client";
import { ago } from "../../../api/format";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { PageHeader } from "../../../shell/AppShell";
import { Badge, Button, Card, ConfirmModal, EmptyState, Field, Input, Switch, Table, Tabs, tabIds, type Column } from "../../../ui/kit";
import { OutcomePanel, QueryGate, useApiAction } from "../adminKit";
import v from "../../views.module.css";
import {
  ASSET_KINDS,
  ASSET_KIND_LABEL,
  PAGE_SIZE,
  REASON_MAX,
  RUN_TONE,
  configBody,
  configDraftOf,
  configMoves,
  configRelaxes,
  createBody,
  credentialBody,
  emptyCreateDraft,
  enableBlocker,
  reasonProblem,
  runSummary,
  type CiLink,
  type CmdbConnector,
  type ConfigDraft,
  type Paged,
  type SyncRun,
} from "./cmdbModel";

const LIST_KEY = ["admin", "cmdb", "connectors"] as const;
const TABS = ["overview", "config", "runs", "links"] as const;
type TabId = (typeof TABS)[number];
const TAB_LABEL: Record<TabId, string> = { overview: "Overview", config: "Configuration", runs: "Sync runs", links: "Exported items" };
type Act = ReturnType<typeof useApiAction>;

const when = (iso: string | null) => (iso ? ago(iso) : "never");

/** an offset-paged list with "Load more": the pages read so far are kept until the key changes */
function usePaged<T>(fetchPage: (offset: number, limit: number) => Promise<Paged<T>>, key: readonly unknown[]) {
  const scope = JSON.stringify(key);
  const [state, setState] = useState<{ scope: string; offset: number; pages: Array<Paged<T>> }>({ scope, offset: 0, pages: [] });
  const live = state.scope === scope ? state : { scope, offset: 0, pages: [] as Array<Paged<T>> };
  const q = useQuery({
    queryKey: ["admin", "cmdb", ...key, live.offset],
    retry: false,
    queryFn: () => fetchPage(live.offset, PAGE_SIZE),
  });
  const pages = q.data && !live.pages.includes(q.data) ? [...live.pages.slice(0, live.offset / PAGE_SIZE), q.data] : live.pages;
  const next = pages[pages.length - 1]?.nextOffset ?? null;
  return {
    rows: pages.flatMap((p) => p.items),
    loading: q.isLoading && pages.length === 0,
    error: q.error,
    refetch: () => q.refetch(),
    more: next !== null ? () => setState({ scope, offset: next, pages }) : null,
    busy: q.isFetching && live.offset > 0 && !q.data,
  };
}

function CreateCard({ act, onCreated }: { act: Act; onCreated: (id: string) => void }) {
  const [d, setD] = useState(emptyCreateDraft());
  const [err, setErr] = useState<string | null>(null);
  const submit = async () => {
    const built = createBody(d);
    if (!built.ok) return setErr(built.error);
    setErr(null);
    const out = await act.run(() => api.post<{ connector: CmdbConnector }>("/v1/cmdb/connectors", built.body), "Connector created. It is disabled and export-only until you store a credential and enable it.");
    if (out) {
      setD(emptyCreateDraft());
      onCreated(out.connector.id);
    }
  };
  return (
    <Card title="Add a connector" info={<p>A new connector is created disabled and export-only: nothing is sent until an administrator stores a credential and enables it, each with a step-up and a reason.</p>}>
      <div className={v.stack}>
        <div className={v.row}>
          <Field label="Name">
            <Input value={d.name} maxLength={120} onChange={(e) => setD({ ...d, name: e.target.value })} />
          </Field>
          <Field label="Kind">
            <Input value="ServiceNow" readOnly aria-readonly="true" />
          </Field>
          <Field label="Instance address" help="An https origin only, such as https://example.service-now.com.">
            <Input value={d.instanceUrl} placeholder="https://example.service-now.com" onChange={(e) => setD({ ...d, instanceUrl: e.target.value })} />
          </Field>
        </div>
        <CiFields
          sourceName={d.sourceName}
          classes={d.ciClasses}
          onSource={(sourceName) => setD({ ...d, sourceName })}
          onClass={(k, val) => setD({ ...d, ciClasses: { ...d.ciClasses, [k]: val } })}
        />
        {err && (
          <p className={v.errLine} role="alert">
            {err}
          </p>
        )}
        <div>
          <Button variant="primary" disabled={act.busy} onClick={() => void submit()}>
            Add connector
          </Button>
        </div>
      </div>
    </Card>
  );
}

function CiFields(props: { sourceName: string; classes: Record<string, string>; onSource: (s: string) => void; onClass: (k: (typeof ASSET_KINDS)[number], val: string) => void }) {
  return (
    <div className={v.stack}>
      <Field label="Source name" help="The discovery source the CMDB's identification engine knows RegulAIt by.">
        <Input value={props.sourceName} maxLength={40} onChange={(e) => props.onSource(e.target.value)} />
      </Field>
      <div className={v.row}>
        {ASSET_KINDS.map((k) => (
          <Field key={k} label={`${ASSET_KIND_LABEL[k]} class`}>
            <Input value={props.classes[k] ?? ""} maxLength={80} onChange={(e) => props.onClass(k, e.target.value)} />
          </Field>
        ))}
      </div>
    </div>
  );
}

function PostureBadges({ c }: { c: CmdbConnector }) {
  return (
    <div className={v.row}>
      <Badge tone={c.enabled ? "warn" : "neutral"}>{c.enabled ? "Enabled" : "Disabled"}</Badge>
      <Badge tone={c.posture.exportOnly ? "ok" : "warn"}>{c.posture.exportOnly ? "Export only" : "Reads ownership back"}</Badge>
      {c.posture.airGapped && <Badge tone="info">Air-gapped</Badge>}
      {!c.posture.egressAllowed && <Badge tone="warn" title="The instance host is not on the egress allow-list, so a sync is refused">Host not on egress allow-list</Badge>}
    </div>
  );
}

function ReasonField(props: { value: string; onChange: (s: string) => void; error?: string | null }) {
  return (
    <Field label="Reason (audited)" error={props.error}>
      <Input value={props.value} maxLength={REASON_MAX} placeholder="Why is this changing?" onChange={(e) => props.onChange(e.target.value)} />
    </Field>
  );
}

function Overview({ c, act }: { c: CmdbConnector; act: Act }) {
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [revoking, setRevoking] = useState(false);
  const blocker = enableBlocker(c);
  const toggle = async (enabled: boolean) => {
    const problem = reasonProblem(reason);
    if (problem) return setErr(problem);
    setErr(null);
    const done = await act.run(
      () => withStepUp((h) => stepUpApi.put(`/v1/cmdb/connectors/${c.id}/enabled`, { enabled, reason: reason.trim() }, h)),
      enabled ? "Connector enabled: the AI asset inventory is now sent to the CMDB." : "Connector disabled: nothing more is sent.",
    );
    if (done) setReason("");
  };
  return (
    <div className={v.stack}>
      <Card title={c.name}>
        <div className={v.stack}>
          <PostureBadges c={c} />
          <p>
            Instance <code>{c.instanceUrl}</code>, source <strong>{c.sourceName}</strong>. Credential:{" "}
            {c.credential ? <>user <strong>{c.credential.username}</strong>, stored {when(c.credential.createdAt)}. The password is never shown.</> : "none stored."}
          </p>
          <Field label="Before it can run">
            <ul>
              {c.posture.setup.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          </Field>
        </div>
      </Card>
      <Card title={c.enabled ? "Stop sending the inventory" : "Start sending the inventory"} info={<p>Enabling sends the AI asset inventory (names, kinds and identifiers) to the instance above. It needs a stored credential, a step-up and a reason. Disabling needs only a reason.</p>}>
        <div className={v.stack}>
          {blocker && <p className={v.faint}>{blocker}</p>}
          <ReasonField value={reason} onChange={setReason} error={err} />
          <div className={v.row}>
            {c.enabled ? (
              <Button disabled={act.busy} onClick={() => void toggle(false)}>
                Disable connector
              </Button>
            ) : (
              <Button variant="primary" disabled={act.busy || blocker !== null} onClick={() => void toggle(true)}>
                Enable connector
              </Button>
            )}
            <Button
              disabled={act.busy || !c.posture.canRun}
              title={c.posture.canRun ? undefined : "Needs the connector enabled with a credential, outside an air-gapped deployment"}
              onClick={() => void act.run(() => api.post<{ run: SyncRun }>(`/v1/cmdb/connectors/${c.id}/sync`), "Sync finished; see the run below.")}
            >
              Sync now
            </Button>
          </div>
        </div>
      </Card>
      <CredentialCard c={c} act={act} onRevoke={() => setRevoking(true)} />
      <Card title="Last run">
        {c.lastRun ? <RunLine r={c.lastRun} /> : <EmptyState title="No sync has run yet" />}
      </Card>
      <ConfirmModal
        open={revoking}
        danger
        title={`Revoke the credential of '${c.name}'?`}
        body="The stored secret is destroyed and the connector is disabled. It cannot send anything until a new credential is stored and it is enabled again."
        confirmLabel="Revoke credential"
        onCancel={() => setRevoking(false)}
        onConfirm={() => {
          setRevoking(false);
          void act.run(() => api.del(`/v1/cmdb/connectors/${c.id}/credential`), "Credential revoked and connector disabled.");
        }}
      />
    </div>
  );
}

function RunLine({ r }: { r: SyncRun }) {
  return (
    <div className={v.row}>
      <Badge tone={RUN_TONE[r.status] ?? "neutral"}>{r.status}</Badge>
      <span>
        {r.trigger} run {when(r.startedAt)}: {runSummary(r)}
        {r.ownershipRead ? `, ${r.ownershipRead} owners read` : ""}
      </span>
      {r.errorCode && <code>{r.errorCode}</code>}
    </div>
  );
}

function CredentialCard({ c, act, onRevoke }: { c: CmdbConnector; act: Act; onRevoke: () => void }) {
  const [d, setD] = useState({ username: "", password: "", reason: "" });
  const [err, setErr] = useState<string | null>(null);
  const save = async () => {
    const built = credentialBody(d, c);
    if (!built.ok) return setErr(built.error);
    setErr(null);
    const done = await act.run(() => withStepUp((h) => stepUpApi.put(`/v1/cmdb/connectors/${c.id}/credential`, built.body, h)), c.credential ? "Credential rotated." : "Credential stored.");
    if (done) setD({ username: "", password: "", reason: "" });
  };
  return (
    <Card title={c.credential ? "Rotate the credential" : "Store a credential"} info={<p>Use an integration user that can call the identification API on the chosen classes. The password is encrypted at rest and never returned. Storing or rotating it needs a step-up and a reason.</p>}>
      <div className={v.stack}>
        <div className={v.row}>
          <Field label="User name">
            <Input value={d.username} autoComplete="off" maxLength={200} onChange={(e) => setD({ ...d, username: e.target.value })} />
          </Field>
          <Field label="Password">
            <Input type="password" value={d.password} autoComplete="new-password" maxLength={1000} onChange={(e) => setD({ ...d, password: e.target.value })} />
          </Field>
        </div>
        <ReasonField value={d.reason} onChange={(reason) => setD({ ...d, reason })} error={err} />
        <div className={v.row}>
          <Button variant="primary" disabled={act.busy} onClick={() => void save()}>
            {c.credential ? "Rotate credential" : "Store credential"}
          </Button>
          {c.credential && (
            <Button variant="danger" disabled={act.busy} onClick={onRevoke}>
              Revoke credential
            </Button>
          )}
        </div>
      </div>
    </Card>
  );
}

function ConfigTab({ c, act }: { c: CmdbConnector; act: Act }) {
  const [d, setD] = useState<ConfigDraft>(() => configDraftOf(c));
  const [err, setErr] = useState<string | null>(null);
  const [confirmMove, setConfirmMove] = useState<Record<string, unknown> | null>(null);
  const moves = configMoves(d, c);
  const relaxes = configRelaxes(d, c);
  const send = async (body: Record<string, unknown>) => {
    await act.run(() => withStepUp((h) => stepUpApi.put(`/v1/cmdb/connectors/${c.id}/config`, body, h)), "Configuration saved.");
  };
  const submit = () => {
    const built = configBody(d, c);
    if (!built.ok) return setErr(built.error);
    setErr(null);
    if (moves) return setConfirmMove(built.body);
    void send(built.body);
  };
  return (
    <Card title="Configuration" info={<p>Where the inventory goes and how it is classified. Reading owners back from the CMDB loosens the export-only default and needs a step-up. Moving the instance disables the connector and revokes its credential.</p>}>
      <div className={v.stack}>
        <Field label="Instance address">
          <Input value={d.instanceUrl} onChange={(e) => setD({ ...d, instanceUrl: e.target.value })} />
        </Field>
        <CiFields
          sourceName={d.sourceName}
          classes={d.ciClasses}
          onSource={(sourceName) => setD({ ...d, sourceName })}
          onClass={(k, val) => setD({ ...d, ciClasses: { ...d.ciClasses, [k]: val } })}
        />
        <Field label="Read each CI's owner back" help="Off by default: the CMDB's owner is recorded for review and never applied to RegulAIt's owner fields.">
          <Switch checked={d.readBackOwnership} onChange={(readBackOwnership) => setD({ ...d, readBackOwnership })} label="Read owners back from the CMDB" />
        </Field>
        {moves && <p className={v.errLine}>Moving to another instance disables this connector, revokes its credential and clears its exported-item links for a full re-push.</p>}
        {relaxes && <p className={v.faint}>Turning the read-back on loosens a default, so you will be asked to confirm with a second factor.</p>}
        <ReasonField value={d.reason} onChange={(reason) => setD({ ...d, reason })} error={err} />
        <div>
          <Button variant="primary" disabled={act.busy} onClick={submit}>
            Save configuration
          </Button>
        </div>
      </div>
      <ConfirmModal
        open={confirmMove !== null}
        danger
        title="Move this connector to another instance?"
        body="The connector is disabled, its credential is revoked and its exported-item links are cleared. Store a new credential and enable it again to re-push everything."
        confirmLabel="Move the connector"
        onCancel={() => setConfirmMove(null)}
        onConfirm={() => {
          const body = confirmMove;
          setConfirmMove(null);
          if (body) void send(body);
        }}
      />
    </Card>
  );
}

function RunsTab({ c }: { c: CmdbConnector }) {
  const q = usePaged<SyncRun>((offset, limit) => api.get(`/v1/cmdb/connectors/${c.id}/runs?limit=${limit}&offset=${offset}`), ["runs", c.id]);
  const cols: Array<Column<SyncRun>> = [
    { key: "at", header: "Started", primary: true, render: (r) => when(r.startedAt) },
    { key: "trigger", header: "Trigger", render: (r) => r.trigger },
    { key: "status", header: "Status", render: (r) => <Badge tone={RUN_TONE[r.status] ?? "neutral"}>{r.status}</Badge> },
    { key: "n", header: "Items", render: (r) => runSummary(r) },
    { key: "own", header: "Owners read", align: "right", render: (r) => r.ownershipRead },
    { key: "err", header: "Error", render: (r) => (r.errorCode ? <code>{r.errorCode}</code> : "") },
  ];
  return (
    <Card title="Sync runs">
      <QueryGate loading={q.loading} error={q.error} onRetry={() => void q.refetch()}>
        <div className={v.stack}>
          <Table<SyncRun> columns={cols} rows={q.rows} rowKey={(r) => r.id} empty={<EmptyState title="No runs yet" body="A run appears here after a sync, scheduled or manual." />} />
          {q.more && (
            <div>
              <Button size="sm" disabled={q.busy} onClick={q.more}>
                {q.busy ? "Loading…" : "Load more"}
              </Button>
            </div>
          )}
        </div>
      </QueryGate>
    </Card>
  );
}

function LinksTab({ c }: { c: CmdbConnector }) {
  const q = usePaged<CiLink>((offset, limit) => api.get(`/v1/cmdb/connectors/${c.id}/links?limit=${limit}&offset=${offset}`), ["links", c.id]);
  const cols: Array<Column<CiLink>> = [
    { key: "kind", header: "Kind", render: (l) => l.assetKind },
    { key: "key", header: "Item", primary: true, render: (l) => l.sourceKey },
    { key: "ci", header: "CI", render: (l) => <>{l.ci.class} <span className={v.faint}>{l.ci.sysId.slice(0, 8)}</span></> },
    { key: "pushed", header: "Last sent", render: (l) => when(l.lastPushedAt) },
    {
      key: "owner",
      header: "Owner the CMDB reported",
      render: (l) =>
        l.cmdbOwnership ? (
          <>
            {l.cmdbOwnership.email ?? "no owner"} {l.cmdbOwnership.matchedUserId ? <Badge tone="ok">matches a user</Badge> : <Badge>no matching user</Badge>}
          </>
        ) : (
          <span className={v.faint}>not read</span>
        ),
    },
  ];
  return (
    <Card title="Exported items" info={<p>The AI assets sent to the CMDB and the configuration item each became. An owner the CMDB reported is recorded here for review and is never applied to RegulAIt's own owner fields.</p>}>
      <QueryGate loading={q.loading} error={q.error} onRetry={() => void q.refetch()}>
        <div className={v.stack}>
          <Table<CiLink> columns={cols} rows={q.rows} rowKey={(l) => `${l.assetKind}|${l.sourceKey}`} empty={<EmptyState title="Nothing exported yet" />} />
          {q.more && (
            <div>
              <Button size="sm" disabled={q.busy} onClick={q.more}>
                {q.busy ? "Loading…" : "Load more"}
              </Button>
            </div>
          )}
        </div>
      </QueryGate>
    </Card>
  );
}

export default function CmdbPage() {
  const act = useApiAction();
  const [params, setParams] = useSearchParams();
  const selected = params.get("connector");
  const rawTab = params.get("tab");
  const tab: TabId = (TABS as readonly string[]).includes(rawTab ?? "") ? (rawTab as TabId) : "overview";
  const setParam = (key: string, val: string | null) =>
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      if (val === null) next.delete(key);
      else next.set(key, val);
      if (key === "connector") next.delete("tab");
      return next;
    });
  const list = useQuery({ queryKey: LIST_KEY, queryFn: () => api.get<{ connectors: CmdbConnector[] }>("/v1/cmdb/connectors") });
  const connectors = list.data?.connectors;
  const current = useMemo(() => connectors?.find((c) => c.id === selected) ?? null, [connectors, selected]);
  const ids = tabIds("cmdb", tab);
  const cols: Array<Column<CmdbConnector>> = [
    { key: "name", header: "Name", primary: true, render: (c) => c.name },
    { key: "inst", header: "Instance", render: (c) => c.instanceUrl },
    { key: "state", header: "State", render: (c) => <PostureBadges c={c} /> },
    { key: "cred", header: "Credential", render: (c) => c.credential?.username ?? <span className={v.faint}>none</span> },
    { key: "last", header: "Last run", render: (c) => (c.lastRun ? <Badge tone={RUN_TONE[c.lastRun.status] ?? "neutral"}>{`${c.lastRun.status} ${when(c.lastRun.startedAt)}`}</Badge> : <span className={v.faint}>never</span>) },
  ];
  return (
    <>
      <PageHeader
        title="CMDB connectors"
        sub="Send the AI asset inventory to a ServiceNow CMDB so these assets are known where the rest of IT is."
        info={<p>Export only by default. A connector is disabled until a credential is stored and an administrator turns it on, each with a step-up. An air-gapped deployment cannot send anything.</p>}
      />
      <div className={v.stack}>
        <OutcomePanel outcome={act.outcome} testId="cmdb-outcome" />
        <CreateCard act={act} onCreated={(id) => setParam("connector", id)} />
        <Card title="Connectors">
          <QueryGate query={list}>
            <Table<CmdbConnector>
              columns={cols}
              rows={connectors}
              rowKey={(c) => c.id}
              onRowClick={(c) => setParam("connector", c.id)}
              rowLabel={(c) => `Manage ${c.name}`}
              empty={<EmptyState title="No CMDB connector yet" body="Add one above. It starts disabled and export-only." />}
            />
          </QueryGate>
        </Card>
        {selected && connectors && !current && <EmptyState title="That connector no longer exists" />}
        {current && (
          <>
            <Tabs tabs={TABS.map((id) => ({ id, label: TAB_LABEL[id] }))} active={tab} idPrefix="cmdb" label={`${current.name} sections`} onChange={(id) => setParam("tab", id === "overview" ? null : id)} />
            <div role="tabpanel" id={ids.panel} aria-labelledby={ids.tab} className={v.stack}>
              {tab === "overview" && <Overview key={current.id} c={current} act={act} />}
              {tab === "config" && <ConfigTab key={`${current.id}|${current.updatedAt}`} c={current} act={act} />}
              {tab === "runs" && <RunsTab c={current} />}
              {tab === "links" && <LinksTab c={current} />}
            </div>
          </>
        )}
      </div>
    </>
  );
}
