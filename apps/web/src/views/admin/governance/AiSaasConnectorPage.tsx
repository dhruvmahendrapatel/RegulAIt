/**
 * ADR-0361 — one AI SaaS connector: its state, credential, guided setup, runs and the interactions it recorded.
 *
 *  - Turning a connector on needs a stored, read-only credential and a step-up; turning it off never does (the call still
 *    goes through withStepUp, only so the step-up call guard sees every call to a route that can ask).
 *  - The credential is typed once, encrypted and never shown again. Revoking it switches the connector off.
 *  - Changing what is read (more people, a wider scope, a longer backfill) on a connector that is on is a step-up.
 *  - A run reads one window of the vendor's export now; the hourly sweep does the same.
 *  - An interaction shows counts of what was found, never the text, unless an admin chose to keep a redacted copy;
 *    reading a kept copy is itself recorded.
 */
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api, ApiError } from "../../../api/client";
import { ago, fmtAt, plural } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { Badge, Button, Card, EmptyState, Field, IdChip, RecordError, Select, Table } from "../../../ui/kit";
import { DetailDrawer, DrawerActions } from "../../../ui/DetailDrawer";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { QueryGate, useAction, useUsers } from "../adminKit";
import { useSession } from "../../../session/SessionContext";
import { ConfigFields, CredentialModal, ReasonModal } from "./AiSaasParts";
import { POSTURE_KEY } from "./AiSaasMonitoringPage";
import {
  FINDING_ACTION_LABEL,
  FINDING_ACTION_TONE,
  KIND_LABEL,
  POSTURE_LABEL,
  POSTURE_TONE,
  RUN_STATUS_LABEL,
  RUN_STATUS_TONE,
  RUN_TRIGGER_LABEL,
  SETUP_STATE_LABEL,
  SETUP_STATE_TONE,
  configFormProblem,
  configFromForm,
  errorLabel,
  formFromConfig,
  nextPageUrl,
  runSentence,
  scopeSummary,
  vendorLabels,
  type ConfigForm,
  type ConnectorView,
  type InteractionView,
  type InteractionsPage,
  type PostureResponse,
  type RemediationView,
  type RunView,
  type RunsPage,
  type SetupGuide,
} from "./aiSaasModel";
import a from "../admin.module.css";
import v from "../../views.module.css";

const LIST = "/admin/ai-saas-monitoring";

export default function AiSaasConnectorPage() {
  const { connectorId = "" } = useParams();
  const q = useQuery({ queryKey: POSTURE_KEY, queryFn: () => api.get<PostureResponse>("/v1/ai-saas-monitoring") });
  const back = <Link to={LIST}>Back to AI SaaS monitoring</Link>;
  if (q.error) return <RecordError noun="connector" error={q.error} onRetry={() => void q.refetch()} action={back} />;
  const posture = q.data;
  const connector = posture?.connectors.find((c) => c.id === connectorId);
  if (posture && !connector) return <RecordError noun="connector" error={{ status: 404 }} action={back} />;
  return (
    <>
      <PageHeader
        title={connector?.name ?? "Connector"}
        crumbs={["AI SaaS monitoring"]}
        sub={connector && posture ? `${vendorLabels(posture.catalogue)(connector.vendor)} · ${connector.enabled ? "on" : "off"}` : undefined}
      />
      <div className={v.stack}>
        <QueryGate query={q}>
          {posture && connector ? (
            <>
              <ConnectorCard connector={connector} posture={posture} />
              {connector.vendor === "m365_copilot" ? <SetupCard connector={connector} /> : <VendorNeedsCard connector={connector} posture={posture} />}
              <RunsCard connector={connector} />
              <InteractionsCard connector={connector} captured={posture.policy.contentCapture === "redacted"} deletionOn={posture.policy.remediationEnabled} />
            </>
          ) : null}
        </QueryGate>
      </div>
    </>
  );
}

// ---- the connector and what an admin does to it -----------------------------------------------------------------------

type Dialog = "enable" | "disable" | "edit" | "credential" | "revoke" | null;

function ConnectorCard({ connector, posture }: { connector: ConnectorView; posture: PostureResponse }) {
  const act = useAction();
  const [dialog, setDialog] = useState<Dialog>(null);
  const [form, setForm] = useState<ConfigForm>(() => formFromConfig(connector.vendor, connector.config));
  const [tags, setTags] = useState<string[]>(connector.complianceTags);
  const entry = posture.catalogue.find((c) => c.vendor === connector.vendor);
  const cred = connector.credential;
  const close = () => {
    act.setError(null);
    setDialog(null);
  };
  const done = (p: Promise<boolean>) => void p.then((ok) => ok && close());
  const runNow = () =>
    void act.run(async () => {
      try {
        return runSentence((await api.post<{ run: RunView }>(`/v1/ai-saas-monitoring/connectors/${connector.id}/runs`, {})).run);
      } catch (e) {
        // a refused or failed run still answers with the run: say what it did, not just the status code
        const run = e instanceof ApiError ? (e.payload as { run?: RunView }).run : undefined;
        if (run) throw new Error(runSentence(run));
        throw e;
      }
    });
  const editProblem = configFormProblem(connector.vendor, form);
  const canEnable = cred !== null && cred.scopePosture !== "refused";
  return (
    <Card
      title="Connector"
      actions={
        <>
          <Button onClick={() => connector.enabled && !act.busy && runNow()} aria-disabled={act.busy || !connector.enabled || undefined}>
            Run now
          </Button>
          {connector.enabled ? (
            <Button onClick={() => !act.busy && setDialog("disable")}>Turn off</Button>
          ) : (
            <Button variant="primary" onClick={() => !act.busy && canEnable && setDialog("enable")} aria-disabled={!canEnable || undefined}>
              Turn on
            </Button>
          )}
        </>
      }
    >
      <div className={v.stack}>
        <dl className={a.formRow}>
          <div><dt className={v.faint}>State</dt>
          <dd>
            <Badge tone={connector.enabled ? "ok" : "neutral"}>{connector.enabled ? "On" : "Off"}</Badge>
          </dd></div>
          <div><dt className={v.faint}>Reads</dt>
          <dd>{scopeSummary(connector.vendor, connector.config)}</dd></div>
          <div><dt className={v.faint}>Read up to</dt>
          <dd>{connector.monitoredThrough ? fmtAt(connector.monitoredThrough) : "Not read yet"}</dd></div>
          <div><dt className={v.faint}>Compliance tags</dt>
          <dd>{connector.complianceTags.length ? connector.complianceTags.join(", ") : "None"}</dd></div>
          <div><dt className={v.faint}>Credential</dt>
          <dd>
            {cred ? (
              <>
                <Badge tone={POSTURE_TONE[cred.scopePosture]}>{POSTURE_LABEL[cred.scopePosture]}</Badge>
                <div className={v.faint}>Stored {ago(cred.storedAt)}</div>
              </>
            ) : (
              <span className={v.faint}>None stored. Store a read-only credential to turn the connector on.</span>
            )}
          </dd></div>
        </dl>
        {!connector.enabled ? <p className={v.hint}>Run now is available once the connector is on.</p> : null}
        {!posture.policy.enabled ? <p className={v.hint}>Monitoring is off for the organisation, so this connector cannot run. Turn it on from the policy on the AI SaaS monitoring page.</p> : null}
        {cred?.scopePosture === "refused" ? <p className={v.errLine}>The stored credential can write, so it was refused and the connector is off. Store one that can only read.</p> : null}
        <div className={v.row}>
          <Button
            onClick={() => {
              setForm(formFromConfig(connector.vendor, connector.config));
              setTags(connector.complianceTags);
              setDialog("edit");
            }}
          >
            Edit configuration
          </Button>
          <Button onClick={() => setDialog("credential")}>{cred ? "Replace credential" : "Store credential"}</Button>
          {cred ? (
            <Button variant="danger" onClick={() => setDialog("revoke")}>
              Revoke credential
            </Button>
          ) : null}
        </div>
        <RefusalNotice guidance={act.guidance} />
        {dialog === null && act.error ? (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        ) : null}
      </div>

      <ReasonModal
        open={dialog === "enable"}
        title="Turn this connector on"
        confirmLabel="Turn on"
        busy={act.busy}
        error={act.error}
        intro={<p>It will read {vendorLabels(posture.catalogue)(connector.vendor)} on the hourly sweep, using the stored credential. Confirming asks you to verify it is you.</p>}
        onCancel={close}
        onConfirm={(reason) => done(act.run(() => withStepUp((h) => stepUpApi.put(`/v1/ai-saas-monitoring/connectors/${connector.id}/enabled`, { enabled: true, reason }, h)), "Connector turned on"))}
      />
      <ReasonModal
        open={dialog === "disable"}
        title="Turn this connector off"
        confirmLabel="Turn off"
        busy={act.busy}
        error={act.error}
        intro={<p>It stops reading. What it already recorded stays.</p>}
        onCancel={close}
        onConfirm={(reason) => done(act.run(() => withStepUp((h) => stepUpApi.put(`/v1/ai-saas-monitoring/connectors/${connector.id}/enabled`, { enabled: false, reason }, h)), "Connector turned off"))}
      />
      <ReasonModal
        open={dialog === "revoke"}
        title="Revoke the credential"
        confirmLabel="Revoke credential"
        danger
        busy={act.busy}
        error={act.error}
        intro={<p>The secret is wiped and the connector is switched off. You can store a new one at any time. This needs no extra confirmation.</p>}
        onCancel={close}
        onConfirm={(reason) => done(act.run(() => stepUpApi.del(`/v1/ai-saas-monitoring/connectors/${connector.id}/credential?purpose=read`, { reason }), "Credential revoked, connector off"))}
      />
      <CredentialModal
        open={dialog === "credential"}
        purpose="read"
        entry={entry}
        replacing={cred !== null}
        busy={act.busy}
        error={act.error}
        onCancel={close}
        onSubmit={({ secret, attestReadOnly, reason }) =>
          done(
            act.run(
              () =>
                withStepUp((h) =>
                  stepUpApi.put(`/v1/ai-saas-monitoring/connectors/${connector.id}/credential`, { secret, replacesCredentialId: cred?.id ?? null, ...(attestReadOnly ? { attestReadOnly: true } : {}), purpose: "read", reason }, h),
                ),
              "Credential stored",
            ),
          )
        }
      />
      <ReasonModal
        open={dialog === "edit"}
        title="Edit the configuration"
        confirmLabel="Save configuration"
        busy={act.busy}
        error={act.error ?? editProblem}
        canConfirm={editProblem === null}
        intro={connector.enabled ? <p className={v.hint}>This connector is on, so reading more people or a wider scope, or a longer backfill, asks you to verify it is you.</p> : null}
        onCancel={close}
        onConfirm={(reason) =>
          done(
            act.run(
              () => withStepUp((h) => stepUpApi.put(`/v1/ai-saas-monitoring/connectors/${connector.id}/config`, { config: configFromForm(connector.vendor, form), complianceTags: tags, reason }, h)),
              "Configuration saved",
            ),
          )
        }
      >
        <ConfigFields vendor={connector.vendor} form={form} onChange={setForm} />
        <TagEditor tags={tags} onChange={setTags} />
      </ReasonModal>
    </Card>
  );
}

/** the compliance tags of a connector, as a list of the profiles that exist (an unknown tag is refused by the gateway) */
function TagEditor({ tags, onChange }: { tags: string[]; onChange: (next: string[]) => void }) {
  const profiles = useQuery({
    queryKey: ["admin", "compliance-profiles"],
    queryFn: () => api.get<{ profiles: Array<{ tag: string; status: string }> }>("/v1/compliance/profiles"),
  });
  const known = (profiles.data?.profiles ?? []).filter((p) => p.status === "active").map((p) => p.tag);
  const all = [...new Set([...known, ...tags])];
  return (
    <fieldset className={v.stack}>
      <legend>Compliance tags</legend>
      {profiles.error ? <p className={v.hint}>The compliance profiles could not be read. The tags below stay as they are.</p> : null}
      {all.length === 0 ? <p className={v.hint}>No compliance profile exists yet, so there is nothing to tag.</p> : null}
      {all.map((t) => (
        <label key={t} className={v.row}>
          <input type="checkbox" checked={tags.includes(t)} onChange={(e) => onChange(e.target.checked ? [...tags, t] : tags.filter((x) => x !== t))} /> {t}
        </label>
      ))}
    </fieldset>
  );
}

// ---- guided setup (Microsoft 365 Copilot) and the other vendors' requirements -------------------------------------------

function SetupCard({ connector }: { connector: ConnectorView }) {
  const q = useQuery({
    queryKey: ["admin", "ai-saas", "setup", connector.id, connector.enabled, connector.credential?.id ?? null, connector.credential?.scopePosture ?? null, connector.monitoredThrough],
    queryFn: () => api.get<{ setup: SetupGuide }>(`/v1/ai-saas-monitoring/connectors/${connector.id}/setup`),
  });
  const guide = q.data?.setup;
  return (
    <Card title="Setup checklist" info={<p>Each step's state is read from what RegulAIt can see. A step it cannot check, such as the redirect address in your app registration, is never shown as done.</p>}>
      {q.isLoading ? <p className={v.hint} role="status">Loading the checklist…</p> : null}
      {q.error ? (
        <div className={v.stack}>
          <div className={v.errLine} role="alert">
            The checklist could not be read.
          </div>
          <div>
            <Button size="sm" onClick={() => void q.refetch()}>
              Retry
            </Button>
          </div>
        </div>
      ) : null}
      {guide ? (
        <ol className={v.stack}>
          {guide.steps.map((s) => (
            <li key={s.id} aria-current={guide.next === s.id ? "step" : undefined}>
              <div className={v.row}>
                <strong>{s.title}</strong> <Badge tone={SETUP_STATE_TONE[s.state]}>{SETUP_STATE_LABEL[s.state]}</Badge>
                {guide.next === s.id ? <Badge tone="info">Next</Badge> : null}
              </div>
              <p className={v.hint}>{s.detail}</p>
              {s.link ? (
                <a href={s.link} target="_blank" rel="noreferrer noopener">
                  {s.id === "admin_consent" && guide.adminConsentUrl ? "Open the admin consent page (opens in a new tab)" : "Open the Entra admin centre (opens in a new tab)"}
                </a>
              ) : null}
            </li>
          ))}
        </ol>
      ) : null}
    </Card>
  );
}

function VendorNeedsCard({ connector, posture }: { connector: ConnectorView; posture: PostureResponse }) {
  const e = posture.catalogue.find((c) => c.vendor === connector.vendor);
  if (!e) return null;
  return (
    <Card title="What this vendor needs">
      <dl className={a.formRow}>
        <div><dt className={v.faint}>Permission</dt>
        <dd>{e.permissions.join("; ")}</dd></div>
        <div><dt className={v.faint}>Credential check</dt>
        <dd>{e.scopeCheck}.</dd></div>
        <div><dt className={v.faint}>Egress hosts</dt>
        <dd>
          {e.hosts.join(", ")}. Add each to the egress allow-list, or a run is refused.
        </dd></div>
        <div><dt className={v.faint}>Vendor documentation</dt>
        <dd>
          <a href={e.docs} target="_blank" rel="noreferrer noopener">
            Open the vendor's documentation (opens in a new tab)
          </a>
        </dd></div>
      </dl>
    </Card>
  );
}

// ---- runs ---------------------------------------------------------------------------------------------------------------

function RunsCard({ connector }: { connector: ConnectorView }) {
  const path = `/v1/ai-saas-monitoring/connectors/${connector.id}/runs`;
  const list = useInfiniteQuery({
    queryKey: ["admin", "ai-saas", "runs", connector.id],
    queryFn: ({ pageParam }) => api.get<RunsPage>(nextPageUrl(path, pageParam)),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.nextBefore ?? undefined,
  });
  const rows = list.data?.pages.flatMap((p) => p.runs ?? []);
  return (
    <Card title="Runs" count={rows?.length} countIsLimit={list.hasNextPage} info={<p>Each run reads one window of the vendor's export, at most one day, and never closer than five minutes to now. A long backfill is read over several runs.</p>}>
      <Table<RunView>
        rows={rows}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        rowKey={(r) => r.id}
        empty={<EmptyState title="No run yet" body="Turn the connector on and it runs hourly, or use Run now." />}
        columns={[
          {
            key: "when",
            header: "Started",
            render: (r) => (
              <>
                {fmtAt(r.startedAt)}
                <div className={v.faint}>{RUN_TRIGGER_LABEL[r.trigger]}</div>
              </>
            ),
          },
          {
            key: "status",
            header: "Result",
            render: (r) => (
              <>
                <Badge tone={RUN_STATUS_TONE[r.status]}>{RUN_STATUS_LABEL[r.status]}</Badge>
                {r.errorCode ? <div className={v.faint}>{errorLabel(r.errorCode)}</div> : null}
                {r.errorDetail ? <div className={v.hint}>{r.errorDetail}</div> : null}
              </>
            ),
          },
          { key: "window", header: "Window read", render: (r) => (r.window ? `${fmtAt(r.window.start)} to ${fmtAt(r.window.end)}` : "—") },
          {
            key: "counts",
            header: "Read",
            render: (r) => (
              <>
                {plural(r.interactionsNew, "new interaction")} of {r.interactionsSeen.toLocaleString()}
                <div className={v.faint}>{plural(r.findingsCreated, "finding")}</div>
              </>
            ),
          },
        ]}
      />
      {list.hasNextPage ? (
        <div className={v.row}>
          <Button aria-disabled={list.isFetchingNextPage || undefined} onClick={() => !list.isFetchingNextPage && void list.fetchNextPage()}>
            {list.isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
        </div>
      ) : null}
    </Card>
  );
}

// ---- interactions ------------------------------------------------------------------------------------------------------

function InteractionsCard({ connector, captured, deletionOn }: { connector: ConnectorView; captured: boolean; deletionOn: boolean }) {
  const path = `/v1/ai-saas-monitoring/connectors/${connector.id}/interactions`;
  const [only, setOnly] = useState<"all" | "findings">("findings");
  const [open, setOpen] = useState<InteractionView | null>(null);
  // with a redacted copy kept, loading the list reads (and audits) captured text, so it is a deliberate act
  const [shown, setShown] = useState(!captured);
  const list = useInfiniteQuery({
    enabled: shown,
    queryKey: ["admin", "ai-saas", "interactions", connector.id, only],
    queryFn: ({ pageParam }) => api.get<InteractionsPage>(nextPageUrl(path, pageParam, { withFindings: only === "findings" ? "true" : undefined })),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.nextBefore ?? undefined,
  });
  const rows = list.data?.pages.flatMap((p) => p.interactions ?? []);
  return (
    <Card
      title="Interactions"
      count={rows?.length}
      countIsLimit={list.hasNextPage}
      info={
        <p>
          What the connector recorded: who, which app and when, with counts of what each scan found. The text itself is not shown
          {captured ? ", except a redacted copy where one was kept; reading it is recorded in the audit trail." : "."}
        </p>
      }
    >
      {!shown ? (
        <div className={v.stack}>
          <p className={v.hint}>A redacted copy of scanned text is kept. Showing interactions reads it, and each page read is recorded in the audit trail.</p>
          <div>
            <Button onClick={() => setShown(true)}>Show interactions</Button>
          </div>
        </div>
      ) : null}
      {shown ? (
        <>
      <div className={v.row}>
        <Field label="Show">
          <Select value={only} onChange={(e) => setOnly(e.target.value as typeof only)}>
            <option value="findings">Only interactions with a finding</option>
            <option value="all">Every interaction</option>
          </Select>
        </Field>
      </div>
      <Table<InteractionView>
        rows={rows}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        rowKey={(i) => i.id}
        onRowClick={(i) => setOpen(i)}
        empty={
          <EmptyState
            title={only === "findings" ? "No finding yet" : "Nothing recorded yet"}
            body={only === "findings" ? "No scanned interaction held sensitive content." : "Run the connector to read the vendor's export."}
          />
        }
        columns={[
          {
            key: "when",
            header: "When",
            render: (i) => (
              <>
                {fmtAt(i.occurredAt)}
                <div className={v.faint}>{KIND_LABEL[i.kind]}</div>
              </>
            ),
          },
          { key: "actor", header: "User", render: (i) => <span className={v.mono}>{i.actorRef ?? "—"}</span> },
          { key: "app", header: "App", render: (i) => i.appRef ?? "—" },
          {
            key: "findings",
            header: "Findings",
            render: (i) =>
              i.findings.length === 0 ? (
                <span className={v.faint}>None</span>
              ) : (
                i.findings.map((f) => (
                  <div key={`${f.detector}:${f.category}`}>
                    <Badge tone={FINDING_ACTION_TONE[f.action]}>{FINDING_ACTION_LABEL[f.action]}</Badge> {f.category} × {f.hitCount}
                  </div>
                ))
              ),
          },
        ]}
      />
      {list.hasNextPage ? (
        <div className={v.row}>
          <Button aria-disabled={list.isFetchingNextPage || undefined} onClick={() => !list.isFetchingNextPage && void list.fetchNextPage()}>
            {list.isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
        </div>
      ) : null}
        </>
      ) : null}
      {open ? <InteractionDrawer interaction={open} connector={connector} deletionOn={deletionOn} onClose={() => setOpen(null)} /> : null}
    </Card>
  );
}

function InteractionDrawer({ interaction: i, connector, deletionOn, onClose }: { interaction: InteractionView; connector: ConnectorView; deletionOn: boolean; onClose: () => void }) {
  const [asking, setAsking] = useState(false);
  const canDelete = connector.remediation === "delete" && i.conversationRef !== null;
  return (
    <DetailDrawer type="Interaction" title={`${KIND_LABEL[i.kind]} at ${fmtAt(i.occurredAt)}`} onClose={onClose} subjectKey={i.id}>
      <dl className={a.formRow}>
        <div><dt className={v.faint}>Record</dt>
        <dd>
          <IdChip id={i.id} />
        </dd></div>
        <div><dt className={v.faint}>Vendor ID</dt>
        <dd className={v.mono}>{i.vendorInteractionId}</dd></div>
        <div><dt className={v.faint}>Conversation</dt>
        <dd className={v.mono}>{i.conversationRef ?? "—"}</dd></div>
        <div><dt className={v.faint}>User</dt>
        <dd className={v.mono}>{i.actorRef ?? "—"}</dd></div>
        <div><dt className={v.faint}>App</dt>
        <dd>{i.appRef ?? "—"}</dd></div>
        <div><dt className={v.faint}>Received</dt>
        <dd>{fmtAt(i.receivedAt)}</dd></div>
        <div><dt className={v.faint}>Text scanned</dt>
        <dd>
          {i.contentChars === null ? "—" : `${i.contentChars.toLocaleString()} characters`}
          {i.truncated ? " (longer text was cut at the scan limit)" : ""}
        </dd></div>
        <div><dt className={v.faint}>Fingerprint</dt>
        <dd className={v.mono}>{i.contentSha256 ?? "—"}</dd></div>
      </dl>
      <h3>Findings</h3>
      {i.findings.length === 0 ? (
        <p className={v.hint}>The scan found nothing sensitive.</p>
      ) : (
        <ul>
          {i.findings.map((f) => (
            <li key={`${f.detector}:${f.category}`}>
              <Badge tone={FINDING_ACTION_TONE[f.action]}>{FINDING_ACTION_LABEL[f.action]}</Badge> {f.category}, {plural(f.hitCount, "match", "matches")}
            </li>
          ))}
        </ul>
      )}
      <h3>Redacted copy</h3>
      {i.redactedContent !== null ? (
        <pre className={v.mono} tabIndex={0} aria-label="Redacted copy of the message">
          {i.redactedContent}
        </pre>
      ) : (
        <p className={v.hint}>No copy was kept. Message text is scanned in memory and not stored unless the policy keeps a redacted copy.</p>
      )}
      {canDelete ? (
        <>
          <h3>Delete the conversation</h3>
          <p className={v.hint}>
            {deletionOn
              ? "Ask for this whole conversation to be deleted at the vendor. A different admin must approve it first."
              : "Conversation deletion is off. Turn it on from the deletion page first."}
          </p>
          <div>
            <Link to={`${LIST}/remediation`}>Open the deletion page</Link>
          </div>
          <DrawerActions>
            <Button variant="danger" aria-disabled={!deletionOn || undefined} onClick={() => deletionOn && setAsking(true)}>
              Request deletion
            </Button>
          </DrawerActions>
          <RequestDeletionModal open={asking} interaction={i} connector={connector} onClose={() => setAsking(false)} />
        </>
      ) : null}
    </DetailDrawer>
  );
}

// ---- ask for a conversation to be deleted ------------------------------------------------------------------------------

function RequestDeletionModal(props: { open: boolean; interaction: InteractionView; connector: ConnectorView; onClose: () => void }) {
  const act = useAction();
  const { me } = useSession();
  const users = useUsers();
  const [approver, setApprover] = useState("");
  const admins = (users.data?.users ?? []).filter((u) => u.isAdmin && !u.disabledAt && u.id !== me?.userId);
  const close = () => {
    act.setError(null);
    props.onClose();
  };
  return (
    <ReasonModal
      open={props.open}
      title="Request a conversation deletion"
      confirmLabel="Request deletion"
      danger
      busy={act.busy}
      error={act.error}
      intro={
        <p>
          The conversation is deleted at the vendor only if the admin you choose approves, and then you run it. Nothing is sent to the vendor now.
          Confirming asks you to verify it is you.
        </p>
      }
      onCancel={close}
      onConfirm={(reason) =>
        void act
          .run(
            async () => {
              await withStepUp((h) =>
                stepUpApi.post<{ remediation: RemediationView }>(
                  "/v1/ai-saas-monitoring/remediations",
                  { interactionId: props.interaction.id, action: "delete_conversation", ...(approver ? { approverUserId: approver } : {}), reason },
                  h,
                ),
              );
              return "Deletion requested. It now waits for approval.";
            },
          )
          .then((ok) => ok && close())
      }
    >
      <Field label="Approver" help="An admin other than you. Leave on the default to use the organisation's default approver, if one is set.">
        <Select value={approver} onChange={(e) => setApprover(e.target.value)}>
          <option value="">The organisation's default approver</option>
          {admins.map((u) => (
            <option key={u.id} value={u.id}>
              {u.displayName || u.email}
            </option>
          ))}
        </Select>
      </Field>
      <p className={v.hint}>
        Conversation <span className={v.mono}>{props.interaction.conversationRef}</span> on {props.connector.name}.
      </p>
    </ReasonModal>
  );
}
