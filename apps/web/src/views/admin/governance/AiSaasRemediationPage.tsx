/**
 * ADR-0361 slice 3 — deleting a monitored conversation at the vendor, off by default.
 *
 *  - The switch: turning remediation on is a step-up; off needs none. Refused while the deployment is air-gapped.
 *  - The delete keys: each vendor that documents a delete takes a second credential, apart from the read key.
 *  - The deletions: a request asks a different admin to approve it, in the approvals queue. The requester then runs
 *    it once (a step-up, after a confirmation), and a deletion whose outcome is unknown is settled by reading the
 *    vendor again. What may happen next is read from the lifecycle the gateway returns, so a button is available
 *    exactly when the gateway would accept it, and a disabled one says why.
 *
 * A deletion cannot be undone at the vendor, so running one is always confirmed first.
 */
import { useState } from "react";
import { Link } from "react-router-dom";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api, ApiError } from "../../../api/client";
import { ago, fmtAt } from "../../../api/format";
import { useSession } from "../../../session/SessionContext";
import { PageHeader } from "../../../shell/AppShell";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { Badge, Button, Card, ConfirmModal, EmptyState, IdChip, RowActions, Switch, Table } from "../../../ui/kit";
import { DetailDrawer, DrawerActions } from "../../../ui/DetailDrawer";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { QueryGate, useAction, useUsers } from "../adminKit";
import { CredentialModal, ReasonModal } from "./AiSaasParts";
import { POSTURE_KEY, connectorPath } from "./AiSaasMonitoringPage";
import {
  REMEDIATION_LABEL,
  REMEDIATION_TONE,
  eventState,
  nextPageUrl,
  outcomeSentence,
  remediationSentence,
  shortRef,
  vendorLabels,
  type ConnectorView,
  type PostureResponse,
  type RemediationView,
  type RemediationsPage,
} from "./aiSaasModel";
import v from "../../views.module.css";

const LIST = "/admin/ai-saas-monitoring";
const LIST_PATH = "/v1/ai-saas-monitoring/remediations";

export default function AiSaasRemediationPage() {
  const q = useQuery({ queryKey: POSTURE_KEY, queryFn: () => api.get<PostureResponse>("/v1/ai-saas-monitoring") });
  const posture = q.data;
  return (
    <>
      <PageHeader
        title="AI SaaS conversation deletion"
        crumbs={["AI SaaS monitoring"]}
        sub="Delete a monitored conversation at the vendor, with a second admin's approval."
        info={
          <>
            <p>
              Only a vendor that documents a conversation delete offers this, and it never offers a quarantine. Everything is off until an
              administrator turns it on. A request needs a different admin to approve it, then the person who asked runs it once.
            </p>
            <p>A deletion happens at the vendor and cannot be undone from here. Each step is recorded in the audit trail.</p>
          </>
        }
        actions={<Link to={LIST}>Back to AI SaaS monitoring</Link>}
      />
      <div className={v.stack}>
        <QueryGate query={q}>
          {posture ? (
            <>
              <SwitchCard posture={posture} />
              <DeleteKeysCard posture={posture} />
              <DeletionsCard posture={posture} />
            </>
          ) : null}
        </QueryGate>
      </div>
    </>
  );
}

// ---- the switch -------------------------------------------------------------------------------------------------------

function SwitchCard({ posture }: { posture: PostureResponse }) {
  const { policy } = posture;
  const act = useAction();
  const [next, setNext] = useState<boolean | null>(null);
  const air = policy.airGapped;
  const save = (reason: string) =>
    void act
      .run(() => withStepUp((h) => stepUpApi.put("/v1/ai-saas-monitoring/remediation", { enabled: next, reason }, h)), "Remediation setting saved")
      .then((ok) => ok && setNext(null));
  return (
    <Card title="Switch" info={<p>Off by default. Turning it on asks you to verify it is you. Turning it off takes effect at once, even for a deletion already approved.</p>}>
      <div className={v.stack}>
        {air ? (
          <p className={v.hint} role="status">
            This deployment is air-gapped, so deletion cannot be turned on: it would have to call a vendor over the internet.
          </p>
        ) : null}
        {!policy.enabled ? <p className={v.hint}>Monitoring is off for the organisation, so no deletion can run even if this is on.</p> : null}
        <div className={v.row}>
          <Switch
            checked={policy.remediationEnabled}
            label="Allow conversation deletion"
            disabled={air && !policy.remediationEnabled}
            describedBy="ai-saas-remediation-state"
            onChange={(on) => setNext(on)}
          />
          <span id="ai-saas-remediation-state">
            Conversation deletion is <strong>{policy.remediationEnabled ? "on" : "off"}</strong>.
          </span>
        </div>
        <RefusalNotice guidance={act.guidance} />
        {next === null && act.error ? (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        ) : null}
      </div>
      <ReasonModal
        open={next !== null}
        title={next ? "Turn conversation deletion on" : "Turn conversation deletion off"}
        confirmLabel={next ? "Turn on" : "Turn off"}
        danger={next === true}
        busy={act.busy}
        error={act.error}
        intro={next ? <p>Admins will be able to request that a monitored conversation is deleted at the vendor. Confirming asks you to verify it is you.</p> : <p>No deletion will run until it is turned on again.</p>}
        onCancel={() => {
          act.setError(null);
          setNext(null);
        }}
        onConfirm={save}
      />
    </Card>
  );
}

// ---- the delete keys --------------------------------------------------------------------------------------------------

function DeleteKeysCard({ posture }: { posture: PostureResponse }) {
  const act = useAction();
  const [dialog, setDialog] = useState<{ connector: ConnectorView; kind: "store" | "revoke" } | null>(null);
  const label = vendorLabels(posture.catalogue);
  const offered = posture.connectors.filter((c) => c.remediation === "delete");
  const close = () => {
    act.setError(null);
    setDialog(null);
  };
  return (
    <Card
      title="Delete keys"
      info={<p>A delete key is separate from the read key, so reading never carries the power to delete. RegulAIt does not show whether one is stored; a request says if there is none.</p>}
    >
      {!posture.policy.remediationEnabled ? <p className={v.hint}>Turn conversation deletion on before storing a delete key.</p> : null}
      <Table<ConnectorView>
        rows={offered}
        rowKey={(c) => c.id}
        empty={<EmptyState title="No connector can delete" body="A connector offers deletion only where its vendor documents a conversation delete." />}
        columns={[
          {
            key: "name",
            header: "Connector",
            render: (c) => (
              <>
                <Link to={connectorPath(c.id)}>{c.name}</Link>
                <div className={v.faint}>{label(c.vendor)}</div>
              </>
            ),
          },
          {
            key: "actions",
            header: "",
            srHeader: "Actions",
            render: (c) => (
              <RowActions
                primary={
                  <Button size="sm" aria-label={`Store delete key for ${c.name}`} aria-disabled={!posture.policy.remediationEnabled || undefined} onClick={() => posture.policy.remediationEnabled && setDialog({ connector: c, kind: "store" })}>
                    Store delete key
                  </Button>
                }
                secondary={
                  <Button size="sm" variant="ghost" aria-label={`Revoke delete key for ${c.name}`} onClick={() => setDialog({ connector: c, kind: "revoke" })}>
                    Revoke
                  </Button>
                }
              />
            ),
          },
        ]}
      />
      <RefusalNotice guidance={act.guidance} />
      {dialog === null && act.error ? (
        <div className={v.errLine} role="alert">
          {act.error}
        </div>
      ) : null}
      <CredentialModal
        open={dialog?.kind === "store"}
        purpose="remediate"
        entry={posture.catalogue.find((e) => e.vendor === dialog?.connector.vendor)}
        replacing={false}
        busy={act.busy}
        error={act.error}
        onCancel={close}
        onSubmit={({ secret, reason }) =>
          void act
            .run(
              () =>
                withStepUp((h) =>
                  stepUpApi.put(`/v1/ai-saas-monitoring/connectors/${dialog!.connector.id}/credential`, { secret, replacesCredentialId: null, purpose: "remediate", reason }, h),
                ),
              "Delete key stored",
            )
            .then((ok) => ok && close())
        }
      />
      <ReasonModal
        open={dialog?.kind === "revoke"}
        title={dialog ? `Revoke the delete key for ${dialog.connector.name}` : ""}
        confirmLabel="Revoke delete key"
        danger
        busy={act.busy}
        error={act.error}
        intro={<p>The key is wiped. Monitoring carries on; an approved deletion cannot run until a new key is stored. This needs no extra confirmation.</p>}
        onCancel={close}
        onConfirm={(reason) => void act.run(() => stepUpApi.del(`/v1/ai-saas-monitoring/connectors/${dialog!.connector.id}/credential?purpose=remediate`, { reason }), "Delete key revoked").then((ok) => ok && close())}
      />
    </Card>
  );
}

// ---- the deletions ----------------------------------------------------------------------------------------------------

function DeletionsCard({ posture }: { posture: PostureResponse }) {
  const [openId, setOpenId] = useState<string | null>(null);
  const users = useUsers();
  const list = useInfiniteQuery({
    queryKey: ["admin", "ai-saas", "remediations"],
    queryFn: ({ pageParam }) => api.get<RemediationsPage>(nextPageUrl(LIST_PATH, pageParam)),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.nextBefore ?? undefined,
  });
  const rows = list.data?.pages.flatMap((p) => p.remediations ?? []);
  const open = rows?.find((r) => r.id === openId) ?? null;
  const who = (id: string) => users.data?.users.find((u) => u.id === id)?.displayName ?? "A former user";
  const connector = (id: string) => posture.connectors.find((c) => c.id === id)?.name ?? "A removed connector";
  return (
    <Card title="Deletions" count={rows?.length} countIsLimit={list.hasNextPage} info={<p>Request one from a conversation on a connector's page: open an interaction and choose Request deletion.</p>}>
      <Table<RemediationView>
        rows={rows}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        rowKey={(r) => r.id}
        onRowClick={(r) => setOpenId(r.id)}
        empty={<EmptyState title="No deletion requested" body="Open an interaction on a connector's page to ask for a conversation to be deleted." />}
        columns={[
          {
            key: "conv",
            header: "Conversation",
            render: (r) => (
              <>
                <span className={v.mono}>{shortRef(r.conversationRef)}</span>
                <div className={v.faint}>{connector(r.connectorId)}</div>
              </>
            ),
          },
          { key: "status", header: "State", render: (r) => <Badge tone={REMEDIATION_TONE[r.status]}>{REMEDIATION_LABEL[r.status]}</Badge> },
          { key: "by", header: "Requested by", render: (r) => who(r.requestedBy) },
          { key: "when", header: "Requested", render: (r) => ago(r.createdAt) },
        ]}
      />
      {list.hasNextPage ? (
        <div className={v.row}>
          <Button aria-disabled={list.isFetchingNextPage || undefined} onClick={() => !list.isFetchingNextPage && void list.fetchNextPage()}>
            {list.isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
        </div>
      ) : null}
      {open ? <DeletionDrawer remediation={open} connectorName={connector(open.connectorId)} requester={who(open.requestedBy)} onClose={() => setOpenId(null)} /> : null}
    </Card>
  );
}

type Step = "execute" | "settle" | "cancel" | null;

function DeletionDrawer(props: { remediation: RemediationView; connectorName: string; requester: string; onClose: () => void }) {
  // the list row opens it at once; the single read is the gateway's own, reconciled with the approval and the lease
  const one = useQuery({
    queryKey: ["admin", "ai-saas", "remediation", props.remediation.id],
    queryFn: () => api.get<{ remediation: RemediationView }>(`/v1/ai-saas-monitoring/remediations/${props.remediation.id}`),
  });
  const r = one.data?.remediation ?? props.remediation;
  const { me } = useSession();
  const act = useAction();
  const [step, setStep] = useState<Step>(null);
  const mine = me?.userId === r.requestedBy;
  const execute = eventState(r, "execute");
  const cancel = eventState(r, "cancel");
  // settle reads the vendor for an action whose outcome is unknown; the table's `succeed` event also leaves `executing`
  const settle = { allowed: r.status === "unknown" && eventState(r, "succeed").allowed, reason: r.status === "unknown" ? null : "Only a deletion whose result is unknown is settled." };
  const close = () => {
    act.setError(null);
    setStep(null);
  };
  // a failed or unknown run answers with the action: say what it did rather than only the status code
  const said = async (call: () => Promise<{ remediation: RemediationView }>) => {
    try {
      return remediationSentence((await call()).remediation);
    } catch (e) {
      const row = e instanceof ApiError ? (e.payload as { remediation?: RemediationView }).remediation : undefined;
      if (row && (row.status === "failed" || row.status === "unknown")) throw new Error(remediationSentence(row));
      throw e;
    }
  };
  const run = () => void act.run(() => said(() => withStepUp((h) => stepUpApi.post<{ remediation: RemediationView }>(`/v1/ai-saas-monitoring/remediations/${r.id}/execute`, {}, h)))).then((ok) => ok && close());
  const settleNow = () =>
    void act
      .run(async () => {
        const out = await withStepUp((h) => stepUpApi.post<{ remediation: RemediationView; settled: boolean; outcomeCode?: string }>(`/v1/ai-saas-monitoring/remediations/${r.id}/settle`, {}, h));
        return out.settled ? remediationSentence(out.remediation) : `Still not known. ${outcomeSentence(out.outcomeCode ?? null)}`.trim();
      })
      .then((ok) => ok && close());
  return (
    <DetailDrawer
      type="Conversation deletion"
      title={props.connectorName}
      meta={<Badge tone={REMEDIATION_TONE[r.status]}>{REMEDIATION_LABEL[r.status]}</Badge>}
      onClose={props.onClose}
      subjectKey={r.id}
    >
      <dl className={v.stack}>
        <div>
          <dt className={v.faint}>Conversation</dt>
          <dd className={v.mono}>{r.conversationRef}</dd>
        </div>
        <div>
          <dt className={v.faint}>Requested by</dt>
          <dd>
            {props.requester}, {fmtAt(r.createdAt)}
          </dd>
        </div>
        <div>
          <dt className={v.faint}>Record</dt>
          <dd>
            <IdChip id={r.id} />
          </dd>
        </div>
        {r.outcomeCode ? (
          <div>
            <dt className={v.faint}>What happened</dt>
            <dd>
              {outcomeSentence(r.outcomeCode)}
              {r.vendorStatus ? <span className={v.faint}> The vendor answered {r.vendorStatus}.</span> : null}
            </dd>
          </div>
        ) : null}
        {r.status === "requested" ? (
          <div>
            <dt className={v.faint}>Approval</dt>
            <dd>
              Waiting for a different admin to decide it. It runs only if they approve.
              <div>
                <Link to="/admin/approvals">Open the approvals queue</Link>
              </div>
            </dd>
          </div>
        ) : null}
      </dl>

      <h3>What can happen next</h3>
      <ul>
        {r.lifecycle.transitions.map((t) => (
          <li key={t.event}>
            <strong>{t.allowed ? "Possible now" : "Not now"}:</strong> {t.summary}
            {!t.allowed && t.reason ? <span className={v.faint}> {t.reason}</span> : null}
          </li>
        ))}
      </ul>
      {r.lifecycle.terminal ? <p className={v.hint}>This deletion is finished. A new request needs a new approval.</p> : null}
      {execute.allowed && !mine ? <p className={v.hint}>Only the person who asked can run an approved deletion.</p> : null}

      <RefusalNotice guidance={act.guidance} />
      {step === null && act.error ? (
        <div className={v.errLine} role="alert">
          {act.error}
        </div>
      ) : null}
      <DrawerActions>
        <Button variant="danger" aria-disabled={!(execute.allowed && mine) || act.busy || undefined} onClick={() => execute.allowed && mine && !act.busy && setStep("execute")}>
          Run the deletion
        </Button>
        <Button aria-disabled={!settle.allowed || act.busy || undefined} onClick={() => settle.allowed && !act.busy && setStep("settle")}>
          Settle
        </Button>
        <Button variant="ghost" aria-disabled={!cancel.allowed || act.busy || undefined} onClick={() => cancel.allowed && !act.busy && setStep("cancel")}>
          Withdraw
        </Button>
      </DrawerActions>

      <ConfirmModal
        open={step === "execute"}
        title="Delete this conversation at the vendor?"
        body={
          <>
            <p>
              This sends the delete to the vendor now and cannot be undone from here. The approval is used up. Confirming asks you to verify it is you.
            </p>
            <p className={v.mono}>{r.conversationRef}</p>
            {act.error ? (
              <p className={v.errLine} role="alert">
                {act.error}
              </p>
            ) : null}
          </>
        }
        confirmLabel={act.busy ? "Deleting…" : "Delete conversation"}
        danger
        focusCancel
        onCancel={close}
        onConfirm={() => !act.busy && run()}
      />
      <ConfirmModal
        open={step === "settle"}
        title="Read the vendor to settle this deletion?"
        body={
          <>
            <p>
              RegulAIt reads the vendor again, or repeats the same delete where the vendor offers no read, to learn whether the conversation is gone. It
              never does anything else. Confirming asks you to verify it is you.
            </p>
            {act.error ? (
              <p className={v.errLine} role="alert">
                {act.error}
              </p>
            ) : null}
          </>
        }
        confirmLabel={act.busy ? "Reading…" : "Settle"}
        onCancel={close}
        onConfirm={() => !act.busy && settleNow()}
      />
      <ReasonModal
        open={step === "cancel"}
        title="Withdraw this deletion"
        confirmLabel="Withdraw"
        busy={act.busy}
        error={act.error}
        intro={<p>Nothing is sent to the vendor. The approval is no longer usable.</p>}
        onCancel={close}
        onConfirm={(reason) => void act.run(() => stepUpApi.post(`/v1/ai-saas-monitoring/remediations/${r.id}/cancel`, { reason }), "Deletion withdrawn").then((ok) => ok && close())}
      />
    </DetailDrawer>
  );
}
