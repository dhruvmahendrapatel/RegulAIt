/**
 * Workflow incident console (ADR-0349, lane E30), at `/admin/workflow-incidents`: workflow instances that are stuck or
 * failed (a failed stage or check, a deploy waiting for a handoff, a lapsed executor lease), with the three actions the
 * gateway allows on each: retry, skip (a check stage the template marks skippable; needs a step-up) and cancel. Each
 * action asks for a note and is audited by the gateway. The gateway decides what is allowed and why not; this page shows
 * that verdict, and a refusal inline. The model is workflowIncidentsModel.ts.
 */
import { useState } from "react";
import { Link } from "react-router-dom";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { humanize, plural } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { withStepUp, api as stepUpApi } from "../../../stepup/stepUp";
import { Badge, Button, Card, ConfirmModal, EmptyState, Field, IdChip, Modal, Table, Textarea, type Column } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { SubpageTrail } from "../../../ui/ListPreview";
import { QueryGate, useAction } from "../adminKit";
import {
  ACTION_EFFECT,
  ACTION_LABEL,
  INCIDENT_ACTIONS,
  KIND_LABEL,
  NOTE_MAX,
  actionBody,
  noteProblem,
  normaliseIncidentPage,
  verdictOf,
  type Incident,
  type IncidentAction,
} from "./workflowIncidentsModel";
import v from "../../views.module.css";

const KEY = ["admin", "workflow-incidents"] as const;

const COLUMNS: Array<Column<Incident>> = [
  { key: "kind", header: "Incident", render: (i) => <Badge tone="danger">{KIND_LABEL[i.incident]}</Badge> },
  {
    key: "stage",
    header: "Stage",
    render: (i) => (i.currentStage ? <span>{i.currentStage.id} <span className={v.faint}>({humanize(i.currentStage.type)})</span></span> : <span className={v.faint}>—</span>),
  },
  { key: "detail", header: "What it waits on", render: (i) => <span>{i.detail}</span> },
  { key: "instance", header: "Workflow", render: (i) => <IdChip id={i.instanceId} /> },
];

export default function WorkflowIncidentsPage() {
  const [open, setOpen] = useState<Incident | null>(null);
  const q = useInfiniteQuery({
    queryKey: KEY,
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ pageParam }) =>
      normaliseIncidentPage(await api.get<unknown>(`/v1/workflows/incidents${pageParam ? `?after=${encodeURIComponent(pageParam)}` : ""}`)),
    getNextPageParam: (last) => last.next ?? undefined,
  });
  const rows = q.data?.pages.flatMap((p) => p.incidents) ?? [];

  return (
    <>
      <SubpageTrail parent="Workflow templates" parentTo="/admin/workflow-templates" current="Workflow incidents" />
      <PageHeader
        title="Workflow incidents"
        info={<p>Workflows that are stuck or failed. Pick one to retry its stage, skip a check the template allows to be skipped, or cancel it. Every action needs a note and is audited.</p>}
      />
      <div className={v.stack}>
        <Card title={q.data ? `${rows.length} open ${plural(rows.length, "incident")}${q.hasNextPage ? " so far" : ""}` : "Open incidents"} flush>
          <QueryGate query={q}>
            <Table
              columns={[
                ...COLUMNS,
                {
                  key: "actions",
                  header: "",
                  srHeader: "Actions",
                  align: "right",
                  render: (i) => (
                    <Button size="sm" aria-label={`Resolve incident on workflow ${i.instanceId.slice(0, 8)}`} onClick={() => setOpen(i)}>
                      Resolve
                    </Button>
                  ),
                },
              ]}
              rows={rows}
              rowKey={(i) => i.instanceId}
              empty={
                q.hasNextPage ? (
                  <p className={v.faint}>No incidents in the part searched so far. Load more to keep looking.</p>
                ) : (
                  <EmptyState title="No stuck or failed workflows" body="Every workflow is moving, or waiting normally for a person or a check." />
                )
              }
            />
            {q.hasNextPage && (
              <div style={{ padding: "var(--s1)" }}>
                <Button aria-busy={q.isFetchingNextPage || undefined} onClick={() => void q.fetchNextPage()}>
                  {q.isFetchingNextPage ? "Loading…" : "Load more incidents"}
                </Button>
              </div>
            )}
          </QueryGate>
        </Card>
      </div>
      {open && <ResolveDialog incident={open} onClose={() => setOpen(null)} onDone={() => { setOpen(null); void q.refetch(); }} />}
    </>
  );
}

function ResolveDialog(props: { incident: Incident; onClose: () => void; onDone: () => void }) {
  const { incident } = props;
  const act = useAction();
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const problem = noteProblem(note);

  const run = async (action: IncidentAction) => {
    setTouched(true);
    if (problem) return;
    const body = actionBody(incident, action, note);
    const id = incident.instanceId;
    // one literal route per action: skip carries the step-up; the others do not
    const call = {
      retry: () => api.post(`/v1/workflows/instances/${id}/incident/retry`, body),
      skip: () => withStepUp((h) => stepUpApi.post(`/v1/workflows/instances/${id}/incident/skip`, body, h)),
      cancel: () => api.post(`/v1/workflows/instances/${id}/incident/cancel`, body),
    }[action];
    const ok = await act.run(call, `${ACTION_LABEL[action]}: done`);
    if (ok) props.onDone();
  };

  return (
    <Modal
      open
      title="Resolve workflow incident"
      busy={act.busy}
      onClose={props.onClose}
      actions={<Button onClick={props.onClose}>Close</Button>}
    >
      <p>
        <strong>{KIND_LABEL[incident.incident]}.</strong> {incident.detail}
      </p>
      {incident.lastError && <p className={v.faint}>Last error: {incident.lastError}</p>}
      <p>
        <Link to={`/workflows/${incident.instanceId}`}>Open the workflow</Link>
      </p>
      <Field label="Note" error={touched ? problem : null} help={`Required. Kept in the audit trail (up to ${NOTE_MAX} characters).`}>
        <Textarea rows={3} value={note} maxLength={NOTE_MAX} onChange={(e) => setNote(e.target.value)} onBlur={() => setTouched(true)} />
      </Field>
      <ul style={{ listStyle: "none", padding: "var(--s0)", display: "grid", gap: "var(--s1)" }}>
        {INCIDENT_ACTIONS.map((a) => {
          const verdict = verdictOf(incident, a);
          return (
            <li key={a}>
              <Button
                variant={a === "cancel" ? "danger" : a === "retry" ? "primary" : "default"}
                aria-disabled={!verdict.allowed || act.busy || undefined}
                aria-busy={act.busy || undefined}
                onClick={() => {
                  if (!verdict.allowed || act.busy) return;
                  // cancel is final: a note first, then a confirmation that names the workflow
                  if (a !== "cancel") void run(a);
                  else {
                    setTouched(true);
                    if (!problem) setConfirmCancel(true);
                  }
                }}
              >
                {ACTION_LABEL[a]}
              </Button>
              <div className={v.faint}>{verdict.allowed ? ACTION_EFFECT[a] : `Not available: ${verdict.reason ?? "the gateway refused it"}.`}</div>
            </li>
          );
        })}
      </ul>
      {act.guidance ? <RefusalNotice guidance={act.guidance} /> : act.error && <div className={v.errLine} role="alert">{act.error}</div>}
      <ConfirmModal
        open={confirmCancel}
        danger
        focusCancel
        title={`Cancel workflow ${incident.instanceId.slice(0, 8)}?`}
        body="Pending sign-offs are withdrawn and what the workflow already changed is not undone. This is audited."
        confirmLabel="Cancel workflow"
        cancelLabel="Keep workflow"
        onCancel={() => setConfirmCancel(false)}
        onConfirm={() => {
          setConfirmCancel(false);
          void run("cancel");
        }}
      />
    </Modal>
  );
}
