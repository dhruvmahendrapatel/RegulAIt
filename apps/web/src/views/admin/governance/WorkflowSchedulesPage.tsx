/**
 * Workflow schedules (ADR-0349, lane E30), at `/admin/workflow-schedules`: start a workflow template on a cron
 * calendar, as the admin who set it up. The list shows each schedule's state and next run; a form creates and edits
 * (cron, time zone, overlap, catch-up, jitter; a relaxed overlap policy asks for the step-up); pause and resume take
 * a note; the history shows each fire time with its outcome and lets the run-as admin backfill a past range. The
 * gateway validates the calendar and decides everything else: its refusals show inline. The model is
 * workflowSchedulesModel.ts.
 */
import { useState } from "react";
import { Link } from "react-router-dom";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import type { WorkflowTemplate } from "../../../api/adminTypes";
import type { Project } from "../../../api/types";
import { fmtAt, humanize, plural } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { withStepUp, api as stepUpApi } from "../../../stepup/stepUp";
import { Badge, Button, Card, ConfirmModal, EmptyState, Field, IdChip, Input, Modal, RowActions, Select, Table, Textarea, type Column } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { SubpageTrail } from "../../../ui/ListPreview";
import { QueryGate, useAction } from "../adminKit";
import {
  OUTCOME_LABEL,
  OVERLAP_HELP,
  OVERLAP_LABEL,
  OVERLAP_POLICIES,
  CHANGE_TYPES_PATH,
  RECENT_RUNS_NOTE,
  changeTypesOf,
  sweepText,
  TRIGGER_LABEL,
  backfillRange,
  catchupText,
  emptyForm,
  formOf,
  formProblems,
  needsStepUp,
  normaliseSchedulePage,
  outcomeTone,
  scheduleBody,
  type OverlapPolicy,
  type Schedule,
  type ScheduleForm,
  type ScheduleRun,
} from "./workflowSchedulesModel";
import v from "../../views.module.css";

const KEY = ["admin", "workflow-schedules"] as const;

interface RunsDetail extends Schedule {
  recentRuns: ScheduleRun[];
}

export default function WorkflowSchedulesPage() {
  const [editing, setEditing] = useState<Schedule | "new" | null>(null);
  const [noting, setNoting] = useState<{ schedule: Schedule; action: "pause" | "resume" } | null>(null);
  const [history, setHistory] = useState<Schedule | null>(null);
  const sweep = useAction();
  const q = useInfiniteQuery({
    queryKey: KEY,
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ pageParam }) =>
      normaliseSchedulePage(await api.get<unknown>(`/v1/workflows/schedules${pageParam ? `?after=${encodeURIComponent(pageParam)}` : ""}`)),
    getNextPageParam: (last) => last.next ?? undefined,
  });
  const templates = useQuery({ queryKey: ["admin", "wf-templates"], queryFn: () => api.get<{ templates: WorkflowTemplate[] }>("/v1/workflows/templates") });
  const nameOf = (id: string) => templates.data?.templates.find((t) => t.id === id)?.name ?? null;
  const rows = q.data?.pages.flatMap((p) => p.schedules) ?? [];

  const columns: Array<Column<Schedule>> = [
    { key: "name", header: "Schedule", render: (s) => <strong>{s.name}</strong> },
    { key: "template", header: "Starts", render: (s) => nameOf(s.templateId) ?? <IdChip id={s.templateId} /> },
    { key: "when", header: "When", render: (s) => <span><code>{s.cronExpression}</code> <span className={v.faint}>{s.timeZone}</span></span> },
    {
      key: "state",
      header: "State",
      render: (s) => (s.state === "paused" ? <Badge tone="warn">Paused</Badge> : <Badge tone="ok">Active</Badge>),
    },
    { key: "next", header: "Next run", render: (s) => (s.nextFireAt ? fmtAt(s.nextFireAt) : <span className={v.faint}>{s.state === "paused" ? "Paused" : "—"}</span>) },
    {
      key: "actions",
      header: "",
      srHeader: "Actions",
      align: "right",
      render: (s) => (
        <RowActions
          slot="6rem"
          primary={<Button size="sm" aria-label={`Edit ${s.name}`} onClick={() => setEditing(s)}>Edit</Button>}
          secondary={
            <Button size="sm" aria-label={`${s.state === "paused" ? "Resume" : "Pause"} ${s.name}`} onClick={() => setNoting({ schedule: s, action: s.state === "paused" ? "resume" : "pause" })}>
              {s.state === "paused" ? "Resume" : "Pause"}
            </Button>
          }
          rest={<Button size="sm" variant="ghost" aria-label={`History of ${s.name}`} onClick={() => setHistory(s)}>History</Button>}
        />
      ),
    },
  ];

  return (
    <>
      <SubpageTrail parent="Workflow templates" parentTo="/admin/workflow-templates" current="Workflow schedules" />
      <PageHeader
        title="Workflow schedules"
        info={<p>Start a workflow on a calendar. Each run starts as the admin who last set the schedule up, and follows the same sign-offs and checks as any other change.</p>}
        actions={
          <>
            <Button
              aria-busy={sweep.busy || undefined}
              onClick={() => void sweep.run(async () => sweepText(await api.post<unknown>("/v1/workflows/schedules/run-due", {})))}
            >
              {sweep.busy ? "Checking…" : "Run due schedules now"}
            </Button>
            <Button variant="primary" onClick={() => setEditing("new")}>New schedule</Button>
          </>
        }
      />
      <div className={v.stack}>
        {sweep.error && <div className={v.errLine} role="alert">{sweep.error}</div>}
        <Card title={q.data ? `${rows.length} ${plural(rows.length, "schedule")}${q.hasNextPage ? " so far" : ""}` : "Schedules"} flush>
          <QueryGate query={q}>
            <Table
              columns={columns}
              rows={rows}
              rowKey={(s) => s.id}
              empty={
                q.hasNextPage ? (
                  <p className={v.faint}>No schedules in the part loaded so far. Load more to keep looking.</p>
                ) : (
                  <EmptyState title="No workflow schedules yet" body="Create one to start a template every week, night or month." />
                )
              }
            />
            {q.hasNextPage && (
              <div style={{ padding: "var(--s1)" }}>
                <Button aria-busy={q.isFetchingNextPage || undefined} onClick={() => void q.fetchNextPage()}>
                  {q.isFetchingNextPage ? "Loading…" : "Load more schedules"}
                </Button>
              </div>
            )}
          </QueryGate>
        </Card>
      </div>
      {editing && (
        <ScheduleFormModal
          schedule={editing === "new" ? null : editing}
          templates={(templates.data?.templates ?? []).filter((t) => !t.retiredAt)}
          onClose={() => setEditing(null)}
          onDone={() => { setEditing(null); void q.refetch(); }}
        />
      )}
      {noting && <NoteModal {...noting} onClose={() => setNoting(null)} onDone={() => { setNoting(null); void q.refetch(); }} />}
      {history && <HistoryModal schedule={history} onClose={() => setHistory(null)} onChanged={() => void q.refetch()} />}
    </>
  );
}

function ScheduleFormModal(props: { schedule: Schedule | null; templates: WorkflowTemplate[]; onClose: () => void; onDone: () => void }) {
  const editing = props.schedule !== null;
  const [form, setForm] = useState<ScheduleForm>(() => (props.schedule ? formOf(props.schedule) : emptyForm()));
  const [touched, setTouched] = useState(false);
  const act = useAction();
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<{ projects: Project[] }>("/v1/projects") });
  const types = useQuery({ queryKey: ["admin", "workflow-change-types"], queryFn: async () => changeTypesOf(await api.get<unknown>(CHANGE_TYPES_PATH)) });
  const problems = formProblems(form, editing);
  const set = <K extends keyof ScheduleForm>(k: K, val: ScheduleForm[K]) => setForm((f) => ({ ...f, [k]: val }));
  const err = (k: keyof ScheduleForm) => (touched ? problems[k] ?? null : null);

  const save = async () => {
    setTouched(true);
    if (Object.keys(problems).length > 0) return;
    const body = scheduleBody(form, editing);
    // the relaxed overlap policy asks for the step-up; the client retries the same call once it is granted
    const call = props.schedule
      ? () => withStepUp((h) => stepUpApi.patch(`/v1/workflows/schedules/${props.schedule!.id}`, body, h))
      : () => withStepUp((h) => stepUpApi.post("/v1/workflows/schedules", body, h));
    if (await act.run(call, editing ? "Schedule saved" : "Schedule created")) props.onDone();
  };

  return (
    <Modal
      open
      wide
      busy={act.busy}
      title={editing ? `Edit ${props.schedule!.name}` : "New workflow schedule"}
      onClose={props.onClose}
      actions={
        <>
          <Button onClick={props.onClose}>Cancel</Button>
          <Button variant="primary" aria-busy={act.busy || undefined} onClick={() => !act.busy && void save()}>
            {act.busy ? "Saving…" : editing ? "Save schedule" : "Create schedule"}
          </Button>
        </>
      }
    >
      <div className={v.stack}>
        <Field label="Name" error={err("name")}><Input value={form.name} onChange={(e) => set("name", e.target.value)} /></Field>
        <Field label="Workflow template" error={err("templateId")} help={editing ? "A schedule's template cannot be changed. Create a new schedule to start another one." : undefined}>
          <Select value={form.templateId} disabled={editing} onChange={(e) => set("templateId", e.target.value)}>
            <option value="">{editing ? (props.templates.find((t) => t.id === form.templateId)?.name ?? "This schedule's template") : "Choose a template"}</option>
            {props.templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </Select>
        </Field>
        <div className={v.row}>
          <Field label="Cron calendar" error={err("cronExpression")} help="Five fields: minute, hour, day of month, month, day of week. The shortest gap between runs is five minutes.">
            <Input value={form.cronExpression} placeholder="0 6 * * 1" onChange={(e) => set("cronExpression", e.target.value)} />
          </Field>
          <Field label="Time zone" error={err("timeZone")}><Input value={form.timeZone} onChange={(e) => set("timeZone", e.target.value)} /></Field>
        </div>
        <Field label="Change description" error={err("description")} help="What each run's workflow is for. It becomes the change request's description.">
          <Textarea rows={2} value={form.description} onChange={(e) => set("description", e.target.value)} />
        </Field>
        <div className={v.row}>
          <Field label="Change type" error={err("changeType")}>
            <Input list="wf-sched-types" value={form.changeType} onChange={(e) => set("changeType", e.target.value)} />
            <datalist id="wf-sched-types">{(types.data ?? []).map((t) => <option key={t} value={t}>{humanize(t)}</option>)}</datalist>
          </Field>
          <Field label="Environment" error={err("environment")}><Input value={form.environment} onChange={(e) => set("environment", e.target.value)} /></Field>
          <Field label="Target system (optional)"><Input value={form.targetSystem} onChange={(e) => set("targetSystem", e.target.value)} /></Field>
        </div>
        <Field label="Paths" error={err("paths")} help="Separate paths with commas."><Input value={form.paths} onChange={(e) => set("paths", e.target.value)} /></Field>
        <div className={v.row}>
          <Field label="Bill to (optional)">
            <Select value={form.projectId} onChange={(e) => set("projectId", e.target.value)}>
              <option value="">No project</option>
              {(projects.data?.projects ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </Select>
          </Field>
          <Field label="Work item (optional)" error={err("workItem")} help="The project tool's key for the work item. Only one open workflow can exist per work item.">
            <Input value={form.workItem} onChange={(e) => set("workItem", e.target.value)} />
          </Field>
        </div>
        <details>
          <summary>Overlap, catch-up and jitter</summary>
          <div className={v.stack}>
            <Field label="If the last run is still open" help={OVERLAP_HELP[form.overlapPolicy]}>
              <Select value={form.overlapPolicy} onChange={(e) => set("overlapPolicy", e.target.value as OverlapPolicy)}>
                {OVERLAP_POLICIES.map((p) => <option key={p} value={p}>{OVERLAP_LABEL[p]}{needsStepUp(p) ? " (asks you to confirm)" : ""}</option>)}
              </Select>
            </Field>
            <div className={v.row}>
              <Field label="Catch-up window (minutes)" error={err("catchupMinutes")} help="If a run was missed, start it late when it is within this window. 0 means never.">
                <Input inputMode="numeric" value={form.catchupMinutes} onChange={(e) => set("catchupMinutes", e.target.value)} />
              </Field>
              <Field label="Jitter (seconds)" error={err("jitterSeconds")} help="Spread each start by up to this many seconds, so many schedules do not start at once.">
                <Input inputMode="numeric" value={form.jitterSeconds} onChange={(e) => set("jitterSeconds", e.target.value)} />
              </Field>
            </div>
          </div>
        </details>
        {editing && <p className={v.faint}>Saving a change to when or what this schedule starts makes you its run-as admin.</p>}
        {act.guidance ? <RefusalNotice guidance={act.guidance} /> : act.error && <div className={v.errLine} role="alert">{act.error}</div>}
      </div>
    </Modal>
  );
}

function NoteModal(props: { schedule: Schedule; action: "pause" | "resume"; onClose: () => void; onDone: () => void }) {
  const { schedule, action } = props;
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const act = useAction();
  const verb = action === "pause" ? "Pause" : "Resume";
  const go = async () => {
    setTouched(true);
    if (!note.trim()) return;
    const call = action === "pause"
      ? () => api.post(`/v1/workflows/schedules/${schedule.id}/pause`, { note: note.trim() })
      : () => api.post(`/v1/workflows/schedules/${schedule.id}/resume`, { note: note.trim() });
    if (await act.run(call, `${schedule.name}: ${action === "pause" ? "paused" : "resumed"}`)) props.onDone();
  };
  return (
    <Modal
      open
      busy={act.busy}
      title={`${verb} ${schedule.name}?`}
      onClose={props.onClose}
      actions={
        <>
          <Button onClick={props.onClose}>Cancel</Button>
          <Button variant="primary" aria-busy={act.busy || undefined} onClick={() => !act.busy && void go()}>{act.busy ? "Working…" : `${verb} schedule`}</Button>
        </>
      }
    >
      <p>{action === "pause" ? "A paused schedule starts nothing and has no next run until you resume it." : "Resuming starts the calendar again from now. Runs missed while it was paused are not started."}</p>
      {action === "resume" && schedule.pauseNote && <p className={v.faint}>Paused with the note: {schedule.pauseNote}</p>}
      <Field label="Note" error={touched && !note.trim() ? "Say why. The note is kept in the audit trail." : null}>
        <Textarea rows={3} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
      </Field>
      {act.guidance ? <RefusalNotice guidance={act.guidance} /> : act.error && <div className={v.errLine} role="alert">{act.error}</div>}
    </Modal>
  );
}

function HistoryModal(props: { schedule: Schedule; onClose: () => void; onChanged: () => void }) {
  const { schedule } = props;
  const detail = useQuery({
    queryKey: [...KEY, schedule.id],
    queryFn: () => api.get<RunsDetail>(`/v1/workflows/schedules/${schedule.id}`),
  });
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const act = useAction();
  const range = backfillRange(from, to, new Date());
  const problem = touched ? range.problem ?? (note.trim() ? null : "Say why. The note is kept in the audit trail.") : null;

  const askBackfill = () => {
    setTouched(true);
    if (range.body && note.trim()) setConfirming(true);
  };
  const backfill = async () => {
    setConfirming(false);
    if (!range.body || !note.trim()) return;
    const ok = await act.run(
      () => api.post(`/v1/workflows/schedules/${schedule.id}/backfill`, { ...range.body, note: note.trim() }),
      "Backfill started",
    );
    if (ok) {
      void detail.refetch();
      props.onChanged();
    }
  };

  const runs = detail.data?.recentRuns ?? [];
  return (
    <Modal open wide busy={act.busy} title={`History of ${schedule.name}`} onClose={props.onClose} actions={<Button onClick={props.onClose}>Close</Button>}>
      <p className={v.faint}>{OVERLAP_LABEL[schedule.overlapPolicy]} · {catchupText(schedule.catchupWindowSeconds)} · up to {schedule.jitterSeconds}s of jitter</p>
      <p className={v.faint}>{RECENT_RUNS_NOTE}</p>
      <QueryGate query={detail}>
        <Table
          columns={[
            { key: "fire", header: "Fire time", render: (r: ScheduleRun) => fmtAt(r.fireAt) },
            { key: "outcome", header: "Outcome", render: (r: ScheduleRun) => <Badge tone={outcomeTone(r.outcome)}>{OUTCOME_LABEL[r.outcome] ?? humanize(r.outcome)}</Badge> },
            { key: "trigger", header: "Started by", render: (r: ScheduleRun) => TRIGGER_LABEL[r.trigger] ?? humanize(r.trigger) },
            {
              key: "instance",
              header: "Workflow",
              render: (r: ScheduleRun) => (r.instanceId ? <Link to={`/workflows/${r.instanceId}`}>Open workflow</Link> : <span className={v.faint}>{r.refusal ? humanize(r.refusal) : "—"}</span>),
            },
          ]}
          rows={runs}
          rowKey={(r) => r.id}
          empty={<EmptyState title="No runs yet" body="Each fire time appears here with what happened." />}
        />
      </QueryGate>
      <details>
        <summary>Backfill a past range</summary>
        <div className={v.stack}>
          <p className={v.faint}>Starts one workflow per fire time in the range (at most 100). Only the schedule's run-as admin can backfill it, and not while it is paused.</p>
          <div className={v.row}>
            <Field label="From"><Input type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} /></Field>
            <Field label="To"><Input type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} /></Field>
          </div>
          <Field label="Note" error={problem}><Textarea rows={2} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
          <div>
            <Button aria-busy={act.busy || undefined} onClick={() => !act.busy && askBackfill()}>{act.busy ? "Starting…" : "Backfill range"}</Button>
          </div>
          {act.guidance ? <RefusalNotice guidance={act.guidance} /> : act.error && <div className={v.errLine} role="alert">{act.error}</div>}
        </div>
      </details>
      <ConfirmModal
        open={confirming}
        danger
        focusCancel
        title={`Start workflows for this range of ${schedule.name}?`}
        body="This starts one workflow for each fire time in the range (at most 100), as the schedule's run-as admin. Started workflows can be aborted one by one, but not all at once. This is audited."
        confirmLabel="Start workflows"
        cancelLabel="Do not start"
        onCancel={() => setConfirming(false)}
        onConfirm={() => void backfill()}
      />
    </Modal>
  );
}
