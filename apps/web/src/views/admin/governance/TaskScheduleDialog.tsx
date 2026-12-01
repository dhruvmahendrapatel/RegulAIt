/**
 * ADR-0342 slice 2 — set a pending approval's priority and due and warn times (admin).
 *
 * One write: `PUT /v1/approvals/:approvalId/schedule`, audited by the gateway. Raising the priority or bringing a time
 * forward tightens the task and just saves. Lowering the priority, moving a time later or removing one loosens it, so the
 * gateway asks for a step-up and the admin is asked to confirm it is them; the dialog says so before they save. The
 * escalation policy is left as it is. Nothing here decides the approval.
 */
import { useEffect, useState } from "react";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { Button, Field, Input, Modal, Select } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { useAction } from "../adminKit";
import {
  PRIORITY_LABEL,
  TASK_PRIORITIES,
  draftOf,
  relaxationSentence,
  relaxationsOf,
  scheduleBody,
  type ScheduleDraft,
  type TaskPriority,
  type TaskSchedule,
} from "./taskScheduleModel";
import v from "../../views.module.css";

export function TaskScheduleDialog(props: {
  open: boolean;
  approvalId: string;
  /** what the task is, in the queue's own words */
  label: string;
  current: TaskSchedule;
  onClose: () => void;
  /** after a saved change, so the queue can reload */
  onSaved: () => void | Promise<void>;
}) {
  const { open, current } = props;
  const [draft, setDraft] = useState<ScheduleDraft>(() => draftOf(current));
  const [problem, setProblem] = useState<{ field: string; message: string } | null>(null);
  const act = useAction();

  // a fresh draft each time the dialog opens on a task
  useEffect(() => {
    if (open) {
      setDraft(draftOf(current));
      setProblem(null);
      act.setError(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, props.approvalId]);

  const relaxations = relaxationsOf(current, draft);
  const set = (patch: Partial<ScheduleDraft>) => setDraft((d) => ({ ...d, ...patch }));
  const err = (field: string) => (problem?.field === field ? problem.message : null);

  const save = async () => {
    const checked = scheduleBody(current, draft, new Date());
    if ("error" in checked) return setProblem({ field: checked.field, message: checked.error });
    setProblem(null);
    const ok = await act.run(
      // a loosening is refused without a grant; the dialog asks for one, then sends the same request once more
      () => withStepUp((h) => stepUpApi.put(`/v1/approvals/${props.approvalId}/schedule`, checked.body, h)),
      "Schedule saved.",
    );
    if (!ok) return;
    await props.onSaved();
    props.onClose();
  };

  return (
    <Modal
      open={open}
      title={`Schedule: ${props.label}`}
      busy={act.busy}
      onClose={props.onClose}
      actions={
        <>
          <Button onClick={props.onClose}>Cancel</Button>
          <Button variant="primary" aria-disabled={act.busy || undefined} onClick={() => !act.busy && void save()}>
            {act.busy ? "Saving…" : "Save schedule"}
          </Button>
        </>
      }
    >
      <div className={v.stack}>
        {act.error && (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        )}
        <RefusalNotice guidance={act.guidance} />
        {problem?.field === "form" ? (
          <div className={v.errLine} role="alert">
            {problem.message}
          </div>
        ) : null}
        <Field label="Priority" help="Where this task sits in the queue and widgets. It does not change who may decide it.">
          <Select value={draft.priority} onChange={(e) => set({ priority: e.target.value as TaskPriority })}>
            {TASK_PRIORITIES.map((p) => (
              <option key={p} value={p}>
                {PRIORITY_LABEL[p]}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Due" error={err("due")} help="When the task breaches its SLA and is escalated by its policy. Leave empty for none.">
          <Input type="datetime-local" value={draft.due} onChange={(e) => set({ due: e.target.value })} />
        </Field>
        <Field label="Warn" error={err("warn")} help="When the assignees are warned. It must come before the due time.">
          <Input type="datetime-local" value={draft.warn} onChange={(e) => set({ warn: e.target.value })} />
        </Field>
        {relaxations.length > 0 ? (
          <p className={v.hint} role="status">
            This loosens the task ({relaxationSentence(relaxations)}). It is recorded in the audit trail, and you will be asked to confirm it is you.
          </p>
        ) : null}
      </div>
    </Modal>
  );
}
