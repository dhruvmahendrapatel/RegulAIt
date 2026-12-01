/**
 * ADR-0353 — one OpenAPI tool source: every operation with its state and definition, and the decisions on them.
 *
 *  - Approve names the digest of the definition shown (the gateway refuses it if the definition changed since), is
 *    confirmed here, then asks the admin to confirm it is them (settings_relax step-up bound to that definition).
 *  - Reject and revoke take a reason that goes to the audit trail.
 *  - Only the events the gateway's own lifecycle allows are offered; a disabled one says why.
 *  - A changed approved operation shows the approved and the new definition side by side; until it is approved again it
 *    is not served at all.
 *  - Re-import reads a newer document (or endpoint list) and reports what moved.
 */
import { useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { ago } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { Badge, Button, Card, CodeBlock, ConfirmModal, EmptyState, Field, Input, Modal, RecordError, Select, SkeletonBlock, Table, Textarea } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { ReasonModal, useAction } from "../adminKit";
import {
  EVENT_LABEL,
  inputBody,
  inputNames,
  operationUrl,
  OPENAPI_MAX_SPEC_BYTES,
  pretty,
  reimportSentence,
  requestLine,
  shortDigest,
  STATE_HELP,
  STATE_LABEL,
  STATE_TONE,
  whyNot,
  type AdminEvent,
  type InputMode,
  type Operation,
  type ReimportResult,
  type SourceDetail,
} from "./openApiToolsModel";
import v from "../../views.module.css";

const back = <Link to="/admin/openapi-tools">Back to API tools</Link>;

export default function OpenApiToolSourcePage() {
  const { sourceId = "" } = useParams();
  const key = ["admin", "openapi-tool-sources", sourceId] as const;
  const q = useQuery({ queryKey: key, queryFn: () => api.get<SourceDetail>(`/v1/openapi-tool-sources/${sourceId}`) });
  const act = useAction();
  const [open, setOpen] = useState<string | null>(null);
  const [approving, setApproving] = useState<Operation | null>(null);
  const [deciding, setDeciding] = useState<{ op: Operation; event: Exclude<AdminEvent, "approve"> } | null>(null);
  const [reimporting, setReimporting] = useState(false);

  if (q.error) return <RecordError noun="API tool source" error={q.error} onRetry={() => void q.refetch()} action={back} />;
  const s = q.data;
  const refresh = () => void q.refetch();

  const approve = async () => {
    const op = approving;
    if (!op) return;
    const ok = await act.run(
      () => withStepUp((h) => stepUpApi.post(operationUrl(sourceId, op.id, "approve"), { definitionDigest: op.importedDigest }, h)),
      `${op.toolName} approved. It is now served.`,
    );
    setApproving(null);
    if (ok) refresh();
  };
  const decide = async (reason: string) => {
    const d = deciding;
    if (!d) return;
    const ok = await act.run(
      () => withStepUp((h) => stepUpApi.post(operationUrl(sourceId, d.op.id, d.event), { reason }, h)),
      d.event === "reject" ? `${d.op.toolName} rejected.` : `${d.op.toolName} revoked. It is no longer served.`,
    );
    setDeciding(null);
    if (ok) refresh();
  };

  return (
    <>
      <PageHeader
        title={s?.specTitle ?? "API tool source"}
        crumbs={["API tools"]}
        sub={s ? `${s.baseUrl} · imported ${ago(s.importedAt)}` : undefined}
        actions={<Button onClick={() => setReimporting(true)}>Re-import</Button>}
      />
      <div className={v.stack}>
        {act.error && (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        )}
        <RefusalNotice guidance={act.guidance} />
        <Card title="Operations" count={s?.operations.length} info={<p>Only an operation shown as Served can be called by an agent. Read the definition before approving it.</p>}>
          {!s ? (
            <SkeletonBlock lines={5} />
          ) : (
            <Table<Operation>
              rows={s.operations}
              rowKey={(o) => o.id}
              empty={<EmptyState title="No operations" body="Re-import the API to stage its operations." />}
              columns={[
                {
                  key: "op",
                  header: "Operation",
                  render: (o) => (
                    <>
                      <code>{requestLine(o.imported)}</code>
                      <div className={v.faint}>Tool: {o.toolName}</div>
                    </>
                  ),
                },
                {
                  key: "state",
                  header: "State",
                  render: (o) => (
                    <>
                      <Badge tone={STATE_TONE[o.state]}>{STATE_LABEL[o.state]}</Badge>
                      <div className={v.faint}>{STATE_HELP[o.state]}</div>
                    </>
                  ),
                },
                { key: "at", header: "Since", render: (o) => ago(o.stateChangedAt) },
                {
                  key: "act",
                  header: "Actions",
                  render: (o) => (
                    <div className={v.row}>
                      <Button size="sm" aria-expanded={open === o.id} onClick={() => setOpen(open === o.id ? null : o.id)}>
                        {open === o.id ? "Hide definition" : "Read definition"}
                      </Button>
                      {(["approve", "reject", "revoke"] as AdminEvent[]).map((e) => {
                        // every event is shown; one the lifecycle does not allow is disabled and says why
                        const why = whyNot(o, e);
                        return (
                          <Button
                            key={e}
                            size="sm"
                            variant={e === "approve" ? "primary" : undefined}
                            aria-label={`${EVENT_LABEL[e]} ${o.toolName}`}
                            aria-disabled={act.busy || Boolean(why) || undefined}
                            title={why ?? undefined}
                            onClick={() => {
                              if (act.busy || why) return;
                              if (e === "approve") setApproving(o);
                              else setDeciding({ op: o, event: e });
                            }}
                          >
                            {EVENT_LABEL[e]}
                          </Button>
                        );
                      })}
                    </div>
                  ),
                },
              ]}
            />
          )}
        </Card>
        {s?.operations
          .filter((o) => o.id === open)
          .map((o) => (
            <DefinitionCard key={o.id} op={o} />
          ))}
      </div>

      <ConfirmModal
        open={approving !== null}
        title={approving ? `Approve ${approving.toolName}?` : "Approve this operation?"}
        body={
          approving ? (
            <>
              <p>
                Agents will be able to call <code>{requestLine(approving.imported)}</code> as the tool <code>{approving.toolName}</code>, within each user's own
                permissions. You are approving exactly the definition with digest <code>{shortDigest(approving.importedDigest)}</code>. If it changed since you
                opened this page, nothing is approved.
              </p>
              <p>This is recorded in the audit trail, and you will be asked to confirm it is you.</p>
            </>
          ) : null
        }
        confirmLabel="Approve and serve"
        onConfirm={() => void approve()}
        onCancel={() => setApproving(null)}
      />
      <ReasonModal
        open={deciding !== null}
        title={deciding ? `${EVENT_LABEL[deciding.event]} ${deciding.op.toolName}?` : "Decide"}
        body={
          deciding?.event === "revoke" ? (
            <p>Agents can no longer call this tool. Its approved definition is kept for the record.</p>
          ) : (
            <p>The operation stays unserved. You can approve it later from this page.</p>
          )
        }
        confirmLabel={deciding ? EVENT_LABEL[deciding.event] : "Confirm"}
        danger={deciding?.event === "revoke"}
        placeholder="Why — this becomes the audited record"
        onConfirm={(reason) => void decide(reason)}
        onCancel={() => setDeciding(null)}
      />
      <ReimportDialog
        open={reimporting}
        sourceId={sourceId}
        onClose={() => setReimporting(false)}
        onDone={() => {
          setReimporting(false);
          refresh();
        }}
      />
    </>
  );
}

function DefinitionCard({ op }: { op: Operation }) {
  const changed = op.approvedDigest !== null && op.approvedDigest !== op.importedDigest;
  return (
    <Card title={`Definition of ${op.toolName}`} info={<p>This is what an agent sees as the tool, and the request the gateway sends for it. Credentials are never an input.</p>}>
      <p>
        <code>{requestLine(op.imported)}</code> · inputs: {inputNames(op.imported).join(", ") || "none"} · digest <code>{shortDigest(op.importedDigest)}</code>
      </p>
      {op.imported.tool.description ? <p>{op.imported.tool.description}</p> : null}
      {changed ? (
        <div className={v.grid2}>
          <div>
            <h3>Approved (digest {shortDigest(op.approvedDigest)})</h3>
            <CodeBlock maxHeight="28rem">{pretty(op.approved)}</CodeBlock>
          </div>
          <div>
            <h3>Now in the document (digest {shortDigest(op.importedDigest)})</h3>
            <CodeBlock maxHeight="28rem">{pretty(op.imported)}</CodeBlock>
          </div>
        </div>
      ) : (
        <CodeBlock maxHeight="28rem">{pretty(op.imported)}</CodeBlock>
      )}
    </Card>
  );
}

function ReimportDialog({ open, sourceId, onClose, onDone }: { open: boolean; sourceId: string; onClose: () => void; onDone: () => void }) {
  const [mode, setMode] = useState<InputMode>("spec");
  const [text, setText] = useState("");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [result, setResult] = useState<ReimportResult | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const act = useAction();
  const close = () => {
    setText("");
    setFieldError(null);
    setResult(null);
    onClose();
  };
  const submit = async () => {
    const input = inputBody(mode, text);
    if ("error" in input) return setFieldError(input.error);
    setFieldError(null);
    const held: { r?: ReimportResult } = {};
    const ok = await act.run(async () => {
      held.r = await withStepUp((h) => stepUpApi.post<ReimportResult>(`/v1/openapi-tool-sources/${sourceId}/reimport`, input.body, h));
      return reimportSentence(held.r);
    });
    if (ok && held.r) setResult(held.r);
  };
  const pick = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > OPENAPI_MAX_SPEC_BYTES) return setFieldError("That file is over 2 MiB. Split the API, or remove what no agent needs.");
    setText(await f.text());
    setFieldError(null);
  };
  if (result) {
    return (
      <Modal open={open} title="Re-import finished" onClose={() => { close(); onDone(); }} actions={<Button variant="primary" onClick={() => { close(); onDone(); }}>Done</Button>}>
        <p>{reimportSentence(result)}</p>
        {result.skipped.length > 0 ? (
          <>
            <p>These could not be served as tools:</p>
            <ul>
              {result.skipped.map((x) => (
                <li key={x.operationKey}>
                  <code>{x.operationKey}</code> — {x.reason}
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </Modal>
    );
  }
  return (
    <Modal
      open={open}
      title="Re-import this API"
      wide
      busy={act.busy}
      onClose={close}
      actions={
        <>
          <Button onClick={close}>Cancel</Button>
          <Button variant="primary" aria-disabled={act.busy || undefined} onClick={() => !act.busy && void submit()}>
            {act.busy ? "Re-importing…" : "Re-import"}
          </Button>
        </>
      }
    >
      <div className={v.stack}>
        <p>A changed approved operation is withheld, not served, until its new definition is approved. New operations are staged. Operations missing from the document are withdrawn.</p>
        {act.error && (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        )}
        <RefusalNotice guidance={act.guidance} />
        <Field label="Describe the API with">
          <Select value={mode} onChange={(e) => { setMode(e.target.value as InputMode); setText(""); }}>
            <option value="spec">An OpenAPI 3.0 or 3.1 document (JSON or YAML)</option>
            <option value="endpoints">A list of REST endpoints (JSON)</option>
            <option value="url">The document&apos;s web address (the gateway fetches it, if your organisation allows it)</option>
          </Select>
        </Field>
        {mode === "url" ? (
          <Field label="Document address" error={fieldError} help="Fetched once through the egress guard: no redirects, up to 2 MiB, 10 seconds. Audited.">
            <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="https://api.example.com/openapi.json" autoComplete="off" />
          </Field>
        ) : (
          <Field label={mode === "spec" ? "OpenAPI document" : "Endpoint list"} error={fieldError}>
            <Textarea rows={10} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
          </Field>
        )}
        {mode === "spec" ? (
          <div className={v.row}>
            <input ref={file} type="file" accept=".json,.yaml,.yml,application/json,text/yaml" hidden aria-label="Choose an OpenAPI file" onChange={(e) => void pick(e.target.files?.[0])} />
            <Button onClick={() => file.current?.click()}>Choose a file</Button>
            <span className={v.faint}>Up to 2 MiB.</span>
          </div>
        ) : null}
      </div>
    </Modal>
  );
}
