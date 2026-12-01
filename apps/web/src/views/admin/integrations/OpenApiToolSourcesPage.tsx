/**
 * ADR-0353 — OpenAPI tool sources: the APIs imported as governed tools, and the form that imports one.
 *
 * An import stages every operation it can serve; nothing is served until an admin approves an operation on the
 * source's own page. The document is sent in the request (it is never fetched from a URL). Private network ranges are
 * refused unless the organisation allows them or the admin asks for them here, which asks them to confirm it is them.
 */
import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { ago, plural } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { Badge, Button, Card, EmptyState, Field, Input, Modal, Select, Table, Textarea } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { useAction } from "../adminKit";
import {
  countsSentence,
  EMPTY_DRAFT,
  importBody,
  OPENAPI_MAX_SPEC_BYTES,
  sourcePath,
  sourcesUrl,
  type ImportDraft,
  type ImportResult,
  type InputMode,
  type SourcePage,
  type SourceRow,
} from "./openApiToolsModel";
import v from "../../views.module.css";

export default function OpenApiToolSourcesPage() {
  const [importing, setImporting] = useState(false);
  const list = useInfiniteQuery({
    queryKey: ["admin", "openapi-tool-sources"],
    queryFn: ({ pageParam }) => api.get<SourcePage>(sourcesUrl(pageParam)),
    initialPageParam: 0,
    getNextPageParam: (p, all) => (p.hasMore ? all.reduce((n, x) => n + x.sources.length, 0) : undefined),
  });
  const rows = list.data?.pages.flatMap((p) => p.sources);
  return (
    <>
      <PageHeader
        title="API tools"
        sub="Turn an API's OpenAPI document into governed tools. Every operation is reviewed before any agent can call it."
        info={
          <p>
            Importing reads the document and stages each operation it can serve. Nothing is served, and no call is made, until an
            admin approves an operation after reading its definition. If the API later changes, an approved operation that
            changed is withheld until its new definition is approved too.
          </p>
        }
        actions={
          <Button variant="primary" onClick={() => setImporting(true)}>
            Import an API
          </Button>
        }
      />
      <div className={v.stack}>
        <Card title="Imported APIs" count={rows?.length}>
          <Table<SourceRow>
            rows={rows}
            loading={list.isLoading}
            error={list.error}
            onRetry={() => void list.refetch()}
            rowKey={(r) => r.id}
            empty={<EmptyState title="No API imported yet" body="Import an OpenAPI document to stage its operations for review." action={<Button onClick={() => setImporting(true)}>Import an API</Button>} />}
            columns={[
              {
                key: "name",
                header: "Tool server",
                render: (r) => (
                  <>
                    <Link to={sourcePath(r.id)}>{r.serverName}</Link>
                    {r.specTitle ? <div className={v.faint}>{r.specTitle}{r.specVersion ? ` · v${r.specVersion}` : ""}</div> : null}
                  </>
                ),
              },
              { key: "base", header: "API address", render: (r) => <code>{r.baseUrl}</code> },
              { key: "kind", header: "From", render: (r) => <Badge tone="neutral">{r.sourceKind === "openapi" ? "OpenAPI document" : "Endpoint list"}</Badge> },
              {
                key: "ops",
                header: "Operations",
                render: (r) => (
                  <>
                    {countsSentence(r.operationsByState)}
                    {(r.operationsByState.staged ?? 0) + (r.operationsByState.drifted ?? 0) > 0 ? <Badge tone="warn">Needs review</Badge> : null}
                  </>
                ),
              },
              { key: "at", header: "Imported", render: (r) => ago(r.importedAt) },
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
      </div>
      <ImportDialog open={importing} onClose={() => setImporting(false)} />
    </>
  );
}

function ImportDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [d, setD] = useState<ImportDraft>(EMPTY_DRAFT);
  const [fieldError, setFieldError] = useState<{ field: string; message: string } | null>(null);
  const [skipped, setSkipped] = useState<ImportResult | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const act = useAction();
  const navigate = useNavigate();
  const set = (patch: Partial<ImportDraft>) => setD((x) => ({ ...x, ...patch }));
  const close = () => {
    setD(EMPTY_DRAFT);
    setFieldError(null);
    setSkipped(null);
    onClose();
  };

  const submit = async () => {
    const built = importBody(d);
    if ("error" in built) return setFieldError({ field: built.field, message: built.error });
    setFieldError(null);
    const held: { result?: ImportResult } = {};
    // a stepped-up relaxation (private ranges) is asked for only if the gateway refuses without it, then sent once more
    const ok = await act.run(async () => {
      const result = await withStepUp((h) => stepUpApi.post<ImportResult>("/v1/openapi-tool-sources", built.body, h));
      held.result = result;
      return `${d.name.trim()} imported: ${plural(result.operations.length, "operation")} staged for review. Nothing is served yet.`;
    });
    const r = held.result;
    if (!ok || !r) return;
    // skipped operations are never silent: show each with its reason before going on
    if (r.skipped.length > 0) setSkipped(r);
    else {
      close();
      navigate(sourcePath(r.id));
    }
  };

  const pickFile = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > OPENAPI_MAX_SPEC_BYTES) return setFieldError({ field: "text", message: "That file is over 2 MiB. Split the API, or remove what no agent needs." });
    set({ text: await f.text() });
    setFieldError(null);
  };
  const err = (field: string) => (fieldError?.field === field ? fieldError.message : null);

  if (skipped) {
    return (
      <Modal
        open={open}
        title="Imported, with some operations skipped"
        onClose={() => {
          close();
          navigate(sourcePath(skipped.id));
        }}
        actions={
          <Button
            variant="primary"
            onClick={() => {
              const id = skipped.id;
              close();
              navigate(sourcePath(id));
            }}
          >
            Review the operations
          </Button>
        }
      >
        <p>
          {plural(skipped.operations.length, "operation")} {skipped.operations.length === 1 ? "is" : "are"} staged for review. These could not be served as tools, and
          nothing was changed for them:
        </p>
        <ul>
          {skipped.skipped.map((s) => (
            <li key={s.operationKey}>
              <code>{s.operationKey}</code> — {s.reason}
            </li>
          ))}
        </ul>
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      title="Import an API"
      wide
      busy={act.busy}
      onClose={close}
      actions={
        <>
          <Button onClick={close}>Cancel</Button>
          <Button variant="primary" aria-disabled={act.busy || undefined} onClick={() => !act.busy && void submit()}>
            {act.busy ? "Importing…" : "Import and stage for review"}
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
        <Field label="Name" error={err("name")} help="Becomes the tool server's name. Lower-case letters, digits and hyphens.">
          <Input value={d.name} onChange={(e) => set({ name: e.target.value })} placeholder="orders-api" autoComplete="off" />
        </Field>
        <Field label="API address" error={err("baseUrl")} help="Where calls are sent. The document's own server list is never used.">
          <Input value={d.baseUrl} onChange={(e) => set({ baseUrl: e.target.value })} placeholder="https://api.example.com" autoComplete="off" />
        </Field>
        <Field label="Describe the API with">
          <Select value={d.mode} onChange={(e) => set({ mode: e.target.value as InputMode, text: "" })}>
            <option value="spec">An OpenAPI 3.0 or 3.1 document (JSON or YAML)</option>
            <option value="endpoints">A list of REST endpoints (JSON)</option>
            <option value="url">The document&apos;s web address (the gateway fetches it, if your organisation allows it)</option>
          </Select>
        </Field>
        {d.mode === "url" ? (
          <Field label="Document address" error={err("text")} help="Fetched once through the egress guard: no redirects, up to 2 MiB, 10 seconds. Audited.">
            <Input value={d.text} onChange={(e) => set({ text: e.target.value })} placeholder="https://api.example.com/openapi.json" autoComplete="off" />
          </Field>
        ) : (
          <Field label={d.mode === "spec" ? "OpenAPI document" : "Endpoint list"} error={err("text")}>
            <Textarea rows={10} value={d.text} onChange={(e) => set({ text: e.target.value })} spellCheck={false} />
          </Field>
        )}
        {d.mode === "spec" ? (
          <div className={v.row}>
            <input ref={file} type="file" accept=".json,.yaml,.yml,application/json,text/yaml" hidden aria-label="Choose an OpenAPI file" onChange={(e) => void pickFile(e.target.files?.[0])} />
            <Button onClick={() => file.current?.click()}>Choose a file</Button>
            <span className={v.faint}>Up to 2 MiB. The file is read here and sent with the import; it is not fetched from a web address.</span>
          </div>
        ) : null}
        <Field label="Private network ranges" help="Whether the gateway may call addresses inside a private network. Leave on the organisation default unless this API lives there.">
          <Select value={d.privateRanges} onChange={(e) => set({ privateRanges: e.target.value as ImportDraft["privateRanges"] })}>
            <option value="">Use the organisation default</option>
            <option value="yes">Allow private ranges for this API (asks you to confirm it is you)</option>
          </Select>
        </Field>
      </div>
    </Modal>
  );
}
