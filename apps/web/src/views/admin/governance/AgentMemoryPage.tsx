/**
 * ADR-0347 slice 2 — agent memory: what agents remember, and the writes the memory scan held back.
 *
 * Task (Ada the admin, Morgan the security lead): decide each quarantined memory write (release it into its store or
 * purge it), and expire or purge anything already stored that should not be read again.
 *
 *  - Quarantine: the findings, newest first, without their text. Opening one reads its held text, which the gateway
 *    records in the audit trail. Release writes it into its store as its original writer, through every check but
 *    the scan; purge destroys it. Both are confirmed here, then ask the admin to confirm it is them (step-up).
 *  - Stored memory: shared project context and builder agent memory with who wrote it and when it expires. Expire now
 *    hides an item from every agent at once; purge deletes it (step-up). The gateway refuses a purge while an open
 *    incident covers the agent; the refusal is shown inline.
 */
import { useState, type ReactNode } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { ago, fmtAt, plural } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { DetailDrawer, DrawerActions } from "../../../ui/DetailDrawer";
import { Badge, Button, Card, CodeBlock, ConfirmModal, EmptyState, Field, IdChip, Input, RecordError, Select, SkeletonBlock, Switch, Table, Tabs, tabIds } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { KV, useAction } from "../adminKit";
import {
  AGENT_MEMORY_QUARANTINE_STATUSES,
  AGENT_MEMORY_STORES,
  expireItemUrl,
  findingsUrl,
  findingUrl,
  hitsSentence,
  itemsUrl,
  preview,
  purgeFindingUrl,
  purgeItemUrl,
  releaseUrl,
  scopeError,
  STATUS_HELP,
  STATUS_LABEL,
  STATUS_TONE,
  STORE_LABEL,
  targetSentence,
  whyNot,
  type Finding,
  type FindingDetail,
  type FindingFilter,
  type FindingPage,
  type ItemFilter,
  type ItemPage,
  type MemoryItem,
  type MemoryStore,
  type QuarantineStatus,
} from "./agentMemoryModel";
import v from "../../views.module.css";
import a from "../admin.module.css";

type TabId = "quarantine" | "stored";

export default function AgentMemoryPage() {
  const [tab, setTab] = useState<TabId>("quarantine");
  const ids = tabIds("agent-memory", tab);
  return (
    <>
      <PageHeader
        title="Agent memory"
        sub="Review memory writes the scan held back, and control what agents remember."
        info={
          <p>
            Shared project context and builder agent memory are read back into later agents' prompts. Every write is scanned first: one
            that looks like an instruction to an agent, a jailbreak, a secret or personal data is held here and never reaches an agent.
            Stored memory expires on its own; you can expire or delete an item sooner.
          </p>
        }
      />
      <Tabs
        idPrefix="agent-memory"
        label="Agent memory"
        tabs={[
          { id: "quarantine", label: "Quarantine" },
          { id: "stored", label: "Stored memory" },
        ]}
        active={tab}
        onChange={(t) => setTab(t as TabId)}
      />
      <div role="tabpanel" id={ids.panel} aria-labelledby={ids.tab} className={v.stack}>
        {tab === "quarantine" ? <QuarantineTab /> : <StoredTab />}
      </div>
    </>
  );
}

// ---- quarantine ----------------------------------------------------------------------------------------------------

function QuarantineTab() {
  const [filter, setFilter] = useState<FindingFilter>({ status: "held", store: "" });
  const [open, setOpen] = useState<Finding | null>(null);
  const list = useInfiniteQuery({
    queryKey: ["admin", "agent-memory", "quarantine", filter],
    queryFn: ({ pageParam }) => api.get<FindingPage>(findingsUrl(filter, pageParam)),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.next,
  });
  const rows = list.data?.pages.flatMap((p) => p.items);
  return (
    <>
      <Card title="Held memory writes" count={rows?.length}>
        <div className={a.formRow}>
          <Field label="Status">
            <Select value={filter.status} onChange={(e) => setFilter((f) => ({ ...f, status: e.target.value as QuarantineStatus | "" }))}>
              {AGENT_MEMORY_QUARANTINE_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {STATUS_LABEL[s]}
                </option>
              ))}
              <option value="">Any status</option>
            </Select>
          </Field>
          <Field label="Store">
            <Select value={filter.store} onChange={(e) => setFilter((f) => ({ ...f, store: e.target.value as MemoryStore | "" }))}>
              <option value="">Both stores</option>
              {AGENT_MEMORY_STORES.map((s) => (
                <option key={s} value={s}>
                  {STORE_LABEL[s]}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <Table<Finding>
          rows={rows}
          loading={list.isLoading}
          error={list.error}
          onRetry={() => void list.refetch()}
          rowKey={(r) => r.id}
          onRowClick={(r) => setOpen(r)}
          rowLabel={(r) => `Open the write held ${ago(r.createdAt)}`}
          empty={
            <EmptyState
              title={filter.status === "held" ? "Nothing waiting for review" : "No held write matches"}
              body={filter.status === "held" ? "No memory write has been held back by the scan." : "Try another status or store."}
            />
          }
          columns={[
            { key: "when", header: "Held", render: (r) => ago(r.createdAt) },
            { key: "target", header: "Headed for", render: (r) => targetSentence(r) },
            { key: "hits", header: "Why it was held", render: (r) => hitsSentence(r.scanHits) },
            {
              key: "status",
              header: "Status",
              render: (r) => (
                <Badge tone={STATUS_TONE[r.status]} info={STATUS_HELP[r.status]} infoLabel={`About ${STATUS_LABEL[r.status]}`}>
                  {STATUS_LABEL[r.status]}
                </Badge>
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
      {open ? <FindingDrawer key={open.id} finding={open} onClose={() => setOpen(null)} /> : null}
    </>
  );
}

function FindingDrawer({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  // opening a finding reads its held text; the gateway records that read in the audit trail
  const detail = useQuery({
    queryKey: ["admin", "agent-memory", "finding", finding.id],
    queryFn: () => api.get<FindingDetail>(findingUrl(finding.id)),
  });
  const [confirm, setConfirm] = useState<"release" | "purge" | null>(null);
  const act = useAction();
  const f = detail.data ?? finding;
  const releaseWhy = whyNot(f, "release");
  const purgeWhy = whyNot(f, "purge");

  const decide = async (event: "release" | "purge") => {
    setConfirm(null);
    const url = event === "release" ? releaseUrl(f.id) : purgeFindingUrl(f.id);
    const ok = await act.run(
      () => withStepUp((h) => stepUpApi.post(url, {}, h)),
      event === "release" ? "Released into its store." : "Purged. The held text is gone.",
    );
    if (ok) onClose();
  };

  return (
    <DetailDrawer
      type="Held memory write"
      title={targetSentence(f)}
      subjectKey={f.id}
      onClose={onClose}
      meta={
        <Badge tone={STATUS_TONE[f.status]} info={STATUS_HELP[f.status]} infoLabel={`About ${STATUS_LABEL[f.status]}`}>
          {STATUS_LABEL[f.status]}
        </Badge>
      }
    >
      <div className={v.stack}>
        {act.error && (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        )}
        <RefusalNotice guidance={act.guidance} />
        <KV
          rows={[
            ["Record", <IdChip key="id" id={f.id} />],
            ["Held", fmtAt(f.createdAt)],
            ["Why it was held", hitsSentence(f.scanHits)],
            ["Written by", f.provenance.writtenByUserId ? <IdChip key="u" id={f.provenance.writtenByUserId} /> : "A user who no longer exists"],
            ...(f.store === "project_context"
              ? ([
                  ["Project", <IdChip key="p" id={f.projectId} />],
                  ["Key", <code key="k">{f.contextKey}</code>],
                ] as Array<[string, ReactNode]>)
              : ([["Agent", <IdChip key="a" id={f.builderAgentId} />]] as Array<[string, ReactNode]>)),
            ...(f.provenance.producedByRunId ? ([["Written by run", <IdChip key="r" id={f.provenance.producedByRunId} />]] as Array<[string, ReactNode]>) : []),
            ...(f.provenance.producedByAgentId ? ([["Written by agent", <IdChip key="ag" id={f.provenance.producedByAgentId} />]] as Array<[string, ReactNode]>) : []),
            [f.status === "held" ? "Closes unless decided" : "Decided", f.status === "held" ? fmtAt(f.heldUntil) : f.decidedAt ? fmtAt(f.decidedAt) : "—"],
          ]}
        />
        <section aria-label="Held text">
          <h3>Held text</h3>
          {detail.isLoading ? (
            <SkeletonBlock lines={3} />
          ) : detail.error ? (
            <RecordError noun="held write" error={detail.error} onRetry={() => void detail.refetch()} />
          ) : detail.data?.content != null ? (
            <>
              <p className={v.faint}>Shown as plain text. Reading it is recorded in the audit trail.</p>
              <CodeBlock maxHeight="16rem">{detail.data.content}</CodeBlock>
            </>
          ) : (
            <p className={v.faint}>The held text was cleared when this write was {STATUS_LABEL[f.status].toLowerCase()}.</p>
          )}
        </section>
      </div>
      <DrawerActions>
        <Button
          variant="primary"
          aria-disabled={act.busy || releaseWhy !== null || undefined}
          title={releaseWhy ?? undefined}
          onClick={() => !act.busy && releaseWhy === null && setConfirm("release")}
        >
          Release into store
        </Button>
        <Button
          variant="danger"
          aria-disabled={act.busy || purgeWhy !== null || undefined}
          title={purgeWhy ?? undefined}
          onClick={() => !act.busy && purgeWhy === null && setConfirm("purge")}
        >
          Purge
        </Button>
      </DrawerActions>
      <ConfirmModal
        open={confirm === "release"}
        title="Release this held write?"
        body={
          <>
            <p>
              The text is written into {f.store === "project_context" ? `shared context under the key ${f.contextKey ?? "—"}` : "the agent's memory"} as its original
              writer, and later agents will read it. Every check runs again except the scan that held it.
            </p>
            <p>This is recorded in the audit trail, and you will be asked to confirm it is you.</p>
          </>
        }
        confirmLabel="Release into store"
        focusCancel
        onConfirm={() => void decide("release")}
        onCancel={() => setConfirm(null)}
      />
      <ConfirmModal
        open={confirm === "purge"}
        title="Purge this held write?"
        body={
          <>
            <p>The held text is destroyed and cannot be recovered. The record that it was held stays in the audit trail.</p>
            <p>You will be asked to confirm it is you.</p>
          </>
        }
        confirmLabel="Purge"
        danger
        focusCancel
        onConfirm={() => void decide("purge")}
        onCancel={() => setConfirm(null)}
      />
    </DetailDrawer>
  );
}

// ---- stored memory -------------------------------------------------------------------------------------------------

function StoredTab() {
  const [draft, setDraft] = useState<ItemFilter>({ store: "project_context", scopeId: "", includeExpired: false });
  const [filter, setFilter] = useState<ItemFilter>(draft);
  const [open, setOpen] = useState<MemoryItem | null>(null);
  const draftError = scopeError(draft);
  const list = useInfiniteQuery({
    queryKey: ["admin", "agent-memory", "items", filter],
    queryFn: ({ pageParam }) => api.get<ItemPage>(itemsUrl(filter, pageParam)),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.next,
  });
  const rows = list.data?.pages.flatMap((p) => p.items);
  const apply = (next: ItemFilter) => {
    setDraft(next);
    if (!scopeError(next)) setFilter(next);
  };
  return (
    <>
      <Card title={STORE_LABEL[filter.store]} count={rows?.length}>
        <div className={a.formRow}>
          <Field label="Store">
            <Select value={draft.store} onChange={(e) => apply({ ...draft, store: e.target.value as MemoryStore, scopeId: "" })}>
              {AGENT_MEMORY_STORES.map((s) => (
                <option key={s} value={s}>
                  {STORE_LABEL[s]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={draft.store === "project_context" ? "Project ID (optional)" : "Agent ID (optional)"} error={draftError}>
            <Input
              value={draft.scopeId}
              onChange={(e) => setDraft({ ...draft, scopeId: e.target.value })}
              onBlur={() => apply(draft)}
              onKeyDown={(e) => e.key === "Enter" && apply(draft)}
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          <Field label="Include expired items">
            <Switch checked={draft.includeExpired} label="Include expired items" onChange={(next) => apply({ ...draft, includeExpired: next })} />
          </Field>
        </div>
        <Table<MemoryItem>
          rows={rows}
          loading={list.isLoading}
          error={list.error}
          onRetry={() => void list.refetch()}
          rowKey={(r) => r.id}
          onRowClick={(r) => setOpen(r)}
          rowLabel={(r) => `Open ${r.store === "project_context" ? `${r.key} revision ${r.revision}` : "the memory item"} written ${ago(r.createdAt)}`}
          empty={<EmptyState title="No memory stored" body={filter.includeExpired ? "Nothing matches this filter." : "Nothing live matches this filter. Expired items are hidden."} />}
          columns={[
            { key: "when", header: "Written", render: (r) => ago(r.createdAt) },
            {
              key: "where",
              header: filter.store === "project_context" ? "Key" : "Agent",
              render: (r) => (r.store === "project_context" ? <code>{`${r.key} v${r.revision}`}</code> : <IdChip id={r.agentId} />),
            },
            { key: "text", header: "Text", render: (r) => preview(r.content) },
            {
              key: "expires",
              header: "Expires",
              render: (r) => (r.expired ? <Badge tone="neutral">Expired</Badge> : fmtAt(r.expiresAt)),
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
      {open ? <ItemDrawer key={open.id} item={open} onClose={() => setOpen(null)} /> : null}
    </>
  );
}

function ItemDrawer({ item, onClose }: { item: MemoryItem; onClose: () => void }) {
  const [confirm, setConfirm] = useState<"expire" | "purge" | null>(null);
  const act = useAction();
  const run = async (what: "expire" | "purge") => {
    setConfirm(null);
    const ok =
      what === "expire"
        ? await act.run(() => api.post(expireItemUrl(item.store, item.id), {}), "Expired. No agent reads it from now on.")
        : await act.run(
            async () => {
              const out = await withStepUp((h) => stepUpApi.post<{ olderRevisionsExpired?: number }>(purgeItemUrl(item.store, item.id), {}, h));
              const n = out?.olderRevisionsExpired ?? 0;
              return n > 0 ? `Deleted. ${plural(n, "older revision")} of the key expired with it.` : "Deleted.";
            },
          );
    if (ok) onClose();
  };
  const isContext = item.store === "project_context";
  return (
    <DetailDrawer
      type={STORE_LABEL[item.store]}
      title={isContext ? `${item.key} v${item.revision}` : "Memory item"}
      subjectKey={item.id}
      onClose={onClose}
      meta={item.expired ? <Badge tone="neutral">Expired</Badge> : <Badge tone="ok">Read by agents</Badge>}
    >
      <div className={v.stack}>
        {act.error && (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        )}
        <RefusalNotice guidance={act.guidance} />
        <KV
          rows={[
            ["Record", <IdChip key="id" id={item.id} />],
            ["Written", fmtAt(item.createdAt)],
            [item.expired ? "Expired" : "Expires", fmtAt(item.expiresAt)],
            ...(isContext
              ? ([
                  ["Project", <IdChip key="p" id={item.projectId} />],
                  ["Accepted", item.accepted ? "Yes" : "No, waiting for the arbiter"],
                  ["Written by", item.provenance.contributedByUserId ? <IdChip key="u" id={item.provenance.contributedByUserId} /> : "—"],
                  ...(item.provenance.producedByRunId ? ([["Written by run", <IdChip key="r" id={item.provenance.producedByRunId} />]] as Array<[string, ReactNode]>) : []),
                  ...(item.provenance.producedByAgentId ? ([["Written by agent", <IdChip key="ag" id={item.provenance.producedByAgentId} />]] as Array<[string, ReactNode]>) : []),
                ] as Array<[string, ReactNode]>)
              : ([
                  ["Agent", <IdChip key="a" id={item.agentId} />],
                  ["Written by", item.provenance.createdByUserId ? <IdChip key="u" id={item.provenance.createdByUserId} /> : "—"],
                ] as Array<[string, ReactNode]>)),
          ]}
        />
        <section aria-label="Stored text">
          <h3>Stored text</h3>
          <CodeBlock maxHeight="16rem">{item.content}</CodeBlock>
        </section>
      </div>
      <DrawerActions>
        <Button
          aria-disabled={act.busy || item.expired || undefined}
          title={item.expired ? "Already expired" : undefined}
          onClick={() => !act.busy && !item.expired && setConfirm("expire")}
        >
          Expire now
        </Button>
        <Button variant="danger" aria-disabled={act.busy || undefined} onClick={() => !act.busy && setConfirm("purge")}>
          Delete
        </Button>
      </DrawerActions>
      <ConfirmModal
        open={confirm === "expire"}
        title="Expire this item now?"
        body={<p>No agent reads it from now on. It stays visible in history until the expiry sweep deletes it. This is recorded in the audit trail.</p>}
        confirmLabel="Expire now"
        focusCancel
        onConfirm={() => void run("expire")}
        onCancel={() => setConfirm(null)}
      />
      <ConfirmModal
        open={confirm === "purge"}
        title="Delete this item?"
        body={
          <>
            <p>
              It is deleted and cannot be recovered.
              {isContext && item.accepted ? " Older revisions of the same key are expired with it, so none takes its place." : ""}
            </p>
            <p>You will be asked to confirm it is you. It is refused while an open incident covers the agent.</p>
          </>
        }
        confirmLabel="Delete"
        danger
        focusCancel
        onConfirm={() => void run("purge")}
        onCancel={() => setConfirm(null)}
      />
    </DetailDrawer>
  );
}
