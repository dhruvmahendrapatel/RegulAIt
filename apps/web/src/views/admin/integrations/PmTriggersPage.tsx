/**
 * ADR-0356 (lane N-PM): the work handed to RegulAIt from one PM connection (`GET /v1/pm/triggers`). Task: an admin
 * checks whether an item assigned to, or mentioning, the agent started a governed workflow, why one did not, and what
 * the item itself has been told (including that a cancelled workflow is undoing its steps).
 *
 * Read only: the hand-over and the write-back run on the server. Newest first, paged by the server's keyset cursor.
 */
import { Link, useParams } from "react-router-dom";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { ago, fmtAt } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { Badge, Button, Card, EmptyState, IdChip, Table } from "../../../ui/kit";
import {
  MECHANISM_LABEL,
  TRIGGER_STATE_LABEL,
  TRIGGER_STATE_TONE,
  mirrorNextText,
  mirrorStateLabel,
  mirrorStateTone,
  outcomeCodeLabel,
  triggersQuery,
  type PmTrigger,
  type PmTriggersPage,
} from "./pmTriggersModel";
import v from "../../views.module.css";

export default function PmTriggersPage() {
  const { name = "" } = useParams();
  const list = useInfiniteQuery({
    queryKey: ["admin", "pm-triggers", name],
    queryFn: ({ pageParam }) => api.get<PmTriggersPage>(`/v1/pm/triggers?${triggersQuery(name, pageParam)}`),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.nextBefore ?? undefined,
  });
  const rows = list.data?.pages.flatMap((p) => p.triggers);

  return (
    <>
      <PageHeader
        title={`Work triggers: ${name}`}
        crumbs={["PM connections"]}
        sub={<Link to="/admin/pm-connections">Back to PM connections</Link>}
        info={
          <p>
            Each row is a work item someone handed to the RegulAIt agent in the PM tool, by assigning it to the agent, mentioning
            the agent, or an automation rule. RegulAIt starts the assigned governed workflow as that person, or says on the item
            why it did not, and then keeps the item told of the workflow&apos;s progress.
          </p>
        }
      />
      <Card flush title="Hand-overs" count={rows?.length} countIsLimit={list.hasNextPage}>
        <Table<PmTrigger>
          rows={rows}
          loading={list.isLoading}
          error={list.error}
          onRetry={() => void list.refetch()}
          rowKey={(t) => t.id}
          empty={
            <EmptyState
              title="Nothing handed over yet"
              body="When someone assigns a work item to the RegulAIt agent, or mentions it, the hand-over appears here. Work triggers are off until they are turned on for this connection."
            />
          }
          columns={[
            {
              key: "received",
              header: "Received",
              render: (t) => (
                <>
                  {fmtAt(t.createdAt)}
                  <div className={v.faint}>{MECHANISM_LABEL[t.mechanism] ?? t.mechanism}</div>
                </>
              ),
            },
            { key: "item", header: "Work item", render: (t) => <span className={v.mono}>{t.externalId}</span> },
            {
              key: "state",
              header: "Hand-over",
              render: (t) => (
                <>
                  <Badge tone={TRIGGER_STATE_TONE[t.state] ?? "neutral"}>{TRIGGER_STATE_LABEL[t.state] ?? t.state}</Badge>
                  {t.outcomeDetail ? <div className={v.hint}>{t.outcomeDetail}</div> : null}
                  {t.outcomeCode ? <div className={`${v.faint} ${v.mono}`}>{outcomeCodeLabel(t.outcomeCode)}</div> : null}
                </>
              ),
            },
            {
              key: "told",
              header: "What the item was told",
              render: (t) =>
                t.itemMirror ? (
                  <>
                    <Badge tone={mirrorStateTone(t.itemMirror.state)}>{mirrorStateLabel(t.itemMirror.state)}</Badge>
                    <div className={v.faint}>{mirrorNextText(t.itemMirror)}</div>
                  </>
                ) : (
                  <span className={v.faint}>Nothing yet</span>
                ),
            },
            {
              key: "workflow",
              header: "Workflow",
              render: (t) =>
                t.instanceId ? (
                  <>
                    <Link to={`/workflows/${encodeURIComponent(t.instanceId)}`} aria-label={`Open the workflow for work item ${t.externalId}`}>
                      Open the workflow
                    </Link>
                    <div>
                      <IdChip id={t.instanceId} />
                    </div>
                  </>
                ) : (
                  <span className={v.faint}>None started</span>
                ),
            },
            { key: "updated", header: "Last change", render: (t) => ago(t.updatedAt) },
          ]}
        />
        {list.hasNextPage ? (
          <div className={v.row}>
            <Button aria-disabled={list.isFetchingNextPage || undefined} onClick={() => !list.isFetchingNextPage && void list.fetchNextPage()}>
              {list.isFetchingNextPage ? "Loading…" : "Load more hand-overs"}
            </Button>
          </div>
        ) : null}
      </Card>
    </>
  );
}
