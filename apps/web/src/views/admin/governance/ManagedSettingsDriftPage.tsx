/**
 * ADR-0310 slice 2 (lane E1) — Managed-settings drift: MCP servers configured on enrolled devices outside the exported
 * managed allowlist. A bundle names only gateway URLs, so any other enabled server in a managed vendor's config means
 * the managed settings are not applied on that device, or the client does not enforce them.
 *
 * Honest about what is measured (ADR-0180): a vendor whose config files the endpoint agent does not read shows
 * "Unknown", never zero, and the headline never says "no drift" unless every vendor is measured. Drift is per device
 * and identity (ADR-0195), never per named user. Read-only.
 */
import { useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { fmtDateTime } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { Badge, Button, Card, EmptyState, Field, Select, SkeletonBlock, Table } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import v from "../../views.module.css";
import {
  COVERAGE_LABEL,
  COVERAGE_TONE,
  DRIFT_VENDORS,
  NO_DRIFT_FILTERS,
  VENDOR_LABEL,
  driftCountText,
  driftHeadline,
  driftUrl,
  riskLabel,
  type DriftFilters,
  type DriftItem,
  type DriftPage,
} from "./managedSettingsDriftModel";

export default function ManagedSettingsDriftPage() {
  const [f, setF] = useState<DriftFilters>(NO_DRIFT_FILTERS);
  const list = useInfiniteQuery({
    queryKey: ["admin", "managed-settings", "drift", f],
    queryFn: ({ pageParam }) => api.get<DriftPage>(driftUrl(f, pageParam)),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.nextCursor ?? undefined,
    retry: false,
  });
  const first = list.data?.pages[0];
  const rows = list.data?.pages.flatMap((p) => p.items);
  const filtered = f.vendor !== "" || !!f.deviceId;
  return (
    <>
      <PageHeader
        title="Managed-settings drift"
        sub="MCP servers on employee machines that sit outside the exported managed allowlist."
        info={
          <p>
            Drift is measured against the latest exported managed-settings bundle. A bundle allows only this gateway, so
            another enabled MCP server in a managed tool's config means the managed settings are not applied on that device,
            or the tool does not enforce them. A tool whose config files the endpoint agent does not read is shown as
            unknown, not zero.
          </p>
        }
      />
      <div className={v.stack} data-testid="managed-drift">
        <RefusalNotice error={list.error} />
        {first ? (
          <Card title="Summary" contain>
            <p data-testid="drift-headline">{driftHeadline(first.summary)}</p>
            <p className={v.faint}>{first.coverageNote}</p>
            <p className={v.faint}>
              Measured against the bundle exported {fmtDateTime(first.latestBundle.createdAt)}; this gateway is{" "}
              <span className={v.mono}>{first.gatewayHost}</span>.
            </p>
            <Table<DriftPage["coverage"][number]>
              rows={first.coverage}
              rowKey={(c) => c.vendor}
              columns={[
                { key: "vendor", header: "Tool", render: (c) => VENDOR_LABEL[c.vendor] ?? c.vendor },
                { key: "status", header: "Config files read", render: (c) => <Badge tone={COVERAGE_TONE[c.status]}>{COVERAGE_LABEL[c.status]}</Badge> },
                { key: "drift", header: "Servers outside the allowlist", align: "right", render: (c) => driftCountText(c) },
              ]}
            />
          </Card>
        ) : list.isPending ? (
          <SkeletonBlock lines={3} />
        ) : null}
        <Card title="Servers outside the allowlist">
          <div className={v.row}>
            <Field label="Tool">
              <Select value={f.vendor} onChange={(e) => setF({ ...f, vendor: e.target.value as DriftFilters["vendor"] })}>
                <option value="">All tools</option>
                {DRIFT_VENDORS.map((x) => (
                  <option key={x} value={x}>
                    {VENDOR_LABEL[x]}
                  </option>
                ))}
              </Select>
            </Field>
            {f.deviceId && (
              <Button size="sm" onClick={() => setF({ ...f, deviceId: null })}>
                Show every device
              </Button>
            )}
          </div>
          <Table<DriftItem>
            rows={rows}
            rowKey={(r) => r.id}
            loading={list.isPending}
            error={list.error}
            onRetry={() => void list.refetch()}
            empty={
              <EmptyState
                title={filtered ? "No drift matches these filters" : "No drift reported"}
                body={filtered ? undefined : "No enabled MCP server outside the gateway was reported in a managed tool's config."}
              />
            }
            columns={[
              {
                key: "server",
                header: "Server",
                render: (r) => (
                  <>
                    <strong>{r.serverName}</strong>
                    <div className={v.faint}>{r.transport}</div>
                    <div className={v.mono}>{r.identity.value}</div>
                  </>
                ),
              },
              { key: "vendor", header: "Tool", render: (r) => (r.vendor ? VENDOR_LABEL[r.vendor] : "—") },
              {
                key: "device",
                header: "Device",
                render: (r) => (
                  <Button size="sm" aria-label={`Only device ${r.devicePseudonym}`} onClick={() => setF({ ...f, deviceId: r.deviceId })}>
                    <span className={v.mono}>{r.devicePseudonym}</span>
                  </Button>
                ),
              },
              { key: "config", header: "Config file", render: (r) => <span className={v.mono}>{r.config.path}</span> },
              {
                key: "risk",
                header: "Flags",
                render: (r) =>
                  r.risks.length || r.secretTypes.length ? (
                    <>
                      {r.risks.map((x) => (
                        <Badge key={x} tone="warn">
                          {riskLabel(x)}
                        </Badge>
                      ))}
                      {r.secretTypes.length ? <Badge tone="danger">Secret in config</Badge> : null}
                    </>
                  ) : (
                    "—"
                  ),
              },
              {
                key: "seen",
                header: "Last reported",
                render: (r) => (
                  <>
                    {fmtDateTime(r.lastSeenAt)}
                    {r.reportedAfterLatestExport ? <div className={v.faint}>After the latest export</div> : <div className={v.faint}>Before the latest export</div>}
                  </>
                ),
              },
            ]}
          />
          {list.hasNextPage && (
            <div>
              <Button disabled={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>
                {list.isFetchingNextPage ? "Loading…" : "Load more"}
              </Button>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
