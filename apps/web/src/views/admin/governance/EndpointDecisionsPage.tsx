/**
 * ADR-0310 addendum (lane E1) — Endpoint decisions: what the endpoint agent's hook decided on employee machines.
 *
 *  - Coding sessions: each session the hook saw, with its allow / deny / ask counts, and permission-bypass sessions
 *    flagged (--dangerously-skip-permissions, --yolo). An agent that does not report its mode reads "Not reported",
 *    never "safe" (ADR-0180).
 *  - Managed files: per device user, the latest state of each managed settings and hook file, and whether it changed
 *    or lost its hook. Restoring a changed file is a later step (it needs admin approval), so this page only reports.
 *
 * Both tabs use the shared list control (server-side sort, filter and paging, Excel download). Devices are
 * pseudonymous (ADR-0195): no name, tool argument, command or path is shown.
 */
import { useMemo, useState } from "react";
import { PageHeader } from "../../../shell/AppShell";
import { fmtDateTime } from "../../../api/format";
import { DataList } from "../../../ui/DataList";
import { Badge, Card, EmptyState, Field, Select, TabPanel, Tabs } from "../../../ui/kit";
import v from "../../views.module.css";
import {
  AGENT_LABEL,
  FILE_STATUS_LABEL,
  FILE_STATUS_TONE,
  HOOK_AGENTS,
  bundleMatchText,
  bypassBadge,
  filesNeedingAttention,
  findingsText,
  type BypassFilter,
  type CodingSessionRow,
  type ManagedFilesRow,
} from "./endpointDecisionsModel";

const TABS = [
  { id: "sessions", label: "Coding sessions" },
  { id: "tamper", label: "Managed files" },
];

export default function EndpointDecisionsPage() {
  const [tab, setTab] = useState("sessions");
  return (
    <>
      <PageHeader
        title="Endpoint decisions"
        sub="What the endpoint hook decided on employee machines, and whether the files that hold those rules were changed."
        info={
          <p>
            The endpoint agent decides on the device and reports each decision as a signed batch. Sessions are grouped by a
            device-keyed hash of the vendor's session id; no command, path or prompt is ever sent. Tamper is measured from
            what each device reports: a device that stops reporting shows its last state.
          </p>
        }
      />
      <Tabs idPrefix="endpoint-decisions" tabs={TABS} active={tab} onChange={setTab} />
      <TabPanel idPrefix="endpoint-decisions" id="sessions" active={tab} lazy>
        <SessionsCard />
      </TabPanel>
      <TabPanel idPrefix="endpoint-decisions" id="tamper" active={tab} lazy>
        <ManagedFilesCard />
      </TabPanel>
    </>
  );
}

function SessionsCard() {
  const [bypass, setBypass] = useState<BypassFilter>("");
  const [agent, setAgent] = useState("");
  const filters = useMemo(() => ({ ...(bypass ? { bypass } : {}), ...(agent ? { agent } : {}) }), [bypass, agent]);
  return (
    <Card title="Coding sessions" contain>
      <div className={v.row}>
        <Field label="Permission bypass">
          <Select value={bypass} onChange={(e) => setBypass(e.target.value as BypassFilter)}>
            <option value="">All sessions</option>
            <option value="true">Bypass sessions only</option>
            <option value="false">Prompts on (agents that report a mode)</option>
          </Select>
        </Field>
        <Field label="Agent">
          <Select value={agent} onChange={(e) => setAgent(e.target.value)}>
            <option value="">All agents</option>
            {HOOK_AGENTS.map((a) => (
              <option key={a} value={a}>
                {AGENT_LABEL[a]}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <DataList<CodingSessionRow>
        listId="endpoint-coding-sessions"
        noun="sessions"
        endpoint="/v1/endpoint-decisions/sessions"
        exportPath="/v1/endpoint-decisions/sessions/export.xlsx"
        queryKey={["admin", "endpoint-decisions", "sessions"]}
        legacyKey="items"
        filters={filters}
        defaultSort={{ key: "lastSeen", dir: "desc" }}
        rowKey={(r) => r.id}
        columns={[
          { key: "agent", header: "Agent", main: true, sortable: true, render: (r) => AGENT_LABEL[r.agent] ?? r.agent },
          { key: "device", header: "Device", main: true, render: (r) => <span className={v.mono}>{r.device.pseudonym}</span> },
          {
            key: "bypass",
            header: "Permission mode",
            main: true,
            required: "A permission bypass is a warning, so it is always shown",
            render: (r) => {
              const b = bypassBadge(r);
              return (
                <Badge tone={b.tone} title={b.title}>
                  {b.label}
                </Badge>
              );
            },
          },
          { key: "decisions", header: "Decisions", main: true, sortable: true, align: "right", render: (r) => r.counts.decisions },
          { key: "denies", header: "Denies", main: true, sortable: true, align: "right", render: (r) => r.counts.denies },
          { key: "asks", header: "Asks", align: "right", render: (r) => r.counts.asks },
          { key: "audit", header: "Would deny / ask", align: "right", render: (r) => `${r.counts.wouldDenies} / ${r.counts.wouldAsks}` },
          { key: "lastSeen", header: "Last seen", main: true, sortable: true, render: (r) => fmtDateTime(r.lastSeenAt) },
          { key: "firstSeen", header: "First seen", sortable: true, render: (r) => fmtDateTime(r.firstSeenAt) },
        ]}
        empty={
          <EmptyState
            title={bypass || agent ? "No session matches these filters" : "No coding session reported yet"}
            body="Sessions appear once an enrolled device's endpoint hook uploads its first batch of decisions."
          />
        }
      />
    </Card>
  );
}

function ManagedFilesCard() {
  return (
    <Card title="Managed files" contain>
      <DataList<ManagedFilesRow>
        listId="endpoint-managed-files"
        noun="devices"
        endpoint="/v1/endpoint-decisions/tamper"
        exportPath="/v1/endpoint-decisions/tamper/export.xlsx"
        queryKey={["admin", "endpoint-decisions", "tamper"]}
        legacyKey="items"
        defaultSort={{ key: "registered", dir: "desc" }}
        rowKey={(r) => r.identityId}
        columns={[
          { key: "device", header: "Device", main: true, render: (r) => <span className={v.mono}>{r.device.pseudonym}</span> },
          { key: "user", header: "Device user", main: true, render: (r) => <span className={v.mono}>{r.device.userPseudonym}</span> },
          {
            key: "findings",
            header: "Findings",
            main: true,
            required: "A changed or weakened file is a warning, so it is always shown",
            render: (r) => <Badge tone={r.findings ? "danger" : "ok"}>{findingsText(r.findings)}</Badge>,
          },
          {
            key: "files",
            header: "Files",
            main: true,
            render: (r) => (
              <ul className={v.stack} aria-label="Managed files">
                {r.files.map((f) => (
                  <li key={f.file}>
                    <span className={v.mono}>{f.file}</span>{" "}
                    <Badge tone={FILE_STATUS_TONE[f.status] ?? "neutral"}>{FILE_STATUS_LABEL[f.status] ?? f.status}</Badge>
                    {f.finding && f.bundleMatch !== undefined ? <span className={v.faint}> {bundleMatchText(f.bundleMatch)}</span> : null}
                    {f.lastSeenAt ? <span className={v.faint}> · last reported {fmtDateTime(f.lastSeenAt)}</span> : null}
                  </li>
                ))}
              </ul>
            ),
          },
          {
            key: "attention",
            header: "Needs attention",
            render: (r) => {
              const bad = filesNeedingAttention(r.files);
              return bad.length ? bad.map((f) => f.file).join(", ") : "—";
            },
          },
        ]}
        empty={
          <EmptyState
            title="No managed file reported yet"
            body="A device appears here once its endpoint agent reports the state of the managed settings and hook files."
          />
        }
      />
    </Card>
  );
}
