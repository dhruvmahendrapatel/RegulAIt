/**
 * ADR-0360 (lane E41) — Endpoint fleet: staged agent update rollouts, per-group self-update, one-line enrolment and
 * each rollout's per-device update attempts, for one endpoint agent source.
 *
 *  - Self-update is OFF for every ADR-0350 device group until an admin turns it on (a fresh step-up; audited). A rollout
 *    can start or resume only when every stage's group has it on.
 *  - A rollout is planned over ordered device-group stages. Starting or resuming it is two people: one asks, a different
 *    admin decides with a fresh step-up. The screen offers only the transitions the gateway's declared lifecycle allows,
 *    and shows the gateway's own reason for the ones it refuses (ADR-0348).
 *  - The halt threshold (failed installs or rollbacks that stop a rollout) starts strict. Lowering it is free; raising it
 *    is a relaxation behind a step-up.
 *  - The enrolment command carries a single-use secret: it is shown once, kept only in this page's memory, and gone when
 *    the page is left or the panel is closed.
 *
 * Devices are pseudonymous (ADR-0195). Every write here is audited by the gateway.
 */
import { useState } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { fmtDateTime } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import {
  Badge,
  Button,
  Card,
  ConfirmModal,
  EmptyState,
  ErrorState,
  Field,
  Input,
  Select,
  SkeletonBlock,
  TabPanel,
  Table,
  Tabs,
} from "../../../ui/kit";
import { useToast } from "../../../ui/toast";
import { useAction } from "../adminKit";
import v from "../../views.module.css";
import {
  ATTEMPT_STATE_TONE,
  CONFIRM_EVENTS,
  ENROL_DEFAULT_MINUTES,
  ENROL_MAX_MINUTES,
  EVENT_LABEL,
  ROLLOUT_MAX_STAGES,
  ROLLOUT_STATE_LABEL,
  ROLLOUT_STATE_TONE,
  STAGE_STATE_LABEL,
  attemptTone,
  enrolProblems,
  humanState,
  pageUrl,
  rolloutProblems,
  stageSummary,
  thresholdChange,
  thresholdValid,
  visibleTransitions,
  type AdminEvent,
  type AgentSource,
  type Attempt,
  type DeviceGroup,
  type Enrolment,
  type FleetSettings,
  type Rollout,
} from "./endpointFleetModel";

const TABS = [
  { id: "rollouts", label: "Update rollouts" },
  { id: "groups", label: "Self-update by group" },
  { id: "enrol", label: "Enrol a device" },
];

interface Paged<T> {
  items: T[];
  nextCursor: string | null;
}

export default function EndpointFleetPage() {
  const [tab, setTab] = useState("rollouts");
  const [sourceId, setSourceId] = useState("");
  const sources = useQuery({
    queryKey: ["admin", "endpoint-fleet", "sources"],
    queryFn: () => api.get<{ sources: AgentSource[] }>("/v1/discovery/sources"),
  });
  const agentSources = (sources.data?.sources ?? []).filter(
    (s) => s.kind === "endpoint_agent",
  );
  const source = agentSources.find((s) => s.id === sourceId) ?? agentSources[0];

  return (
    <>
      <PageHeader
        title="Endpoint fleet"
        sub="Roll the endpoint agent out in stages, choose which device groups may self-update, and enrol one device at a time."
        info={
          <p>
            Self-update is off for every device group until you turn it on. A
            rollout moves through ordered device-group stages; a start or resume
            needs a second admin to approve it. The halt threshold stops a
            rollout when enough installs fail or roll back. Every change is
            audited.
          </p>
        }
      />
      {sources.isPending ? (
        <SkeletonBlock lines={3} />
      ) : sources.error ? (
        <ErrorState
          message="The discovery sources could not be read. Reload the page, or check that you are signed in as an admin."
          onRetry={() => void sources.refetch()}
        />
      ) : !source ? (
        <EmptyState
          title="No endpoint agent source yet"
          body="Add an endpoint agent source under Discovery sources first; its fleet is managed here."
        />
      ) : (
        <>
          {agentSources.length > 1 && (
            <Field label="Endpoint agent source">
              <Select
                value={source.id}
                onChange={(e) => setSourceId(e.target.value)}
              >
                {agentSources.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Tabs
            idPrefix="endpoint-fleet"
            tabs={TABS}
            active={tab}
            onChange={setTab}
          />
          <TabPanel idPrefix="endpoint-fleet" id="rollouts" active={tab} lazy>
            <RolloutsPanel source={source} />
          </TabPanel>
          <TabPanel idPrefix="endpoint-fleet" id="groups" active={tab} lazy>
            <GroupsPanel />
          </TabPanel>
          <TabPanel idPrefix="endpoint-fleet" id="enrol" active={tab} lazy>
            <EnrolPanel source={source} />
          </TabPanel>
        </>
      )}
    </>
  );
}

// ---- rollouts -------------------------------------------------------------------------------------------------------

function useDeviceGroups() {
  return useQuery({
    queryKey: ["admin", "endpoint-fleet", "groups"],
    queryFn: () =>
      api.get<{ items: DeviceGroup[] }>("/v1/endpoint-device-groups"),
  });
}

function RolloutsPanel({ source }: { source: AgentSource }) {
  const [selected, setSelected] = useState<string | null>(null);
  const list = useInfiniteQuery({
    queryKey: ["admin", "endpoint-fleet", "rollouts", source.id],
    queryFn: ({ pageParam }) =>
      api.get<Paged<Rollout>>(
        pageUrl(
          `/v1/discovery/sources/${source.id}/update-rollouts`,
          pageParam,
        ),
      ),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.nextCursor ?? undefined,
  });
  const rows = list.data?.pages.flatMap((p) => p.items);
  return (
    <div className={v.stack} data-testid="fleet-rollouts">
      <NewRolloutCard sourceId={source.id} onCreated={setSelected} />
      <Card title="Rollouts">
        <Table<Rollout>
          rows={rows}
          rowKey={(r) => r.id}
          loading={list.isPending}
          error={list.error}
          onRetry={() => void list.refetch()}
          onRowClick={(r) => setSelected(r.id)}
          rowLabel={(r) => `Open the rollout to ${r.targetVersion}`}
          empty={
            <EmptyState
              title="No rollout yet"
              body="Plan one above: choose a target version and the device groups, in order."
            />
          }
          columns={[
            {
              key: "version",
              header: "Target version",
              primary: true,
              render: (r) => <span className={v.mono}>{r.targetVersion}</span>,
            },
            {
              key: "state",
              header: "State",
              render: (r) => (
                <Badge tone={ROLLOUT_STATE_TONE[r.state] ?? "neutral"}>
                  {ROLLOUT_STATE_LABEL[r.state] ?? humanState(r.state)}
                </Badge>
              ),
            },
            {
              key: "stages",
              header: "Stages",
              render: (r) => stageSummary(r.stages),
            },
            {
              key: "halt",
              header: "Halt after",
              align: "right",
              render: (r) => `${r.haltThreshold.value} failed`,
            },
            {
              key: "created",
              header: "Created",
              render: (r) => fmtDateTime(r.createdAt),
            },
          ]}
        />
        {list.hasNextPage && (
          <div>
            <Button
              disabled={list.isFetchingNextPage}
              onClick={() => void list.fetchNextPage()}
            >
              {list.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          </div>
        )}
      </Card>
      {selected && (
        <RolloutDetail
          key={selected}
          rolloutId={selected}
          onClose={() => setSelected(null)}
        />
      )}
    </div>
  );
}

function NewRolloutCard({
  sourceId,
  onCreated,
}: {
  sourceId: string;
  onCreated: (id: string) => void;
}) {
  const act = useAction();
  const groups = useDeviceGroups();
  const [version, setVersion] = useState("");
  const [stages, setStages] = useState<string[]>([]);
  const [pick, setPick] = useState("");
  const all = groups.data?.items ?? [];
  const nameOf = (id: string) => all.find((g) => g.id === id)?.name ?? id;
  const problems = rolloutProblems(version, stages);
  const create = () =>
    void act.run(async () => {
      const out = await api.post<{ rollout: Rollout }>(
        `/v1/discovery/sources/${sourceId}/update-rollouts`,
        { targetVersion: version.trim(), stages },
      );
      setVersion("");
      setStages([]);
      onCreated(out.rollout.id);
      return `Rollout to ${out.rollout.targetVersion} planned. It is a draft until a start is requested and approved.`;
    });
  return (
    <Card title="Plan a rollout">
      <div className={v.stack}>
        <p className={v.faint}>
          One target version over ordered stages, one device group each. A
          device in several groups is offered the update by the first stage that
          holds it. Only one rollout per source can be open.
        </p>
        <div className={v.row}>
          <Field label="Target version" help="For example 1.4.2">
            <Input
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              inputMode="text"
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          <Field label="Add a stage">
            <Select
              value={pick}
              onChange={(e) => setPick(e.target.value)}
              disabled={groups.isPending || stages.length >= ROLLOUT_MAX_STAGES}
            >
              <option value="">
                {groups.isPending
                  ? "Loading…"
                  : groups.error
                    ? "Could not read the device groups"
                    : "Choose a device group"}
              </option>
              {all
                .filter((g) => !stages.includes(g.id))
                .map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
            </Select>
          </Field>
          <Field label=" ">
            <Button
              disabled={!pick}
              onClick={() => {
                setStages([...stages, pick]);
                setPick("");
              }}
            >
              Add stage
            </Button>
          </Field>
        </div>
        {stages.length > 0 && (
          <ol aria-label="Stages in order">
            {stages.map((id, i) => (
              <li key={id}>
                Stage {i + 1}: {nameOf(id)}{" "}
                <Button
                  size="sm"
                  aria-label={`Remove stage ${i + 1}, ${nameOf(id)}`}
                  onClick={() => setStages(stages.filter((x) => x !== id))}
                >
                  Remove
                </Button>
              </li>
            ))}
          </ol>
        )}
        {(version !== "" || stages.length > 0) && problems.length > 0 && (
          <ul className={v.faint} role="note">
            {problems.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        )}
        {act.error && (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        )}
        <div>
          <Button
            variant="primary"
            disabled={act.busy || problems.length > 0}
            onClick={create}
          >
            Plan rollout
          </Button>
        </div>
      </div>
    </Card>
  );
}

function RolloutDetail({
  rolloutId,
  onClose,
}: {
  rolloutId: string;
  onClose: () => void;
}) {
  const act = useAction();
  const q = useQuery({
    queryKey: ["admin", "endpoint-fleet", "rollout", rolloutId],
    queryFn: () =>
      api.get<{ rollout: Rollout }>(
        `/v1/discovery/update-rollouts/${rolloutId}`,
      ),
  });
  const [confirm, setConfirm] = useState<AdminEvent | null>(null);
  const r = q.data?.rollout;
  const send = (event: AdminEvent) =>
    void act.run(async () => {
      const out = await withStepUp((h) =>
        stepUpApi.post<{ rollout: Rollout }>(
          `/v1/discovery/update-rollouts/${rolloutId}/${event}`,
          {},
          h,
        ),
      );
      return `${EVENT_LABEL[event]}: the rollout is now ${(ROLLOUT_STATE_LABEL[out.rollout.state] ?? out.rollout.state).toLowerCase()}.`;
    });
  return (
    <Card
      title={r ? `Rollout to ${r.targetVersion}` : "Rollout"}
      actions={
        <Button size="sm" onClick={onClose}>
          Close
        </Button>
      }
    >
      {q.isPending ? (
        <SkeletonBlock lines={4} />
      ) : q.error || !r ? (
        <EmptyState
          title="Could not read this rollout"
          body="It may have been removed. Close this panel and open it again."
        />
      ) : (
        <div className={v.stack} data-testid="rollout-detail">
          <p>
            <Badge tone={ROLLOUT_STATE_TONE[r.state] ?? "neutral"}>
              {ROLLOUT_STATE_LABEL[r.state] ?? humanState(r.state)}
            </Badge>{" "}
            {r.approval.requestedBy ? (
              <span className={v.faint}>
                Requested{" "}
                {r.approval.requestedAt
                  ? fmtDateTime(r.approval.requestedAt)
                  : ""}
                ; a different admin must decide it.
              </span>
            ) : null}
          </p>
          <Table<Rollout["stages"][number]>
            rows={r.stages}
            rowKey={(s) => String(s.ordinal)}
            columns={[
              { key: "n", header: "Stage", render: (s) => s.ordinal },
              {
                key: "g",
                header: "Device group",
                render: (s) =>
                  s.groupId
                    ? s.groupName
                    : `${s.groupName} (deleted: offers the update to no device)`,
              },
              {
                key: "s",
                header: "State",
                render: (s) => (
                  <Badge
                    tone={
                      s.state === "active"
                        ? "primary"
                        : s.state === "done"
                          ? "ok"
                          : "neutral"
                    }
                  >
                    {STAGE_STATE_LABEL[s.state] ?? humanState(s.state)}
                  </Badge>
                ),
              },
              {
                key: "a",
                header: "Started",
                render: (s) => (s.startedAt ? fmtDateTime(s.startedAt) : "—"),
              },
              {
                key: "c",
                header: "Finished",
                render: (s) =>
                  s.completedAt ? fmtDateTime(s.completedAt) : "—",
              },
            ]}
          />
          <div className={v.row} role="group" aria-label="What can happen next">
            {visibleTransitions(r.lifecycle).map((t) => (
              <span key={t.event}>
                <Button
                  size="sm"
                  variant={t.event === "abort" ? "danger" : undefined}
                  disabled={act.busy || !t.allowed}
                  title={t.allowed ? t.summary : t.reason}
                  onClick={() =>
                    CONFIRM_EVENTS.includes(t.event)
                      ? setConfirm(t.event)
                      : send(t.event)
                  }
                >
                  {EVENT_LABEL[t.event]}
                </Button>
                {!t.allowed && t.reason ? (
                  <div className={v.faint}>{t.reason}</div>
                ) : null}
              </span>
            ))}
            {r.lifecycle.terminal && (
              <span className={v.faint}>
                This rollout is{" "}
                {(ROLLOUT_STATE_LABEL[r.state] ?? r.state).toLowerCase()};
                nothing more can happen to it.
              </span>
            )}
          </div>
          {act.error && (
            <div className={v.errLine} role="alert">
              {act.error}
            </div>
          )}
          {!r.lifecycle.terminal && <HaltThreshold rollout={r} />}
          <Attempts rolloutId={rolloutId} />
        </div>
      )}
      <ConfirmModal
        open={confirm !== null}
        title={confirm ? `${EVENT_LABEL[confirm]}?` : ""}
        body={
          confirm === "abort"
            ? "Aborting cancels the rollout for good. Devices already updated keep their version."
            : "Completing finishes the last stage and closes the rollout."
        }
        confirmLabel={confirm ? EVENT_LABEL[confirm] : "Confirm"}
        danger={confirm === "abort"}
        focusCancel
        onCancel={() => setConfirm(null)}
        onConfirm={() => {
          const e = confirm;
          setConfirm(null);
          if (e) send(e);
        }}
      />
    </Card>
  );
}

function HaltThreshold({ rollout }: { rollout: Rollout }) {
  const act = useAction();
  const { value, min, max, strict } = rollout.haltThreshold;
  const [draft, setDraft] = useState(String(value));
  const want = Number(draft);
  const valid = draft.trim() !== "" && thresholdValid(want, { min, max });
  const change = valid ? thresholdChange(value, want) : "same";
  const save = () =>
    void act.run(async () => {
      await withStepUp((h) =>
        stepUpApi.put(
          `/v1/discovery/update-rollouts/${rollout.id}/halt-threshold`,
          { haltThreshold: want },
          h,
        ),
      );
      return change === "loosen"
        ? `Halt threshold raised to ${want} (step-up confirmed, audited).`
        : `Halt threshold lowered to ${want}.`;
    });
  return (
    <div className={v.stack}>
      <div className={v.row}>
        <Field
          label="Halt after this many failed installs or rollbacks"
          help={`From ${min} to ${max}. The strict default is ${strict}; raising it asks you to confirm it is you.`}
          error={
            draft !== "" && !valid
              ? `Enter a whole number from ${min} to ${max}.`
              : null
          }
        >
          <Input
            type="number"
            min={min}
            max={max}
            step={1}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
          />
        </Field>
        <Field label=" ">
          <Button
            disabled={act.busy || !valid || change === "same"}
            onClick={save}
          >
            {change === "loosen" ? "Raise (asks you to confirm)" : "Save"}
          </Button>
        </Field>
      </div>
      {value !== strict && (
        <p className={v.faint}>
          This rollout is above the strict default of {strict}, so it tolerates
          more failures before it stops.
        </p>
      )}
    </div>
  );
}

function Attempts({ rolloutId }: { rolloutId: string }) {
  const list = useInfiniteQuery({
    queryKey: ["admin", "endpoint-fleet", "attempts", rolloutId],
    queryFn: ({ pageParam }) =>
      api.get<Paged<Attempt>>(
        pageUrl(
          `/v1/discovery/update-rollouts/${rolloutId}/attempts`,
          pageParam,
        ),
      ),
    initialPageParam: null as string | null,
    getNextPageParam: (p) => p.nextCursor ?? undefined,
  });
  const rows = list.data?.pages.flatMap((p) => p.items);
  return (
    <div className={v.stack}>
      <h3>Per-device attempts</h3>
      <Table<Attempt>
        rows={rows}
        rowKey={(a) => a.id}
        loading={list.isPending}
        error={list.error}
        onRetry={() => void list.refetch()}
        empty={
          <EmptyState
            title="No device has been offered the update yet"
            body="Attempts appear once a device is offered this version and reports back."
          />
        }
        columns={[
          {
            key: "device",
            header: "Device",
            render: (a) => (
              <span className={v.mono}>{a.deviceId.slice(0, 8)}</span>
            ),
          },
          {
            key: "state",
            header: "State",
            render: (a) => (
              <Badge tone={attemptTone(a.state)}>{humanState(a.state)}</Badge>
            ),
          },
          {
            key: "code",
            header: "Reported code",
            render: (a) =>
              a.code ? <span className={v.mono}>{a.code}</span> : "—",
          },
          {
            key: "from",
            header: "From",
            render: (a) => <span className={v.mono}>{a.fromVersion}</span>,
          },
          {
            key: "platform",
            header: "Platform",
            render: (a) => `${a.os}/${a.arch}`,
          },
          {
            key: "updated",
            header: "Updated",
            render: (a) => fmtDateTime(a.updatedAt),
          },
        ]}
      />
      {list.hasNextPage && (
        <div>
          <Button
            disabled={list.isFetchingNextPage}
            onClick={() => void list.fetchNextPage()}
          >
            {list.isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
    </div>
  );
}

// ---- self-update by device group ------------------------------------------------------------------------------------

function NewGroupCard() {
  const act = useAction();
  const [name, setName] = useState("");
  const clean = name.trim();
  const add = () =>
    void act.run(async () => {
      await api.post("/v1/endpoint-device-groups", { name: clean });
      setName("");
      return `Device group '${clean}' added. Add its devices and narrowing rules under Endpoint policy.`;
    });
  return (
    <Card title="Add a device group">
      <div className={v.row}>
        <Field
          label="Group name"
          help="A rollout stage is a device group"
          error={act.error}
        >
          <Input
            value={name}
            maxLength={120}
            onChange={(e) => setName(e.target.value)}
            autoComplete="off"
          />
        </Field>
        <Field label=" ">
          <Button disabled={act.busy || clean === ""} onClick={add}>
            Add group
          </Button>
        </Field>
      </div>
    </Card>
  );
}

function GroupsPanel() {
  const groups = useDeviceGroups();
  const rows = groups.data?.items;
  return (
    <div className={v.stack}>
      <NewGroupCard />
      <Card title="Self-update by device group">
        <p className={v.faint}>
          Off for every group until you turn it on. Turning it on asks you to
          confirm it is you and is audited; turning it off is immediate.
        </p>
        <Table<DeviceGroup>
          rows={rows}
          rowKey={(g) => g.id}
          loading={groups.isPending}
          error={groups.error}
          onRetry={() => void groups.refetch()}
          empty={
            <EmptyState
              title="No device groups yet"
              body="Add a device group above first; a rollout stage is a device group."
            />
          }
          columns={[
            {
              key: "name",
              header: "Device group",
              primary: true,
              render: (g) => g.name,
            },
            {
              key: "devices",
              header: "Devices",
              align: "right",
              render: (g) => g.deviceIds.length,
            },
            {
              key: "self",
              header: "Self-update",
              render: (g) => <GroupSetting group={g} />,
            },
          ]}
        />
      </Card>
    </div>
  );
}

function GroupSetting({ group }: { group: DeviceGroup }) {
  const act = useAction();
  const [confirmOff, setConfirmOff] = useState(false);
  const q = useQuery({
    queryKey: ["admin", "endpoint-fleet", "group-settings", group.id],
    queryFn: () =>
      api.get<FleetSettings>(
        `/v1/endpoint-device-groups/${group.id}/fleet-settings`,
      ),
  });
  if (q.isPending) return <span className={v.faint}>Loading…</span>;
  if (q.error || !q.data)
    return <span className={v.faint}>Could not read</span>;
  const on = q.data.selfUpdate;
  const set = (selfUpdate: boolean) =>
    void act.run(async () => {
      await withStepUp((h) =>
        stepUpApi.put(
          `/v1/endpoint-device-groups/${group.id}/fleet-settings`,
          { selfUpdate },
          h,
        ),
      );
      return selfUpdate
        ? `Self-update is on for ${group.name} (step-up confirmed, audited).`
        : `Self-update is off for ${group.name}.`;
    });
  return (
    <span className={v.row}>
      <Badge tone={on ? "warn" : "ok"}>{on ? "On" : "Off"}</Badge>
      {on ? (
        <Button
          size="sm"
          disabled={act.busy}
          aria-label={`Turn self-update off for ${group.name}`}
          onClick={() => setConfirmOff(true)}
        >
          Turn off
        </Button>
      ) : (
        <Button
          size="sm"
          disabled={act.busy}
          aria-label={`Turn self-update on for ${group.name} (asks you to confirm)`}
          onClick={() => set(true)}
        >
          Turn on
        </Button>
      )}
      <ConfirmModal
        open={confirmOff}
        title={`Turn self-update off for ${group.name}?`}
        body="Devices in this group stop being offered updates at once. A running rollout that includes this group cannot start or resume until it is back on."
        confirmLabel="Turn off"
        focusCancel
        onCancel={() => setConfirmOff(false)}
        onConfirm={() => {
          setConfirmOff(false);
          set(false);
        }}
      />
    </span>
  );
}

// ---- one-line enrolment ---------------------------------------------------------------------------------------------

function EnrolPanel({ source }: { source: AgentSource }) {
  const act = useAction();
  const { toast } = useToast();
  const groups = useDeviceGroups();
  const [label, setLabel] = useState("");
  const [minutes, setMinutes] = useState(String(ENROL_DEFAULT_MINUTES));
  const [groupId, setGroupId] = useState("");
  // the secret lives in this component's state only: never in the query cache, storage or the URL
  const [issued, setIssued] = useState<Enrolment | null>(null);
  const problems = enrolProblems(label, Number(minutes));
  const issue = () =>
    void act.run(async () => {
      const out = await api.post<Enrolment>(
        `/v1/discovery/sources/${source.id}/one-line-enrolments`,
        {
          label: label.trim(),
          expiresInMinutes: Number(minutes),
          ...(groupId ? { deviceGroupId: groupId } : {}),
        },
      );
      setIssued(out);
      setLabel("");
      return "Enrolment command issued. It is shown once.";
    });
  const copy = async () => {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(issued.enrolment.command);
      toast("Command copied.", "success");
    } catch {
      toast(
        "The clipboard is not available here. Select the command and copy it yourself.",
        "error",
      );
    }
  };
  return (
    <div className={v.stack}>
      <Card title="Enrol one device">
        {!source.enabled ? (
          <EmptyState
            title="This source is off"
            body="Turn the source on first (that asks you to confirm it is you, and is audited), then issue an enrolment."
          />
        ) : (
          <div className={v.stack}>
            <p className={v.faint}>
              Issues a single-use command for one device, valid for a short
              time. Paste it as root on the device. The secret is shown once and
              is never stored in readable form.
            </p>
            <div className={v.row}>
              <Field label="Label" help="Who or what this enrolment is for">
                <Input
                  value={label}
                  maxLength={100}
                  onChange={(e) => setLabel(e.target.value)}
                  autoComplete="off"
                />
              </Field>
              <Field
                label="Valid for (minutes)"
                help={`1 to ${ENROL_MAX_MINUTES}`}
              >
                <Input
                  type="number"
                  min={1}
                  max={ENROL_MAX_MINUTES}
                  step={1}
                  value={minutes}
                  onChange={(e) => setMinutes(e.target.value)}
                />
              </Field>
              <Field
                label="Place the device in a group (optional)"
                help="A group only narrows what a device may do"
              >
                <Select
                  value={groupId}
                  onChange={(e) => setGroupId(e.target.value)}
                >
                  <option value="">No group</option>
                  {(groups.data?.items ?? []).map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </Select>
              </Field>
            </div>
            {label !== "" && problems.length > 0 && (
              <ul className={v.faint} role="note">
                {problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            )}
            {act.error && (
              <div className={v.errLine} role="alert">
                {act.error}
              </div>
            )}
            <div>
              <Button
                variant="primary"
                disabled={act.busy || problems.length > 0}
                onClick={issue}
              >
                Issue enrolment command
              </Button>
            </div>
          </div>
        )}
      </Card>
      {issued && (
        <Card
          title={`Enrolment command: ${issued.token.label}`}
          actions={
            <Button size="sm" onClick={() => setIssued(null)}>
              Done, hide it
            </Button>
          }
        >
          <div className={v.stack} data-testid="enrol-issued">
            <p role="note">
              <Badge tone="warn">Shown once</Badge> This command carries a
              single-use secret. It expires{" "}
              {fmtDateTime(issued.enrolment.expiresAt)}. Leaving this page or
              closing this panel removes it; issue another if you lose it.
            </p>
            <pre className={v.mono} tabIndex={0} aria-label="Enrolment command">
              {issued.enrolment.command}
            </pre>
            <div>
              <Button onClick={() => void copy()}>Copy command</Button>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}
