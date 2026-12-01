/**
 * ADR-0361 — AI SaaS monitoring: reading the conversations in your own AI SaaS tenants through each vendor's
 * compliance export, read-only.
 *
 *  - The policy: monitoring on or off (off by default; turning it on is a step-up) and whether a redacted copy of
 *    scanned text is kept (also a step-up). Refused while the deployment is air-gapped.
 *  - The connectors: one per vendor tenant, added switched off. Each opens its own page for credentials, runs and
 *    what was found.
 *
 * Every write names a reason (kept in the audit trail) and goes through the step-up prompt where the gateway asks.
 */
import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { ago, plural } from "../../../api/format";
import { PageHeader } from "../../../shell/AppShell";
import { api as stepUpApi, withStepUp } from "../../../stepup/stepUp";
import { Badge, Button, Card, EmptyState, Field, Input, Select, Switch, Table } from "../../../ui/kit";
import { RefusalNotice } from "../../../ui/RefusalNotice";
import { QueryGate, useAction, useComplianceProfiles } from "../adminKit";
import { ConfigFields, ReasonModal } from "./AiSaasParts";
import {
  AI_SAAS_CONTENT_CAPTURE_MODES,
  AI_SAAS_VENDORS,
  CAPTURE_LABEL,
  EMPTY_CONFIG_FORM,
  POSTURE_LABEL,
  POSTURE_TONE,
  configFormProblem,
  configFromForm,
  scopeSummary,
  vendorLabels,
  type AiSaasVendor,
  type ConfigForm,
  type ConnectorView,
  type ContentCapture,
  type PostureResponse,
} from "./aiSaasModel";
import v from "../../views.module.css";

export const POSTURE_KEY = ["admin", "ai-saas", "posture"] as const;
export const connectorPath = (id: string) => `/admin/ai-saas-monitoring/${id}`;

export default function AiSaasMonitoringPage() {
  const q = useQuery({ queryKey: POSTURE_KEY, queryFn: () => api.get<PostureResponse>("/v1/ai-saas-monitoring") });
  const [adding, setAdding] = useState(false);
  const d = q.data;
  return (
    <>
      <PageHeader
        title="AI SaaS monitoring"
        sub="Read the conversations in your own AI SaaS tenants, and see what sensitive content they hold."
        info={
          <>
            <p>{d?.statement ?? "Monitoring is read-only and goes only to your own vendor tenants."}</p>
            <p>
              Each connector reads one tenant through the vendor's documented compliance export, with a credential that can
              only read. Everything is off until you turn it on, and every change asks you to confirm it is you and to give a
              reason.
            </p>
          </>
        }
        actions={
          <Button variant="primary" onClick={() => setAdding(true)} disabled={!d}>
            Add connector
          </Button>
        }
      />
      <div className={v.stack}>
        <QueryGate query={q}>
          {d ? (
            <>
              <PolicyCard posture={d} />
              <ConnectorsCard posture={d} onAdd={() => setAdding(true)} />
              <AddConnectorModal open={adding} onClose={() => setAdding(false)} posture={d} />
            </>
          ) : null}
        </QueryGate>
      </div>
    </>
  );
}

// ---- the policy -------------------------------------------------------------------------------------------------------

type PolicyChange = { enabled: boolean; contentCapture: ContentCapture };

function PolicyCard({ posture }: { posture: PostureResponse }) {
  const { policy } = posture;
  const act = useAction();
  const [change, setChange] = useState<PolicyChange | null>(null);
  const air = policy.airGapped;
  const save = (reason: string) =>
    void act
      .run(() => withStepUp((h) => stepUpApi.put("/v1/ai-saas-monitoring/policy", { ...change, reason }, h)), "Policy saved")
      .then((ok) => ok && setChange(null));
  const titleFor = (c: PolicyChange) =>
    c.enabled !== policy.enabled ? (c.enabled ? "Turn AI SaaS monitoring on" : "Turn AI SaaS monitoring off") : "Change what is kept";
  return (
    <Card title="Policy" info={<p>Monitoring is off until an administrator turns it on. A scanned message is read in memory and not kept unless you choose to keep a redacted copy.</p>}>
      <div className={v.stack}>
        {air ? (
          <p className={v.hint} role="status">
            This deployment is air-gapped, so monitoring cannot be turned on: it would have to call a vendor over the internet.
          </p>
        ) : null}
        <div className={v.row}>
          <Switch
            checked={policy.enabled}
            label="Monitor AI SaaS conversations"
            disabled={air && !policy.enabled}
            describedBy="ai-saas-policy-state"
            onChange={(next) => setChange({ enabled: next, contentCapture: policy.contentCapture })}
          />
          <span id="ai-saas-policy-state">
            Monitoring is <strong>{policy.enabled ? "on" : "off"}</strong>.
          </span>
        </div>
        <Field label="Message text" help="Redacted means the sensitive parts are masked before the copy is sealed. Keeping it is a step-up.">
          <Select
            value={policy.contentCapture}
            disabled={air && policy.contentCapture === "none"}
            onChange={(e) => setChange({ enabled: policy.enabled, contentCapture: e.target.value as ContentCapture })}
          >
            {AI_SAAS_CONTENT_CAPTURE_MODES.map((m) => (
              <option key={m} value={m}>
                {CAPTURE_LABEL[m]}
              </option>
            ))}
          </Select>
        </Field>
        <div>
          <Link to="/admin/ai-saas-monitoring/remediation">Set up conversation deletion</Link>
        </div>
        <RefusalNotice guidance={act.guidance} />
        {!change && act.error ? (
          <div className={v.errLine} role="alert">
            {act.error}
          </div>
        ) : null}
      </div>
      <ReasonModal
        open={change !== null}
        title={change ? titleFor(change) : ""}
        confirmLabel="Save policy"
        busy={act.busy}
        error={act.error}
        danger={change ? !change.enabled && policy.enabled : false}
        intro={
          change ? (
            <p>
              Monitoring will be <strong>{change.enabled ? "on" : "off"}</strong> and message text will be{" "}
              <strong>{change.contentCapture === "redacted" ? "kept as a redacted copy" : "scanned in memory only"}</strong>.
              {change.enabled && !policy.enabled ? " Turning it on asks you to verify it is you." : ""}
            </p>
          ) : null
        }
        onConfirm={save}
        onCancel={() => {
          act.setError(null);
          setChange(null);
        }}
      />
    </Card>
  );
}

// ---- the connectors ---------------------------------------------------------------------------------------------------

function ConnectorsCard({ posture, onAdd }: { posture: PostureResponse; onAdd: () => void }) {
  const { connectors } = posture;
  const vendor = vendorLabels(posture.catalogue);
  return (
    <Card title="Connectors" count={connectors.length} countNoun={["connector", "connectors"]}>
      {!posture.policy.enabled && connectors.length > 0 ? (
        <p className={v.hint}>Monitoring is off, so no connector runs even if it is switched on.</p>
      ) : null}
      <Table<ConnectorView>
        rows={connectors}
        rowKey={(c) => c.id}
        rowHref={(c) => connectorPath(c.id)}
        empty={
          <EmptyState
            title="No connector yet"
            body="Add one for each vendor tenant you want read. It starts switched off, with no credential."
            action={<Button onClick={onAdd}>Add connector</Button>}
          />
        }
        columns={[
          {
            key: "name",
            header: "Connector",
            render: (c) => (
              <>
                {c.name}
                <div className={v.faint}>{vendor(c.vendor)}</div>
              </>
            ),
          },
          { key: "state", header: "State", render: (c) => <Badge tone={c.enabled ? "ok" : "neutral"}>{c.enabled ? "On" : "Off"}</Badge> },
          { key: "reads", header: "Reads", render: (c) => scopeSummary(c.vendor, c.config) },
          {
            key: "cred",
            header: "Credential",
            render: (c) => (c.credential ? <Badge tone={POSTURE_TONE[c.credential.scopePosture]}>{POSTURE_LABEL[c.credential.scopePosture]}</Badge> : <span className={v.faint}>None stored</span>),
          },
          { key: "through", header: "Read up to", render: (c) => (c.monitoredThrough ? ago(c.monitoredThrough) : "—") },
        ]}
      />
    </Card>
  );
}

// ---- add a connector --------------------------------------------------------------------------------------------------

function AddConnectorModal({ open, onClose, posture }: { open: boolean; onClose: () => void; posture: PostureResponse }) {
  const act = useAction();
  const profiles = useComplianceProfiles();
  const built = posture.catalogue.filter((c) => c.built);
  const vendorName = vendorLabels(posture.catalogue);
  const [vendor, setVendor] = useState<AiSaasVendor>(AI_SAAS_VENDORS[0]);
  const [name, setName] = useState("");
  const [form, setForm] = useState<ConfigForm>(EMPTY_CONFIG_FORM);
  const [tags, setTags] = useState<string[]>([]);
  const problem = name.trim() ? configFormProblem(vendor, form) : "Name the connector.";
  const entry = posture.catalogue.find((c) => c.vendor === vendor);
  const activeProfiles = (profiles.data?.profiles ?? []).filter((p) => p.status === "active");
  const reset = () => {
    setName("");
    setForm(EMPTY_CONFIG_FORM);
    setTags([]);
    act.setError(null);
  };
  const close = () => {
    reset();
    onClose();
  };
  const create = (reason: string) =>
    void act
      .run(
        () => stepUpApi.post("/v1/ai-saas-monitoring/connectors", { vendor, name: name.trim(), config: configFromForm(vendor, form), complianceTags: tags, reason }),
        "Connector added, switched off",
      )
      .then((ok) => ok && close());
  return (
    <ReasonModal
      open={open}
      title="Add a connector"
      confirmLabel="Add connector"
      busy={act.busy}
      error={act.error ?? (name.trim() ? problem : null)}
      canConfirm={problem === null}
      intro={<p className={v.hint}>The connector is added switched off and with no credential. You store a read-only credential and turn it on from its own page.</p>}
      onCancel={close}
      onConfirm={create}
    >
      <Field label="Vendor">
        <Select
          value={vendor}
          onChange={(e) => {
            setVendor(e.target.value as AiSaasVendor);
            setForm(EMPTY_CONFIG_FORM);
          }}
        >
          {built.map((c) => (
            <option key={c.vendor} value={c.vendor}>
              {vendorName(c.vendor)}
            </option>
          ))}
        </Select>
      </Field>
      {entry ? (
        <p className={v.hint}>
          Reads from {entry.hosts.join(" and ")}. Both must also be on the egress allow-list.
        </p>
      ) : null}
      <Field label="Name" help="Shown in lists. Names are unique.">
        <Input value={name} maxLength={120} onChange={(e) => setName(e.target.value)} />
      </Field>
      <ConfigFields vendor={vendor} form={form} onChange={setForm} />
      <fieldset className={v.stack}>
        <legend>Compliance tags</legend>
        {activeProfiles.length === 0 ? (
          <p className={v.hint}>{profiles.isLoading ? "Loading compliance profiles…" : "No compliance profile exists yet, so there is nothing to tag."}</p>
        ) : (
          <>
            <p className={v.hint}>A tag applies that profile's evidence retention and PII handling to what this connector records.</p>
            {activeProfiles.map((p) => (
              <label key={p.tag} className={v.row}>
                <input type="checkbox" checked={tags.includes(p.tag)} onChange={(e) => setTags(e.target.checked ? [...tags, p.tag] : tags.filter((t) => t !== p.tag))} /> {p.tag}
              </label>
            ))}
          </>
        )}
      </fieldset>
      <p className={v.hint}>{plural(tags.length, "tag")} chosen.</p>
    </ReasonModal>
  );
}
