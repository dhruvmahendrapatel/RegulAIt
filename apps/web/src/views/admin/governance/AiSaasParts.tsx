/**
 * ADR-0361 — the dialogs the AI SaaS screens share: a reason prompt, a connector's configuration fields and the
 * credential form. Nothing here calls the gateway; the screens own the calls so each can step up and resend.
 */
import { useEffect, useId, useState, type ReactNode } from "react";
import { Button, Field, Input, Modal, Select, Textarea } from "../../../ui/kit";
import {
  AI_SAAS_MAX_BACKFILL_DAYS,
  M365_APP_CLASSES,
  type AiSaasVendor,
  type CatalogueEntry,
  type ConfigForm,
} from "./aiSaasModel";
import v from "../../views.module.css";

const REASON_MIN = 3;
const REASON_MAX = 500;

/** the reason the gateway requires on every write: 3 to 500 characters, kept in the audit trail */
export const reasonOk = (reason: string): boolean => reason.trim().length >= REASON_MIN && reason.trim().length <= REASON_MAX;

/**
 * A confirmation that asks for a reason. The button stays focusable while the call is in flight (`aria-disabled`), and
 * the dialog stays open until it ends, so a refusal is read where it was caused.
 */
export function ReasonModal(props: {
  open: boolean;
  title: string;
  intro?: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  /** an extra condition for the confirm button (a field the caller adds as children) */
  canConfirm?: boolean;
  /** shown inside the dialog: the refusal of the last attempt */
  error?: string | null;
  children?: ReactNode;
  onConfirm: (reason: string) => void;
  onCancel: () => void;
}) {
  const [reason, setReason] = useState("");
  const id = useId();
  useEffect(() => {
    if (props.open) setReason("");
  }, [props.open]);
  const ready = reasonOk(reason) && props.canConfirm !== false;
  const submit = () => {
    if (ready && !props.busy) props.onConfirm(reason.trim());
  };
  return (
    <Modal
      open={props.open}
      title={props.title}
      onClose={props.onCancel}
      busy={props.busy}
      dirty={reason.trim().length > 0}
      actions={
        <>
          <Button onClick={props.onCancel}>Cancel</Button>
          <Button variant={props.danger ? "danger" : "primary"} type="submit" form={id} aria-disabled={!ready || props.busy || undefined}>
            {props.busy ? "Working…" : props.confirmLabel}
          </Button>
        </>
      }
    >
      <form
        id={id}
        className={v.stack}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {props.intro ? <div>{props.intro}</div> : null}
        {props.children}
        <Field label="Reason" help={`Kept in the audit trail. ${REASON_MIN} to ${REASON_MAX} characters.`}>
          <Textarea rows={3} value={reason} maxLength={REASON_MAX} onChange={(e) => setReason(e.target.value)} />
        </Field>
        {props.error ? (
          <div className={v.errLine} role="alert">
            {props.error}
          </div>
        ) : null}
      </form>
    </Modal>
  );
}

/** the vendor's configuration fields, as the connector's schema asks for them */
export function ConfigFields(props: { vendor: AiSaasVendor; form: ConfigForm; onChange: (next: ConfigForm) => void }) {
  const { vendor, form, onChange } = props;
  const set = (patch: Partial<ConfigForm>) => onChange({ ...form, ...patch });
  return (
    <>
      {vendor === "m365_copilot" ? (
        <>
          <Field label="Directory (tenant) ID" help="The Entra tenant whose Copilot interactions are read.">
            <Input value={form.tenantId} onChange={(e) => set({ tenantId: e.target.value })} spellCheck={false} autoComplete="off" />
          </Field>
          <Field label="Application (client) ID" help="The app registration you created for this connector.">
            <Input value={form.clientId} onChange={(e) => set({ clientId: e.target.value })} spellCheck={false} autoComplete="off" />
          </Field>
          <Field label="Whose interactions" help="Listing people is the least privilege: only they are read. Every user also needs the User.Read.All permission.">
            <Select value={form.usersMode} onChange={(e) => set({ usersMode: e.target.value as ConfigForm["usersMode"] })}>
              <option value="listed">Only the users I list</option>
              <option value="all">Every user in the tenant</option>
            </Select>
          </Field>
          {form.usersMode === "listed" ? (
            <Field label="User object IDs" help="One GUID per line, or separated by commas.">
              <Textarea rows={4} value={form.userIds} onChange={(e) => set({ userIds: e.target.value })} spellCheck={false} />
            </Field>
          ) : null}
          <fieldset className={v.stack}>
            <legend>Copilot apps (none ticked reads every app)</legend>
            {M365_APP_CLASSES.map((c) => (
              <label key={c} className={v.row}>
                <input
                  type="checkbox"
                  checked={form.appClasses.includes(c)}
                  onChange={(e) => set({ appClasses: e.target.checked ? [...form.appClasses, c] : form.appClasses.filter((x) => x !== c) })}
                />{" "}
                {c.replace("IPM.SkypeTeams.Message.Copilot.", "")}
              </label>
            ))}
          </fieldset>
        </>
      ) : null}
      {vendor === "chatgpt_enterprise" ? (
        <>
          <Field label="What is read">
            <Select value={form.principal} onChange={(e) => set({ principal: e.target.value as ConfigForm["principal"] })}>
              <option value="workspace">A workspace</option>
              <option value="organization">An API Platform organisation</option>
            </Select>
          </Field>
          <Field label={form.principal === "workspace" ? "Workspace ID" : "Organisation ID"} help="Letters, digits, underscore and hyphen only.">
            <Input value={form.principalId} onChange={(e) => set({ principalId: e.target.value })} spellCheck={false} autoComplete="off" />
          </Field>
        </>
      ) : null}
      {vendor === "claude_enterprise" ? (
        <Field label="Child organisation IDs" help="Leave empty to read the whole organisation. One per line, at most 20.">
          <Textarea rows={3} value={form.organizationIds} onChange={(e) => set({ organizationIds: e.target.value })} spellCheck={false} />
        </Field>
      ) : null}
      <Field label="Backfill (days)" help={`How far back the first runs read, from 1 to ${AI_SAAS_MAX_BACKFILL_DAYS}. A longer window is read over several runs.`}>
        <Input inputMode="numeric" value={form.backfillDays} onChange={(e) => set({ backfillDays: e.target.value })} />
      </Field>
    </>
  );
}

/**
 * Store or replace a connector's vendor secret. The secret is typed here, sent once and never shown again. A vendor
 * that offers no probe of a key's scopes needs the admin's attestation that the key is read-only.
 */
export function CredentialModal(props: {
  open: boolean;
  purpose: "read" | "remediate";
  entry: CatalogueEntry | undefined;
  replacing: boolean;
  busy?: boolean;
  error?: string | null;
  onSubmit: (input: { secret: string; attestReadOnly: boolean; reason: string }) => void;
  onCancel: () => void;
}) {
  const [secret, setSecret] = useState("");
  const [attest, setAttest] = useState(false);
  useEffect(() => {
    if (props.open) {
      setSecret("");
      setAttest(false);
    }
  }, [props.open]);
  const needsAttest = props.purpose === "read" && props.entry?.scopeVerifiable === false;
  const valid = secret.length >= 8 && (!needsAttest || attest);
  return (
    <ReasonModal
      open={props.open}
      title={`${props.replacing ? "Replace" : "Store"} the ${props.purpose === "read" ? "read" : "delete"} credential`}
      confirmLabel={props.replacing ? "Replace credential" : "Store credential"}
      busy={props.busy}
      error={props.error ?? null}
      canConfirm={valid}
      intro={
        <p className={v.hint}>
          {props.purpose === "read"
            ? "RegulAIt encrypts the secret and never shows it again. Confirming asks you to verify it is you."
            : "This key can delete conversations, so keep it apart from the read key. RegulAIt encrypts it and uses it only for an approved deletion."}
        </p>
      }
      onCancel={props.onCancel}
      onConfirm={(reason) => props.onSubmit({ secret, attestReadOnly: attest, reason })}
    >
      {props.entry ? (
        <p className={v.hint}>
          {props.purpose === "read" ? "Required permissions: " : "Used for the vendor's documented conversation delete. "}
          {props.purpose === "read" ? props.entry.permissions.join("; ") : null}
        </p>
      ) : null}
      <Field label="Secret">
        <Input type="password" autoComplete="off" spellCheck={false} value={secret} onChange={(e) => setSecret(e.target.value)} />
      </Field>
      {needsAttest ? (
        <>
          <p className={v.hint}>{props.entry?.scopeCheck}.</p>
          <label className={v.row}>
            <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} /> I confirm this key holds only the read permission
          </label>
        </>
      ) : null}
    </ReasonModal>
  );
}
