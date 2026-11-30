/**
 * ADR-0063 — `REGULAIT_DATA_KEY` CUSTODY AND RESTORE-TIME VERIFICATION.
 *
 * ## The hole this closes
 *
 * `REGULAIT_DATA_KEY` is the AES-256-GCM envelope key over every stored secret
 * in the product: OIDC client secrets, TOTP secrets, model-provider API keys,
 * connector/git/PM tokens, SAML SP private keys, deploy-target credentials,
 * the ChatOps signing secret.
 *
 * ADR-0035 deliberately does NOT put that key in the S3 backup. Storing a key
 * beside the ciphertext it protects makes the envelope split decorative, so
 * that decision is correct and stands. Its consequence was recorded, in
 * writing, as the sharpest edge in the stack and then left open:
 *
 *   > Restoring that backup onto a NEW machine WITHOUT this key recovers every
 *   > user, every audit row, every project — and leaves every connector token,
 *   > model API key and TOTP secret PERMANENTLY undecryptable. There is no
 *   > recovery path, no support escalation, no reset.
 *   >   — `scripts/install.sh`, and ADR-0035 §"the sharpest edge"
 *
 * The split is deliberate. The missing *custody procedure* around it was not.
 * Before this module there was nothing anywhere that told an operator whether
 * the key they were holding was the right one — not at install, not in the
 * backup artifact, and not at boot. The first symptom was a production gateway
 * that came up perfectly and then failed every decryption.
 *
 * ## What is here
 *
 *  1. `dataKeyFingerprint` — a NON-SECRET, NON-INVERTIBLE identifier for a key.
 *  2. `verifyDataKeyOnBoot` — the boot gate. It records the fingerprint on
 *     first run, verifies it on every run after, and REFUSES TO START on a
 *     mismatch.
 *  3. `dataKeyPosture` / the attestation helpers — the honest custody record.
 *
 * ## 1. The fingerprint derivation, and why it is safe to publish
 *
 *     fingerprint = "dk1:" + hex( HMAC-SHA256( key   = <the 32 raw key bytes>,
 *                                              msg   = FINGERPRINT_DOMAIN )
 *                                 [0 .. 16) )
 *
 *     FINGERPRINT_DOMAIN = "regulait/data-key-fingerprint/v1"
 *
 * Three properties, each load-bearing:
 *
 *  - **It reveals nothing about the key.** HMAC-SHA256 is a PRF under its key;
 *    recovering the key from one output is a 2^256 preimage search, and the
 *    128-bit truncation removes information rather than adding any. There is no
 *    encoding, no prefix, no substring of the key anywhere in the output —
 *    `data-key.test.ts` asserts that adversarially rather than trusting the
 *    prose.
 *  - **It is domain-separated.** The fixed message string means this value can
 *    never collide with some other HMAC the product computes under the same key
 *    (today there is none; the constant is what keeps that true tomorrow).
 *  - **It is versioned.** `dk1:` names the derivation, so a future scheme can
 *    coexist with recorded values instead of silently comparing unlike things.
 *
 * Because it is safe to publish, it can go where it is actually useful: the
 * boot log next to the proxy/HSTS/egress posture lines, a column in this
 * deployment's own database (which IS inside the backup), the backup's manifest
 * and the S3 object metadata. That last one is the point — a restore runbook
 * can now answer *"do I have the right key for this dump?"* BEFORE restoring,
 * by comparing two strings.
 *
 * ## 2. The boot matrix
 *
 * | recorded    | running key | ciphertext probe          | outcome |
 * | ----------- | ----------- | ------------------------- | ------- |
 * | none        | none        | —                         | `no_key_configured` — nothing to check. Secret WRITES are already refused without a key; this module adds no new opinion. |
 * | none        | present     | no ciphertext exists      | `recorded` — first boot. |
 * | none        | present     | ciphertext, ≥1 decrypts   | `recorded` — first boot after upgrade, with proof. |
 * | none        | present     | ciphertext, NONE decrypts | **REFUSE** `undecryptable` — the key is wrong and recording it would launder the wrong answer into the record. |
 * | matches     | present     | —                         | `verified` — normal boot, `last_verified_at` bumped. |
 * | MISMATCH    | present     | —                         | **REFUSE** `mismatch` — the restore-onto-a-new-box case. |
 * | MISMATCH    | present     | — (rotation declared)     | `rotation_accepted` — see §4. |
 * | recorded    | none        | —                         | **REFUSE** `key_missing` — the record proves this deployment had a key; booting without it is the same accident with the evidence removed. |
 *
 * Note the third row. On a first boot after upgrade we do not merely assume the
 * running key is the right one — if there is existing ciphertext we try to
 * decrypt a sample of it first. That closes the one window where "record
 * whatever key is present" could have blessed the wrong key forever.
 *
 * ## 3. Why REFUSING TO START beats booting
 *
 * The alternative — log a warning and come up — was considered and rejected.
 *
 *  - **A gateway that boots with the wrong key is not degraded, it is
 *    misleading.** Every user logs in. Every page renders. Every list of
 *    connectors, model credentials and PM connections is fully populated. The
 *    failure appears only at the moment someone *uses* one, as a generic
 *    decryption error on an unrelated screen, hours or days later, by which
 *    time the restore is "done" and the old box may be gone.
 *  - **It corrupts on write.** Nothing stops an admin re-entering a credential
 *    under the new key while the old ciphertext sits beside it. The database
 *    ends up with rows under two different keys and no marker saying which is
 *    which — a state neither key can fully read, produced by an operator trying
 *    to fix the problem.
 *  - **The refusal is the diagnosis.** The failure mode this exists for is an
 *    operator who does not yet know they have the wrong key. A start-up refusal
 *    naming both fingerprints, at the exact moment they are performing the
 *    restore, is the only signal that arrives while the correct key is still
 *    recoverable from the source box.
 *  - **The cost of a false positive is bounded and the operator holds the
 *    remedy.** There is exactly one legitimate mismatch — a deliberate key
 *    rotation — and it has a documented, explicit, audited override (§4).
 *
 * This is the same reasoning `resolveHsts` and `resolveDeployMode` use for
 * throwing on a malformed value, applied one level up: a security control whose
 * quiet failure mode is "the operator believes they are protected" fails loudly
 * instead.
 *
 * ## 4. The legitimate mismatch — rotation
 *
 *     REGULAIT_DATA_KEY_ROTATED_FROM=<the fingerprint being left behind>
 *
 * Deliberately NOT a boolean. A boolean set once sits in an env file forever,
 * blessing every future mismatch including the accidental one this module
 * exists to catch. Naming the OLD fingerprint means the operator must have read
 * the refusal, the declaration is single-use by construction (it matches
 * exactly one recorded value), and a stale one is inert rather than dangerous.
 *
 * **It does not re-encrypt anything.** Full re-encryption of every ciphertext
 * column is specified as follow-up scope in ADR-0063 and is deliberately not
 * half-built here. The override is for an operator who has already re-encrypted
 * out of band, or who accepts that the existing ciphertext is being abandoned —
 * and the accepted rotation is audited with both fingerprints so the choice is
 * a permanent record rather than an env var nobody remembers setting.
 *
 * ## 5. What the attestation honestly is
 *
 * We cannot force an operator to store a key out-of-band, and we must not
 * pretend otherwise. What we can do is make the fingerprint visible, require an
 * explicit audited statement that it has been recorded somewhere else, and make
 * the ABSENCE of that statement visible everywhere the key matters. An
 * attestation records *a named human's claim*, with a method and a
 * non-secret location hint, at a timestamp, against a specific fingerprint. It
 * does not verify custody — nothing running on this box can. Its value is that
 * "nobody has ever said they have this key" stops being invisible.
 */

import { constantTimeEqual } from "@regulait/shared";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { wantsListContract, type ListSpec } from "./list-contract.js";
import { answerListExport, answerListPage, type ContractList } from "./list-contract-route.js";
import { getTableColumns } from "@regulait/db";
import {
  DATA_KEY_ATTESTATION_METHODS,
  auditLog,
  dataKeyAttestations,
  dataKeyReencryptionRuns,
  dataKeyState,
  desc,
  eq,
  sql,
  users,
  type DataKeyAttestationMethod,
  type DataKeyAttestationRow,
  type DataKeyReencryptionRunRow,
  type DataKeyStateRow,
  type Db,
} from "@regulait/db";
import {
  FINGERPRINT_BYTES,
  FINGERPRINT_DOMAIN,
  FINGERPRINT_PREFIX,
  dataKeyFingerprint,
  dataKeyFormatError,
  decryptSecret,
} from "./secrets.js";
import { requireStepUp, type StepUpCheckArgs } from "./step-up.js";

export const DATA_KEY_ENV = "REGULAIT_DATA_KEY";
export const DATA_KEY_ROTATION_ENV = "REGULAIT_DATA_KEY_ROTATED_FROM";
/** the OLD key's FULL 64 hex chars — the re-encryption walk needs a key that
 * can decrypt, and DATA_KEY_ROTATION_ENV holds only a fingerprint (a PRF
 * output, which cannot). Defined here (not in data-key-reencrypt.ts) so the
 * boot path can name it without a circular import. */
export const DATA_KEY_OLD_ENV = "REGULAIT_DATA_KEY_OLD";
/** the one command that starts — or resumes — the ADR-0063 §4 re-encryption
 * walk. Printed by the CLI, the boot warning and the status endpoint from
 * this single definition, so they can never drift apart. */
export const REENCRYPT_COMMAND =
  `${DATA_KEY_ENV}=<new key> ${DATA_KEY_OLD_ENV}=<old key> pnpm --filter @regulait/gateway reencrypt`;

// The derivation itself moved to secrets.ts (batch B4) so the envelope can
// embed the fingerprint of its encrypting key without a circular import — the
// public surface here is unchanged.
export { FINGERPRINT_BYTES, FINGERPRINT_DOMAIN, FINGERPRINT_PREFIX, dataKeyFingerprint };

const NIL_USER = "00000000-0000-0000-0000-000000000000";

/** stable ruleIds — one audit query answers "what happened to this key" */
export const DATA_KEY_RULE_IDS = {
  recorded: "data-key-fingerprint-recorded",
  verified: "data-key-fingerprint-verified",
  malformed: "data-key-malformed",
  mismatch: "data-key-fingerprint-mismatch",
  undecryptable: "data-key-ciphertext-undecryptable",
  keyMissing: "data-key-missing",
  rotated: "data-key-rotation-accepted",
  attested: "data-key-custody-attested",
} as const;

// ---------------------------------------------------------------------------
// 1. THE FINGERPRINT
// ---------------------------------------------------------------------------

/** `null` for "this process has no key at all", which is a legitimate state
 * (secret writes are simply refused) and not a misconfiguration on its own. */
export function fingerprintOrNull(dataKeyHex: string | undefined | null): string | null {
  if (dataKeyHex === undefined || dataKeyHex === null || dataKeyHex.trim() === "") return null;
  return dataKeyFingerprint(dataKeyHex.trim());
}

/** constant-time compare of two fingerprints. They are not secret; this is
 * hygiene, not a requirement (the shared helper is length-safe). */
export function fingerprintsMatch(a: string | null, b: string | null): boolean {
  if (a === null || b === null) return false;
  return constantTimeEqual(a, b);
}

// ---------------------------------------------------------------------------
// 2. THE CIPHERTEXT PROBE
// ---------------------------------------------------------------------------

/**
 * EVERY column in the schema that holds a `REGULAIT_DATA_KEY` envelope.
 *
 * This list is the answer to "what does losing the key actually cost", it is
 * what the first-boot probe samples, and it is the work list for the rotation
 * follow-up in ADR-0063. `data-key.test.ts` asserts it stays in step with the
 * schema by grepping for `*_ciphertext` columns — a thirteenth column added
 * without a line here fails the build rather than quietly escaping the probe.
 */
export const CIPHERTEXT_COLUMNS: ReadonlyArray<{ table: string; column: string; what: string }> = [
  { table: "users", column: "totp_secret_ciphertext", what: "TOTP enrolment secrets" },
  { table: "oidc_providers", column: "client_secret_ciphertext", what: "OIDC client secrets" },
  { table: "saml_providers", column: "sp_private_key_ciphertext", what: "SAML SP private keys" },
  { table: "model_credentials", column: "key_ciphertext", what: "platform model API keys" },
  { table: "user_model_credentials", column: "key_ciphertext", what: "per-user model API keys" },
  { table: "custom_model_providers", column: "key_ciphertext", what: "custom provider API keys" },
  // ADR-0088: the auth secret an external eval scorer sends as a bearer —
  // same custody rules as every other admin-registered endpoint credential.
  { table: "external_scorers", column: "key_ciphertext", what: "external eval scorer auth secrets" },
  { table: "connector_credentials", column: "token_ciphertext", what: "connector tokens" },
  { table: "git_connections", column: "token_ciphertext", what: "git provider tokens" },
  { table: "pm_connections", column: "token_ciphertext", what: "PM tool tokens" },
  { table: "pm_connections", column: "webhook_secret_ciphertext", what: "PM webhook secrets" },
  { table: "pm_connections", column: "previous_webhook_secret_ciphertext", what: "PM webhook secrets in a rotation window" },
  // ADR-0356 PR 3 (lane E37): an Atlassian organisation audit feed's admin API key (never returned)
  { table: "pm_audit_sources", column: "api_key_ciphertext", what: "Atlassian organisation audit feed API keys (ADR-0356)" },
  // ADR-0364 (lane E45 S2): a robot's live and test secrets, filled only on their bound origin by the runner (S3)
  { table: "robot_secrets", column: "value_ciphertext", what: "robot secrets (live and test)" },
  { table: "deploy_targets", column: "credential_ciphertext", what: "deploy-target credentials" },
  { table: "chatops_connections", column: "signing_secret_ciphertext", what: "ChatOps signing secrets" },
  // ADR-0065: the credential a REMOTE training backend needs before it will do
  // anything. It belongs on this list for the same reason every other entry
  // does — a restore onto a box that does not hold the key its ciphertext was
  // written under must be detectable, and a column missing from here is a
  // credential the custody probe would silently never look at.
  { table: "training_backend_configs", column: "key_ciphertext", what: "training backend API keys" },
  // ADR-0167 (SEC-06): the OTLP collector auth headers — a Honeycomb/Grafana/
  // Datadog API key typed into Tracing settings. Plaintext jsonb until
  // migration 0128; the same custody rules as every other endpoint credential.
  { table: "org_settings", column: "tracing_otlp_headers_ciphertext", what: "OTLP collector auth headers" },
  // ADR-0173: a builder turn paused on a tool step — its model conversation,
  // including the RAW arguments a resume replays so the approval digest binds.
  // Short-lived (cleared when the turn finishes) but still data-key custody.
  { table: "builder_threads", column: "pending_turn_ciphertext", what: "paused builder turns" },
  // ADR-0173 batch 2b: the Standard Webhooks signing secret of each outbound
  // webhook subscription — receivers verify our deliveries with it.
  { table: "webhook_subscriptions", column: "secret_ciphertext", what: "outbound webhook signing secrets" },
  { table: "siem_destinations", column: "secret_ciphertext", what: "SIEM destination signing secrets (ADR-0303)" },
  // ADR-0182 (D4) A13 (migration 0162): what a person wrote in a problem
  // report or appeal, and how to reach them — personal data, enveloped under
  // the data key, purged by the retention sweep.
  { table: "use_case_feedback", column: "body_ciphertext", what: "feedback and appeal bodies" },
  { table: "use_case_feedback", column: "contact_ciphertext", what: "feedback contact details" },
  // D4 DFX2 (D4A-07b): the owner's resolution note may quote the body, so it
  // is enveloped like it. The one entry whose column is not `*_ciphertext`
  // (it shipped plaintext in migration 0162; renaming it would be a migration
  // for a name): the registry checks (`data-key-custody.test.ts`,
  // `findCiphertextRegistryDrift`) take the suffix columns from the schema and
  // check this one by name.
  { table: "use_case_feedback", column: "resolution_note", what: "feedback resolution notes" },
  // ADR-0187 (migration 0173): an engine's raw report (it can quote model
  // text), kept for the raw-report retention window, then deleted.
  { table: "engine_runs", column: "raw_report_ciphertext", what: "raw engine reports" },
  // ADR-0242 L4.3 (the pending `admission_scan_subject_target` migration): the MCP manifest snapshot an admission
  // scan run carries from queueing to its task input (hostile upstream text), cleared when the run ends
  // ADR-0362 (pending `content_extract_engine`): it also carries a content-extraction run's file bundle (a person's
  // files), cleared when the run ends
  { table: "engine_runs", column: "target_subject_input_ciphertext", what: "admission-scan MCP manifest snapshots and content-extraction bundles" },
  // ADR-0362: the text the sandboxed extractor returned for one request's files, deleted when the gateway reads it
  { table: "content_inspection_results", column: "result_ciphertext", what: "content-extraction results" },
  // ADR-0195 SD0 (migration 0202): a discovery source's static scanner secret (never returned), the per-tenant
  // pseudonym HMAC key, and the display names behind pseudonyms
  { table: "discovery_credentials", column: "secret_ciphertext", what: "discovery scanner credentials" },
  { table: "vendor_control_delegated_requests", column: "code_verifier_ciphertext", what: "delegated vendor control sign-in PKCE verifiers (ADR-0338)" },
  { table: "vendor_control_delegated_requests", column: "refresh_token_ciphertext", what: "delegated vendor control refresh tokens held until a second admin approves (ADR-0338)" },
  { table: "vendor_usage_credentials", column: "secret_ciphertext", what: "vendor usage/cost pull credentials (ADR-0322)" },
  // ADR-0358 (lane E39): the CMDB integration credential (ServiceNow first)
  { table: "cmdb_credentials", column: "secret_ciphertext", what: "CMDB sync credentials" },
  // ADR-0360 slice 2 (lane E41): an EDR connection's vendor credential and its inbound webhook secret (never returned)
  { table: "edr_connections", column: "secret_ciphertext", what: "EDR connection credentials (ADR-0360)" },
  { table: "edr_connections", column: "webhook_secret_ciphertext", what: "EDR inbound webhook secrets (ADR-0360)" },
  // ADR-0361: an AI SaaS monitor connector's vendor secret (never returned) and an interaction's redacted text copy
  { table: "ai_saas_monitor_credentials", column: "secret_ciphertext", what: "AI SaaS monitor credentials (ADR-0361)" },
  { table: "ai_saas_interactions", column: "content_ciphertext", what: "AI SaaS interaction redacted text (ADR-0361)" },
  { table: "discovery_pseudonym_keys", column: "key_ciphertext", what: "the discovery pseudonym key" },
  // ADR-0363 slice 2: the random EDM HMAC key, enveloped; the key itself never rotates, so stored digests stay valid
  { table: "custom_classifier_hash_key", column: "key_ciphertext", what: "the customer-classifier exact-data-match key" },
  { table: "discovery_pseudonyms", column: "display_name_ciphertext", what: "discovery pseudonym display names" },
  // ADR-0193 decision 3 (migration 0206): the per-tenant HMAC key of keyed (pii) content digests
  { table: "content_digest_keys", column: "key_ciphertext", what: "the content digest key" },
  // ADR-0195 SD2b (migration 0205): the PKCS#8 private half of a live RS256 federation signing key (destroyed when
  // the key is retired or revoked); the re-encryption walk updates it by `id` while the key is live
  { table: "federation_signing_keys", column: "private_key_ciphertext", what: "federation signing private keys" },
  // ADR-0204 (migration 0214): the static credential an admin attached to an MCP server (sent upstream, never returned)
  { table: "mcp_server_upstream_credentials", column: "secret_ciphertext", what: "MCP server upstream credentials" },
  { table: "upstream_token_exchanges", column: "client_secret_ciphertext", what: "token-exchange client secrets (ADR-0238)" },
  // ADR-0222 (migration 0271): a fairness evaluation dataset's kept columns (label, prediction, protected
  // attributes), set to NULL at the retention date or on delete
  { table: "fairness_datasets", column: "rows_ciphertext", what: "fairness evaluation datasets" },
  // ADR-0221 (migration 0257): an evidence file a supplier uploaded through the portal (download is admin-only)
  { table: "supplier_submissions", column: "file_ciphertext", what: "supplier evidence files" },
  // ADR-0240: the TOTP secrets of supplier and auditor second factors
  { table: "external_mfa_factors", column: "secret_ciphertext", what: "external portal TOTP secrets" },
  // ADR-0219 (migration 0253): the static credential an admin attached to a remote A2A agent (sent, never returned)
  { table: "a2a_agent_credentials", column: "secret_ciphertext", what: "remote A2A agent credentials" },
  { table: "a2a_gateway_connections", column: "client_secret_ciphertext", what: "agent gateway discovery client secrets (ADR-0231)" },
  { table: "browser_prompt_captures", column: "text_ciphertext", what: "prompts captured in the browser while an admin has prompt capture on (ADR-0334)" },
];

export interface CiphertextProbe {
  /** how many stored ciphertexts we looked at (0 = a deployment with no secrets yet) */
  sampled: number;
  /** how many of them the running key opened */
  decrypted: number;
  /** the columns that contributed a sample, for the refusal message */
  columns: string[];
}

/**
 * Try the running key against a bounded sample of real stored ciphertext.
 *
 * This is what makes the first-boot record a PROOF rather than an assumption.
 * `perColumn` is small on purpose: one successful decryption already settles
 * the question, and a boot gate must not turn into a table scan.
 *
 * A MIXED result (some decrypt, some do not) counts as success. That state can
 * only arise from a partially-completed out-of-band re-encryption, and in that
 * situation refusing to boot removes the only tool the operator has for
 * finishing it. It is reported in `sampled`/`decrypted` so the boot line can
 * say so.
 */
export async function probeCiphertext(
  db: Db,
  dataKeyHex: string,
  perColumn = 2,
): Promise<CiphertextProbe> {
  const parts = CIPHERTEXT_COLUMNS.map(
    (c) =>
      `(SELECT '${c.table}.${c.column}' AS src, ${c.column} AS v FROM ${c.table} ` +
      `WHERE ${c.column} IS NOT NULL LIMIT ${perColumn})`,
  );
  const res = await db.execute(sql.raw(parts.join(" UNION ALL ")));
  const rows = (res as unknown as { rows: Array<{ src: string; v: string }> }).rows ?? [];

  let decrypted = 0;
  const columns = new Set<string>();
  for (const row of rows) {
    columns.add(row.src);
    try {
      decryptSecret(dataKeyHex, row.v);
      decrypted += 1;
    } catch {
      // a GCM tag failure here is the signal, not an error to propagate
    }
  }
  return { sampled: rows.length, decrypted, columns: [...columns].sort() };
}

// ---------------------------------------------------------------------------
// 3. THE BOOT DECISION (pure)
// ---------------------------------------------------------------------------

export type DataKeyBootCode =
  | "malformed_key"
  | "no_key_configured"
  | "recorded"
  | "verified"
  | "rotation_accepted"
  | "mismatch"
  | "key_missing"
  | "undecryptable";

export interface DataKeyBootDecision {
  code: DataKeyBootCode;
  /** false = the gateway must not start */
  ok: boolean;
  /** operator-facing sentence. On a refusal this IS the error message. */
  message: string;
}

export interface DataKeyBootInput {
  /** why the configured key is unusable as a key AT ALL (wrong encoding, wrong
   * length), or null when it is well-formed or absent. Checked FIRST, because
   * every other question in this matrix is about WHICH key this is, and a value
   * that cannot be parsed is not a key to ask that about. */
  malformed: string | null;
  /** fingerprint of the key this process is running with, or null for none */
  current: string | null;
  /** fingerprint this deployment's ciphertext was written under, or null */
  recorded: string | null;
  /** `REGULAIT_DATA_KEY_ROTATED_FROM`, trimmed, or null */
  rotatedFrom: string | null;
  /** null when no probe was run (no key, or nothing to prove) */
  probe: CiphertextProbe | null;
}

/**
 * THE WHOLE MATRIX, as one pure function. Kept separate from the database so
 * every branch — including the two refusals — is exercised directly rather than
 * only through an integration path that has to arrange a real restore.
 */
export function decideDataKeyBoot(input: DataKeyBootInput): DataKeyBootDecision {
  const { malformed, current, recorded, rotatedFrom, probe } = input;

  // FIRST, ahead of everything. A malformed key has no fingerprint, so it
  // cannot be compared to the recorded one; before this branch existed the
  // attempt threw out of `keyBytes` three frames down and `main.ts` re-raised
  // it as a stack trace — bypassing the one place in this product written to
  // say something useful to an operator mid-restore. The refusal was correct;
  // the message was not.
  if (malformed !== null) {
    return {
      code: "malformed_key",
      ok: false,
      message:
        `REFUSING TO START: ${DATA_KEY_ENV} is set, but ${malformed}\n\n` +
        `  This is a configuration error, not a key-custody problem: the value cannot be used ` +
        `as an AES-256 key at all, so this deployment's real key — whatever it is — has not been ` +
        `consulted and nothing has been recorded or changed.\n\n` +
        `  Fix the value and start again. If you are minting a NEW key for a fresh deployment: ` +
        `\`openssl rand -hex 32\`. If this deployment already has stored secrets, use the key ` +
        `whose fingerprint this database records — see docs/ops/DB_BACKUP.md.`,
    };
  }

  if (current === null) {
    if (recorded === null) {
      return {
        code: "no_key_configured",
        ok: true,
        message:
          `${DATA_KEY_ENV} is not set — no stored secret can be written or read. ` +
          `Nothing to verify; this is a disclosed state, not a misconfiguration.`,
      };
    }
    return {
      code: "key_missing",
      ok: false,
      message:
        `REFUSING TO START: this database records data-key fingerprint ${recorded}, but ` +
        `${DATA_KEY_ENV} is not set in this process.\n\n` +
        `  This deployment HAS stored secrets under a key. Booting without it would come up ` +
        `looking healthy and fail every decryption — see the refusal reasoning in ADR-0063.\n\n` +
        `  Set ${DATA_KEY_ENV} to the key whose fingerprint is ${recorded}. If that key is ` +
        `genuinely lost, see docs/ops/DB_BACKUP.md — the credentials must be re-entered by hand ` +
        `and the rotation path (${DATA_KEY_ROTATION_ENV}) is how you declare that deliberately.`,
    };
  }

  if (recorded === null) {
    if (probe && probe.sampled > 0 && probe.decrypted === 0) {
      return {
        code: "undecryptable",
        ok: false,
        message:
          `REFUSING TO START: no data-key fingerprint has been recorded yet, and the key this ` +
          `process is running with (${current}) could not decrypt ANY of the ${probe.sampled} ` +
          `stored ciphertext value(s) sampled from ${probe.columns.join(", ")}.\n\n` +
          `  This is the wrong key for this database. Recording it now would write the wrong ` +
          `answer into the permanent record, so this boot is refused instead.\n\n` +
          `  Set ${DATA_KEY_ENV} to the key this data was encrypted under. If it is genuinely ` +
          `lost, declare that deliberately: see the rotation path in ADR-0063 and ` +
          `docs/ops/DB_BACKUP.md.`,
      };
    }
    const proof =
      probe && probe.sampled > 0
        ? ` (verified: it decrypted ${probe.decrypted}/${probe.sampled} sampled stored ciphertexts)`
        : " (this deployment has no stored ciphertext yet, so there was nothing to verify against)";
    return {
      code: "recorded",
      ok: true,
      message:
        `data key ${current} recorded as this deployment's key${proof}. ` +
        `RECORD IT OUT-OF-BAND NOW and attest it (POST /v1/security/data-key/attestations): ` +
        `the backup deliberately does not contain it.`,
    };
  }

  if (fingerprintsMatch(current, recorded)) {
    return {
      code: "verified",
      ok: true,
      message: `data key ${current} — matches the fingerprint this deployment's ciphertext was written under`,
    };
  }

  if (rotatedFrom !== null && fingerprintsMatch(rotatedFrom, recorded)) {
    return {
      code: "rotation_accepted",
      ok: true,
      message:
        `DATA KEY ROTATION ACCEPTED: ${recorded} -> ${current}, declared by ` +
        `${DATA_KEY_ROTATION_ENV}. Nothing has been re-encrypted by this process — any ` +
        `ciphertext still written under ${recorded} is now UNREADABLE unless it was ` +
        `re-encrypted out of band. Remove ${DATA_KEY_ROTATION_ENV} from the environment now ` +
        `that it has been consumed, and attest the new key.`,
    };
  }

  const staleDeclaration =
    rotatedFrom !== null
      ? `\n\n  (${DATA_KEY_ROTATION_ENV} is set to ${rotatedFrom}, which is NOT the recorded ` +
        `fingerprint ${recorded} — a rotation declaration must name the key being left behind, ` +
        `so this one does not apply and was ignored.)`
      : "";

  return {
    code: "mismatch",
    ok: false,
    message:
      `REFUSING TO START: DATA KEY MISMATCH.\n\n` +
      `    recorded (what this database's ciphertext was written under): ${recorded}\n` +
      `    running  (${DATA_KEY_ENV} in this process):                   ${current}\n\n` +
      `  These are different keys. Every OIDC client secret, TOTP secret, model API key, ` +
      `connector/git/PM token, SAML SP key and deploy credential in this database was ` +
      `encrypted under ${recorded} and CANNOT be decrypted by ${current}.\n\n` +
      `  This is almost always a RESTORE ONTO A NEW BOX without the original key. The gateway ` +
      `refuses rather than booting: an app that starts and then silently fails every ` +
      `decryption looks healthy, hides the fault for days, and invites an admin to re-enter ` +
      `credentials under the new key — leaving rows under two keys that neither can fully read.\n\n` +
      `  WHAT TO DO:\n` +
      `    1. Recover the key whose fingerprint is ${recorded} (password manager, KMS, escrow — ` +
      `wherever the custody attestation says it went) and set ${DATA_KEY_ENV} to it.\n` +
      `    2. If that key is genuinely gone, this is a deliberate rotation and every existing ` +
      `secret must be re-entered by hand. Declare it explicitly:\n` +
      `         ${DATA_KEY_ROTATION_ENV}=${recorded}\n` +
      `       The acceptance is audited with both fingerprints.\n` +
      `    3. See docs/ops/DB_BACKUP.md and ADR-0063.` +
      staleDeclaration,
  };
}

/** the error thrown when the gateway must not start */
export class DataKeyBootError extends Error {
  constructor(
    readonly decision: DataKeyBootDecision,
    readonly recorded: string | null,
    readonly current: string | null,
  ) {
    super(decision.message);
    this.name = "DataKeyBootError";
  }
}

// ---------------------------------------------------------------------------
// 4. THE BOOT GATE
// ---------------------------------------------------------------------------

export interface DataKeyBootResult extends DataKeyBootDecision {
  recorded: string | null;
  current: string | null;
  probe: CiphertextProbe | null;
  /** false when nobody has ever attested custody of the CURRENT fingerprint */
  attested: boolean;
  /** an ADR-0063 §4 re-encryption walk left `running` (killed mid-walk, or
   * still in progress on another process) — ciphertext exists under two keys
   * until it is resumed to completion. Null after a completed walk, which is
   * why a boot under the new key alone then succeeds with no caveat. */
  pendingReencryption: DataKeyReencryptionRunRow | null;
}

async function readState(db: Db): Promise<DataKeyStateRow | undefined> {
  // ADR-0107 listed `data_key_state` as "a singleton by CONVENTION only" and
  // deferred it for a one-row constraint. ADR-0109 checked `pg_constraint` on a
  // migrated database and found that entry is WRONG: migration 0075 already
  // created this table with `id text PRIMARY KEY DEFAULT 'singleton'` AND
  // `CHECK (id = 'singleton')` — a primary key over a column a CHECK pins to
  // one value admits at most one row, which is the same shape `org_settings`
  // and `interception_settings` use. So this unordered `limit(1)` is already
  // provably single-row and 0108 adds nothing here.
  const [row] = await db.select().from(dataKeyState).limit(1);
  return row;
}

async function audit(
  db: Db,
  args: {
    ruleId: string;
    effect: "allow" | "deny";
    reason: string;
    detail: Record<string, unknown>;
    userId?: string | null;
  },
): Promise<void> {
  await db.insert(auditLog).values({
    userId: args.userId ?? NIL_USER,
    objectType: "data_key",
    objectId: null,
    detail: { subsystem: "data-key-custody", ...args.detail },
    effect: args.effect,
    ruleId: args.ruleId,
    ruleChain: [],
    reason: args.reason,
  });
}

/**
 * THE BOOT GATE. Call this after migrations and BEFORE the server listens.
 *
 * Deliberately NOT inside `buildApp`. Constructing an app object is not the act
 * that puts a deployment into service, `buildApp` is synchronous and used by
 * ~100 test files, and a control that fires on construction would be a control
 * every fixture has to work around — which is how controls end up disabled. The
 * gate belongs on the boot path (`boot.ts` / `main.ts`), where "start" actually
 * means start, and `boot.test.ts` drives that real path.
 *
 * @throws {DataKeyBootError} when the gateway must not start.
 */
export async function verifyDataKeyOnBoot(
  db: Db,
  dataKeyHex: string | undefined | null,
  env: NodeJS.ProcessEnv = process.env,
): Promise<DataKeyBootResult> {
  // Format BEFORE fingerprint. `fingerprintOrNull` hashes `Buffer.from(x,
  // "hex")` and `keyBytes` throws on anything that is not 32 bytes, so asking
  // for a fingerprint first is what used to turn a one-character typo into an
  // unhandled stack trace out of `main.ts`. Ask the authority instead, and let
  // the matrix refuse in words.
  const malformed =
    dataKeyHex === undefined || dataKeyHex === null || dataKeyHex.trim() === ""
      ? null // no key at all is a separate, legitimate state — see `no_key_configured`
      : dataKeyFormatError(dataKeyHex);
  const current = malformed === null ? fingerprintOrNull(dataKeyHex) : null;
  const state = await readState(db);
  const recorded = state?.fingerprint ?? null;
  const rotatedRaw = env[DATA_KEY_ROTATION_ENV];
  const rotatedFrom = rotatedRaw && rotatedRaw.trim() !== "" ? rotatedRaw.trim() : null;

  // ADR-0063 §4 follow-up: an interrupted re-encryption walk means ciphertext
  // exists under TWO keys right now. It never blocks a boot on its own — the
  // walk is resumable by design — but every outcome below reports it, and the
  // mismatch refusal names the resume command instead of sending the operator
  // down the abandon-the-old-ciphertext path.
  const [pendingReencryption = null] = await db
    .select()
    .from(dataKeyReencryptionRuns)
    .where(eq(dataKeyReencryptionRuns.status, "running"))
    .orderBy(desc(dataKeyReencryptionRuns.startedAt))
    .limit(1);

  // The probe only matters on the "nothing recorded yet" branch: everywhere
  // else the recorded fingerprint is the stronger, cheaper answer.
  const probe =
    current !== null && recorded === null ? await probeCiphertext(db, (dataKeyHex as string).trim()) : null;

  const decision = decideDataKeyBoot({ malformed, current, recorded, rotatedFrom, probe });

  if (
    decision.code === "mismatch" &&
    pendingReencryption &&
    fingerprintsMatch(pendingReencryption.toFingerprint, current) &&
    fingerprintsMatch(pendingReencryption.fromFingerprint, recorded)
  ) {
    // The mismatch is not a mystery restore — it is a walk that was killed
    // mid-flight. Point at the resume command, because the generic remedy
    // ("declare a rotation, re-enter everything by hand") would abandon
    // ciphertext the walk can still genuinely re-encrypt.
    decision.message +=
      `\n\n  AN UNFINISHED RE-ENCRYPTION WALK (run ${pendingReencryption.id}) from ${recorded} ` +
      `to ${current} explains this mismatch: it was interrupted before every row was rewritten. ` +
      `Do NOT declare a rotation — resume the walk instead; it continues from its exact watermark:\n` +
      `         ${REENCRYPT_COMMAND}`;
  }

  switch (decision.code) {
    case "recorded":
      await db
        .insert(dataKeyState)
        .values({ fingerprint: current! })
        .onConflictDoUpdate({
          target: dataKeyState.id,
          set: { fingerprint: current!, lastVerifiedAt: new Date() },
        });
      await audit(db, {
        ruleId: DATA_KEY_RULE_IDS.recorded,
        effect: "allow",
        reason: decision.message,
        detail: {
          fingerprint: current,
          sampledCiphertexts: probe?.sampled ?? 0,
          decryptedCiphertexts: probe?.decrypted ?? 0,
        },
      });
      break;

    case "verified":
      await db.update(dataKeyState).set({ lastVerifiedAt: new Date() }).where(eq(dataKeyState.id, state!.id));
      break;

    case "rotation_accepted":
      await db
        .update(dataKeyState)
        .set({
          fingerprint: current!,
          rotatedFrom: recorded,
          rotatedAt: new Date(),
          recordedAt: new Date(),
          lastVerifiedAt: new Date(),
        })
        .where(eq(dataKeyState.id, state!.id));
      await audit(db, {
        ruleId: DATA_KEY_RULE_IDS.rotated,
        effect: "allow",
        reason: decision.message,
        detail: { from: recorded, to: current, declaredVia: DATA_KEY_ROTATION_ENV },
      });
      break;

    // --- the three refusals. Each is filed BEFORE the throw, so the reason a
    // --- deployment would not come up is in the trail rather than only in a
    // --- console nobody was watching.
    case "mismatch":
      await audit(db, {
        ruleId: DATA_KEY_RULE_IDS.mismatch,
        effect: "deny",
        reason: decision.message,
        detail: { recorded, running: current },
      });
      throw new DataKeyBootError(decision, recorded, current);

    case "undecryptable":
      await audit(db, {
        ruleId: DATA_KEY_RULE_IDS.undecryptable,
        effect: "deny",
        reason: decision.message,
        detail: {
          running: current,
          sampledCiphertexts: probe?.sampled ?? 0,
          columns: probe?.columns ?? [],
        },
      });
      throw new DataKeyBootError(decision, recorded, current);

    case "key_missing":
      await audit(db, {
        ruleId: DATA_KEY_RULE_IDS.keyMissing,
        effect: "deny",
        reason: decision.message,
        detail: { recorded },
      });
      throw new DataKeyBootError(decision, recorded, current);

    // A configuration error, not a custody event: no fingerprint was derived,
    // the recorded key was never compared against anything, and nothing was
    // written. It is still filed, for the same reason the other three are —
    // "why did this deployment not come up" belongs in the trail and not only
    // in a console nobody was watching. The key itself is never in the detail.
    case "malformed_key":
      await audit(db, {
        ruleId: DATA_KEY_RULE_IDS.malformed,
        effect: "deny",
        reason: decision.message,
        detail: { problem: malformed, recorded },
      });
      throw new DataKeyBootError(decision, recorded, current);

    case "no_key_configured":
      break;

    default: {
      // Exhaustiveness. This switch decides whether a deployment starts, and a
      // new DataKeyBootCode that nobody adds a case for would otherwise fall
      // straight through and BOOT — `decision.ok` being false changes nothing
      // here, because the throw is what stops it. That is exactly how adding
      // `malformed_key` nearly turned a refusal into a silent acceptance.
      const unreachable: never = decision.code;
      throw new Error(`unhandled data-key boot code: ${String(unreachable)}`);
    }
  }

  const attested = current === null ? false : await hasAttestation(db, current);
  return { ...decision, recorded, current, probe, attested, pendingReencryption };
}

/** one line an operator can read in the boot log, beside proxy/HSTS/egress */
export function describeDataKey(result: DataKeyBootResult): string {
  if (result.code === "no_key_configured") return result.message;
  const custody = result.attested
    ? "custody attested"
    : "NO CUSTODY ATTESTATION ON FILE — nobody has recorded that this key is stored anywhere but this box";
  const walk = result.pendingReencryption
    ? ` — RE-ENCRYPTION WALK INCOMPLETE (${result.pendingReencryption.fromFingerprint} -> ` +
      `${result.pendingReencryption.toFingerprint}): ciphertext exists under two keys; resume with: ${REENCRYPT_COMMAND}`
    : "";
  return `${result.current} [${result.code}] — ${custody}${walk}`;
}

// ---------------------------------------------------------------------------
// 5. CUSTODY ATTESTATION
// ---------------------------------------------------------------------------

export async function hasAttestation(db: Db, fingerprint: string): Promise<boolean> {
  const [row] = await db
    .select({ id: dataKeyAttestations.id })
    .from(dataKeyAttestations)
    .where(eq(dataKeyAttestations.fingerprint, fingerprint))
    .limit(1);
  return row !== undefined;
}

export async function latestAttestation(
  db: Db,
  fingerprint: string,
): Promise<DataKeyAttestationRow | undefined> {
  const [row] = await db
    .select()
    .from(dataKeyAttestations)
    .where(eq(dataKeyAttestations.fingerprint, fingerprint))
    .orderBy(sql`${dataKeyAttestations.attestedAt} DESC`)
    .limit(1);
  return row;
}

export interface RecordAttestationArgs {
  fingerprint: string;
  actorUserId: string | null;
  actorLabel: string;
  method: DataKeyAttestationMethod;
  locationHint?: string | null;
  note?: string | null;
  /** ADR-0197 Q6: how the person confirmed it was them (the `key_management` step-up), recorded in the audit row */
  stepUp?: string;
}

/**
 * ADR-0197 Q6: recording a custody attestation is a `key_management` step-up, bound to `{op, keyId}` as every key
 * operation is: the act and the key it is about (its fingerprint). A grant of another kind, or for another key or op,
 * is refused unspent. The method claimed is not a step-up fact: the claim itself is recorded and audited.
 */
export const dataKeyAttestStepUp = (fingerprint: string): StepUpCheckArgs => ({
  kind: "key_management",
  facts: { op: "data_key_attest", keyId: fingerprint },
});

/**
 * File a custody claim. Audited with the actor and the fingerprint, because an
 * attestation is a statement someone can later be held to — an unaudited one is
 * the checkbox this design exists to avoid being.
 */
export async function recordAttestation(
  db: Db,
  args: RecordAttestationArgs,
): Promise<DataKeyAttestationRow> {
  const [row] = await db
    .insert(dataKeyAttestations)
    .values({
      fingerprint: args.fingerprint,
      attestedByUserId: args.actorUserId,
      attestedByLabel: args.actorLabel,
      method: args.method,
      locationHint: args.locationHint ?? null,
      note: args.note ?? null,
    })
    .returning();
  await audit(db, {
    userId: args.actorUserId,
    ruleId: DATA_KEY_RULE_IDS.attested,
    effect: "allow",
    reason:
      `${args.actorLabel} attests that data key ${args.fingerprint} has been recorded ` +
      `out-of-band (${args.method}). RegulAIt records this CLAIM; it cannot verify custody.`,
    detail: {
      fingerprint: args.fingerprint,
      method: args.method,
      locationHint: args.locationHint ?? null,
      ...(args.stepUp !== undefined ? { stepUp: args.stepUp, stepUpKind: "key_management" } : {}),
    },
  });
  return row!;
}

export interface DataKeyPosture {
  /** null when this process runs with no key at all */
  fingerprint: string | null;
  /** what the database says its ciphertext was written under */
  recordedFingerprint: string | null;
  recordedAt: Date | null;
  lastVerifiedAt: Date | null;
  rotatedFrom: string | null;
  rotatedAt: Date | null;
  matches: boolean;
  attested: boolean;
  attestationCount: number;
  latestAttestation: DataKeyAttestationRow | undefined;
  /** the things an operator should act on, in words */
  warnings: string[];
}

/** the read behind `GET /v1/security/data-key`, the admin card and the backup
 * script's sidecar. One computation, so those three cannot disagree. */
export async function dataKeyPosture(db: Db, dataKeyHex: string | undefined | null): Promise<DataKeyPosture> {
  const fingerprint = fingerprintOrNull(dataKeyHex);
  const state = await readState(db);
  const recordedFingerprint = state?.fingerprint ?? null;
  const target = fingerprint ?? recordedFingerprint;

  const rows = target
    ? await db
        .select()
        .from(dataKeyAttestations)
        .where(eq(dataKeyAttestations.fingerprint, target))
        .orderBy(sql`${dataKeyAttestations.attestedAt} DESC`)
    : [];

  const warnings: string[] = [];
  if (fingerprint === null) {
    warnings.push(
      `${DATA_KEY_ENV} is not set in the gateway process — no stored secret can be written or read.`,
    );
  }
  if (recordedFingerprint === null && fingerprint !== null) {
    warnings.push(
      "No fingerprint has been recorded for this deployment yet. It is written on the next gateway boot.",
    );
  }
  if (fingerprint !== null && recordedFingerprint !== null && !fingerprintsMatch(fingerprint, recordedFingerprint)) {
    warnings.push(
      `The running key (${fingerprint}) is NOT the key this deployment's ciphertext was written ` +
        `under (${recordedFingerprint}). A gateway boot would refuse.`,
    );
  }
  if (rows.length === 0 && target !== null) {
    warnings.push(
      `NO CUSTODY ATTESTATION on file for ${target}. Nobody has recorded that this key exists ` +
        `anywhere other than this machine — which means a backup of this deployment may not be ` +
        `restorable. The key is deliberately NOT in the backup (ADR-0035).`,
    );
  }
  const [pendingWalk] = await db
    .select()
    .from(dataKeyReencryptionRuns)
    .where(eq(dataKeyReencryptionRuns.status, "running"))
    .orderBy(desc(dataKeyReencryptionRuns.startedAt))
    .limit(1);
  if (pendingWalk) {
    warnings.push(
      `A key re-encryption walk (${pendingWalk.fromFingerprint} -> ${pendingWalk.toFingerprint}, ` +
        `run ${pendingWalk.id}) is INCOMPLETE — ciphertext currently exists under two keys. ` +
        `Resume it: ${REENCRYPT_COMMAND}. Keep BOTH keys available until it completes.`,
    );
  }

  return {
    fingerprint,
    recordedFingerprint,
    recordedAt: state?.recordedAt ?? null,
    lastVerifiedAt: state?.lastVerifiedAt ?? null,
    rotatedFrom: state?.rotatedFrom ?? null,
    rotatedAt: state?.rotatedAt ?? null,
    matches: fingerprintsMatch(fingerprint, recordedFingerprint),
    attested: rows.length > 0,
    attestationCount: rows.length,
    latestAttestation: rows[0],
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 6. THE ADMIN SURFACE
// ---------------------------------------------------------------------------

/**
 * `locationHint` and `note` are free text an operator types while looking at a
 * key. This refuses anything that contains 64 hex characters in a row — i.e.
 * somebody pasting the key itself into the field meant to say where they PUT
 * the key. That would write the key into the database, in plaintext, inside the
 * backup, which is the exact failure this whole ADR exists to prevent.
 */
const LOOKS_LIKE_A_KEY = /[0-9a-f]{64}/i;

const attestSchema = z
  .object({
    method: z.enum(DATA_KEY_ATTESTATION_METHODS),
    locationHint: z.string().min(1).max(500).optional(),
    note: z.string().min(1).max(2000).optional(),
    /** an explicit statement, not an implied one. The body must say yes. */
    confirmRecordedOutOfBand: z.literal(true),
  })
  .strict();

export function registerDataKeyRoutes(
  app: FastifyInstance,
  db: Db,
  opts: { dataKey?: string } = {},
): void {
  // Admin-only via the global gate (deliberately NOT in NON_ADMIN_ROUTES): the
  // fingerprint is not secret, but WHO holds the deployment's envelope key and
  // whether anyone has said so is org-wide custody posture.

  app.get("/v1/security/data-key", async () => {
    const posture = await dataKeyPosture(db, opts.dataKey);
    return {
      fingerprint: posture.fingerprint,
      recordedFingerprint: posture.recordedFingerprint,
      recordedAt: posture.recordedAt,
      lastVerifiedAt: posture.lastVerifiedAt,
      rotatedFrom: posture.rotatedFrom,
      rotatedAt: posture.rotatedAt,
      matches: posture.matches,
      attested: posture.attested,
      attestationCount: posture.attestationCount,
      latestAttestation: posture.latestAttestation
        ? {
            id: posture.latestAttestation.id,
            fingerprint: posture.latestAttestation.fingerprint,
            attestedByUserId: posture.latestAttestation.attestedByUserId,
            attestedByLabel: posture.latestAttestation.attestedByLabel,
            method: posture.latestAttestation.method,
            locationHint: posture.latestAttestation.locationHint,
            attestedAt: posture.latestAttestation.attestedAt,
          }
        : null,
      warnings: posture.warnings,
      derivation:
        `The fingerprint is "${FINGERPRINT_PREFIX}" + the first ${FINGERPRINT_BYTES} bytes of ` +
        `HMAC-SHA256(key = the raw data key, msg = "${FINGERPRINT_DOMAIN}"), hex. It is a PRF ` +
        `output: it identifies the key and reveals nothing about it, which is why it is safe in ` +
        `logs, in this database and in backup metadata.`,
      posture:
        `${DATA_KEY_ENV} is the AES-256-GCM envelope over every stored secret and is ` +
        `DELIBERATELY NOT in the backup (ADR-0035) — a key stored beside its own ciphertext is ` +
        `not an envelope. A restore onto a box without it recovers every row and leaves every ` +
        `credential permanently undecryptable, so the gateway REFUSES TO START when the running ` +
        `key does not match the recorded fingerprint. An attestation records a human's CLAIM ` +
        `that the key is held elsewhere; RegulAIt cannot verify custody and does not pretend to.`,
    };
  });

  // ADR-0226: with any of sort/dir/cursor/offset/count the attestation
  // history answers the shared list contract for the same key (the running
  // key, or the recorded one); with none of them, the whole-history response.
  const attestationsList: ContractList<typeof dataKeyAttestations.$inferSelect, Record<string, never>> = {
    spec: DATA_KEY_ATTESTATIONS_LIST,
    filters: z.object({}).strict() as unknown as z.ZodType<Record<string, never>>,
    reader: {
      fetch: (q) =>
        db
          .select({ ...getTableColumns(dataKeyAttestations), _cursorAt: q.cursorAt })
          .from(dataKeyAttestations)
          .where(q.where)
          .orderBy(...q.orderBy)
          .limit(q.limit)
          .offset(q.offset),
      countable: (where) => db.select({ one: sql`1` }).from(dataKeyAttestations).where(where),
      idOf: (r) => r.id,
    },
    where: async () => {
      const posture = await dataKeyPosture(db, opts.dataKey);
      const target = posture.fingerprint ?? posture.recordedFingerprint;
      // no key: no row can match (the old route answered an empty list)
      return target ? eq(dataKeyAttestations.fingerprint, target) : sql`false`;
    },
  };
  app.get("/v1/security/data-key/attestations/export.xlsx", async (req, reply) => answerListExport(db, req, reply, attestationsList));
  app.get("/v1/security/data-key/attestations", async (req, reply) => {
    if (wantsListContract(req.query)) return answerListPage(db, req, reply, attestationsList);
    const posture = await dataKeyPosture(db, opts.dataKey);
    const target = posture.fingerprint ?? posture.recordedFingerprint;
    const rows = target
      ? await db
          .select()
          .from(dataKeyAttestations)
          .where(eq(dataKeyAttestations.fingerprint, target))
          .orderBy(sql`${dataKeyAttestations.attestedAt} DESC`)
      : [];
    return {
      fingerprint: target,
      attested: rows.length > 0,
      attestations: rows.map((r) => ({
        id: r.id,
        fingerprint: r.fingerprint,
        attestedByUserId: r.attestedByUserId,
        attestedByLabel: r.attestedByLabel,
        method: r.method,
        locationHint: r.locationHint,
        note: r.note,
        attestedAt: r.attestedAt,
      })),
    };
  });

  app.post("/v1/security/data-key/attestations", async (req, reply) => {
    const body = attestSchema.parse(req.body);
    const fingerprint = fingerprintOrNull(opts.dataKey);
    if (fingerprint === null) {
      return reply.status(400).send({
        error: "no_data_key",
        detail:
          `${DATA_KEY_ENV} is not set in this gateway process, so there is no key to attest ` +
          `custody of. Set it and restart before attesting.`,
      });
    }
    for (const [field, value] of [
      ["locationHint", body.locationHint],
      ["note", body.note],
    ] as const) {
      if (value && LOOKS_LIKE_A_KEY.test(value)) {
        return reply.status(400).send({
          error: "looks_like_key_material",
          detail:
            `${field} contains 64 hex characters — that is the shape of the data key itself. ` +
            `This field records WHERE the key is stored, never the key. Writing it here would ` +
            `put it in plaintext in the database and therefore in the backup, which is exactly ` +
            `what the envelope split exists to prevent.`,
        });
      }
    }

    // ADR-0197 Q6: a fresh `key_management` step-up for exactly this key and method (never an API key; the
    // bootstrap credential only during first-admin setup, as for every step-up)
    const su = await requireStepUp(db, req, reply, dataKeyAttestStepUp(fingerprint));
    if (!su.ok) return reply;

    const actorUserId = req.authCtx.userId;
    let actorLabel = `bootstrap token (${req.authCtx.via})`;
    if (actorUserId) {
      const [u] = await db
        .select({ email: users.email, displayName: users.displayName })
        .from(users)
        .where(eq(users.id, actorUserId))
        .limit(1);
      actorLabel = u ? `${u.displayName ?? u.email} <${u.email}>` : actorUserId;
    }

    const row = await recordAttestation(db, {
      fingerprint,
      actorUserId,
      actorLabel,
      method: body.method,
      locationHint: body.locationHint ?? null,
      note: body.note ?? null,
      stepUp: su.method,
    });

    return reply.status(201).send({
      id: row.id,
      fingerprint: row.fingerprint,
      attestedByLabel: row.attestedByLabel,
      method: row.method,
      attestedAt: row.attestedAt,
      limits:
        "This records your CLAIM that the key is stored out-of-band. RegulAIt cannot reach into " +
        "a password manager, a KMS or a safe — it does not verify custody and never will. What " +
        "it now guarantees is that the ABSENCE of this claim is visible: on the boot line, in " +
        "this endpoint, and in every backup run's own output.",
    });
  });
}

/** ADR-0226: data-key custody attestations under the shared list contract (claims only; never key material) */
export const DATA_KEY_ATTESTATIONS_LIST: ListSpec<typeof dataKeyAttestations.$inferSelect> = {
  id: "data-key-attestations",
  sorts: {
    at: { expr: dataKeyAttestations.attestedAt, keysetAt: dataKeyAttestations.attestedAt },
    who: { expr: sql`lower(${dataKeyAttestations.attestedByLabel})` },
    how: { expr: dataKeyAttestations.method },
    where: { expr: dataKeyAttestations.locationHint },
    fp: { expr: dataKeyAttestations.fingerprint },
  },
  columns: {
    at: { label: "When", value: (r) => r.attestedAt },
    who: { label: "Who", value: (r) => r.attestedByLabel },
    how: { label: "Method", value: (r) => r.method },
    where: { label: "Pointer", value: (r) => r.locationHint },
    fp: { label: "Fingerprint", value: (r) => r.fingerprint },
    note: { label: "Note", value: (r) => r.note },
  },
  filters: [],
  defaultSort: { col: "at", dir: "desc" },
  idCol: dataKeyAttestations.id,
};
