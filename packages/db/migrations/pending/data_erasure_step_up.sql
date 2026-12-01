-- Pending migration data_erasure_step_up (numbered at merge, ADR-0252). ADR-0224 addendum 2026-12-01: completing a
-- data-subject erasure (POST /v1/privacy/requests/:id/close with outcome completed on an erasure request) is bound to its
-- own step-up kind, `data_erasure`. No other grant authorises an erasure, and a `data_erasure` grant authorises nothing
-- else. Hand-authored (never drizzle-kit generate). Re-runnable: every statement is idempotent.
--
-- The three kind CHECKs carry all eleven kinds (endpoint_addon_removal's ten and `data_erasure`); another migration that
-- rewrites them must carry every kind listed here. The existing org row requires the new kind too (ADR-0180 first load,
-- no grandfathering). No table, function or trigger is added.

ALTER TABLE "step_up_grants" DROP CONSTRAINT IF EXISTS "step_up_grants_action_kind_check";
--> statement-breakpoint
ALTER TABLE "step_up_grants" ADD CONSTRAINT "step_up_grants_action_kind_check" CHECK (
  "action_kind" IN ('approval_decide', 'settings_relax', 'evidence_hold_override', 'break_glass', 'passkey_manage', 'owner_change', 'identity_manage', 'pseudonym_reveal', 'key_management', 'endpoint_remediation', 'data_erasure')
);
--> statement-breakpoint
ALTER TABLE "webauthn_challenges" DROP CONSTRAINT IF EXISTS "webauthn_challenges_action_kind_check";
--> statement-breakpoint
ALTER TABLE "webauthn_challenges" ADD CONSTRAINT "webauthn_challenges_action_kind_check" CHECK (
  "action_kind" IS NULL
  OR "action_kind" IN ('approval_decide', 'settings_relax', 'evidence_hold_override', 'break_glass', 'passkey_manage', 'owner_change', 'identity_manage', 'pseudonym_reveal', 'key_management', 'endpoint_remediation', 'data_erasure')
);
--> statement-breakpoint
ALTER TABLE "org_settings" DROP CONSTRAINT IF EXISTS "org_settings_step_up_actions_check";
--> statement-breakpoint
ALTER TABLE "org_settings" ADD CONSTRAINT "org_settings_step_up_actions_check" CHECK (
  jsonb_typeof("step_up_actions") = 'array'
  AND "step_up_actions" <@ '["approval_decide", "settings_relax", "evidence_hold_override", "break_glass", "passkey_manage", "owner_change", "identity_manage", "pseudonym_reveal", "key_management", "endpoint_remediation", "data_erasure"]'::jsonb
);
--> statement-breakpoint
ALTER TABLE "org_settings" ALTER COLUMN "step_up_actions" SET DEFAULT '["approval_decide", "settings_relax", "evidence_hold_override", "break_glass", "passkey_manage", "owner_change", "identity_manage", "pseudonym_reveal", "key_management", "endpoint_remediation", "data_erasure"]'::jsonb;
--> statement-breakpoint
-- first load (ADR-0180): the existing row requires the new kind too; the append keeps every kind already in the row
UPDATE "org_settings" SET "step_up_actions" = "step_up_actions" || '["data_erasure"]'::jsonb
  WHERE NOT ("step_up_actions" ? 'data_erasure');
