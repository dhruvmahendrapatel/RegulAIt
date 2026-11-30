-- ADR-0251 P-01b (lane N-GOV): HARD windows for model rate limits (`model_rate_limits`, ADR-0212).
--
-- 1. `model_rate_reservations`: one row is one slot an allowed model dispatch took inside a model rate-limit window.
--    The governed model gate writes it in the same transaction as the recount, under a per-(user, model) advisory
--    lock, only when a limit binds the call, enforcement is on and the decision is allow. The window counts these rows
--    instead of `usage_events` (written after the provider replies), so concurrent dispatches can no longer overshoot
--    a limit. Rows older than the longest window (30 days) are pruned by the reserving statement.
-- 2. `model_rate_limits.slots_since`: the moment a limit began counting slots. Its window counts `usage_events`
--    before it and slots from it. Existing limits take the time this migration runs, so the calls already in their
--    windows (usage rows) still count after the upgrade.
--
-- Hand-authored, additive and idempotent. No functions or triggers (zz-dbguard-0185 checked by hand).
CREATE TABLE IF NOT EXISTS "model_rate_reservations" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE CASCADE,
  "agent_id" uuid NOT NULL REFERENCES "agents"("id") ON DELETE CASCADE,
  "at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "model_rate_reservations_window_idx"
  ON "model_rate_reservations" ("user_id", "agent_id", "at");
--> statement-breakpoint
ALTER TABLE "model_rate_limits" ADD COLUMN IF NOT EXISTS "slots_since" timestamp with time zone DEFAULT now() NOT NULL;
