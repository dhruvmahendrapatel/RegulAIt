-- Pending migration dsr_upheld_objection_digest_idx (numbered at merge, ADR-0252). ADR-0224 addendum 2026-12-01: while
-- the processing limit is on, each governed call looks up the digests of the emails and phones in its input among the
-- upheld objections (kind 'objection', status 'completed'). This partial index serves that lookup, so its cost grows
-- with the input, not with the number of requests. Hand-authored (never drizzle-kit generate). Re-runnable.
CREATE INDEX IF NOT EXISTS "data_subject_requests_upheld_objection_digest_idx"
  ON "data_subject_requests" ("subject_digest")
  WHERE "kind" = 'objection' AND "status" = 'completed';
