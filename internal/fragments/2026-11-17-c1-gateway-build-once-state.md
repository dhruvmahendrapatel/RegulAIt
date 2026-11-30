<!-- fold: state-recap -->
**C1, CI gateway build handoff (ADR-0368, 2026-11-29).** A new small `gateway-build` job compiles the gateway and its
workspace dependencies once per run (the shards' former `pnpm --filter "@regulait/gateway..." build`) and hands its
dist outputs to the eight gateway shards and the web-only reader runner as a same-run artifact. Each runner checks
the exact artifact ID, archive digest, run, attempt, source commit, lockfile and runtime before restoring it. There is
no shard compiler or cache fallback. The shard, exact-once coverage, uniqueness and required aggregate gates stay in
place, and the aggregate now also requires the producer. This removes about 1,090 s of repeated shard compilation a
run, at the cost of one producer job's setup on the critical path. The PR body carries the measured runs.
