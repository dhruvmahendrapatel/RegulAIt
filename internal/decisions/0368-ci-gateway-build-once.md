# ADR-0368: Build the gateway once for CI test shards

- **Status**: Proposed
- **Date**: 2026-11-17 (revised 2026-11-29: dedicated producer job, eight shards; renumbered from 0350, which main took)
- **Related**: ADR-0262 (fast and full CI), ADR-0323 (scope-aware gateway tests), ADR-0176 (open source first)

## Context

The C1 CI lane removes repeated compilation before gateway tests. Each of the eight gateway shard runners runs
`pnpm --filter "@regulait/gateway..." build` before its slice of the suite: 95-179 s a shard, 1,090 s of runner time a
run (median of the five latest green `ci.yml` pushes to main, 2026-11-29). `build-and-test-base` separately runs
`pnpm -r build` (median 153 s) inside a job whose median length is 502 s. Web-only PRs use one gateway runner for tests that read web sources; this selector and all
existing test, coverage and aggregate gates must survive the change.

## Open-source comparison, before implementation

Two maintained MIT-licensed official GitHub Actions approaches were compared using their GitHub repository metadata
and README APIs on 2026-11-17:

- [actions/upload-artifact](https://github.com/actions/upload-artifact/tree/cf430e030ddbb5b0abf93d22962f4752f3646cd9)
  with [actions/download-artifact](https://github.com/actions/download-artifact/tree/9000827ccba6bdab643e8b6fd33ac0654aef8333).
  An upload returns its unique artifact ID; a download can select exactly that ID from its current workflow run,
  without a repository token or another run identifier. A single ID extracts directly into the requested path,
  as documented at the pinned download revision. The workflow already uses these exact-pinned actions for shard
  reports. Chosen: this is a producer-to-consumer handoff within one run.
- [actions/cache](https://github.com/actions/cache/tree/3edfce9056124e459a23f683a21433670d47daca).
  Its documented scope is key, version and branch; the default branch cache is available to other branches, and
  `restore-keys` permit stale prefix matches. It is useful for dependency downloads, whose existing pnpm cache stays
  unchanged. It is not chosen for executable build outputs: a miss would require another compiler path, and accepting
  prior runs would add freshness and trust policy that this handoff does not need.

The upload repository metadata reported a 2026-10-07 push; the cache repository a 2026-07-15 push. The API commands
were `gh api repos/actions/<name>/readme`, `gh api repos/actions/<name>` and the commit endpoint. Comparison notes and
source captures were written before editing the workflow. No new dependency or action revision is introduced.

## Decision

1. **One small producer job, not the base job.** A new `gateway-build` job (needs `scope`, runs exactly when the
   shards do) runs install and the shards' own former command, `pnpm --filter "@regulait/gateway..." build`, then
   packages `apps/gateway/dist` and every `packages/*/dist` that build produced into one gzip tar. Same command, same
   outputs, so the shards test exactly what they tested before. The artifact holds no dependency store,
   `node_modules`, database, credential file or application state. The first version of this ADR reused
   `build-and-test-base`'s build instead; measured on main that would make every shard wait the whole ~502 s base job
   (package suites and static pre-flights included) instead of its own ~136 s build, about +6 min of wall clock a PR.
   The dedicated job costs one extra install and build (~3 min of runner time) and adds only its setup to the
   critical path. `build-and-test-base` is unchanged.
2. **Pass a specific artifact, not a cache key.** The base uploads it under a run/attempt-specific name, with one-day
   retention and no second compression pass. It exposes the upload's artifact ID, the tar's SHA-256 and its producer
   attempt as job outputs. Gateway runners need both scope and the successful `gateway-build` job. They reject an empty or
   non-numeric ID before invoking the pinned download action. They provide only that ID and a destination: no name
   pattern, cache fallback, token, repository or alternate run.
3. **Verify before extraction.** A runner checks the tar against the producer job's SHA-256 output and compares the
   manifest exactly with its current run ID, producer attempt, checked-out `git HEAD`, SHA-256 of `pnpm-lock.yaml`,
   Node version, operating system and architecture. Missing fields, changed content, source, lockfile or runtime fail
   before extraction. The action's own transfer checks do not replace this explicit failing checksum step.
4. **Retry semantics.** A failed shard retried within the same run can use its successful producer's original attempt,
   bound through that job's output. It still requires identical source, lockfile and runtime. A different run cannot
   supply the handoff, and an absent artifact is a failure, never a rebuild or a stale restore.
5. **Keep all checks.** The eight-way matrix, the exact-false web-only selector, both gateway test invocations,
   per-shard reports and uniqueness pre-flight, exact-once coverage, required `build-and-test` aggregate, permissions,
   timeouts and action pins stay intact. The required `build-and-test` aggregate also requires `gateway-build` to
   succeed whenever `code` is set. A failed producer skips the dependent shards and the aggregate fails; docs-only scope still permits only its explicitly scoped skips.

## Consequences and validation

- The gateway compiler runs once per run for the shards instead of eight times: about 1,090 s of shard build time
  is replaced by one ~150 s build plus one job's setup and the eight download/verify steps. One runner is added (the
  producer); eight builds are removed. Other workflows' and jobs' builds (`build-and-test-base`, `spa-journeys`) are
  unchanged: they need the web bundle or must not wait on another job.
- The shards now start after the producer instead of at once. The critical path grows by the producer's setup and
  queue wait, not by its build, which the shards no longer repeat. Hosted timings in the PR body are the evidence.
- `.node-version` currently names a Node major. A rollout resolving it differently between producer and consumer fails
  closed. An intentional runtime change needs a new successful producer; a test runner never silently accepts it.
- `scripts/ci-gateway-build-once.test.mjs` executes the workflow's actual pack and restore shell steps against temporary
  Git workspaces. It proves restored gateway/package exports, rejection of wrong run, producer attempt, source,
  lockfile, runtime, corrupt archive and missing digest, exact-ID refusal, and same-run failed-shard retry. Existing
  CI-scope tests continue to exercise web-only/full/docs selection and the required aggregate.
- Hosted artifact upload/download and runner timings are validated only by hosted CI runs; they are not represented
  as locally exercised. The root builder report records exact command outcomes and timing evidence separately.
