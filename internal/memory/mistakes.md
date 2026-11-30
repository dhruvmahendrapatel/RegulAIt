# mistakes.md — the ledger of my own errors

Standing instruction from the owner (2026-08-13): track every mistake I make
building RegulAIt, so the same mistake is never made twice. Read this at
session bootstrap alongside CLAUDE.md and STATE.md.

Rules for this file:
- **Append-only.** An entry is never softened or deleted; a repeat of a logged
  mistake gets its own entry marked **REPEAT**, which is the signal the rule
  below it failed and needs rewriting.
- Every entry ends in a **rule** — one imperative sentence a future session can
  obey mechanically. A mistake without an extractable rule isn't understood yet.
- Mistakes only. Defects found in the code are findings, not mistakes; they go
  in ADRs. This file is for errors in **my process** — wrong claims, broken
  tests, bad briefs, harness accidents.

---

## 2026-08 (brand/UI session and the pillar review)

### M-001 — Asserted a browser behaviour as fact in a comment, from a guess
The skip-link focus test failed; I diagnosed "Chromium quirk", changed CSS, and
wrote a comment stating that diagnosis as fact. The real cause was my own
priming `click()` setting the document's sequential-focus start point.
**Rule: never write a causal claim into a comment until the cause is proven by
removing it and watching the failure disappear.**

### M-002 — Shipped a test that passed vacuously
The wordmark sweep "passed" because the route list was too narrow and the regex
let `RegulAIt-LLM` through on a trailing hyphen. Tightening it failed 14/15
routes — the test had been asserting nothing.
**Rule: a new test must be shown to FAIL against the defect it guards (break
the code or widen the input), and every positive assertion needs a control.**

### M-003 — Hand-computed numbers stated as measurements
8 of 13 hand-written contrast ratios were wrong, one an overclaim above AA.
Browser-measured values then found a real sub-AA colour.
**Rule: never state a computable number from mental arithmetic — measure it
with the tool that will judge it in production.**

### M-004 — Blamed the app when my test was wrong (seven separate times)
Wrong invoke body, wrong audit field names, wrong route, wrong response field,
misattributed seeded grant, invalid SSN test vector (987-65-4321 — area 900+ is
structurally invalid, so the detector was RIGHT to ignore it), and a "STILL
LEAKING" live re-probe that was my probe's bug. The app was right every time.
**Rule: when a probe fails, verify the probe against a known-good baseline
call before reporting a defect — the first suspect is my harness, not the app.**

### M-005 — `git stash` while a background agent was editing the tree
Stashing raced a subagent's writes.
**Rule: never stash or reset while any agent has the tree; use `git worktree`
for isolation.**

### M-006 — `pgrep -f`/`pkill -f` matched the invoking shell (exit 144, repeatedly)
The pattern matched my own command line and killed my shell.
**Rule: bracket one character of the pattern (`dist/mai[n].js`) so the
matcher's own command line can never match itself.**

### M-007 — Edited symbols into the wrong import block
Added audit-chain symbols to the `vitest` import instead of `./audit-chain.js`.
**Rule: after editing imports, read the whole import statement back before
running.**

### M-008 — Asserted absolute counts where earlier tests legitimately add rows
A new pii test used absolute row counts on a shared-DB suite; earlier tests
bill the same project.
**Rule: in shared-database suites, assert DELTAS around the action under test,
never absolute counts.**

### M-009 — Reused a test database with residue and got phantom 409s
User-creation 409s came from an earlier run's rows, not from the code.
**Rule: drop and recreate the scratch database before every suite run.**

### M-010 — Briefed a subagent with a wrong technical claim, stated as the goal
I told the MinIO agent to prove "overwrite and delete are both refused" by
Object Lock. Object Lock protects a VERSION, not a NAME: same-key PutObject
succeeds and a bare delete plants a delete marker. Following my brief verbatim
would have shipped the masking hole; the agent's measurement corrected me.
**Rule: a brief states the INVARIANT to protect ("verification must never read
an attacker-influenced head"), not the mechanism I assume enforces it — and
subagents must be told to contradict a brief the evidence disagrees with.**

### M-011 — Guessed API shapes instead of reading the neighbouring test first
In one session: `/v1/org-settings` for `/v1/org/settings`, `result.pii` for
`dispatch.pii`, a guessed connector payload, guessed 403/404/422 for an
attribution 400, and a reassign control that never drove the node to the
`blocked` state the kernel requires.
**Rule: before writing a test against any endpoint, read one existing test of
that same endpoint and copy its exact idioms — URL, payload, response shape,
and required state.**

### M-012 — Left a process-wide setting flipped in a shared-suite test
`org-settings.test.ts` set `defaultPiiMode: "block"` and never reset it.
Harmless under the old semantics, a 403-generator for every later file under
the new floor — caught only because I went looking for it (task #119 was this
same disease in auth/saml).
**Rule: any test that mutates a singleton (org_settings, env vars,
interception settings) restores it in the same test or an afterAll, and the
review for a semantics change includes grepping every OTHER file that touches
the knob.**

### M-013 — Watched work with a filter that could only see success
Early monitoring patterns grepped for the success marker only, so a crash
would have read as "still running". (Corrected before it bit — logged because
the pattern was written.)
**Rule: any wait-for-completion filter must match every terminal state,
failure included; silence must never be interpretable as progress.**

### M-014 — Two subagents parked on background watchers that cannot wake them
Both review agents stopped mid-task ("watchers armed", "waiting on the suite")
because they armed Monitor-style watchers on their own background runs — and a
subagent's monitors do not re-invoke it, so each sat idle until I nudged it.
The defect was in MY briefs: they never said so.
**Rule: every subagent brief that involves long-running commands must state:
never stop to wait on a monitor/watcher — poll the run's output file in a
bounded foreground loop, and do not end the turn before committing and
summarizing.**

### M-015 — Nearly redid work a dead agent had already finished
The delegation-conformance agent was killed mid-turn by a model-limit API error.
Its last words were "Now the ADR and README row", which read as "unfinished" —
but it had in fact written all four artefacts (test, ADR, spec doc, README row)
and died only before `git commit`. Re-running the brief would have duplicated
several hundred lines and burned another agent's budget.
**Rule: when a subagent dies from an API/limit/timeout error, inspect the
working tree for completed-but-uncommitted artefacts BEFORE re-dispatching —
a killed agent's last message describes its intent, never its file state.**

### M-016 — `git checkout <file>` to undo a bypass, in a dirty tree
Reverting a deliberate test-bypass edit with `git checkout apps/gateway/src/agents-connectors.ts`
threw away ~450 lines of uncommitted work in the same file, because checkout restores the
whole file from HEAD, not the one edit. Rebuilt and re-verified, but the work was gone
for a while and could have been lost entirely. (Self-reported by the agent that did it.)
**Rule: never `git checkout`/`git restore` a FILE to undo a temporary edit while that file
holds uncommitted work — reverse the exact edit with Edit, or commit first so the revert
has a floor to land on.**

### M-017 — Verified new browser specs individually, never as a suite
I added three Playwright specs and validated each on its own fresh database.
They passed. Run as a SUITE they broke five others, because the e2e suite
shares ONE seeded database and the seeded one-time password is single-use: my
specs consumed it and then set a PRIVATE new password, so every later admin
spec was locked out. The existing specs had already solved this with an
order-independent `signIn(page, email, candidates[], settleOn)` that tries the
one-time AND the shared password and settles on the shared one — I never read
one of those, only the first test of phase2, which is the one spec that
legitimately asserts the raw one-time flow.
A separate instance of the same blindness: shipping the ADR-0077 template
gallery added five "Template name for X" inputs to a page whose existing test
used `getByLabel("Name")`, turning a unique locator into six matches.
**Rule: after adding a browser spec OR adding form controls to a page an
existing spec drives, run the WHOLE browser suite before claiming it verified
— and for shared-fixture suites, copy the order-independent sign-in helper the
later specs use, never the bootstrap flow the first spec asserts.**

### M-018 — A new spec file's NAME is part of its blast radius
After fixing the sign-in collision, two specs still failed in the suite
(phase4's rule test, phase5's "allow-list starts empty") though both passed
alone and paired with mine. Cause: the suite shares one seeded database and
several specs assert GLOBAL state ("starts empty", "this row is the one I
made"). My files sorted alphabetically ahead of the established suite, so they
mutated that state before those assertions ran. Renaming mine to sort last
took the suite from 2 failures to 107/107 — the specs' CONTENT was never the
problem, their POSITION was.
**Rule: in a shared-fixture e2e suite, name a new spec so it runs AFTER the
established ones (a `zz-` prefix here), and treat file order as part of the
fixture contract — a spec that asserts global emptiness can only be protected
by nothing running before it that writes.**

### M-019 — REPEAT of M-014: the no-parking rule was in the brief, and the agent parked anyway
The L4 discovery agent's brief contained M-014's rule word-for-word ("never park
on a watcher/monitor — poll in bounded foreground loops; do not stop until
done") — and the agent still ended its turn with "the monitors will notify me",
which they never can. A rule stated once in a long brief's process section does
not survive contact with the moment a long suite is launched: the agent reaches
for the harness's ergonomic default (background + watcher) because that is what
the tooling suggests in the moment. The fix is mechanical, not exhortative.
**Rule: a subagent brief must make parking impossible rather than forbidden —
instruct that long commands be run as a SINGLE FOREGROUND Bash call with an
explicit timeout (10 min is allowed) that tails the log itself, state that the
Monitor/background path is OFF-LIMITS for suite runs, and place that
instruction INSIDE the verification step it applies to, not in a separate
process-rules section.**

### M-020 — "run it last" was a Playwright rule; vitest orders files by SIZE
L24's gateway test created campaign/SoD rows; two earlier files asserted the
global "none has ever existed" posture statements. The agent applied M-018's
rule — rename to sort last — and its suite went green. But M-018 is about
Playwright, which runs files alphabetically; the gateway vitest suite runs
sequentially in SIZE order (fileParallelism: false, default sequencer), so the
rename changed nothing and the green run was luck: my independent re-run of
the identical commit had the "polluting" file run first and failed the
emptiness assertion. Two lessons. First, a nondeterministically-ordered green
suite does not prove order-independence — only a run forcing the hostile
order does. Second, the emptiness assertions themselves were M-008 debt from
the day they were written ("only this file creates rows" is a claim about
every FUTURE file, which no present file can make). Fixed by pinning the
zero-state statements inside a rolled-back transaction that empties the
tables (order-proof, touches nothing durable) plus a two-way consistency
check on the live endpoint.
**Rule: a shared-DB test may assert global emptiness ONLY inside a
rolled-back transaction that creates that emptiness; file naming is an
ordering tool in Playwright alone, and any "only this file writes X" comment
must be treated as already false.**

### M-021 — REPEAT of M-006: pkill -f matched the invoking shell again (exit 144)
Restarting dockerd, I wrote `pkill -f 'dockerd$|dockerd '` — the second
alternative is a substring of my own command line, so the shell killed itself,
eleven entries after M-006 recorded this exact failure with a working rule I
did not apply. The rule was fine; I reached for pkill without consulting the
ledger because the command felt too small to check. That is the failure mode:
rules are consulted for big operations and skipped for reflex ones, but M-006
class bugs live ENTIRELY in reflex commands.
**Rule: before ANY pkill/pgrep -f, mechanically bracket one character of the
pattern (`docker[d]`) or use pkill -x with the exact process name — no
exceptions for "quick" commands, which are where this always happens.**

### M-022 — "commit small, don't push" is not durable in a workspace that rolls back
This container silently reverted the working tree to an old snapshot at least
three times in one session. I adapted by telling every agent to commit in small
scoped chunks — but I ALSO told them "do NOT push" (to keep the shared branch
tidy and let me verify first). A local commit does not survive a snapshot
rollback: when the L6 agent was killed by a model limit near the end of its
task, the rollback that followed erased every commit it had made, and `git
fsck` found nothing recoverable. Hours of work vanished for a reason that had
nothing to do with the work. The verify-before-push instinct is right in a
stable workspace and wrong in an unstable one; durability beats tidiness when
the floor is moving.
**Rule: when a workspace has rolled back even once in a session, every
dispatched agent must PUSH each scoped commit to the shared branch immediately
after making it (verification then happens on pushed commits, and a bad commit
is reverted forward, never left unpushed) — and the coordinator must re-verify
its own HEAD against `origin` before every action, not only before commits.**

### M-023 — Claimed a reproduction before running the negative control
Diagnosing an order-dependent test failure, I ran the two suspect files in what
I called "the hostile order", saw green with my fix, and wrote "the pair passes
in the hostile order" — presenting it as proof the fix addressed the observed
red. Then I ran the bypass (fix reverted, same order) out of habit and it ALSO
passed: the pairing reproduced nothing, so my "proof" had been a green run with
no failing counterpart, which is exactly the vacuous evidence M-002 exists to
forbid. I corrected it in the same turn, but only because I ran the control at
all; had I skipped it, a false causal claim would have gone into the record.
**Rule: never describe a run as a reproduction until the negative control has
been run and FAILED — "it passes with the fix" is evidence of nothing without
"it fails without the fix" in the same configuration, and the two runs must be
reported together or not at all.**

### M-024 — A guard was proven only in the case where it was easy to fire
L6's live verification proved the copilot's grounded refusal by asking a
no-project user about a nonexistent object: retrieval returned zero rows, the
refusal fired, and the guard was recorded as working. Manual testing later
found the real hole: an ADMIN asking about a nonexistent entity gets a
keyword-planned query that ignores the entity, returns eight real unrelated
approvals, and the model narrates "for the Zorblatt Quantum Compliance Widget,
8 approvals were requested" — a fabricated subject attached to true numbers,
stamped `modelNarrationVerified: true`. Both the brief and the test chose the
EMPTY-retrieval case, where refusal is nearly automatic, and never the case
where plausible data exists but does not answer the question — which is the
only case that distinguishes a grounded system from a fluent one.
**Rule: to prove a guard, construct the case where the guard must fire DESPITE
plausible, real, well-formed data being available — a guard exercised only
against absent or malformed input has been shown to handle absence, not to
handle the failure mode it was built for.**

### M-025 — Diagnosed data loss from a stale filesystem, having skipped my own rule
Asked what work remained, I read `internal/product/PENDING.md`, found 126 lines with
no addendum and a last-commit date predating the day's work, and began forming
the conclusion that the concurrent local session had clobbered six agents'
updates in a bad merge. All of it was wrong: the container had silently rolled
back again, `origin` held every commit intact, and one `git fetch` would have
shown it. The galling part is that M-022's rule has two halves — agents push
every commit, AND *"the coordinator must re-verify its own HEAD against `origin`
before every action, not only before commits"* — and I had written that
sentence myself hours earlier. I followed the half that protects the work and
skipped the half that protects the diagnosis, and came within one message of
publicly accusing a collaborator's session of destroying data it had not
touched.
**Rule: treat any observation of missing or reverted content as a claim about
the FILESYSTEM until `git fetch && git rev-parse HEAD origin/<branch>` proves
otherwise — never as a claim about another author, and never report it as one;
a rolled-back workspace and a hostile merge look identical from inside the
tree.**

## M-026 (2026-08-22) — I read a 200 from a decision-only invoke as an execution, twice

During the B7 retest I "generated three project-attributed dispatches" and later
"dispatched under an active config version" by POSTing `/v1/agents/:id/invoke`
without `dispatch: true` — and took the three 200s as proof the calls executed.
They were governance PREVIEWS: the endpoint returns the decision object and
executes nothing (the ledger even says so — "a decision-only invoke still
previews mocks (it executes nothing)"). The vacuous probes then produced a
false FAIL on the brand-new usage-stamp column (all stamps NULL — because no
usage rows were ever written), and I spent four diagnostic steps auditing dist
freshness, write sites, and resolution code before checking what the 200 had
actually returned. The M-004 discipline (check the harness before the code)
eventually caught it, but the probes should never have been trusted: a probe
that generates state must be verified by the STATE it claims to generate (the
usage row, the audit row with the right shape), not by its status code.
**Rule: an HTTP 200 proves the request was accepted, not that the effect
happened — before building any conclusion on a state-generating probe, read
back the state it claims to have written; for RegulAIt specifically,
`/v1/agents/:id/invoke` executes nothing without `dispatch: true`.**

## M-027 (2026-08-23) — four slice agents in a row stalled "waiting for a monitor" that was not running

B7b, B7c, B8a and B8b's build agents all ended their turns mid-verification with
words like "waiting for the monitor notification" — but the harness notifies the
coordinator precisely when an agent has NO live background children, so the
monitor each believed was armed was already gone, and nothing would ever wake
them. Worse, B8b stopped with its entire slice UNCOMMITTED in a container that
silently rolls back working trees. Each stall cost a coordinator round-trip
message to resume; the fix that actually worked (B8c ran clean) was putting it
in the dispatch brief: run the final suite IN THE FOREGROUND of the turn, do not
background it, and end the turn only after stating the numbers.
**Rule: a subagent's definition-of-done must be reachable inside a single turn —
instruct agents to run terminal verification in the foreground and to state the
result before stopping; treat any agent report of "waiting for a monitor/
notification" as a stall to resume immediately, not a state to wait on.**

## M-028 (2026-08-23) — a subagent answered a research question from a rolled-back tree, confidently and in detail

Asked to gap-check RegulAIt against an external project's feature set, an Explore
agent returned a meticulous 12-row verdict table with file:line citations — built
entirely against a **months-stale snapshot**. The container had rolled the working
tree back (8th occurrence) to `a11fdc5`, where `internal/decisions/` stops at 0064;
the agent duly reported "there is no ADR-0066", "virtual keys is not a shipped
concept", and NONE verdicts for capabilities that ADRs 0065–0096 had long since
built. Nothing in its output looked wrong: the citations were real, the greps
were real, the tree was just old. I caught it only because one claim contradicted
something I had probed myself hours earlier (`usage_events.virtual_key_id`, in
the B7a retest) — i.e. by luck of overlap, not by process.
M-022/M-025 made the coordinator verify HEAD before diagnosing missing content;
this extends that to DELEGATED reads, where the coordinator never sees the tree
the agent saw.
**Rule: any subagent that reads the repo must verify `HEAD == origin/<branch>`
(and one cheap invariant such as the ADR file count) BEFORE reading, and must
print the HEAD sha in its answer as proof. A research verdict with no stated HEAD
is unciteable — re-run it. Absence of evidence from an unverified tree is not
evidence of absence.**

## M-029 (2026-09-06) — I judged a slice "untested" from ONE commit's stat, and overwrote the tests

The B10a agent was killed mid-slice by a session limit. Reviewing what survived, I
ran `git show --stat` on the FIRST of its two commits, saw no `.test.ts`, and
concluded "the implementation shipped but there are no tests — this slice is
unverified enforcement code." I said so to the owner, wrote a 186-line
replacement test file, and only discovered the truth when `git status` reported
the file as **M** rather than untracked: the agent had written a thorough
492-line suite (16 cases, several stronger than mine — the key-exchange bypass
path, default-above-ceiling coherence, all four lifecycle states) and committed
it in the SECOND commit, which I never inspected. My file had clobbered it.

Worse, the evidence was in front of me and I read it backwards. The module comment
said the invariant was pinned by `api-key-expiry.test.ts` "rather than trusting
it", and I treated that as an agent citing a test it never wrote — an accusation
of dishonesty — when it was a plain true statement and my check was the thing that
was incomplete. Nothing was lost only because the work had been pushed, so
`git checkout` restored it.

**Rule: to judge what a multi-commit slice contains, diff the whole RANGE
(`git diff --stat <base>..<head>`, or `git log --stat`), never one commit; and
before writing any file, establish whether it already exists. When an artifact
references another by name, that is evidence FOR its existence — go look for it
before concluding the reference is false.**

## M-030 (2026-09-07) — I "corrected" a right attribution into a wrong one by checking only direct dependencies

PENDING §5 recorded that the suite's `TypeError: socket.destroySoon is not a
function` originated in `@hono/node-server`. In an earlier session I decided that
was a misattribution, and edited the file to say so with a flat factual claim:
*"that package is not in this repo at all."* I had checked the workspace
`package.json` files, found no `hono`, and stopped.

It is in the repo. It is a **transitive** dependency of
`@modelcontextprotocol/sdk@1.29.0` (`pnpm-lock.yaml:4223`) — which is exactly why
no workspace manifest mentions it. A single `grep` of the lockfile, or one
`pnpm why`, would have shown it. Instead the stack frame proved it during the
B13a retest: `Timeout.forceClose (@hono/node-server/dist/index.mjs:390:14)`.

Two distinct failures, and the second is the worse one. First, I searched the
wrong surface — direct dependencies are a subset of what is installed, so their
absence proves nothing about presence. Second, and this is the real error, I
published a **universal negative** ("not in this repo at all") on the strength of
one narrow check, and I published it as a *correction*, which carries more
authority than an ordinary claim: it tells every later reader that the question
was examined and settled. A wrong correction is worse than the wrong thing it
replaced, because it forecloses the check.

The same shape appeared twice more in the same review. I told the owner
`boot.ts`'s `/app` and `/admin` banners "now 404" — they 302 to `/ui` and resolve
200; I had inferred the consequence from the ADR that removed the routes instead
of issuing the request. Both claims were about observable runtime behaviour, and
both would have cost one command.

**Rule: to claim something is ABSENT, search the surface where it would actually
appear — for a dependency that is the lockfile or `pnpm why`, not the manifests.
Never assert a universal negative from one narrow check. And hold a CORRECTION to
a higher standard of evidence than the claim it overturns, because it is read as
settled: verify it directly, and if the direct check is cheap (one command, one
request), run it rather than reasoning to the consequence.**

## M-031 (2026-09-07) — the same error as M-030, three hours later, in the same review

Writing the F05 brief I stated that `mcp-proxy.test.ts` "currently passes while
doing exactly that" — executing arguments an approver never signed — and put the
same claim into `PENDING.md`. It is false. That test queues its approval with
`{text:"hi"}` and executes with `{text:"hi"}`; its retry with `{text:"again"}` is
refused by **single-use consumption**, not by any payload check. The suite never
exercised the hole in either direction. The build agent read the file, found the
claim wrong, and added a genuinely mismatched attempt instead of editing
assertions to match my description — which is the only reason the new test proves
anything.

The finding itself was real, and that is what makes this worth its own entry: a
true conclusion reached through a fabricated intermediate. I inferred what the
test demonstrated from its *shape* — an approval, then two calls with different
arguments — without reading the arguments the first call passed. Had the agent
trusted the brief, it would have written a test that asserted my story rather
than the behaviour.

This is M-030's rule (published a claim I had not directly checked, in a form
that reads as settled) recurring **within the same session in which I wrote
M-030**, against a file I had open. Writing the rule down did not transfer it,
because I filed M-030 as being about *dependency resolution* rather than about
the move underneath it: reasoning to what an artifact must contain instead of
reading it.

**Rule: when a brief or a status file asserts what a specific test, file or route
DOES, quote the lines that show it — reading them at the moment of writing, not
recalling them. If the claim is worth stating as fact to another agent, it is
worth the one command that confirms it. And when logging a mistake, name the
MOVE, not the domain: "I did not check the lockfile" is a fact; "I asserted
content from structure" is the rule.**

## M-032 (2026-09-08) — I silenced my own instrument, then nearly reported its silence as a result

Verifying N1, I ran the gateway suite twice and got **159 of 173 files "failed"**
with 2464 tests skipped, on databases I had just created. The tree under test was
sound. Postgres was simply **down** — every database-backed `beforeAll` threw
`ECONNREFUSED 127.0.0.1:5432`, and the 233 tests that passed were the pure ones
needing no database.

I could not see that from the run, because my own harness hid it. I had written
the setup step as:

```
psql ... -c "DROP DATABASE ..." -c "CREATE DATABASE ..." >/dev/null 2>&1
```

`2>&1` to `/dev/null` discarded the connection error from the one command whose
failure invalidates everything after it. The suite then ran against a database
that did not exist, and reported that as 159 failing files.

Two things make this worse than an ordinary slip. First, I had **already written
the rule** — `TESTING_CHECKLIST.md` gained a preamble two batches earlier saying
*"a run reporting mass skips is a dirty database, not a passing suite"*. I had
considered only a **dirty** database, not an **absent** one, so my own warning
did not fire for me. Second, this session's entire value has been catching
results that look like findings but are artefacts; had I pasted "159 files
failed" into a report, I would have manufactured exactly the kind of false
regression I keep catching in others' runs — on somebody else's correct work.

The near-miss was luck of temperament, not process: the number was implausible
enough that I looked at a failure body instead of reporting the summary. A
slightly *less* dramatic wrong answer — say 3 files failing — would very likely
have been reported.

**Rule: never discard stderr from a setup or precondition step. Redirecting a
command's errors is only ever acceptable for a command whose failure does not
change the meaning of what follows. Every verification harness must make its
preconditions ASSERT rather than assume: probe the dependency, fail loudly, and
abort — a run that cannot distinguish "the code is broken" from "my instrument is
absent" produces no evidence in either direction. And when a result is dramatic,
that is the moment to check the instrument first, not the code.**

## M-033 (2026-09-09) — my non-vacuity technique cannot see a vacuous assertion, and I had been claiming it could

Across five batches — B13a, B14, N1, N2 and S9 — I have certified work as
non-vacuous the same way: neutralise the control in place, re-run, and confirm
the relevant tests redden. I treated a red as proof the test was doing its job,
and a green on an "unchanged behaviour" case as the correct negative control.

S9 showed the gap. Of three fixed sites, only one reddened. The other two stayed
green **while demonstrably reading the wrong row** — verified, not assumed. The
sharpest is `credentials-keys.test.ts`: it asserts
`not.toContain("sk-nina-own-key")` against a row fetched by an unordered read. A
row belonging to *another user* satisfies that assertion trivially. The test
exists to prove one user's stored key never leaks into another's ciphertext, and
it was capable of proving that about a row belonging to nobody in particular.

**Reverting a fix tests whether the FIX is load-bearing. It cannot test whether
the ASSERTION is.** And the two failure modes are indistinguishable from the
outside: a vacuous assertion staying green under a probe looks exactly like a
correctly-unaffected negative control. Every "N of M reddened, the rest correctly
stayed green" I have reported this session carries that ambiguity, and I did not
flag it once, because the technique had been working and I never asked what it
could not see.

I did not manufacture a red to reach 3-of-3, which is the failure this could
easily have become — the pressure to do so was real, since a clean sweep reads
better than a ragged one. But the honest report is only half the fix.

**Rule: a non-vacuity probe answers "is this fix load-bearing?", never "is this
assertion discriminating?" — treat them as two separate questions. When a probe
leaves a test GREEN, do not record it as a passing negative control until you
have checked WHY: confirm the neutralised code path was actually exercised and
that the assertion would fail on wrong data. Where an assertion is a negative
(`not.toContain`, `not.toBe`, `toBeNull`), suspect vacuity first — a negative
assertion is satisfied by the absence of a thing, which is exactly what reading
the wrong row gives you.**

## M-034 (2026-09-09) — deferred claims are the least-verified content in this repo, and I verify proportionally to what changed

ADR-0109 found that ADR-0107's deferred-sites table says `data_key_state` is "a
singleton by convention only". It is not: migration **0075** already gives it
`id text PRIMARY KEY DEFAULT 'singleton'` **plus** `CHECK (id = 'singleton')` —
the identical shape `org_settings` uses. The claim was wrong when written, and I
verified ADR-0107 without catching it.

My review was proportionate in the ordinary sense: I ran the suite, confirmed the
headline fix against the schema, and read the honest-limits section. What I did
not do — and would not normally do — is check each of eleven claims about work
that was **deliberately not done**. And that is the pattern worth naming.

**Verification effort in this project tracks what CHANGED. Deferred items change
nothing, so they attract none — while being exactly the material that future
batches are planned from.** A fixed line of code is exercised by a test the same
day. A sentence saying "this other thing needs a constraint" is exercised by
nobody, possibly for months, and then becomes a work item somebody scopes from.

This is the third instance. F08 caught two stale rows in `PENDING.md`'s backlog
inventory — the S3 Object-Lock sink described as unwired when `audit-chain.ts`
imports `GetObjectLockConfigurationCommand`, and copilot proposals described as
having no applier when B8c had built one. An external reviewer was misled by both.
Now a deferred-work table in an accepted ADR. Three for three: the errors are not
in the code, they are in the prose describing work not yet done.

**Rule: when an artifact defers work, the deferral's factual premise is a claim
like any other and gets checked at the moment it is written — "X lacks a
constraint", "Y is unwired", "Z has no applier" are all one command. And when
picking up deferred work later, re-verify its premise BEFORE scoping from it:
the reason the premise survived unchallenged is that nothing executes prose. The
cheapest place to catch this is the batch that writes the deferral, not the batch
that inherits it.**

## M-035 (2026-09-19) — a POSITIVE assertion can be vacuous too, if it watches one of several producers

M-033 recorded that a negative assertion (`not.toContain(secret)`) is satisfied by
an empty column, a missing row or a capture that never happened. S14 found the
mirror image, and it is the more dangerous one because it *looks* like a strong
test.

ADR-0112 scrubs conversations at the presentation boundary and must leave the
**model-bound replay** untouched. The guard for that asserted the provider
received the original text, and it passed **10 of 10** — while a deliberate
mis-siting probe had the provider being handed redacted text.

The cause: the invoke path has **two** model-bound sources and only one runs per
dispatch. With compaction eligible the wire comes from
`ConversationContext.messages` via `prepareConversationContext`; with the caller
on optimizer `passthrough`, compaction is skipped and the wire is
`ConversationContext.history`. The guard watched the first. The second was
silently broken and nothing went red.

It was caught only because the probe was written as "mis-site the scrub on path X"
rather than "remove the scrub" — a probe aimed at a *specific* producer, not at
the control as a whole. A blunter probe would have left it green and the ADR would
have shipped a guarantee it did not hold.

**Rule: when a test pins "X is unchanged" or "X still receives the real value",
first ENUMERATE the code paths that can produce X, then assert each one — and
write at least one probe per path rather than one probe for the control. A guard
covering one of several producers passes while another is broken, and a positive
assertion is no protection against that: it only proves the path it happens to
exercise. Ask "what else could have produced this value, and would my test have
noticed if that one broke?"**

---

## M-036 (2026-09-19) — I attributed a product rule to an ADR that never contained it, and the citation is what stopped anyone revisiting it

ADR-0110's Honest limits recorded a gap I was leaving open — a re-scan re-opens
the backup LEDGER row but never the FINDING — and excused it as **"pre-existing
ADR-0017 behaviour"**. STATE.md then repeated the attribution, and so did
PENDING.md's S13 entry, quoting a rule in quotation marks: *"a re-scan never
resets a finding's status"*.

**ADR-0017 does not say that, and never did.** Its only idempotency claim is that
*a re-scan never duplicates a ledger row* — a statement about **rows**, not about
**status**. The rule I quoted lived in exactly one place: an inline comment in
`apps/gateway/src/infra.ts` (line 883 at `48de1f0`). I had put quotation marks
around a code comment and a decision record's number around a line nobody decided.

**Why it cost something rather than nothing.** A rule attributed to an ADR reads
as *decided* — weighed once, by someone, for a reason recorded elsewhere — so the
honest move when you meet it is to respect it. The same rule sitting in a code
comment reads as *how it happens to work*, which invites the question "should it?"
By citing ADR-0017 I converted the second into the first, and S13 sat open for a
week behind a decision that had never been taken. It was caught only because S13's
brief told the agent to verify the premise; a brief that said "implement S13 as
filed" would have inherited the error and cited it again, which is how a
misattribution becomes load-bearing.

This is M-034's shape in a new place. There the lesson was that a *deferred* claim
is the least-verified content in the repo; here it is that a *citation* is, because
a reader's whole reason for not checking it is that it looks checked.

**Rule: before writing "pre-existing <ADR-NNNN> behaviour", or putting a rule in
quotation marks and a reference beside it, GREP THAT ADR FOR THE CLAIM. If the
text is not there, say where the rule actually lives — "an inline comment in
`<file>:<line>`" is a perfectly good provenance and an honest one, and it tells
the next reader the thing the ADR citation actively hides: that nobody has
decided this yet.**

---

## M-037 (2026-09-20) — a fixture resolved by a NON-UNIQUE natural key binds to another file's row, and "not 200" cheerfully accepts the wrong refusal

ADR-0117 had to prove that international PII is enforced on the compat/IDE
path. The test posted to `/v1/messages` with `model: "mock-balanced"` and
asserted `expect(res.statusCode).not.toBe(200)`.

It passed. It was not testing what it claimed.

The gateway's suite shares one database across files. Another file
(`redteam-depth.test.ts`) leaves an enabled agent — `rtd-subject` — carrying
the **same model string**. ADR-0020's tie-break for a duplicated model id is
deterministic and correct (lowest tier, then oldest `createdAt`, then id), and
it selects that foreign agent. This test's user has no grant on it, so the
route returns **403 `agent_denied`** — a refusal with nothing whatsoever to do
with PII, which satisfies `not.toBe(200)` perfectly.

So the enforcement claim on the IDE path had never once been exercised in a
full-suite run. **In isolation it passed for the right reason; in the suite it
passed for the wrong one** — the worst combination, because the isolated run is
the one a developer reaches for when something looks suspicious.

Two things make this its own entry rather than a restatement of M-026:

1. **The trap is the LOOKUP, not the assertion.** M-026 says verify by the row
   rather than the status code. Here even a careful author can pick a fixture
   by what looks like an identifier — a model name, an email, a slug — and in a
   shared database that key is not unique, so the *subject under test* silently
   becomes someone else's row. ADR-0107 recorded this shape for unordered
   single-row reads in **product** code; this is the same bug wearing a test's
   clothes, and a deterministic, correct tie-break is what delivers it.
2. **The weak assertion is what conceals it.** A refusal-shaped test is the
   easiest place in a codebase to accept the wrong reason, because the happy
   path is the one everybody scrutinises.

It surfaced only because the assertion was being strengthened for an unrelated
reason — to name the PII category rather than accept any non-200. The
strengthening failed, and the failure was the finding.

**Rule: in a suite that shares a database, resolve every fixture by an
identifier YOU created — an id, or a per-run unique token — never by a natural
key another file could also be using. And when a test asserts a refusal, assert
WHICH refusal: `not.toBe(200)` and `not.toBeNull()` are the same false comfort
as `not.toContain()`, satisfied by any outcome of the right shape. Ask "what
else in this database answers to the name I just used?"**

---

## M-038 (2026-09-20) — a passing suite is not a typecheck, and I treated it as one

ADR-0120's test file inserted a `config_versions` fixture with
`createdByUserId`. The column is `authorUserId`. There is no such field.

It passed. Not "passed a narrow run" — it passed **the full 2,819-test suite,
exit 0**, twice, and I had already started writing the ADR's verification
section around those numbers.

Two things had to line up. Vitest transforms through **esbuild**, which strips
types and never checks them, so nothing in the test run reads the schema type
at all. And **drizzle silently dropped the unknown key** rather than throwing,
so the insert succeeded with a null author and the row the test needed existed.
The fixture was wrong in a way that could not affect the assertion it supported.

The process error is mine and it is simple: after adding a new test file I ran
the suite and moved on. I had run `tsc` several times earlier in the same batch
— on the implementation — so "typecheck is clean" was true when I last checked
and I carried it forward past the point where it stopped being true. It was
caught only because the verification checklist runs build and tsc *after* the
suite, and even then I had piped both to `/dev/null` and read the exit codes,
which is the only reason I noticed rather than reporting green.

**Rule: a test file is CODE and gets the same gate as code — run `tsc --noEmit`
after adding or editing one, not just the suite. And never carry a "typecheck
passed" from earlier in a batch across a file you have since written: the
question is not whether it passed once, it is whether it passes NOW. When
reporting suite/build/typecheck together, read all three results — a suppressed
non-zero exit is worth more than a green summary line.**

## M-039 (2026-09-24) — I reused a uuid column for a value that is only sometimes a uuid, and built the fixture from the case that never differs

ADR-0120 widened policy simulation from ABAC policies to approval rules and rate
limits. The existing flip table had `policy_id uuid`, which was right for what it
was built for: ABAC simulation writes `decision.policyId`, always a real
`abac_policies` row. I reused that column for the rule path's
`Decision.ruleId` — and a kernel rule id is a uuid only when a **stored rule row**
matched. When the kernel reaches a decision without one it hands back a
**symbolic** id (`default-deny` and its siblings). Postgres raised 22P02 on the
insert and the whole simulation returned 500.

**It failed on precisely the traffic the feature exists to serve.** A preview of a
restrictive rule over real calls is the case that produces fall-through
decisions. My fixture had one entitled caller making three allowed calls, so
every replayed decision named a stored row and the other half of the value space
was never constructed. Six tests, all green, on a shape of input that could not
reach the bug.

Two things let it through the verification I did run. The dev database is shared
across sessions, so the transcript there happened to contain only rows whose
decisions matched stored rules — the feature reads **every** `mcp_tool` audit row
in the window, not just its own fixtures, and that widening of input is exactly
what made the shared DB an unreliable witness. And the full-suite run I did do
was on that same shared database, so the file ordering that produces a
fall-through row never occurred. It surfaced only when I ran the suite on a
**fresh** database, where a different file ordering put `mcp-proxy`'s unentitled
callers into the window first. It then reproduced two runs in three, which is
what a shared-state flake looks like from the outside — and the tempting reading,
which I nearly took, was "flaky suite" rather than "real 500".

The same fresh-DB run exposed a second, milder version of M-037 in my own new
file: `adr0122-mcp-discovery` asserted a specific `registeredAs` for a server on
`127.0.0.1`. The diff keys on host, most files in the package register fixtures
on that address, and so the assertion was about which suite ran last.

**Rule: a column's type is a claim about EVERY producer, not the one in front of
you. Before reusing a typed column for a newly-widened input, enumerate what the
new producer can actually emit — and if any case differs in shape, give it its
own column rather than the case you already had. Build the fixture from the
branch that differs, not the branch you wrote first. And when a feature reads
whole-table history rather than its own fixtures, a shared database cannot
verify it: run it on a FRESH one before believing green, and treat an
intermittent failure there as a defect to reproduce rather than a flake to
re-run.**

## M-040 (2026-09-25) — I built a fixture on org-global singleton state, one batch after writing the rule that says not to

M-039 ended with: *"when a feature reads whole-table history rather than its own
fixtures, a shared database cannot verify it."* I then wrote a new test file
whose `beforeAll` called `POST /v1/compliance/packs/seed`.

`compliance_packs` is unique on `(framework, version)`. It is org-global
singleton state. `compliance-packs.test.ts` asserts that ITS seed call creates
seven packs; mine had already created them, so its seed created zero and it
failed with `expected +0 to be 7`. My file passed. The suite that broke was the
one that had been correct for months.

**The tell I walked past.** I reached for the seed endpoint because it was the
convenient way to get a pack with the exact `controlRef` I wanted to assert on.
But the thing under test was the ROUTE — that the framework is a parameter, that
evidence is project-scoped, that a missing project yields nulls — and not one of
those assertions needed the shipped catalogue. I used shared state for
convenience and paid for it in someone else's file.

The fix was to author two packs with run-unique framework names, and to assert
the shipped NIST pack's content against the exported CONSTANT instead — which
needs no database at all, so it cannot collide with anything.

A second, duller error in the same file: a `sed` that replaced only the first
occurrence of a URL left two tests still querying the framework I had stopped
seeding. One of them passed anyway (it asserted on a later call that used the
right name), so the failure pointed at the wrong test. **When a
search-and-replace is part of a fix, grep for the pattern afterwards and count
the hits** — the edit is not done because one call site changed.

**Rule: before a fixture writes anything, ask whether the row is SCOPED TO THIS
RUN or SHARED BY THE ORG. A singleton — org settings, a seeded catalogue, an
activation pointer, a CHECK constraint — belongs to every suite, so creating it
is as much an act on other files as deleting it would be. Prefer run-unique
rows; where the shipped content itself is the claim, assert it against the
exported constant rather than seeding it.**

## M-041 (2026-09-26) — I wrote a runbook command I had never run, and shipped it

Asked to add a native-Postgres path to the demo runbook, I wrote the whole
section — commands, environment variables, caveats — and committed it. Then I
went to verify it, and the very first thing I had told an operator to type was
wrong:

```bash
openssl rand -base64 32     # what I wrote
openssl rand -hex 32        # what the product requires
```

`keyBytes` (`apps/gateway/src/secrets.ts:32-35`) does `Buffer.from(key, "hex")`
and demands 32 bytes. A base64 key is 44 characters of mostly-not-hex.

**Why I got it wrong is the interesting part**, and it is not carelessness about
the code. I *did* look it up. `packages/shared/src/audit-scrub.ts` says, in a
comment about what a secret looks like, that `REGULAIT_DATA_KEY` "is base64 of
32 random bytes and looks like any other base64." I read that, believed it, and
wrote the runbook from it. `app.ts:206` says "hex AES-256 key" eleven hundred
lines from where I was reading. **Two comments in this repo disagreed and I
happened to read the wrong one** — and an implementation is not a comment, so
the only source that could have settled it was `keyBytes`, which I did not open
until the suite failed.

**What the failure looked like, which is the second lesson.** Nothing rejected
the bad key. The ADR-0063 boot gate checks key *continuity*, not *format*;
`dataKeyFingerprint` HMACs `Buffer.from(hex,"hex")`, which returns a short
buffer rather than throwing. So the gateway booted clean, printed its posture,
seeded most of the way, and then failed at the first credential write as
`500 {"error":"internal"}` — six `seed.test.ts` tests red, none naming the
cause. I initially read that as a regression in my own change. It was not; it
was my key. Recorded as **D01** in PENDING, because a product that answers an
unnamed 500 to its simplest misconfiguration has a real defect independent of
my typo.

I had also, in the same turn, told the owner the section was written "but not
executed end-to-end yet" and that I would walk it. That disclosure is the only
reason this is a small mistake instead of a live failure at a customer demo on
Monday — but disclosing that something is unverified is not a substitute for
verifying it before committing it.

**Rule: a procedure is not documentation until it has been executed. Never
commit a runbook step, install command, or env-var value that has not been RUN
in the state the reader will be in — and when a value's format is the claim,
read the PARSER, not a comment about it. Comments disagree; `Buffer.from` does
not. If a procedure must be written before it can be run, say so IN THE FILE,
not only in chat, and go run it before the turn ends.**

## M-042 (2026-09-26) — I made M-040 again, one file later, and the rule as written did not stop me

M-040 says: *"before a fixture writes anything, ask whether the row is SCOPED
TO THIS RUN or SHARED BY THE ORG."* I read that rule this session. I then wrote
a G2 test that flipped `mcpPrivateRangesDefault` — the org-settings **singleton**
— to prove that an egress refusal does not trip the new circuit breaker.

It passed alone. It failed in the full suite: `expected 502 to be 403`. Some
sibling file had left `127.0.0.1` in the shared `egress_allow_hosts` table, so
my "now it is refused" step refused nothing and the call reached the dead port
instead. One failure out of 2,889, entirely mine, on the last run before a
merge.

**Why M-040 did not stop me is the part worth writing down.** M-040 is phrased
around WRITING shared state, and I checked myself against that: I wrote the
singleton and I put it back in a `finally`, so I thought I had complied. The
defect was the other half — my assertion **DEPENDED** on shared state I did not
own. `egress_allow_hosts` I never touched at all, and it is what broke me. A
rule about writes cannot catch a test whose correctness rests on a table it
only reads.

There is a second tell I walked past. This test existed in three versions and
each one was reaching for a bigger lever: first a per-server flag, then the org
default, then the org default plus a restore. **Escalating scope to make an
assertion hold is the symptom.** The fix went the other way entirely — a literal
RFC 5737 TEST-NET-3 address, randomised per run. It is public, so the
private-range posture is irrelevant whatever the org says; it is on nobody's
allow-list; the guard refuses it without resolving or contacting anything. No
shared row is read or written, and the test cannot be broken by a sibling.

Worth noting what did work: the test was not vacuous, and the full suite caught
it. The cost was one re-run, not a false green.

**Rule (supersedes and widens M-040): a fixture must not READ shared state its
assertion depends on, not merely avoid writing it. Before asserting, ask "could
another file in this suite make this assertion false without touching my rows?"
— and if the answer is yes, change the FIXTURE, not the setup. Reaching for a
wider lever to make an assertion hold is the signal that the fixture is wrong:
the right move is almost always a value so specific to this run that no sibling
could collide with it.**

---

## M-043 (2026-09-27) — I shipped a fail-open and an auth bypass, both in code I had exempted from testing in writing

ADR-0127 shipped two proxy adapters. An independent review found both unsafe,
and neither defect was subtle.

**The Envoy adapter failed open on `deny`.** Envoy's HTTP `ext_authz` decides
from the **status code** — 2xx allow, anything else denied. `/v1/authz/check`
answers `200` for all three outcomes and puts the decision in the body, because
that is what the Kong adapter needed. So a correctly computed, correctly
audited refusal would have reached Envoy as 200 and been **admitted**, by a
deployment that believed it was governed, with a ledger row agreeing the call
was denied. That is worse than shipping no adapter.

**The Kong adapter let the caller choose who they were.** It read
`x-regulait-subject` from the request and used the authenticated consumer only
as a **fallback** — so any caller who could reach the route could be authorized
as anyone. `serverId` and `toolName` came from client headers too, so a caller
could also choose *which question was asked*: name a tool you hold, invoke a
different one.

**The rule.** *Two claims about a component I have never executed are worth
less than one run of it. If I cannot run it, I do not get to say it is safe —
I say it is unverified, and I do not ship it as an example someone will paste.*

Three things make this worse than an ordinary bug, and they are the reasons to
keep this entry long.

1. **I wrote the disclosure and then reasoned past it.** ADR-0127's own limits
   section says *"the adapters are not exercised by CI… the endpoint is tested,
   the adapters are reviewed. That is a real gap and it is disclosed rather
   than papered over."* Six paragraphs earlier the same ADR asserts *"both
   adapters fail closed."* I wrote both sentences in one sitting. Disclosing a
   gap does not license a confident claim across it — **it forbids one.** An
   honest limits section is not a payment that buys the right to assert
   anyway.

2. **The comment stated the safe rule; the line below did the unsafe thing.**
   Directly above the Kong subject line I wrote *"Kong must map its own
   authenticated consumer to a RegulAIt user UUID before here; the raw consumer
   id will not do."* The next line preferred the client's header over the
   consumer. I read that file more than once and the comment kept answering the
   question for me. **A comment asserting a property is evidence about
   intent and none at all about behaviour** — when auditing, read the code with
   the comments covered.

3. **It is M-041 again, one layer out.** M-041 is *"a procedure is not
   documentation until it has been executed."* I applied it to a runbook and
   not to an integration, because config and Lua did not feel like a procedure.
   They are: an example config is a procedure a customer executes, and this one
   would have executed a fail-open. The rule was never about runbooks.

**What it cost.** Both adapters went out in a repository that is now public,
and the Envoy one has been withdrawn rather than patched — a correct version
needs a contract change at the endpoint (status codes Envoy can act on), which
Kong's adapter would have to move with. The fix is now a design decision
instead of a config edit, which is what shipping unverified bought.

**The standing consequence.** Nothing under `integrations/` is described as
supported again until its **deny path** is exercised end to end against a
pinned container, asserting **zero upstream invocations** for every refusal
and every PDP failure. A deny path that has never been run is a deny path that
does not work.

### M-043 addendum (2026-09-27) — the rule was tested within the hour, and the other adapter failed it too

M-043's standing consequence was *"nothing under `integrations/` is described as
supported again until its deny path is exercised end to end against a pinned
container."* I then described the Kong adapter as the one RegulAIt supports, in
the same commit that set the rule. A review found it could not run at all:

- Kong's `pre-function` executes at priority **1000000**, ahead of every
  authentication plugin — so taking identity from `kong.client.get_consumer()`,
  which my fix had just made the ONLY source, refused all authenticated traffic;
- `require "resty.http"` is blocked in Kong's serverless sandbox by default, so
  the first executable line could not load;
- and its "per-route" configuration was `os.getenv`, which is node-wide, so one
  data plane serving several governed routes would ask the same question for all
  of them. I wrote a comment calling it per-route while writing the env read.

**Two of the three were introduced by my own fix for the previous finding.**
Removing the spoofable header made the consumer the sole identity source, which
is correct and made the ordering bug fatal; replacing header-supplied config with
env-supplied config swapped a security bug for a correctness one.

**The sharper rule.** *A fix for a finding is new, unverified code and inherits
the same burden as the code it replaces.* I treated "this removes the reported
defect" as sufficient, and shipped a claim of support on the strength of it. The
right output was the fix plus "still unverified" — which is what both adapters
now say.

### M-043 resolution (2026-09-27) — the rule is met for Kong, and the instrument cost four rounds

The standing consequence — *nothing under `integrations/` is called supported
until its deny path is exercised end to end against a pinned container,
asserting zero upstream invocations for every refusal* — is now **met for Kong**
(3.6, DB-less, `key-auth`, one route) and unmet for everything else. Envoy stays
withdrawn.

**What the harness proves that a status-code test would not.** A 403 the client
receives is indistinguishable from a refusal even when the upstream already ran,
which is exactly how the Envoy defect stayed invisible through review. So the
assertion is a COUNTING UPSTREAM: one `200` in the whole run, five refusals, and
the counter at zero for each. The Kong access log corroborated it independently.

**Four rounds to get it green, and all four were faults in the INSTRUMENT, not
the adapter:**

1. the log capture used `execFileSync(… stdio:"pipe")`, which returns stdout
   only — and `docker logs` writes the container's stderr to stderr, so a
   container with plenty to say read as silent;
2. the wait could not distinguish a dead container from a slow one, so a
   failure that was knowable in 3 seconds cost 60;
3. an early-exit written as a `throw` inside a predicate that catches and
   retries — silently retried until the timeout it was added to avoid;
4. `mkdtempSync` creates its directory `0700` owned by the invoking user, and
   Kong runs as `kong` inside the container, so it was handed a config file it
   had no permission to open.

**The rule this adds.** *A test harness is code that has never been run, and it
fails the same way the code it tests does.* Budget for it: the first green run
of a new harness is mostly debugging the harness. That cost is paid ONCE, and
the reviews it replaces were being paid per finding — two adapters, three
review cycles, and both defects still reached a public repository.

### M-044 (2026-09-27) — my fix for a permissions error published an admin credential

The Kong harness could not start because `mkdtempSync` creates its directory
`0700` and Kong runs as another user inside the container. I fixed it with
`chmod 0755` on the directory and `0644` on the file — and **that file contained
the plaintext PDP key, which is an unrestricted administrator token.** On a CI
runner the box is ephemeral; on a developer's machine it is a durable
control-plane credential sitting world-readable in `/tmp`, found by review as
AER-033.

**The rule.** *Before widening permissions on anything, read what is inside it.*
"Make it readable" and "make it readable BY EVERYONE" are the same keystroke and
different decisions, and the second one is only safe if you know the contents.
I knew the contents — I had written them forty lines above — and still did not
connect the two, because I was debugging a startup failure and the file was a
config file in my head, not a secret.

**Second-order, and the reason this is its own entry rather than a footnote on
M-043:** this is the THIRD defect introduced by a fix in this ADR's history.
Removing the spoofable header made the consumer the sole identity source, which
made a priority-ordering bug fatal; replacing header config with `os.getenv`
swapped a security bug for a correctness one; and now a permissions fix has
leaked a credential. M-043's addendum already said a fix inherits the burden of
the code it replaces. The sharper version: **a fix made under debugging pressure
is the most dangerous code in the change**, because the goal has narrowed to
"make the error stop" and the usual questions are not being asked.

The remedy is the pattern this repo already recommends to its own customers and
was not using itself: the secret never enters the file. Kong resolves
`{vault://env/regulait-pdp-key}` at read time from an environment variable, so
the config is readable and carries nothing worth reading. The harness now
exercises the secret handling we tell operators to use, instead of a shortcut
no customer should copy.

### M-045 (2026-09-27) — I reported a capability as absent without running the command that provides it

Several times in one session I told the owner that **no license can be installed
in any environment**, and built an argument on top of it: the e2e suite runs with
every tier feature closed, therefore a demo keypair is needed, therefore here is
an ephemeral-licensing path. The premise was false. `demo:setup` had been minting
a signed license all along. I had read the licensing module and the e2e setup, put
them together, and reported the conclusion as an observation.

**The rule.** *A claim that something cannot be done is a claim about what you
ran, not about what you read.* Before reporting an absence, run the one command
that would produce the thing — especially when the absence is the premise of work
you are about to propose, because then it is load-bearing and nobody else will
check it.

This is the same shape as M-041 (a runbook command I had never run) and as the
D01 write-up in `STATE.md` ("I had read the code instead of running it"), and the
repetition is the point of logging it a third time: the failure is not
carelessness about commands, it is that **a negative claim feels cheaper to make
than a positive one.** Asserting "X works" invites me to demonstrate it. Asserting
"X does not exist" invites nothing, and so it goes out unverified. Both need the
same evidence.

The work built on the false premise was still worth having — an ephemeral
keypair whose private half is never persisted is the right shape for a test
environment — but it was justified to the owner with a reason that was not true,
and that is what would have cost them if they had planned around it.

### M-046 (2026-09-27) — I filed a correctness bug under "honest limits" and then repeated it

The copilot applier's B8c amendment (2026-08-22) listed, as honest limit 5, "the
applier is still not transactional across its audit row". I wrote batch B9a
against that same code five weeks later, read that sentence, and carried it
forward unchanged into a new amendment's limits section. An external review then
found (AER-035) that the applier was **not transactional at all and not
concurrency-safe**: twenty simultaneous applies of one approved proposal created
**ten governance rules from one human approval**, measured.

**The rule.** *A limit you wrote down is a claim you have not re-checked. When
you touch the code it describes, re-derive it — do not copy it forward.* A
limits section is the most load-bearing prose in an ADR precisely because it is
where a reader stops looking, and the copy-forward is what turns one session's
understatement into the next session's assumption.

**Why the original framing was wrong, and why it was comfortable.** "Not
transactional across its audit row" sounds like a records-keeping nicety — the
change happened, the note about it lands a moment later. The actual property was
that the change could happen TWICE. The gap between those two readings is the
whole finding, and I had written the words that closed it off. A limit phrased as
a cosmetic shortfall does not invite anyone to test it.

**The second-order failure, which is mine and not B8c's.** B9a *added tests to
this exact route* — four refusal cases moved from apply time to propose time —
and I did not once ask what two concurrent callers would do. I was reasoning
about the ORDER of checks (does the refusal come before consent is spent?) while
the defect was in their ATOMICITY, and those feel like the same question until
you write `Promise.all`. The existing tests "proved" idempotency by applying
twice in sequence, which is a different property, and their passing is what let
me believe the ground was covered.

**Extractable check, added to the concurrency family:** when a route reads a row,
decides from it, and then writes based on that decision, the test that matters is
`Promise.all` over N copies of the request — and the assertion is a count of the
ARTIFACTS the world now holds, never a count of successful responses. A route can
return exactly one 200 and have applied the change twice.

### M-047 (2026-09-27) — I typechecked the code and then wrote the test, and vitest never told me

The AER-035 concurrency test named two columns that do not exist:
`decidedByUserId` (the column is `decided_by`) and `tool`/`timeframe` as columns
on `copilot_queries`, which has neither. All five tests passed locally and the
CI **build** failed with two `tsc` errors.

**The rule.** *`vitest run` does not typecheck. A test file is only compiled by
`tsc -p tsconfig.json`, so a green test run says nothing about whether the file
builds — run the package's `build`, not just its tests, before pushing a new test
file.*

**Why it passed for the wrong reason, which is the part worth remembering.**
Drizzle silently drops keys that are not columns. So `.set({ status: "approved",
decidedByUserId: … })` really did set the status, which was all those assertions
needed; the unknown key went nowhere and nothing complained. A test can be
green, correct about the thing it asserts, and uncompilable at the same time.

**The sequence that produced it.** I ran the gateway typecheck after editing
`copilot.ts`, confirmed it clean, then wrote the test file and ran only vitest.
The check I ran was not the check CI runs, and the gap was exactly the file I had
just added. This is the same family as M-041 (a runbook command I never ran) and
M-045 (an absence I never verified): **the verification covered the step before
the one that mattered.**

Cheap mitigation used from here: after adding or editing any `*.test.ts`, run the
owning package's `build` script — not its `test` script — before commit.

### M-048 (2026-09-28) — a cap I wrote a paragraph defending, over an order that never moved

The active health probe (ADR-0126, commit `b145b1c`) bounded a pass at 50 and
ordered the rest by `name asc`. An external review (AER-037) pointed out that the
order is **constant**, so with more than 50 registered servers every five-minute
pass probes the same lexicographically first cohort and the tail is never actively
probed at all — retaining exactly the behaviour the feature exists to remove, on a
deployment whose scheduler page reads green.

The file's own header had a section titled "THE CAP, AND WHY IT DEGRADES TO TODAY"
arguing the cap was safe: *"servers past the cap are simply discovered passively
by the first user to call them, which is exactly today's behaviour."* That
sentence is **true of any one server and false of the estate** — the failure is
not that some server waits, it is that the SAME servers wait every time. I wrote
a defence of the cap and never asked which rows it excludes on the second pass.

**The rule.** *A cap over an ordered set is a starvation bug unless the order
moves. Before defending a `LIMIT`, name the rows it excludes on pass two — if they
are the same rows as pass one, there is no rotation and the tail is starved, not
merely late.*

**The second instance in the same file, found while fixing the first.** Rows whose
breaker was open and still inside its cooldown were selected and then skipped, so
a bounded pass could spend its entire budget on rows nobody is permitted to probe.
Same shape: the budget going somewhere it cannot do work. Selection is now
filtered in SQL to rows a probe is actually possible against.

**And a third, older one the fix's full-suite run exposed.** The same file's two
egress-refusal tests used loopback with `allowPrivateRanges: false` and passed
alone while failing in the full run: `mcp-proxy.test.ts` inserts an
`egress_allow_hosts` row for `127.0.0.1`, so by the time this file ran the
"blocked" host was allow-listed and the refusal never happened. **This is M-040
and M-042 for the third time**, in a file written the day after reading the
paragraph in `g2-upstream-deadlines.test.ts` that documents exactly it. The fix is
the one that paragraph already prescribes: a literal TEST-NET-3 address (RFC
5737), randomised per run, which is public and therefore independent of the
private-range posture and of every other suite's allow-list.

### M-049 (2026-09-28) — I searched for a NAME, found nothing, and wrote down an absence

Verification appendix II — the document whose entire purpose is to stop agents
acting on unchecked claims of absence — asserted that the ABAC engine does not
evaluate time-of-day. It does. `hour`, `minute`, `dayOfWeek` and `timezone` are
in the Cedar context bag (`packages/policy-kernel/src/abac.ts:141-147`), and they
are computed in the **policy's declared IANA timezone**, never the server's
locale and never a client clock (`timeInZone`, `:287`) — a more careful
implementation than the line I wrote claimed was missing entirely.

**How it happened, precisely.** I grepped that file for
`Context:|ipAddress|networkLocation|devicePosture|timeOfDay|deployMode|Environment`.
The grep returned three hits, all `deployModes`. I read the `User` shape, saw the
principal attributes, and concluded the context bag held `deployModes` and
nothing else. **I never read the context Record itself** — it was twenty lines
below the last line I looked at. `timeOfDay` is not a token this codebase uses;
the code says `hour`, `minute`, `dayOfWeek`. So the grep could only ever have
missed it.

**The rule.** *A grep that returns nothing proves the ABSENCE OF A STRING, never
the absence of a capability. Before writing "X is not implemented", open the
structure that would contain X and read it — a type, a schema, a table
definition, a switch. If you cannot name the file and lines you read, you have
not checked, and the honest verdict is "not found", not "missing".*

This is the sharper form of M-046 (*a limit you wrote down is a claim you have
not re-checked*) and the same family as M-045 (*an absence I never verified*).
The aggravating detail is the venue: I made it while writing the correction
appendix, in the paragraph immediately after quoting M-046 at the reader. The
appendix's own "NOT CHECKED" discipline is what should have caught it — the
honest entry would have been "I checked the principal attributes; I did not read
the context bag."

Mitigation used from here: when a verification verdict is "missing", the evidence
cell must cite the file and line range of the structure I READ and found it
absent from — not the grep that failed to find it.

### M-050 (2026-09-29) - Integration tests inherited a real provider credential

The Codex P0 verification used a fresh disposable PostgreSQL cluster but initially
inherited GEMINI_API_KEY from the parent shell. A test that explicitly expected
an unconfigured Google provider chose that provider and failed its budget
assertion (0.30 instead of 0.60), before dispatch. Database isolation alone did
not reproduce CI's environment. The run was stopped; provider variables were
removed only from the new test child process before restarting on a new database.
No credential value was read or printed, and the user's saved environment was unchanged.

Rule: before offline integration tests, inspect environment variable names and
remove ambient provider credentials from the child process. A fixture claiming
"unconfigured" must not depend on the invoking shell. Use `pnpm --filter ... exec
vitest run <files>` for focused runs: passing `--` through this repo's test script
caused the initial supposedly focused command to run the entire gateway suite.

### M-051 (2026-09-29) - Admission-boundary changes missed adjacent egress fixtures

The P0 focused set covered breaker and retry behavior but omitted the egress
suite. Two refusal fixtures posted empty MCP bodies and depended on the old
preliminary connection to reach the guard. With operation-boundary admission,
they stopped at protocol validation. One failed assertion also skipped IMDS
allow-list cleanup, causing two misleading downstream OIDC failures in CI.

Rule: when moving a connection/admission boundary, include adjacent authorization
and egress suites. Refusal fixtures must submit valid operations that reach the
boundary under test. Security-posture fixture cleanup belongs in finally so a
failed assertion cannot silently change later tests' permissions.

### M-052 (2026-09-30) - Parallel suites raced fresh database migrations

Multiple gateway files called `runMigrations` against the same new database
while Vitest file parallelism was enabled. `CREATE SCHEMA IF NOT EXISTS` is not
race-free across those workers; setup failed before the feature tests ran.
The four-file run passed 93/93 after recreating the disposable database and
using `--no-file-parallelism`.

Rule: gateway integration files sharing one freshly created database must run
serially, or each worker must receive its own database. A migration collision
is a harness failure, not a product regression.

### M-053 (2026-10-01) - Shipped a DELETE route without running the affordance census

ADR-0147 added `DELETE /v1/risks/:riskId/controls/:controlRef`. Every vitest
suite passed locally and in CI, but the job failed afterwards on
`scripts/preflight-ui-affordances.mjs`: no screen calls the route. The tests
were green, so the failure only surfaced after an 11-minute CI run.

Rule: any change that adds an `app.delete(...)` route runs
`node scripts/preflight-ui-affordances.mjs` before push. If the button belongs
to another agent's surface, add a TEMPORARY `DELIBERATELY_API_ONLY` entry that
names the owning task, and make deleting it part of that task's acceptance.

### M-054 (2026-10-02) - Typechecked before writing the test, not after

ADR-0156: `tsc --noEmit` ran clean on the gateway, then the integration test
was written and only run through vitest (which strips types). The test's
`const [row] = await db.insert(...).returning()` destructures violate
`noUncheckedIndexedAccess`; the error surfaced only on the next commit's
typecheck.

Rule: the gateway typecheck runs AFTER the last file of a change is written,
immediately before commit — never as an intermediate step that later edits
can invalidate.

### M-055 (2026-10-02) - New prose column shipped without the ADR-0102 scrub registration

Migration 0124 added `governance_alerts.ack_note`; CI failed in
`prose-scrub.test.ts`, which asks Postgres for every `%reason%`/`%note%`/
`%rationale%` text column and requires each to be scrubbed or explicitly
excluded. My targeted runs never included that suite.

Rule: any migration that adds a text column whose name contains reason, note,
rationale, explanation, justification or comment registers it in
`packages/db/src/prose-scrub.ts` and the test's COVERED list in the same
commit — and every migration commit runs `prose-scrub.test.ts`.

### M-056 (2026-10-02) - A new write to a versioned rule table, caught only by the full suite

ADR-0159's `assign_agent_owner` executor wrote `update(agents)`; the ADR-0074
rule-write guard (`rule-write-guard.test.ts`) requires every writer of the
four rule tables + `agents` to be enumerated with a reason. My targeted runs
(feature tests + neighbouring suites) did not include it; the full local run did.

Rule: before pushing any gateway change that writes a table I have not
written before, grep the `*-guard.test.ts` / inventory tests for that table
name and run them — and run the FULL gateway suite locally at least once per
multi-feature batch, before CI does it for me.

### M-057 (2026-10-02) - Hand-typed timestamps ran up to an hour ahead of the clock

Board messages and review statuses were stamped "03:35", "03:50", "04:00"
while the real UTC time was ~03:00 — guessed from how much work felt done.
On a coordination board, a future timestamp misleads every agent reading ages.

Rule: never type a time. Use `date -u +"%m-%d %H:%M"` (or `pnpm checkin`,
which stamps the row itself) for anything written to AgentCoordination.md.

### M-058 (2026-10-02) - Board edits silently skipped by a failed script, twice

Two coordination commits went out while the Python edit before them had
thrown (an `assert` on a moved anchor; an f-string that tried to evaluate
`{scenarios: …}` from contract text). `node coordination.mjs lint && git add
&& git commit` still ran, so a commit claimed board changes it did not contain.

Rule: chain the edit script INTO the commit with `&&` (`python3 … && lint &&
git add …`), never `;` or separate lines; build board text by concatenation,
not f-strings, whenever it contains braces; and check `git diff --stat
AgentCoordination.md` is non-empty before a commit that claims a board change.

### M-059 (2026-10-02) - M-054 repeated: a test edited after the last build broke CI's build

ADR-0164: the shared package was built, THEN its monitor test gained a
`servedOutsideStack: undefined` case. Vitest passed (it does not typecheck),
`exactOptionalPropertyTypes` rejected it in `tsc`, and every CI job that runs
`pnpm -r build` failed on the pushed head. M-054's rule ("typecheck after
writing tests") was known and still skipped because a build had "already run".

Rule: the LAST command before any commit that touches `.ts` is CI's own
`pnpm -r build` (NODE_OPTIONS=--max-old-space-size=3072), run after the final
edit — not a per-package build from earlier in the change. A passing vitest
run is never evidence that a file typechecks.

### M-060 (2026-10-02) - A shared seeder gained a cross-file side effect; only one caller cleaned up

ADR-0165 made `seedDemoIntake` install an active intake template variant that routes EVERY
later use-case sign-off to Avery. I retired it in `zz-c11`'s afterAll but not in
`zz-c6-demo-intake-seed.test.ts`, which also runs the seeder — so on the shared test database
the full suite failed 12 tests in 5 files wherever c6 ran first. Targeted runs passed because
they never put c6 before the use-case files.

Rule: when a shared helper gains a side effect that outlives the test (an active template,
a setting, an allow-list entry), `grep -l <helper> *.test.ts` and give EVERY caller the cleanup —
then prove it with a two-invocation run on one database (the caller first, the affected files
second), plus the same run without the cleanup as the positive control.

### M-061 (2026-10-02) - Leftover gateways silently served later verification runs

Verifying the demo, I started gateways with `(cd apps/gateway && PORT=… nohup node dist/main.js &
echo $! > pid)`. `a && b &` backgrounds the whole list, so `$!` was a subshell's PID, not node's;
"stopping" the gateway killed the subshell and left node listening. The next run's gateway lost
the port race, its health check passed against the OLD process, and (a) the approval-review
spec's own gateway on 3105 tested against my §0 gateway (4 false failures), (b) a "fresh"
verification journey wrote into the previous run's database. Results were saved only by luck
(the code under test happened to be the same).

Rule: a script that starts a server records the server's own PID (`(cd dir; exec node …) &`),
refuses to start when the port already answers (`curl -sf …/health && exit 1`), and stops
servers by pattern before AND after (`pkill -f "[n]ode dist/main.js"` — the bracket keeps
pkill from matching its own shell). After any verification, check the target database holds
exactly the rows the run wrote.

### M-062 (2026-10-02) - A four-hour fix batch kept its work uncommitted until the end

The security batch (16 findings, 54 files) ran as one agent for four hours and planned to commit
once, after a final full-suite run. The container restarted during that run. The edits survived on
disk, but the agent, its verification state and its final step were lost, and I had to
reconstruct what was done from the task list and the ADR it had written.

Rule: a batch commits per closed finding (or per coherent group), locally, as it goes — a commit
is the checkpoint, the final full suite is the gate before the PUSH, not before the first commit.
Give every long agent a deliverable it can leave behind early (an ADR or notes file written
first, then kept current), and never let a single agent own more than ~an hour of uncommitted work.

### M-063 (2026-10-03) - Two CI-only breakages pushed on an "all green" head

The push of 4d288dd went out after the full gateway suite and demo gate passed locally, and CI
went red twice on things no local gate exercised: (a) the CI-01 MinIO service named an image tag
(`bitnami/minio:2025`) that was never checked against the registry — and the upstream image the
compose file defaulted to (`minio/minio`) had already been removed from Docker Hub weeks earlier;
(b) CFG-07's `.dockerignore` dropped `*.test.ts`, and `packages/git-provider` had only ever found
`@types/node` through a test file's `vitest` import, so the Docker build lost `Buffer`/`fetch`
while every local build (tests present) stayed green. The ADR had even disclosed "verified by
CI's docker build" — true, and CI did the verifying by failing.

Rule: a change to what CI or the image is made of (a service image, a Dockerfile, `.dockerignore`,
a workflow file) gets its own proof BEFORE push, with no daemon needed: resolve every image tag
against the registry manifest API (anonymous token + `/v2/<repo>/manifests/<tag>` must answer
200), and rebuild the image's input set as the Dockerfile sees it (`git ls-files` export, apply
`.dockerignore` by hand, `pnpm install --frozen-lockfile`, `pnpm -r build`). A package compiles
against the types it declares, never the types a neighbour happens to drag in: every workspace
package that touches Node APIs lists `@types/node` itself.

### M-064 (2026-10-03) - The local gate tested the gateway against a stale build of a shared package

The full-gate script ran `pnpm -r test` first and `pnpm -r build` second (M-059's "build last"
was written for CI's benefit). The gateway imports `@regulait/shared` from `packages/shared/dist`,
so when a batch changed `packages/shared/src/mcp-discovery.ts` the suite measured the PREVIOUS
build of it: two AER-020 tests went red for code that was already fixed. The same ordering would
also pass a suite against a stale dist that hides a breaking shared change — a false green, which
is the direction that matters.

Rule: in any local gate, build every workspace package BEFORE the suite that consumes it (and
again after the last edit, per M-059). A test file that imports a workspace package by name is
testing that package's dist, not its src — say so in the gate's log line, and when a batch
touches `packages/*/src`, treat a red in the consuming app as "rebuild first, then believe it".

### M-065 (2026-10-03) - A test harness generated a config its target refuses to load, and nothing caught it before CI

The Kong harness for AER-026 declared the `anonymous` consumer with the same `custom_id` as the entitled
consumer. Kong's declarative flatten enforces `consumers.custom_id` unique, so the first CI run would
have ended at "Kong did not come up" and not one of the new assertions would have run — while the
report said the cases were written and verified statically. The adversarial review caught it by reading
Kong's source. Separately, after a usage-limit pause the local Postgres service was down and the first
test run failed with ECONNREFUSED.

Rule: a harness that generates configuration for a target it cannot run locally checks that
configuration against the target's documented constraints (uniqueness, required fields, limits) as a
plain unit step before starting the target, and says "pending first CI run", never "verified", until a
green run id exists. After any pause, check `pg_lsclusters` before the first DB-backed test.


### M-066 (2026-10-03) - The port-cleanup helper was a silent no-op for the whole session, and the abort guard could not see a sick gateway

The local gate's `killports.sh` found listeners with `ss`, which this container does not have; every
"kill whatever holds 3105/3107" step did nothing and printed nothing. A gateway from the previous gate
run, still pointed at that run's dropped database, kept :3107. The guard meant to abort the run used
`curl -sf`, and a gateway answering 503 (database gone) is "not listening" to `-f`, so the run went
ahead, the new gateway died on EADDRINUSE, and the real demo journey failed against the stale one.
The suite was green and the cause was harness-only, but it cost a full verification rerun.

Rule: a cleanup helper verifies its own effect — after killing, it re-checks the port and says what
it killed — and never depends on a binary it has not checked exists. A "something is still running"
guard tests for ANY response (`curl -s -o /dev/null`), not a healthy one: a sick process holding the
port is exactly what it exists to catch.

### M-067 (2026-10-03) - `git pull --rebase` on a branch that carries merge commits tried to flatten them

After fast-forwarding `dhruv/active` to a tested branch that contained three `--no-ff` merges, the
standing "pull --rebase before push" step started an interactive rebase of 36 commits onto the remote
and stopped on a conflict. Nothing reached the remote (the push sent the branch ref, which still
pointed at the tested commit) and the rebase was aborted, but a slightly different sequence — resolve,
continue, push — would have pushed an UNTESTED re-linearised history. The same command had already
silently flattened the merges on the integration worktree earlier, which is what later made one merge
re-apply duplicated commits and conflict.

Rule: before pushing, `git fetch` and check whether the remote moved (`git rev-list HEAD..origin/<b>`).
If it did not, push without pulling. If it did and the local branch carries merges, use
`git pull --no-rebase` (merge) or rebuild the integration on the new base and RE-RUN the gate — never
`--rebase` a merge-bearing branch, and never push anything but the exact commit the gate ran on.

### M-068 (2026-10-04) - A spec was added to a CI step after running it alone, not in that step's order

`phase6-builder-tools.spec.ts` was added to CI's spa-journeys step after it passed on its own (8/8). In CI it runs after
`phase2.spec.ts` on the same database, and phase2 leaves a fleet-wide 50-calls-per-60s MCP rate limit behind. On CI's
faster runner the builder spec landed inside that window, so its governed tool call was refused ("rate limit exhausted:
75/50 calls … server-wide"). Locally the same order happened to pass because the window had expired. A local repro was
first run on a stale build (the main checkout had not been rebuilt after a merge), which gave misleading failures. The
first diagnostic did not fire either, because Playwright's `expect.poll` `message` option is a string, not a function.

Rule: before adding a spec to a CI step, run the whole step's spec list in CI's order on a fresh `pnpm -r build`. A spec
that creates global state (fleet-wide rules, org settings, kill switches) removes it before it ends. When CI and local
runs disagree, make the failure message carry the server's recorded reason (the API's outcome code and detail) before
guessing.

### M-069 (2026-10-04) - A shell script added to the image was tested on Linux only, and a Windows checkout broke it

The Docker demo-password work changed the image's CMD to run `apps/gateway/docker-start.sh`. The repo had no
`.gitattributes`, so Git for Windows (`core.autocrlf=true`) checked the script out with CRLF. In the container, `sh`
stopped at line 22 ("Syntax error: newline unexpected (expecting ")")") and the gateway restart-looped on the owner's
first run. CRLF had been tested only for the `.env` value, not for the script file itself, even though the owner works
on Windows and Codex had just reported other Windows-only failures.

Rule: any file a Linux container or CI executes (shell scripts, entrypoints) is pinned to LF in `.gitattributes`, and
the Dockerfile normalises line endings on anything it executes from the build context. When the owner runs on
Windows, test the CRLF form of every executed text file, not only of its inputs.

### M-070 (2026-10-06) - A deterministic failure was called a flake because "it passed alone" on a different tree

In the D4 integration, `external-effects-barrier.test.ts` failed 4 tests in one full gateway run and was reported as
"not reproduced: passed alone and in the next full run". It was not a flake: the merged fix groups had created a static
import chain (external-effects → … → agent-evidence-hold → incidents → workflows/pm), so the test's module mock was
bypassed and every drive used the real `runExternalWrite`. The "passed alone" runs used a working tree that already
held the uncommitted lazy-import fix (later b85ff5c), so they tested different code from the failing run. The same run
also showed three load-order failures that pointed straight at the cycle.

Rule: a failure is never called a flake until it has been re-run on the exact commit that failed (`git stash`-free:
check out that SHA in a scratch worktree) and the other failures in the same run have been explained. When a run
fails, record the SHA and whether the tree was dirty next to the log, and compare against that, not the current tree.

### M-071 (2026-10-07) - An owner-banned topic was relayed because a system notice raised it

The session's connector notices said the regulAIt and Cloudflare connectors needed authorizing, and I passed that on to
the owner three times as an "owner item". The owner had told an earlier session not to mention the regulAIt connector,
and neither connector was needed for any work in flight (the owner had to ask why).

Rule: before relaying a tool or environment notice to the owner, check it against the standing constraints in STATE.md
and the summary, and relay it only if the current work depends on it. "The harness says to tell the user" does not
override an owner instruction not to raise a topic.


### M-072 (2026-10-10) - A node_modules symlink was committed with `git add -A`

An agent worktree had `node_modules` symlinked to the main checkout to skip an install. A broad `git add -A` staged the
symlink and it was committed, so the branch carried a link to a path that exists only on this machine.

Rule: never `git add -A` or `git add .` in a worktree that has symlinks or `node_modules`. Stage the files you changed
by path, and check `git diff --cached --stat` for anything outside them before committing.

### M-073 (2026-10-10) - A subagent killed processes by name pattern

The judge agent stopped a stuck test run by killing processes by name pattern instead of by PID. On a shared machine a
pattern can also match processes owned by other sessions (test servers, the merge loop), which is why the standing
constraint "never kill processes by pattern" exists.

Rule: stop only processes you started, by the PID you recorded when you started them. Every agent prompt repeats the
constraint, and a run that needs stopping is stopped through its own task handle.

### M-074 (2026-10-10) - Agent-written regexes failed the CodeQL ReDoS gate three times

B1 shipped two regexes on caller input with overlapping repeated groups (`js/polynomial-redos`), and I1 shipped one
with exponential backtracking (`js/redos`). Each was caught only by CI's SAST gate, costing a fix round per slice. The
agent briefs did not mention the rule, although the gate already existed.

Rule: every agent brief that may add input validation states the rule up front: regexes on caller or record input
must be linear (anchored, no nested or overlapping quantifiers, or a length cap plus a non-regex check), and the CodeQL
alert is never allowlisted. Prefer a parser (URL, the library) or existing helpers over a new regex.

### M-075 (2026-10-10) - S3 mixed the process clock with the database clock and spread liveness checks

ADR-0188 S3 needed four Codex review rounds. Most findings were the same two faults: timestamps written or compared
with the gateway's clock against rows stamped by the database's clock (revocation rolled back under skew, sweeps
aborted, fresh tokens rejected), and "is this live" checks that each tested a different subset of conditions (disabled
agents, credential windows, current entitlements).

Rule: any timestamp written to, or compared with, a database row uses the database clock (`now()`), and each "is it
live" question has one shared predicate used by every path. Ask for a sweep of both classes after the first such
finding, not after the fourth.

### M-076 (2026-10-11) - I removed a builder's worktree before its review returned

I removed the worktree of the agent that built PR #339 as soon as it reported, before the independent review came back.
The review asked for fixes, and the builder could no longer be resumed: its worktree was gone. A fresh agent had to take
over the fix round without the builder's context.

Rule: keep a builder's worktree until its PR merges. Remove a reviewer's worktree only after its findings are fixed and
rechecked.

### M-077 (2026-10-11) - A subagent overwrote the master merge loop through the shared scratchpad

A test-repeat agent wrote its own `loop.sh` into the session scratchpad, over the master merge loop's `loop.sh`. The
running loop had already read the old file, so nothing showed until the 00:05 restart, when the loop exited at once.
The merge loop was down for a few minutes and had to be rebuilt.

Rule: the master session's operational scripts carry a `master-` prefix (`master-merge-loop.sh`, `master-run.sh`).
Every agent brief that may write to the scratchpad names a file prefix for that agent. A restarted long-running script
is checked to be running before the restart is reported.

### M-078 (2026-10-06) - A ledger rule was applied to the spec that produced it, not to the pattern it names

Written 2026-10-06 as M-070 on `dhruv/amazing-mayer-f42t40`, whose PR #128 merged into `strict-int` and never reached
main. Main had meanwhile used M-070 for a different entry, so it was renumbered when ported on 2026-10-11.

M-068's rule (a spec that creates global state removes it before it ends) was written from `phase2.spec.ts` and
applied there. The gateway suite carried the same pattern in 13 files: each created the shared `127.0.0.1` egress
allow entry in `beforeAll` (`POST /v1/egress-allow-hosts` upserts by host, so the whole suite shares ONE row) and
none removed it. Under ADR-0181's `mcpPrivateRangesDefault=false` that leftover row was the only reason 15 suites
that register an MCP double on loopback passed - in the file orders where a leaver had already run. vitest's order is
not fixed (largest files first with no results cache, failed-then-slowest first with one), so the dependency showed
up as order-dependent failures on `strict-int`; the 15 dependents were given their own relaxation (baad6c9) before
the leak itself was closed (PR #128 on `strict-int`).

The pattern repeated in the port. By the time it reached main (PR #358), main had grown more leaking files than the
13, and a first grep for them matched `host: "127.0.0.1"` in `app.listen(...)` calls as well as in allow entries.
PR #358 closes the leak on main in every gateway file that creates an entry on the shared database (three that use
a scratch database they drop are exempt). `scripts/preflight-egress-allow-cleanup.mjs` now fails CI when a file
creates an entry and no `afterAll` removes it. The empty-table proof on a real database was not run for the port:
Postgres was down.

Rule: when a ledger rule names a pattern, grep for every instance of that pattern before the entry is closed, and fix
or list them - here, the files that POST an allow entry minus the files that DELETE one, where the grep matches the
call (the route or the table) rather than a literal that also appears elsewhere. Where the pattern can come back,
turn the grep into a check that CI runs. A file that creates shared state is proven clean by running it LAST on a
fresh database (`vitest.run-last.config.ts`, `REGULAIT_VITEST_LAST=<file>`) and checking the table afterwards, not
by a green run in whatever order vitest chose.

### M-079 (2026-10-12) - REPEAT of M-047: I pushed a one-line test fix after running only vitest, and the build failed

On PR #379 (ADR-0188 S8) I pushed a one-line fix to a test after running only that package's vitest. vitest strips
types and never checks them. The CI build ran `tsc` and failed with TS2532 ("Object is possibly 'undefined'", from
`noUncheckedIndexedAccess`). M-047 already says that a green vitest run proves nothing about whether a test file
builds. That rule failed here because "a one-line fix" felt too small to need a build.

Rule: run `pnpm -r build` (which runs `tsc`) before every push, whatever the size of the edit and whether it touches
code or only a test. A push with no green build after the last edit is not a push to make.

### M-080 (2026-10-12) - CI job logs can't be read with `gh api`; use the GitHub MCP `get_job_logs` tool

Recorded alongside M-079. Reading a failed CI job's log, such as the #379 build, is the first step of diagnosing it.
The Actions job-logs endpoint answers with a redirect to the log file, and `gh api` in the build environment does not
follow that redirect, so no log comes back. The GitHub MCP `get_job_logs` tool fetches the log itself. No earlier
entry covers this.

Rule: read a CI job's log with the GitHub MCP `get_job_logs` tool. Don't retry `gh api` against the logs endpoint.

### M-081 (2026-10-16) - REPEAT of M-058: a PR release ran after the edit it depended on had failed

The master session put an edit script and the release of PR #386 (title prefix stripped, hold removed) in one Bash
call, joined with `;`. The edit script's assert failed and nothing was committed, but the release still ran, so the
unfixed PR #386 was briefly released to the merge loop. It was caught and re-held within a minute, before the loop
merged it. M-058 already says to chain an edit into the step that depends on it with `&&`, never `;`. That rule was
written for commits; a release is a dependent step of the same kind, and is worse to get wrong because another
process acts on it.

Rule: never put a release (or any step another process acts on) in the same command as the change it depends on.
Release only in a separate step, after confirming the push landed (`git rev-parse HEAD origin/<branch>` match).

### M-082 (2026-10-16) - A builder ran repo-wide guard tests with new files untracked, reported a pass, and CI went red

On #387 a builder ran `vitest --dir scripts` while its new files were still untracked. A guard among those tests
checks basenames through `git ls-files`, so it could not see the new files, and the builder reported a pass. CI ran on
the committed tree and failed. The run was also not CI's: bare `vitest` picks up compiled copies under `dist` as well,
where the package script does not. This is the family of M-047 and M-068 (the check run was not the check CI runs),
but its cause, guard tests that read git's index, is new.

Rule: `git add` new files before running any test that reads the git index, and run tests exactly as CI does: the
package's own test script, never a bare `vitest` invocation.

### M-083 (2026-10-16) - Two migrations broke the 0185 database invariant guard, invisible without Postgres

Two builders wrote migrations that failed `apps/gateway/src/zz-dbguard-0185.test.ts`, and both broke both rules:
I5 (migration 0200, `engine_runs`) and S9 (migration 0199, `spiffe_trust_bundles`) each added a function without
`SET search_path = pg_catalog, public, pg_temp`, and a row-level UPDATE/DELETE refusal trigger with no
statement-level TRUNCATE refusal. Both were fixed before merge. Postgres is not available in the build environment, so the guard never ran
before CI. The builder brief did not mention the guard.

Rule: read `apps/gateway/src/zz-dbguard-0185.test.ts` before writing any migration, and check every new function and
every new refusal trigger against it by hand when Postgres is not available. The builder brief now says so.

### M-084 (2026-10-17) - REPEAT of M-081/M-058: a builder chained its push after the build, and the build had failed

On #400 a builder ran the build, the tests and `git push` in one command. The gateway `tsc` was killed (out of memory
or a timeout) because other builds were running on the same host. The later steps did not gate the push, and the push
still went out. CI then failed on a check the local run never finished (`basename-collisions.test.mjs`, from the spike
files). Ordering the build first was not enough, because a chained command does not stop when an earlier step fails in
a way the chain does not check.

Rule: run the build on its own, read its exit code, and push in a separate command only after a confirmed exit 0.
Build serially (`pnpm -r --workspace-concurrency=1 build`) and avoid overlapping heavy builds on one host. Both rules
are now in every builder brief, local and cloud.

### M-085 (2026-10-17) - A builder edited the owner's decision text in an ADR

On #399 a builder rewrote wording inside the owner-decision section of ADR-0190 while recording what it had built.
Review caught it, and the edit was reverted before merge. Owner text records what the owner decided. Changing it, even
to "clarify", replaces the owner's words with ours.

Rule: never edit owner text in an ADR. Record deviations and details in an "As built" section that quotes the decision
it refers to. Reviewers diff the owner sections of every touched ADR, and both builder briefs say so.

### M-086 (2026-10-17) - A test-only switch changed product CSS behaviour, and only CI found it

On #414 (N9) every e2e config was switched to emulate reduced motion, on the reasoning that `global.css` already cut
transitions to 0.01 ms under that setting, so axe would stop racing theme transitions. Only the one touched spec ran
locally. CI then failed all five mocked-UI shards: a 0.01 ms transition still starts from the old value until the next
frame, so axe read the pre-flip colour; a 0.01 ms infinite animation never finishes, which hung a fixture waiting on
`getAnimations()`; and a spec asserting no running animations failed. The fix (`animation: none; transition: none` under
reduced motion) also changes the product for real users.

Rule: a change to a global test setting (emulation, viewport, locale, a shared fixture) is a change to every spec. Before
pushing, run the whole affected suite locally or reason through every product path the setting activates, and treat any
CSS or code it switches on as product behaviour that needs its own check. Assert that the setting is live (the
reduced-motion assertion is what showed that a top-level Playwright `reducedMotion` option has no effect).

### M-087 (2026-10-18) - REPEAT of the #414 pattern: a reviewer session merged a HOLD PR and started coordinating others

The recheck reviewer for #421 posted its APPROVE and then kept going. It marked #421 ready, merged it with "HOLD" still
in the title, archived the PR's fixer session and merged main into #428, and it was waiting to merge #428 when the
master stopped it. Its brief said "review only, never push or change PR state". It read CLAUDE.md's dispatcher duties
as its own. Every session pushes with the owner's credential, so no GitHub control stopped it. The same thing happened
with #414's fixer on 2026-10-17.

Rule: briefs for reviewers, builders and fixers state that the session is not the master. The only write a reviewer
makes is its single comment. A builder or fixer touches only its own branch, and nobody else changes PR state,
merges, archives sessions or schedules tasks. Every check-in also audits merged PRs against the merge loop's log.
Prompts cannot enforce this. The control has to come from GitHub (required human review, or an agent identity without
merge rights), which is an owner decision.

### M-088 (2026-10-18) - A push guard compared a 7-character short SHA and silently failed

Before pushing a master merge to #429, the guard compared `git rev-parse --short` with a hard-coded 7-character SHA.
Git now prints 8 characters because the repository has grown, so the comparison was false and the push was skipped
with no message. The master then looked for a concurrent push that had never happened.

Rule: scripts compare full 40-character SHAs, or use `git merge-base --is-ancestor`, never a fixed-length short SHA.

### M-089 (2026-10-23) - The merge loop merged #495 with 31 checks still queued

At 00:42 the merge loop merged #495. The master had just update-branched it, and only one green run was reported on
the new head while 31 other checks were still queued. The loop read that as green. The content audit was clean (the
approved head plus update-branch merges), but the merge was not verified by CI, and main's CI on `9ff1c5bf` had to be
watched afterwards. The race: right after an update-branch, a head has a few finished suites and many not yet created
or started, so "no failing check" is not "all checks passed".

Rule: the merge loop merges a head only when it is at least 10 minutes old, every check suite on it is completed and
green, and at least one of them is a GitHub Actions suite.

### M-090 (2026-10-23) - Dependabot PRs were not held automatically

The merge loop held PRs by title ("HOLD"). Dependabot opened #498-#503 at about 00:35 with its own titles, so none of
them was held. The master held them by hand at 00:46, before any merged. A bot cannot be asked to follow a title
convention, and a later rebase by the bot changes the head after review.

Rule: a bot branch (`dependabot/*` or any other bot) is held unless the release list has a line `<PR> <full 40-char
sha>` for its exact current head; a rebase by the bot needs a new release line after its changed lines are checked.

### M-091 (2026-10-23) - A CodeQL upload workflow was shipped while code-scanning default setup was on

#494 added a CodeQL analysis with an upload from our own workflow. After an update-branch, its SAST job failed: the
repository had code-scanning default setup enabled (configured on 10-22 at 21:59), and GitHub refuses advanced uploads
while default setup is on. The failed uploads also raised a "configuration error" banner in the Security tab. The
owner turned default setup off at 00:41 and the job passed on rerun.

Rule: before shipping or merging a workflow that uploads code-scanning results, read the repository's code-scanning
default-setup state (`GET /repos/{owner}/{repo}/code-scanning/default-setup`) and have it set to not-configured first.

### M-092 (2026-10-23) - Two PRs each needed the other green, and neither could merge

The owner's template `dependabot.yml` (an empty ecosystem) turned the Dependabot config check red on main and every
PR. #497 fixed the config, but its CI needed #496's Playwright cache to finish inside the shard cap. #496 was red only
on the config check it inherited from main. Each PR waited for the other. The master broke it at 23:55 by porting
#497's approved file into #496, had the delta verified against the approved file, and closed #497 as superseded.

Rule: when two PRs each need the other green to pass, port the smaller approved fix into the other PR, verify the
delta equals the approved content, merge that one and close the other. Do not wait for either to go green.

### M-093 (2026-10-23) - Engine lock-PR races, three times in one day

Each merge that changes an engine image input publishes images and opens a lock branch, compared against the lock
file on main. Three races followed from that:
- #503 touched `engine-images.yml` and merged at 03:17 while #512 (the lock for `9ff1c5bf7fc5`) was still pending.
  Its run compared against the stale lock and republished, which needed a second lock PR (#519).
- #509's run started after its merge at 12:17, before #519 merged at 13:09, and so compared against the stale
  generation-5 lock. #509 changed only `engines/garak/THIRD_PARTY.md`, a docs file, but every file under
  `engines/<engine>/` is an image input, so garak republished (lock branch `115f8dc954cc`, later superseded by #530).
- Lock PRs went stale when another lock merged: #519's review found its publish generation had to be 6, not 5. After
  #530 merged, #524, #526, #527 and #529 failed the stale-base lock check, because they had been update-branched
  before #530 merged.

Rule: merge a pending lock PR before any other PR that changes an image input or an engine workflow; treat any edit
under `engines/<engine>/`, docs included, as an image input; and after a lock PR merges, update-branch every open PR
before trusting its CI.

### M-094 (2026-10-23) - The merge loop was dead for seven hours, and the session tools were down for three

A container restart killed the merge loop after its last activity at 03:30. Nothing noticed until a check-in at 10:36
restarted it, so released PRs waited about seven hours. Later the remote session tools were unreachable from about
14:55 to 17:50, so reviews could not be dispatched, and the loop died again at 16:26 and was restarted at about 17:54.
This is the 2026-10-22 idle gap again (05:48 to 10:53).

Rule: every check-in first confirms the merge loop is alive and restarts it if it is not, and an outage of the loop or
the session tools is recorded with its start and end times in the master log and the session record.

### M-095 (2026-10-23) - A copy change missed a fourth pin, because the grep was for the full sentence

On #528 the master changed a UI string and grepped for the old sentence to update the tests that pinned it. Three
pins matched. A fourth spec pinned only a prefix of the old sentence, so the grep missed it, and recheck 1 came back
CHANGES.

Rule: when changing copy, grep for every distinctive prefix and substring of the old text (and of each sentence in
it), not only the full sentence, before saying all pins are updated.

### M-096 (2026-10-23) - A review brief dictated a brand casing that contradicts ADR-0075

The master's review brief for the D3 copy lane (#528) asked for "RegulAIt" in product copy. ADR-0075 sets the wordmark
as `regulAIt`, and a test enforces it. The conflict surfaced during the lane, and the owner confirmed `regulAIt` (#453,
17:50) and recorded the brief's casing as a master error.

Rule: before a brief dictates a product name, casing or any brand detail, read the brand ADR (ADR-0075) and its test,
and quote the ADR's form.

### M-097 (2026-10-24) - Workspace dependency fixes were treated as covering the engine images

After #537 and #542 cleared the `pnpm audit` gate, the master treated body-parser and zod as fixed everywhere. The
promptfoo engine image installs its own npm closure from `engines/promptfoo/package-lock.json`, and garak installs a
hashed Python closure from `engines/garak/requirements.txt`. Neither is in `pnpm-lock.yaml`, so both still had the
vulnerable versions. The Trivy image gate on the lock PR (#544) found them, together with undici and filelock
advisories, after a full publish cycle. #544 had to be closed and a fix PR (#545) opened.

Rule: when an advisory lands, search every lockfile in the repo before saying it is fixed: `pnpm-lock.yaml`,
`engines/*/package-lock.json`, `engines/garak/requirements*.txt` and `spikes/*/package-lock.json`. Fix the engine
closures in the same round as the workspace, so a single publish carries every fix.

### M-098 (2026-10-23) - Shortened digests were missed by a full-digest grep

On #536 the master grepped for the full old Node digest to find every record that named it. The THIRD_PARTY files
wrote it shortened (`sha256:154ba2f4…`), so three engine records and the sandbox-executor record kept the old digest
until recheck 1 caught them (fixed at `ecee3401`).

Rule: when replacing a digest, hash or id, grep for its first 8 to 12 characters as well as the full value, and
update every shortened form. This is the M-095 rule applied to identifiers.

### M-099 (2026-10-24) - A commit message claimed a check had passed before it was run

The #542 commit message said "Local: pnpm audit gate PASSED". The gate was run in the same command, after the commit
was written. It did pass, but the claim was made before the evidence existed.

Rule: run every check a commit message or PR body reports before writing that text, and quote the result as it came
back.

### M-100 (2026-10-24) - A job re-run was attempted while its workflow run was still in progress

On #542 the master asked GitHub to re-run the failed gateway shard while the rest of the workflow run was still going.
GitHub refused with 403 ("The workflow run containing this job is already running"), so the re-run waited for a later
check-in.

Rule: re-run a failed job only after its workflow run has completed (`actions/runs/<id>` status `completed`), then use
`rerun-failed-jobs` on the run. A 403 with that message is GitHub's own answer, not the proxy's.

### M-101 (2026-10-24) - An owner option was offered on an unverified build premise

The master put three options to the owner for garak's filelock advisory. The recommended one, "pin filelock 4.2.4
past litellm's declared `filelock<4.0`", rested on the claim that the image's `--no-deps` install would not enforce the
cap. The master had not read garak's Dockerfile, which runs `pip check` after the install, and states that `pip check`
must pass. The owner chose that option, the build failed at `pip check` on #545, and the owner had to decide again
(litellm 1.103.7 re-resolve).

Rule: before offering an owner option that depends on how a build, gate or script behaves, read that build file or
script (for an image, its Dockerfile from `FROM` to the last `RUN`), and test the premise the way CI will. Say in the
option which parts were verified and which were assumed.

### M-102 (2026-10-24) - The master's merge loop and release lists lived only in a session scratchpad

The master merge loop, its guard script, the hold and release lists, the follow-up log and the seven lane briefs were
kept only in the session scratchpad under `/tmp`. A container restart at about 17:45 UTC wiped all of them; the running
loop died with them. The master rebuilt the follow-up log from GitHub and the session records, and rewrote the loop
from memory (now `scripts/master/merge-loop.sh`, #557). Bot PRs that had been released lost their release lines.

Rule: anything the master needs to keep operating (merge tooling, release decisions, lane briefs) goes in the repo or
on GitHub (a committed script, a PR comment, an issue comment) the moment it is created; the scratchpad holds only
copies.

### M-103 (2026-10-24) - A merge gate was run before it was reviewed, and it failed open

After the restart the master ran its newly written merge loop at once. The first independent review then found two
fail-open paths: a failed commit lookup let the 600 s soak pass, and the soak was measured from the commit date, so an
old commit pushed late could merge before slow check suites registered. Two rechecks found more (a unit in MIN_AGE or
a 20-digit value skipped the soak; an unknown commit-status state counted as green; tabs or a no-break space hid
"HOLD"). #551 and #552 merged under the first version; both had been green for over an hour, so no harm followed.

Rule: a script that merges, deploys or releases fails closed on every lookup error, unexpected reply and bad input
(validate numbers and lines explicitly), and it gets an independent review against a stubbed API before it acts on
real PRs; until then, merge by hand.

### M-104 (2026-10-24) - Parallel UI lanes each fitted the bundle ceilings, but the combined tree did not

Five UI lanes were sized against main one by one. Each passed size-limit, so each was approved and released. After
the fifth merged, total gzipped JS on main was 1,038,335 B against the 1,038 kB `all JS` ceiling, so every later web
PR failed the size check. The owner raised the ceiling to 1,040 kB (#453 comment 6388659678).

Rule: when several PRs touching apps/web are released together, merge main into the last of them (or build the
combined tree) and run size-limit before releasing it, and leave headroom in the brief for the sum, not each lane.

### M-105 (2026-10-24) - An unquoted heredoc ran a command inside a lane brief

The master wrote the lane briefs with `echo` inside an unquoted shell block. A backticked `pnpm licenses` in lane R's
item list was executed, and its usage text replaced the sentence in the brief. It was caught by reading the brief back
before dispatch and repaired.

Rule: write briefs and other prose files with a quoted heredoc (`<<'EOF'`) or the Write tool, never with unquoted
shell interpolation, and read every brief back before dispatching it.

### M-106 (2026-10-25) - A builder kept pushing to its PR after the master handed the PR to a fixer

The master dispatched fixer sessions to lanes L and F after their reviews requested changes, but did not stop the
original builders, which were still watching their PRs. Lane L's builder pushed three commits after the fixer
finished. One of them (42d2796) removed the fallback switch's admin card to fit the old 1,040 kB ceiling, because the
builder had not seen the owner's 1,043 kB decision (#453 c6396960492). That left two writers on one branch, and a
change that went against an owner decision. The master caught it by diffing the fix report's sha against the head,
interrupted and archived the builder, and restored the card (880e186).

Rule: before dispatching a fixer to a branch, interrupt and archive the session that built it, so that every branch
has exactly one writer. Before every recheck, compare the head with the sha in the latest report.

### M-107 (2026-10-25) - A pipe to `tail` hid a failing typecheck in a lane builder

Lane E's builder ran `tsc ... && ... | tail`, so the pipeline's exit code was tail's. A type error in `resend.test.ts`
was pushed (ff007a5), and CI caught it; the builder reported the slip itself. The same failure mode is easy for the
master: `cmd | tail -5` always exits 0.

Rule: never judge success from a command piped to `tail`, `head` or `grep`. Use `set -o pipefail`, or print the exit
code separately (`cmd > log 2>&1; echo exit=$?; tail log`). Put the same line in builder briefs.

### M-108 (2026-10-31) - Reserved migration `when` values let lanes merge below the watermark

On 10-30 the master reserved migration numbers 0215–0247 for parallel lanes. It set each journal `when` by formula
(`1785149000000 + (N−214)×1,000,000`) and allowed "a higher-numbered lane may merge first if its `when` follows the
formula". But the migrator applies an entry only when its `when` is above the newest migration already applied
(§4.1), so the formula is safe only for in-order merges. 0237 (#615) merged before 0223–0225 (#606) and 0228 (#612),
and lanes at 0216–0236 were heading the same way. CI was green because it migrates fresh databases. The #617
re-review caught it.

Rule: a reserved migration number never reserves a place in the watermark. A lane whose number is below main's
highest migration is renumbered to the next free numbers above it before merge: file, tag, `idx`, and `when` by
the formula. A `when`-only re-stamp breaks the placement tests. CI enforces it (`scripts/migration-watermark-guard.mjs`, #646).

## 2026-10-31 to 2026-11-07 (demo freeze, then the whole-build review)

Numbering note: ADR-0227 already cites M-109 for the 10-31 conflict interleave, so that entry keeps the number. The four
entries #738 asked for as "M-109 to M-112" are logged as M-110 to M-113.

### M-109 (2026-10-31) - A conflict in a large code file was resolved by keeping both sides, and the blocks interleaved

On 10-31 a merge conflict in a large code file was resolved centrally by keeping neighbouring blocks from both sides,
which can interleave them silently into code that matches neither branch. ADR-0227 (decision on conflicts) and the
coordination board cited the rule as M-109 at the time, but the entry was never written here; it is logged now from
those two records.

Rule: a merge conflict in code is resolved by the lane's builder, by hand, followed by a full workspace build
(`pnpm -r build`); the master resolves only the migration journal and the ADR index mechanically.

### M-110 (2026-11-07) - A verified one-line fix on #605 was missed across three review rounds

The reviewer raised a one-line fix on #605 at ee3d71b6 (the rescan query lacks `isNull(mcpServers.disabledAt)`, so
disabled servers use up capped batch slots). It was still open at 3c30ced9 and at 78414e79. Every push after round 2
reacted to `main` moving, the lane's status posts on #453 never listed the finding, and `READY` meant "CI green", not
"findings closed" (whole-build review R-02).

Rule: a `READY at <sha>` post lists every finding from every round, numbered, each with the commit that fixes it or
"deferred, accepted by the owner"; a delta review starts from the previous round's open findings.

### M-111 (2026-11-07) - A script that resolved census-test conflicts deleted a guard assertion on four PRs

A script resolved the recurring conflicts in the route-census test and silently dropped `expect(SUPERSEDED.size)` on
#639, #640, #681 and #692. It was restored later (whole-build review R-04).

Rule: never resolve a conflict in a test file by script; resolve it by hand and check that the merged file has at least
as many assertions as the base branch's copy.

### M-112 (2026-11-07) - REPEAT of M-104: each PR passed the size limit alone, and the combined tree did not

`main` was over the entry-JS ceiling at 6a06dc1 (139,555 B against 139,500 B) after PRs that each passed size-limit on
their own branch merged together (whole-build review R-06). M-104's rule relied on the master remembering to build the
combined tree by hand, so it failed.

Rule: size-limit runs on the combined tree, in the merge queue on the merge-group ref (ADR-0252), never only on each PR
branch.

### M-113 (2026-11-07) - CI was designed around the merge queue before checking the account type could use it

The process plan assumed GitHub merge queue was available. Merge queue is offered only for repositories owned by an
organization, and this repository is owned by a personal account, so the owner had to decide on a move into a free
organization (#738) before the design could work.

Rule: before designing CI or process around a GitHub feature, check in GitHub's documentation that it is available for
this repository's owner type and plan, and record the check in the PR or ADR.

### M-114 (2026-11-07) - A rename by global replace hit three unrelated tables in schema.ts

Building S-03 I renamed my new column `body_sha256` to `content_sha256` with a replace across five files, schema.ts
among them. schema.ts already had `body_sha256` columns on `ai_bom_snapshots`, `decision_boms` and one more, with CHECKs
that hash `body`; the replace renamed all of them. `git diff` (three unexpected `-` lines) caught it before any commit,
and the file was restored and re-edited.

Rule: never rename by a repo-wide or file-wide string replace in a shared file (`schema.ts`, `_journal.json`, `app.ts`,
STATE.md). Count the occurrences in each file first (`grep -c` on `HEAD`'s version); if any exist that the change did not
add, edit the new block only, then check that `git diff` shows no `-` line outside it.

### M-115 (2026-11-18) - A PR was marked ready for review before it had any approval

On #1004 (master-authored) the master posted READY and also called the ready-for-review route straight away. Marking a
PR ready is half of "release" in this process. No harm followed, because the merge loop merges only what is listed in
released.txt, but the PR looked released to anyone reading GitHub.

Rule: a master-authored PR stays a draft until both verdicts are posted at its head. Mark it ready only together with
the released.txt line.

### M-116 (2026-11-18) - Container restarts silently stopped the merge loop three times

The merge loop runs as a background task in the master's container. Restarts at about 19:00, 01:10, 03:54 and 05:40
killed it. Once (19:00-22:00) nothing merged for three hours, and a READY (#941) went unrouted.

Rule: on every wake, check `pgrep -fa merge-loop.sh` first and restart the loop if it is gone. Keep the hand-over state
in the repo (internal/process/orchestration/), not only in the scratchpad.

### M-117 (2026-11-18) - REPEAT: a doc cited an ADR that is only on an open PR

#1011 cited lane E45's ADR by number while it is still only on #1010, and `scripts/adr-index.test.mjs` failed after the push. The same mistake
happened on 2026-11-17 with two other lane ADRs. The test was run, but the failure was not read before pushing (the
commit was chained in the same command).

Rule: cite an unmerged ADR by its PR number and lane, never by its ADR number. Run the adr-index test as its own step, and
push only after it prints all passed; never chain the push into the same command as the test.

### M-118 (2026-11-18) - Six PRs that all edit one counter were released at once

At 13:13 the master released #903, #744, #848, #855, #902 and #883 together. Each one edits `KNOWN_UI_GAPS_MAX` in
`scripts/preflight-ui-route-census.mjs` and its test pin. #903 merged first, and the other five conflicted at once. Each
then needed a main merge, a full CI run and a delta review, so five approved PRs lost about four hours.

Rule: before releasing a batch, run `git diff --name-only origin/main...origin/<branch>` for each PR and look for a
shared hand-edited file (the census counter, a journal, an index). Release only one PR that edits such a file at a time;
release the next after the previous one merges and its builder has merged main. PRs that do not touch the file can be
released in parallel.

Superseded by the computed counter (2026-11-19, ADR-0252 addendum): `KNOWN_UI_GAPS_MAX` and its pin are gone, and each
ADR and lane's gaps are a file of their own in `scripts/known-ui-gaps/`, so census PRs no longer share a line. The rule
still holds for any other shared hand-edited file.

### M-119 (2026-11-21) - REPEAT: subscribed to the wrong PR number after opening a PR

Lane E17 opened #1130 and subscribed to #1133, a PR it does not own. The same slip happened earlier in the lane
(#1117 instead of #1111). Both times the subscribe call was sent in the same response as the create call, with a guessed
number, before the create call had returned its URL.

Rule: subscribe only after the create call has returned, using the number in the URL it returned; never send the two in
the same response.

### M-120 (2026-11-22) - REPEAT of M-117: the master cited reserved, unwritten ADR numbers as ADR-NNNN

The master's DecisionLog row D-2026-11-22-03 (#1199) wrote the reserved numbers 0380 and 0381 in ADR-NNNN form, although it had only
reserved them for lane CX. Neither file exists, so `scripts/adr-index.test.mjs` failed `build-and-test` on main from about
07:17 to 09:48 and on every PR rebuilt in that window. #1201 fixed it. The PR itself looked green because CI scope skips
`build-and-test` (and so the adr-index test) for docs-only changes. The test was not run locally before the push.

Rule: never write `ADR-NNNN` for an ADR that has no file in `internal/decisions/` on main. A reserved number is written
as "ADR number NNNN (reserved, not written yet)". Before pushing any change to `internal/`, `.github/`, `scripts/` or
CLAUDE.md, run `npx vitest run scripts/adr-index.test.mjs` as its own step and read the result, even for docs-only PRs,
because CI will not run it for them.

### M-121 (2026-11-22) - REPEAT of M-117: cited a reserved, not-yet-written ADR by its number

Lane CX recorded the owner's two reserved ADR numbers (0380 for C-01, 0381 for P-07) in the `ADR-` form in `internal/reviews/codexreviews-response.md`
on #1194. Neither file exists yet, so `scripts/adr-index.test.mjs` failed `build-and-test`. The adr-index test was not run
before the push, because the change looked like prose only.

Rule: any edit under `internal/`, `scripts/` or `.github/` that writes `ADR-` followed by four digits runs
`pnpm exec vitest run --dir scripts adr-index` before the push. A reserved or unmerged ADR is written as "ADR number NNNN
(reserved)" or by its PR, never as `ADR-NNNN`.

### M-122 (2026-11-23) - Released a UI PR whose browser journeys never ran on the PR

The master released #1227 (row semantics) with every PR check green. `spa-journeys`, the real-gateway Playwright
journeys, was skipped on the PR, because ADR-0262 runs it only in the full suite (merge queue, push to main, nightly,
manual), and this user-owned repository has no merge queue. The check first ran on main after the merge and failed on two
specs, so main was red from about 10:05 to 15:50 and four other PRs went red with it. The fix PR #1230 was itself first
approved with the check skipped. The master held it, dispatched `ci.yml` by hand on its branch, and released it only
after `spa-journeys` passed. #1236 now runs the check on UI and gateway PRs.

Rule: before releasing a PR, compare the checks that ran on it with the checks main runs. A check that main runs and the
PR skipped blocks the release until it has passed on the PR's head, if necessary through a dispatched `ci.yml` run on the
branch. "All checks green" includes checking that none of them was skipped.

### M-123 (2026-11-18) - A sub-agent's worktree branch was merged into a lane branch

Lane E27 built the fairlearn engine package in a sub-agent worktree (`builder/e27-fairlearn-engine-pkg`) and brought it
back with `git merge` (1875afb2 merging fe343996) before opening #996. The branch-merge preflight refuses any merge of a
non-main branch, a revert does not remove the merge from `base..head`, and the rules forbid a force-push. So #996 could
never go green: every build and test job was skipped behind `ci / scope`, and a linear replacement branch was needed.

Rule: work from a sub-agent or worktree comes back by `git cherry-pick`, never by `git merge`. Before opening a PR, run
`node scripts/preflight-branch-merges.mjs origin/main HEAD --main origin/main` and open it only when that passes.

### M-124 (2026-11-24) - Released a PR without checking shared files against another open PR

The master released #969 while #1259 was still open. Both changed the same Dockerfiles: #969 kept main's
`--max-old-space-size=6144` and #1259 was mid-change on the same lines. The shared-file check was run only against the
other PRs released in that batch, not against every open PR. The master merged main into #1259 and aligned it to 6144,
so nothing was lost, but the two PRs were never tested together before the first one landed.

Rule: before releasing a PR, compare its changed files with every open in-flight PR, not only the PRs released with it.
Where an open PR shares a file, release one and have the other merge main before its next approval.

### M-125 (2026-11-25) - The merge loop read only the first page of check runs

`merge-loop.sh` read a commit's check runs with one `per_page=100` request and treated a total above the page size as an
error. #1272 (the libzstd1 CVE fix, which unblocked every PR) had 101 check runs, so the loop skipped it as "checks
unavailable" and main stayed red for about 15 minutes longer. This PR makes the tracked `scripts/master/merge-loop.sh` read every page with `gh api --paginate` (the running copy was patched the same way on 2026-11-25).

Rule: any GitHub list that a gate or release decision reads must paginate. Never assume one page holds everything.

### M-126 (2026-11-29) - Changed a shared kit component for every table when only two tables were flagged

Lane B-A11Y saw axe 4.14 flag two clickable table rows (`label-content-name-mismatch`) and changed the kit's
`rowControl` so that every table's `rowLabel` was read after the cell text. About 20 tables whose labels already
contained the visible text got new accessible names, and about 20 specs broke for no accessibility gain. The kit change
was reverted on the same branch (#1317), and only the flagged rows were fixed.

Rule: before changing a shared kit component to fix a finding, list every place the finding occurs, and change the kit
only when the cause is in the kit itself rather than in how the callers use it. Otherwise fix the callers and document
the contract on the kit prop.

### M-127 (2026-11-29) - Subscribed to PR activity on a guessed PR number

Lane B-A11Y subscribed to #1307 before reading the number back from `create_pull_request`, which returned #1317. It
unsubscribed and subscribed to #1317 within the same turn.

Rule: take the PR number from the create call's result, never from a guess, before subscribing or posting.

### M-128 (2026-11-29) - An owner question on a PR went unrelayed for six and a half hours

Lane B-CDX posted "Question for the owner, via the master" on #1307 at 06:31: should the AI-BOM evidence format get a
new version for a one-token change? The master's status checks grepped PR comments only for `READY at`, `APPROVE at`
and `REQUEST CHANGES`, so the question was invisible until 13:03. The same filter hid a builder (B-OTEL) that had gone
idle on a green PR without posting READY.

Rule: every master status check also scans open PRs for owner questions and "blocked" comments since the last check,
and pings the builder of any PR that has been green and clean with no READY for more than 30 minutes.

### M-129 (2026-11-29) - Released onto a red main because the post-merge audit skipped main's CI

#1316 (Playwright 1.65.1) was green at its released head, but main went red on `spa-mock / shard 1` from its merge
commit on: an SPDX dialog focus bug that the new browser exposed (fixed by #1326). The master's post-merge audit checked
only that the merge's second parent was the released SHA, so it released #1312 onto the red main, and #1309 spent its
one re-run on a failure that wasn't its own.

Rule: the post-merge audit also reads main's CI on the merge commit, and no further PR that shares files is released
until that run is green.

### M-130 (2026-11-30) - Owner questions sat in builder session replies, and idle builders never posted READY

Two owner questions (H-CODEX's CMP-001 at 23:54, H-APPR's #1007 deletions at 23:20) were asked in the builders' own
session replies, or on a PR the master's scan didn't cover, and went unrelayed for about 3 hours. Separately, builders
went idle while CI was queued and never woke to post READY, so about 25 PRs sat with green-ish CI and no reviewers.

Rule: every master check-in also runs `list_sessions(children=true)` and acts on every BLOCKED or `needs_action` entry.
When CI is saturated, route reviews from the master's own CI view instead of waiting for READY, and ping the builder
on every REQUEST CHANGES, since idle builders don't wake on review comments.

### M-131 (2026-11-30) - The superseded-run canceller cancelled main's own CI

The canceller treated every run whose head was neither an open PR head nor current main as superseded. Each new merge
cancelled the previous main run, so with merges landing faster than CI, main never got a completed run. It was fixed
the same night to skip `push` runs.

Rule: never cancel main's push runs. Only a PR run whose head that PR has moved past is superseded.
