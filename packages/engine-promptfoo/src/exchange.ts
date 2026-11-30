/**
 * ADR-0187 B5-P2 — HOW THE PROMPTFOO RUNNER AND WORKER TALK: two containers of one image, and two
 * tmpfs-backed volumes (the modelscan pattern, ADR-0187 decision 104, adapted to an engine that
 * makes model calls).
 *
 *   runner (engines network; holds the runner key)            jobs: read-write   results: read-write (ADR-0242 L4.4:
 *                                                             release and reconcile remove a run's results; not :ro)
 *   worker (engines network; NO runner key, NO state volume)  jobs: read-only    results: read-write (/out)
 *
 * The worker runs promptfoo. It reaches the gateway (promptfoo's model calls go to the compat
 * routes) on the RUN key the job carries, which is the narrowest credential promptfoo can work with:
 * the gateway accepts it only on the compat model routes, for the run's project, within the run's
 * budget, until the run's deadline, and revokes it when the run ends. The runner key (which leases
 * runs, mints their keys through the lease and posts their results) never leaves the runner
 * container: it is on the runner's state volume, which the worker does not mount, in a process the
 * worker cannot see (its own PID namespace), and it is not an input of the adapter that writes jobs.
 *
 *   1. the runner writes `jobs/<runId>.staging/job.json` and renames the directory to
 *      `jobs/<runId>` (a job appears whole or not at all);
 *   2. the worker re-checks the job (schema and `assertGatewayOnly`), runs promptfoo in its own
 *      `/work/<runId>`, writes the eval results to `results/<runId>/results.json` and, last and
 *      atomically, `results/<runId>/done.json` (exit codes, aborted, refused, the results' sha256);
 *   3. a cancel is the file `jobs/<runId>/cancel` (or the job directory disappearing): the worker
 *      kills promptfoo's process group;
 *   4. the runner reads the results (bounded, and only if their sha256 is the one done.json names)
 *      and removes its job; the worker removes any result whose job is gone.
 *
 * Every name is fixed or validated (a run id must be a UUID), so neither side can be steered to
 * another path. The worker enforces the run's deadline itself; the runner gives up a grace period
 * after it and the run reads as timed out (never clean).
 */
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { JobExchange } from "@regulait/engine-runner";
import { promptfooJobSchema, REFUSAL_CODE, type PromptfooExecutor, type PromptfooJob, type PromptfooJobOutcome } from "./job.js";

export const RESULTS_FILE = "results.json";
export const DONE_FILE = "done.json";

const doneSchema = z
  .object({
    refused: z.string().regex(REFUSAL_CODE).nullable(),
    generateExitCode: z.number().int().nullable(),
    generated: z.boolean(),
    evalExitCode: z.number().int().nullable(),
    aborted: z.boolean(),
    resultsSha256: z.string().regex(/^[0-9a-f]{64}$/).nullable(),
  })
  .strict();
type Done = z.infer<typeof doneSchema>;
/** the worker's done file (worker.ts writes it) */
export type PromptfooWorkerDone = Done;

const NOTHING: PromptfooJobOutcome = { refused: null, generateExitCode: null, generated: false, evalExitCode: null, aborted: false, results: null };

/**
 * the RUNNER's side: publish a job, wait for its done file, hand back the results' path. ADR-0242 L4.4: the
 * job-directory mechanics (staging to live, the cancel file, the poll, release, reconcile) are engine-runner's shared
 * `JobExchange`; this class keeps promptfoo's own parts: the job file, the done-file schema and how the answer is read.
 */
export class ExchangePromptfooExecutor implements PromptfooExecutor {
  private readonly jobs: JobExchange;
  constructor(
    jobsRoot: string,
    private readonly resultsRoot: string,
    opts: { pollMs?: number; graceMs?: number; cancelGraceMs?: number } = {},
  ) {
    this.jobs = new JobExchange(jobsRoot, resultsRoot, { ...opts, doneFile: DONE_FILE });
  }
  async execute(job: PromptfooJob, ctx: { signal: AbortSignal; progress: (p: number) => void }): Promise<PromptfooJobOutcome> {
    promptfooJobSchema.parse(job);
    if (ctx.signal.aborted) return { ...NOTHING, aborted: true };
    // nothing of any other run stays in the exchange (a runner that crashed mid-run left it there)
    await this.reconcile(job.runId);
    // the run's own deadline (the shared exchange waits its grace past it, then cancels and reads nothing)
    const timeoutMs = Math.max(0, Date.parse(job.deadlineAt) - Date.now());
    const end = await this.jobs.run({ runId: job.runId, files: { "job.json": JSON.stringify(job) }, timeoutMs }, ctx.signal);
    if (end === "done") return this.collect(job.runId);
    // cancelled or past the deadline: the worker's answer, if any, is not read
    return { ...NOTHING, aborted: true };
  }
  private async collect(runId: string): Promise<PromptfooJobOutcome> {
    let done: Done;
    try {
      const parsed = doneSchema.safeParse(JSON.parse(await readFile(path.join(this.jobs.resultsDir(runId), DONE_FILE), "utf8")));
      // an answer the runner cannot read decides nothing: generation "failed", every reading not run
      if (!parsed.success) return { ...NOTHING };
      done = parsed.data;
    } catch {
      return { ...NOTHING };
    }
    const resultsPath = path.join(this.jobs.resultsDir(runId), RESULTS_FILE);
    return {
      refused: done.refused,
      generateExitCode: done.generateExitCode,
      generated: done.generated,
      evalExitCode: done.evalExitCode,
      aborted: done.aborted,
      // the adapter reads the file only if it is the one the worker hashed
      results: done.resultsSha256 !== null && existsSync(resultsPath) ? { path: resultsPath, sha256: done.resultsSha256 } : null,
    };
  }
  /** remove everything of this run (its staging and live job, and its results: the shared exchange's release) */
  release(runId: string): Promise<void> {
    return this.jobs.release(runId);
  }
  /** drop every job (published or staging) and result that is not `keepRunId`'s */
  reconcile(keepRunId: string | null): Promise<string[]> {
    return this.jobs.reconcile(keepRunId);
  }
}

/** the done file the worker writes for an outcome (worker.ts) */
export function doneOf(o: PromptfooJobOutcome, resultsSha256: string | null): Done {
  return {
    refused: o.refused,
    generateExitCode: o.generateExitCode,
    generated: o.generated,
    evalExitCode: o.evalExitCode,
    aborted: o.aborted,
    resultsSha256,
  };
}
