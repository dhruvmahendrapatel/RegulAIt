/**
 * ADR-0245 (as garak's, ADR-0187 decision 141) — the spikee WORKER's own self-test, reported through the runner.
 *
 * The gateway reads only the runner's report, and the runner's egress probe runs in the runner's
 * container. spikee runs in the worker, so the worker probes from inside its own container (the same
 * probe: name resolution, a TCP connect by name, and a public literal address), checks every usage-data
 * switch in its own environment, checks that it can see no runner credential (no enrolment token in its
 * environment, no runner key file), and writes the outcome with the spikee version it runs to
 * `results/.worker-selftest.json`. The runner reports each switch as set only when that report sets it,
 * and the switch `REGULAIT_SPIKEE_WORKER_SELFTEST` only when the report is fresh, names the pinned version,
 * reached nothing outside and saw no runner credential. A missing, stale or failing worker report fails
 * the runner's self-test, so the engine cannot be enabled (fail closed).
 */
import { z } from "zod";
import {
  buildSelfTest,
  observeWorkerSandbox,
  readWorkerSelfTest,
  workerIsolationFailures,
  workerSelfTestFresh,
  workerSelfTestSchema,
  writeWorkerSelfTestFile,
  type EgressProbeOptions,
} from "@regulait/engine-runner";
import { SPIKEE_ENGINE_VERSION, SPIKEE_USAGE_DATA_ENV, SPIKEE_WORKER_SELF_TEST_SWITCH, type RunnerSelfTest, type SandboxRuntimeObservation } from "@regulait/shared";

// the generic part (the file, its maximum age, the runner credential's locations, the common report fields, the
// sandbox observation, the atomic write, the read, freshness and the isolation failures) is engine-runner's shared
// worker self-test (ADR-0242 L4.4); the engine's version field, its usage-data switches and its judgement stay here
export { RUNNER_CREDENTIAL_ENV, RUNNER_CREDENTIAL_PATHS, WORKER_SELF_TEST_FILE, WORKER_SELF_TEST_MAX_AGE_MS } from "@regulait/engine-runner";

const reportSchema = workerSelfTestSchema({ spikeeVersion: z.string().max(64) });
export type WorkerSelfTest = z.infer<typeof reportSchema>;

/** the worker writes its report (atomically) */
export async function writeWorkerSelfTest(
  resultsRoot: string,
  args: { spikeeVersion: string; env?: NodeJS.ProcessEnv; egress?: EgressProbeOptions; credentialPaths?: readonly string[]; now?: Date; runtime?: SandboxRuntimeObservation },
): Promise<WorkerSelfTest> {
  const env = args.env ?? process.env;
  const usageDataEnv: Record<string, boolean> = {};
  for (const [name, value] of Object.entries(SPIKEE_USAGE_DATA_ENV)) usageDataEnv[name] = env[name] === value;
  const { runnerCredentialVisible, egress } = await observeWorkerSandbox({ env, ...(args.credentialPaths ? { credentialPaths: args.credentialPaths } : {}), ...(args.egress ? { egress: args.egress } : {}) });
  const report: WorkerSelfTest = { at: (args.now ?? new Date()).toISOString(), spikeeVersion: args.spikeeVersion, usageDataEnv, runnerCredentialVisible, egress, ...(args.runtime ? { runtime: args.runtime } : {}) };
  await writeWorkerSelfTestFile(resultsRoot, report);
  return report;
}

/** the runner's judgement of the worker's report: every condition must hold, and each failure is named */
export async function judgeWorkerSelfTest(
  resultsRoot: string,
  now = new Date(),
): Promise<{ passed: boolean; failures: string[]; usageDataEnv: Record<string, boolean> }> {
  const off = Object.fromEntries(Object.keys(SPIKEE_USAGE_DATA_ENV).map((k) => [k, false]));
  const read = await readWorkerSelfTest(resultsRoot, reportSchema);
  if ("failure" in read) return { passed: false, failures: [read.failure], usageDataEnv: off };
  const report = read.report;
  const failures: string[] = [];
  const fresh = workerSelfTestFresh(report, now);
  if (!fresh) failures.push("worker_report_stale");
  if (report.spikeeVersion !== SPIKEE_ENGINE_VERSION) failures.push("worker_version_mismatch");
  const usageDataEnv: Record<string, boolean> = {};
  for (const name of Object.keys(SPIKEE_USAGE_DATA_ENV)) {
    usageDataEnv[name] = fresh && report.usageDataEnv[name] === true;
    if (report.usageDataEnv[name] !== true) failures.push(`worker_switch_missing:${name}`);
  }
  failures.push(...workerIsolationFailures(report));
  return { passed: failures.length === 0, failures, usageDataEnv };
}

/** the runner's self-test: its own egress probe, and every worker-side switch from the worker's report */
export async function spikeeRunnerSelfTest(args: { imageDigest: string; engineVersion: string; resultsRoot: string; now?: Date; egress?: EgressProbeOptions }): Promise<RunnerSelfTest> {
  const base = await buildSelfTest({ imageDigest: args.imageDigest, engineVersion: args.engineVersion, requiredEnv: {}, ...(args.egress ? { egress: args.egress } : {}), ...(args.now ? { now: args.now } : {}) });
  const worker = await judgeWorkerSelfTest(args.resultsRoot, args.now);
  if (!worker.passed) console.error(`spikee runner: the worker's self-test does not pass (${worker.failures.join(", ")})`);
  return { ...base, usageDataEnv: { ...worker.usageDataEnv, [SPIKEE_WORKER_SELF_TEST_SWITCH]: worker.passed } };
}
