/**
 * ADR-0354 §7 (slice 2) — the side effects of `disable` and `block_session`, applied by `applyAgentResponseEffectsInTx`
 * in the transaction that writes a call's decision row:
 *  - disable halts the acting (leaf) agent through ADR-0124's halt, idempotently, audited, in the decision transaction
 *    (a rolled-back decision halts nothing);
 *  - a call with no delegated agent (a person's own call) halts nothing and says why;
 *  - block_session ends the run the call's STORED grant belongs to (a child grant falls back to its root's run), after
 *    commit, through the ordinary abort (run-event:abort, run aborted); an already-ended run is left alone;
 *  - a grant whose sponsor is not the call's user resolves to no run: a call can never end another person's run;
 *  - every other response (and none) does nothing at all.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import {
  abacPolicies,
  abacPolicyVersions,
  agents,
  and,
  desc,
  auditLog,
  createDb,
  eq,
  mcpServers,
  mcpTools,
  orchestrationRuns,
  runMigrations,
  toolGrants,
  users,
  type Db,
} from "@regulait/db";
import { responseOfEffect, type AgentResponse, type GovernedActor } from "@regulait/policy-kernel";
import { applyAgentResponseEffectsInTx } from "./agent-response-effects.js";
import { ensureIdentityFor, startInProcessChain, toolScopeItems } from "./in-process-delegation.js";
import { EXECUTION_CONTROL_RULE_IDS } from "./execution-control.js";
import { grantOwnGrantsForTest } from "./testing/agent-own-grants.js";
import { buildApp } from "./app.js";
import { executeGovernedToolCall } from "./mcp-proxy.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { relaxStrictAdmissionForTest } from "./testing/strict-admission.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const RUN = Math.random().toString(36).slice(2, 8);

let db: Db;
let sponsor = "";
let stranger = "";
let serverId = "";
let leadIdentity = "";
let workerIdentity = "";
let workerAgent = "";
const TOOL = "e35s2_tool";

const response = (kind: "block_session" | "disable"): AgentResponse => ({
  kind,
  effect: "deny",
  policyId: randomUUID(),
  guidance: null,
  endSession: true,
  quarantineAgent: kind === "disable",
});

async function mkAgent(label: string): Promise<string> {
  const [a] = await db.insert(agents).values({ name: `e35s2-${label}-${RUN}`, provider: "mock", tier: 1 }).returning({ id: agents.id });
  return a!.id;
}
async function mkRun(owner: string, status: "running" | "aborted" = "running"): Promise<string> {
  const [r] = await db
    .insert(orchestrationRuns)
    .values({ name: `e35s2-${RUN}`, initiatingUserId: owner, graph: { nodes: [] }, state: { status, nodeStatuses: {}, attempts: {}, owners: {}, lastError: {} }, status })
    .returning({ id: orchestrationRuns.id });
  return r!.id;
}
/** a two-hop chain (lead, then worker) for `sponsorUserId`, its context naming `runId` on the root grant only */
let lastLeafGrantId = "";
async function chainFor(sponsorUserId: string, runId: string): Promise<GovernedActor> {
  const scope = toolScopeItems([{ serverId, toolName: TOOL, kind: "write" }]);
  const chain = await startInProcessChain(db, {
    sponsorUserId,
    projectId: null,
    context: { runId },
    hops: [
      { identityId: leadIdentity, scope, capMicros: null },
      { identityId: workerIdentity, scope, capMicros: null },
    ],
  });
  lastLeafGrantId = chain.leafGrantId;
  return {
    chain: {
      sponsorUserId,
      delegationGrantId: chain.leafGrantId,
      depth: 2,
      actors: [
        { identityId: leadIdentity, kind: "agent", identifier: "lead" },
        { identityId: workerIdentity, kind: "agent", identifier: "worker" },
      ],
    },
    entitlementMode: "intersection",
    maxDepth: 8,
    costKnown: true,
    links: [],
  } as unknown as GovernedActor;
}
const apply = (r: AgentResponse | undefined, actor: GovernedActor | null, userId = sponsor) =>
  db.transaction((tx) => applyAgentResponseEffectsInTx(tx as unknown as Db, { response: r, userId, actor, decisionAuditId: randomUUID(), surface: "mcp_tool" }));
const halted = async (agentId: string) => (await db.select({ at: agents.haltedAt }).from(agents).where(eq(agents.id, agentId)))[0]?.at ?? null;
const runStatus = async (runId: string) => (await db.select({ s: orchestrationRuns.status }).from(orchestrationRuns).where(eq(orchestrationRuns.id, runId)))[0]?.s;

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations"));
  const [u] = await db.insert(users).values({ email: `e35s2-sponsor-${RUN}@example.test`, displayName: "Sponsor" }).returning({ id: users.id });
  const [v] = await db.insert(users).values({ email: `e35s2-stranger-${RUN}@example.test`, displayName: "Stranger" }).returning({ id: users.id });
  sponsor = u!.id;
  stranger = v!.id;
  const [s] = await db.insert(mcpServers).values({ name: `e35s2-${RUN}`, url: "http://127.0.0.1:9/" }).returning({ id: mcpServers.id });
  serverId = s!.id;
  await db.insert(mcpTools).values({ serverId, name: TOOL, kind: "write" });
  for (const who of [sponsor, stranger]) await db.insert(toolGrants).values({ userId: who, serverId, toolName: TOOL });
  const leadAgent = await mkAgent("lead");
  workerAgent = await mkAgent("worker");
  for (const id of [leadAgent, workerAgent]) await grantOwnGrantsForTest(db, { kind: "agent", id }, { tools: [{ serverId, toolName: TOOL }] });
  leadIdentity = (await ensureIdentityFor(db, { kind: "agent", id: leadAgent })).id;
  workerIdentity = (await ensureIdentityFor(db, { kind: "agent", id: workerAgent })).id;
}, 120_000);

const restores: Array<() => Promise<void>> = [];
const createdPolicies: string[] = [];
afterAll(async () => {
  for (const id of createdPolicies) await db.delete(abacPolicies).where(eq(abacPolicies.id, id));
  for (const restore of restores.reverse()) await restore();
  await db.update(agents).set({ haltedAt: null, haltedReason: null, haltedByUserId: null }).where(eq(agents.id, workerAgent));
});

describe("ADR-0354 §7: disable and block_session side effects", () => {
  it("every other response, and none, does nothing", async () => {
    const actor = await chainFor(sponsor, await mkRun(sponsor));
    expect(await apply(undefined, actor)).toBeNull();
    expect(await apply(responseOfEffect("deny"), actor)).toBeNull();
    expect(await halted(workerAgent)).toBeNull();
  });

  it("block_session ends the run of the call's stored grant (a child grant falls back to its root), after commit", async () => {
    const runId = await mkRun(sponsor);
    const actor = await chainFor(sponsor, runId);
    const out = await apply(response("block_session"), actor);
    expect(out!.facts).toMatchObject({ endSession: true, sessionRunId: runId, sessionEnded: false, quarantineAgent: false, quarantined: null });
    // nothing happens to the run inside the decision transaction
    expect(await runStatus(runId)).toBe("running");
    await out!.afterCommit!(db);
    expect(await runStatus(runId)).toBe("aborted");
    const [ev] = await db.select().from(auditLog).where(and(eq(auditLog.objectId, runId), eq(auditLog.ruleId, "run-event:abort")));
    expect(ev).toBeTruthy();
    // ending it again is a no-op, never an error
    await out!.afterCommit!(db);
    expect(await runStatus(runId)).toBe("aborted");
    expect(await halted(workerAgent)).toBeNull();
  });

  it("a grant of another sponsor resolves to no run: a call can never end another person's run", async () => {
    const runId = await mkRun(sponsor);
    const actor = await chainFor(sponsor, runId);
    const out = await apply(response("block_session"), actor, stranger);
    expect(out!.facts.sessionRunId).toBeNull();
    expect(out!.afterCommit).toBeNull();
    expect(await runStatus(runId)).toBe("running");
  });

  it("a call with no session (a person's own call) is recorded with no run and nothing to end", async () => {
    const out = await apply(response("block_session"), null);
    expect(out!.facts).toMatchObject({ endSession: true, sessionRunId: null, sessionEnded: false });
    expect(out!.afterCommit).toBeNull();
  });

  it("disable halts the leaf agent in the decision transaction, idempotently and audited, and ends its run", async () => {
    const runId = await mkRun(sponsor);
    const actor = await chainFor(sponsor, runId);
    const first = await apply(response("disable"), actor);
    expect(first!.facts.quarantined).toEqual({ kind: "agent", id: workerAgent, changed: true });
    expect(await halted(workerAgent)).not.toBeNull();
    const rows = await db.select().from(auditLog).where(and(eq(auditLog.objectId, workerAgent), eq(auditLog.ruleId, EXECUTION_CONTROL_RULE_IDS.agentHalted)));
    expect(rows).toHaveLength(1);
    expect(rows[0]!.detail).toMatchObject({ via: "abac-response", response: "disable", surface: "mcp_tool" });
    // the lead (not the caller) is left alone
    const second = await apply(response("disable"), actor);
    expect(second!.facts.quarantined).toEqual({ kind: "agent", id: workerAgent, changed: false });
    await first!.afterCommit!(db);
    expect(await runStatus(runId)).toBe("aborted");
    await db.update(agents).set({ haltedAt: null, haltedReason: null, haltedByUserId: null }).where(eq(agents.id, workerAgent));
  });

  it("a decision transaction that rolls back halts nothing", async () => {
    const actor = await chainFor(sponsor, await mkRun(sponsor));
    await expect(
      db.transaction(async (tx) => {
        await applyAgentResponseEffectsInTx(tx as unknown as Db, { response: response("disable"), userId: sponsor, actor, decisionAuditId: randomUUID(), surface: "mcp_tool" });
        throw new Error("decision row failed");
      }),
    ).rejects.toThrow("decision row failed");
    expect(await halted(workerAgent)).toBeNull();
  });

  it("disable on a person's own call halts nothing and says why", async () => {
    const out = await apply(response("disable"), null);
    expect(out!.facts).toMatchObject({ quarantineAgent: true, quarantined: null, quarantineSkipped: "no_delegated_agent" });
  });

  it("an already-ended run is left alone", async () => {
    const runId = await mkRun(sponsor, "aborted");
    const actor = await chainFor(sponsor, runId);
    const out = await apply(response("block_session"), actor);
    await out!.afterCommit!(db);
    expect(await runStatus(runId)).toBe("aborted");
    const events = await db.select().from(auditLog).where(and(eq(auditLog.objectId, runId), eq(auditLog.ruleId, "run-event:abort")));
    expect(events).toHaveLength(0);
  });
});

describe("ADR-0354 §7 end to end: a delegated MCP tool call answered `disable`", () => {
  it("is refused, its decision row records the effects, the worker agent is halted and its run ended", async () => {
    restores.push(await relaxStrictAdmissionForTest(db));
    restores.push(await relaxGovernanceGatesForTest(db, { requirePreviewBeforeActivate: false }));
    const BOOT = `e35s2-boot-${RUN}`;
    const app = buildApp(db, { bootstrapToken: BOOT });
    try {
      const AUTH = { authorization: `Bearer ${BOOT}` };
      // stored as `forbid` through the route (which still refuses `disable` until slice 2b lifts it), then flipped in the
      // database to exercise the decision path
      const created = await app.inject({
        method: "POST", headers: AUTH, url: "/v1/abac/policies",
        payload: { name: `e35s2-${RUN}`, mode: "forbid", source: `forbid (principal, action == RegulAIt::Action::"McpToolCall", resource) when { resource.toolName == "${TOOL}" };` },
      });
      expect(created.statusCode, created.body).toBe(201);
      const policyId = created.json().policy.id as string;
      createdPolicies.push(policyId);
      await db.update(abacPolicyVersions).set({ mode: "disable" }).where(eq(abacPolicyVersions.policyId, policyId));
      const act = await app.inject({ method: "POST", headers: AUTH, url: `/v1/abac/policies/${policyId}/activate`, payload: { version: 1 } });
      expect(act.statusCode, act.body).toBe(200);

      const runId = await mkRun(sponsor);
      await chainFor(sponsor, runId);
      const out = await executeGovernedToolCall(db, undefined, { userId: sponsor, serverId, toolName: TOOL, arguments: {}, delegationGrantId: lastLeafGrantId });
      expect(out.kind).toBe("denied");
      expect(out.kind === "denied" && out.decision.ruleId).toBe(policyId);

      const [row] = await db
        .select()
        .from(auditLog)
        .where(and(eq(auditLog.userId, sponsor), eq(auditLog.serverId, serverId), eq(auditLog.ruleId, policyId)))
        .orderBy(desc(auditLog.at))
        .limit(1);
      expect(row!.effect).toBe("deny");
      expect(row!.detail).toMatchObject({
        agentResponse: { kind: "disable", policyId, endSession: true, quarantineAgent: true },
        responseEffects: { endSession: true, sessionRunId: runId, quarantined: { kind: "agent", id: workerAgent, changed: true } },
      });
      expect(await halted(workerAgent)).not.toBeNull();
      expect(await runStatus(runId)).toBe("aborted");
    } finally {
      await db.update(agents).set({ haltedAt: null, haltedReason: null, haltedByUserId: null }).where(eq(agents.id, workerAgent));
      await app.close();
    }
  }, 60_000);
});
