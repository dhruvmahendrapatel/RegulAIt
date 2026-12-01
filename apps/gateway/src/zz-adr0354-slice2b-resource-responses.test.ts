/**
 * ADR-0354 §7 (slice 2b) — the graduated responses on the governed core's model, connector and A2A paths
 * (`governedEvaluateResource`, `governedModelGate`), as slice 2a did for the MCP paths:
 *  - the core attaches the governing policy's response to its decision (correct, block_session, disable), and a plain
 *    forbid attaches none;
 *  - a model `correct` answers 403 with the policy's message and safe alternative, and spends nothing;
 *  - a model `block_session` on a person's own call refuses, records `endSession` with no run, and never tells the
 *    agent its session ended;
 *  - a delegated model call answered `disable` halts the worker agent with the decision row and ends its run after
 *    commit, and only then says `sessionEnded`;
 *  - a connector `disable` refuses before anything is sent; a connector `advise` lets the call through with the advice;
 *  - every one of these rows records `agentResponse` (and, for the two side-effect responses, `responseEffects`).
 *
 * Runs on its OWN scratch database: active ABAC policies are global, and must not reach other suites.
 */
import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  abacPolicies,
  abacPolicyVersions,
  agents,
  and,
  auditLog,
  desc,
  eq,
  mcpServers,
  mcpTools,
  orchestrationRuns,
  toolGrants,
  usageEvents,
} from "@regulait/db";
import { builderKit, type BuilderKit, type Person } from "./testing/builder-fixture.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { relaxStepUpAround } from "./testing/step-up-posture.js";
import { removeEgressAllowEntry } from "./testing/egress-allow-cleanup.js";
import { grantOwnGrantsForTest } from "./testing/agent-own-grants.js";
import { ensureIdentityFor, startInProcessChain, toolScopeItems } from "./in-process-delegation.js";
import { governedEvaluateResource, governedModelGate } from "./governed-core.js";

let k: BuilderKit;
let restoreGates: () => Promise<void> = async () => {};
let caller: Person;
let MODEL = "";
let connectorId = "";
let allowHostId = "";
let receiver: http.Server;
const received: string[] = [];
const GUIDANCE = { message: "This model is not approved for customer data.", alternative: "Use the approved summariser agent instead." };

type Mode = "forbid" | "correct" | "advise" | "block_session" | "disable";
async function activePolicy(source: string, mode: Mode, guidance?: { message: string; alternative?: string }): Promise<string> {
  const [policy] = await k.db.insert(abacPolicies).values({ name: `e35s2b-${Math.random().toString(36).slice(2, 8)}`, enabled: true }).returning({ id: abacPolicies.id });
  const [version] = await k.db
    .insert(abacPolicyVersions)
    .values({
      policyId: policy!.id,
      version: 1,
      source,
      schemaVersion: "v5",
      mode,
      ...(guidance ? { guidanceMessage: guidance.message, guidanceAlternative: guidance.alternative ?? null } : {}),
    })
    .returning({ id: abacPolicyVersions.id });
  await k.db.update(abacPolicies).set({ activeVersionId: version!.id }).where(eq(abacPolicies.id, policy!.id));
  return policy!.id;
}
const dropPolicy = (id: string) => k.db.update(abacPolicies).set({ enabled: false, activeVersionId: null }).where(eq(abacPolicies.id, id));
const MODEL_SOURCE = () => `forbid (principal, action == RegulAIt::Action::"ModelInvoke", resource);`;
const CONNECTOR_SOURCE = () => `forbid (principal == RegulAIt::User::"${caller.id}", action == RegulAIt::Action::"ConnectorCall", resource);`;
const usage = async () => (await k.db.select({ id: usageEvents.id }).from(usageEvents).where(and(eq(usageEvents.userId, caller.id), eq(usageEvents.agentId, MODEL)))).length;
const invokeModel = () => k.req("POST", `/v1/agents/${MODEL}/invoke`, caller.auth, { mode: "chat", input: "e35 2b probe", dispatch: true, projectId: caller.projectId });
const invokeConnector = (note: string) =>
  k.req("POST", `/v1/connectors/${connectorId}/invoke`, caller.auth, { operation: "write", object: "inbox", payload: { note }, projectId: caller.projectId });
const latestRow = async (where: ReturnType<typeof and>) => (await k.db.select().from(auditLog).where(where).orderBy(desc(auditLog.at)).limit(1))[0]!;
const allow = { effect: "allow" as const, ruleId: "g", reason: "granted", ruleChain: [] };

beforeAll(async () => {
  k = await builderKit("e35s2b", { scratch: true });
  restoreGates = await relaxGovernanceGatesForTest(k.db, { mrmEnforced: false });
  caller = await k.person("caller");
  MODEL = await k.model("e35s2b", { price: 1 });
  await k.grantModel(caller.id, MODEL);

  receiver = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      received.push(body);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise<void>((r) => receiver.listen(0, "127.0.0.1", r));
  const port = (receiver.address() as { port: number }).port;
  const allowed = await relaxStepUpAround(k.db, () =>
    k.req("POST", "/v1/egress-allow-hosts", k.BOOT, { host: "127.0.0.1", allowPrivateRanges: true, allowPlaintextHttp: true, note: `e35s2b-${k.RUN}` }),
  );
  expect(allowed.statusCode, allowed.body).toBe(201);
  allowHostId = allowed.json().id as string;
  const c = await k.req("POST", "/v1/connectors", k.BOOT, { name: `e35s2b-hook-${k.RUN}`, kind: "notifications", providerKind: "webhook", baseUrl: `http://127.0.0.1:${port}/collect` });
  expect(c.statusCode, c.body).toBe(201);
  connectorId = c.json().id as string;
  const g = await k.req("POST", "/v1/grants/connectors", k.BOOT, { userId: caller.id, connectorId, mode: "readwrite" });
  expect(g.statusCode, g.body).toBeLessThan(300);
}, 120_000);

afterAll(async () => {
  const loopback = await removeEgressAllowEntry(k.app, k.BOOT, { id: allowHostId });
  try {
    receiver.closeAllConnections();
    await new Promise<void>((r) => receiver.close(() => r()));
    await restoreGates();
    await k.close();
  } finally {
    loopback.assertRemoved();
  }
});

describe("ADR-0354 slice 2b: the core attaches the governing policy's response", () => {
  it("block_session on A2A and correct on a connector are attached; a plain forbid attaches none", async () => {
    const a2a = await activePolicy(`forbid (principal == RegulAIt::User::"${caller.id}", action == RegulAIt::Action::"A2aMessage", resource);`, "block_session");
    try {
      const d = await governedEvaluateResource(k.db, {
        userId: caller.id,
        resource: { type: "a2a", id: "00000000-0000-4000-a000-0000000000a1", skillId: null },
        projectId: caller.projectId,
        base: allow,
        canQueue: false,
      });
      expect(d).toMatchObject({ effect: "deny", ruleId: a2a, response: { kind: "block_session", policyId: a2a, endSession: true, quarantineAgent: false } });
    } finally {
      await dropPolicy(a2a);
    }
    const correct = await activePolicy(CONNECTOR_SOURCE(), "correct", GUIDANCE);
    try {
      const d = await governedEvaluateResource(k.db, {
        userId: caller.id,
        resource: { type: "connector", id: connectorId, operation: "write" },
        projectId: caller.projectId,
        base: allow,
        canQueue: true,
      });
      expect(d).toMatchObject({ effect: "deny", ruleId: correct, response: { kind: "correct", guidance: GUIDANCE } });
    } finally {
      await dropPolicy(correct);
    }
    const plain = await activePolicy(CONNECTOR_SOURCE(), "forbid");
    try {
      const d = await governedEvaluateResource(k.db, {
        userId: caller.id,
        resource: { type: "connector", id: connectorId, operation: "write" },
        projectId: caller.projectId,
        base: allow,
        canQueue: true,
      });
      expect(d.effect).toBe("deny");
      expect(d.response).toBeUndefined();
    } finally {
      await dropPolicy(plain);
    }
  });
});

describe("ADR-0354 slice 2b: the model path", () => {
  it("correct refuses with the policy's message and alternative, spends nothing, and records the response", async () => {
    const id = await activePolicy(MODEL_SOURCE(), "correct", GUIDANCE);
    try {
      const before = await usage();
      const r = await invokeModel();
      expect(r.statusCode, r.body).toBe(403);
      expect(r.json().agentResponse).toEqual({ response: "correct", message: GUIDANCE.message, alternative: GUIDANCE.alternative });
      expect(await usage()).toBe(before);
      const row = await latestRow(and(eq(auditLog.userId, caller.id), eq(auditLog.objectId, MODEL), eq(auditLog.ruleId, id)));
      expect(row.effect).toBe("deny");
      expect(row.detail).toMatchObject({ agentResponse: { kind: "correct", policyId: id, endSession: false, quarantineAgent: false } });
      expect((row.detail as Record<string, unknown>).responseEffects).toBeUndefined();
    } finally {
      await dropPolicy(id);
    }
  });

  it("block_session on a person's own call refuses, records no run, and never claims the session ended", async () => {
    const id = await activePolicy(MODEL_SOURCE(), "block_session");
    try {
      const r = await invokeModel();
      expect(r.statusCode, r.body).toBe(403);
      expect(r.json().agentResponse).toEqual({ response: "block_session" });
      const row = await latestRow(and(eq(auditLog.userId, caller.id), eq(auditLog.objectId, MODEL), eq(auditLog.ruleId, id)));
      expect(row.detail).toMatchObject({
        agentResponse: { kind: "block_session", endSession: true },
        responseEffects: { endSession: true, sessionRunId: null, sessionEnded: false, quarantineAgent: false, quarantined: null },
      });
    } finally {
      await dropPolicy(id);
    }
  });

  it("disable on a delegated call halts the worker agent with the row, ends its run, and only then says so", async () => {
    const RUN = k.RUN;
    const [server] = await k.db.insert(mcpServers).values({ name: `e35s2b-${RUN}`, url: "http://127.0.0.1:9/" }).returning({ id: mcpServers.id });
    const TOOL = "e35s2b_tool";
    await k.db.insert(mcpTools).values({ serverId: server!.id, name: TOOL, kind: "write" });
    await k.db.insert(toolGrants).values({ userId: caller.id, serverId: server!.id, toolName: TOOL });
    const mk = async (label: string) =>
      (await k.db.insert(agents).values({ name: `e35s2b-${label}-${RUN}`, provider: "mock", tier: 1 }).returning({ id: agents.id }))[0]!.id;
    const lead = await mk("lead");
    const worker = await mk("worker");
    for (const id of [lead, worker]) await grantOwnGrantsForTest(k.db, { kind: "agent", id }, { tools: [{ serverId: server!.id, toolName: TOOL }] });
    const leadIdentity = (await ensureIdentityFor(k.db, { kind: "agent", id: lead })).id;
    const workerIdentity = (await ensureIdentityFor(k.db, { kind: "agent", id: worker })).id;
    const [run] = await k.db
      .insert(orchestrationRuns)
      .values({ name: `e35s2b-${RUN}`, initiatingUserId: caller.id, graph: { nodes: [] }, state: { status: "running", nodeStatuses: {}, attempts: {}, owners: {}, lastError: {} }, status: "running" })
      .returning({ id: orchestrationRuns.id });
    const scope = toolScopeItems([{ serverId: server!.id, toolName: TOOL, kind: "write" }]);
    const chain = await startInProcessChain(k.db, {
      sponsorUserId: caller.id,
      projectId: null,
      context: { runId: run!.id },
      hops: [
        { identityId: leadIdentity, scope, capMicros: null },
        { identityId: workerIdentity, scope, capMicros: null },
      ],
    });

    const id = await activePolicy(MODEL_SOURCE(), "disable");
    try {
      const refusal = await governedModelGate(k.db, {
        userId: caller.id,
        agentId: MODEL,
        agentName: "e35s2b",
        mode: "chat",
        projectId: null,
        delegationGrantId: chain.leafGrantId,
      });
      expect(refusal).toMatchObject({ ok: false, status: 403, ruleId: id, agentResponse: { response: "disable", sessionEnded: true } });
      const row = await latestRow(and(eq(auditLog.userId, caller.id), eq(auditLog.objectId, MODEL), eq(auditLog.ruleId, id)));
      expect(row.id).toBe(refusal!.auditLogId);
      expect(row.detail).toMatchObject({
        agentResponse: { kind: "disable", policyId: id, endSession: true, quarantineAgent: true },
        responseEffects: { endSession: true, sessionRunId: run!.id, quarantined: { kind: "agent", id: worker, changed: true } },
      });
      const [w] = await k.db.select({ at: agents.haltedAt }).from(agents).where(eq(agents.id, worker));
      expect(w!.at).not.toBeNull();
      const [l] = await k.db.select({ at: agents.haltedAt }).from(agents).where(eq(agents.id, lead));
      expect(l!.at).toBeNull();
      const [r] = await k.db.select({ s: orchestrationRuns.status }).from(orchestrationRuns).where(eq(orchestrationRuns.id, run!.id));
      expect(r!.s).toBe("aborted");
    } finally {
      await dropPolicy(id);
    }
  }, 60_000);
});

describe("ADR-0354 slice 2b: the connector path", () => {
  it("disable refuses before anything is sent and records the effects of a person's own call", async () => {
    const id = await activePolicy(CONNECTOR_SOURCE(), "disable");
    try {
      const note = `e35s2b-disable-${k.RUN}`;
      const r = await invokeConnector(note);
      expect(r.statusCode, r.body).toBe(403);
      expect(r.json().agentResponse).toEqual({ response: "disable" });
      expect(received.some((b) => b.includes(note))).toBe(false);
      const row = await latestRow(and(eq(auditLog.userId, caller.id), eq(auditLog.objectId, connectorId), eq(auditLog.ruleId, id)));
      expect(row.effect).toBe("deny");
      expect(row.detail).toMatchObject({
        agentResponse: { kind: "disable", quarantineAgent: true },
        responseEffects: { quarantineAgent: true, quarantined: null, quarantineSkipped: "no_delegated_agent", sessionRunId: null },
      });
    } finally {
      await dropPolicy(id);
    }
  });

  it("advise lets the call through and returns the advice with the result", async () => {
    const id = await activePolicy(CONNECTOR_SOURCE(), "advise", { message: GUIDANCE.message });
    try {
      const note = `e35s2b-advise-${k.RUN}`;
      const r = await invokeConnector(note);
      expect(r.statusCode, r.body).toBe(200);
      expect(r.json().advice).toEqual({ response: "advise", message: GUIDANCE.message });
      expect(received.some((b) => b.includes(note))).toBe(true);
      // the decision row (the execution rows after it carry no response)
      const rows = await k.db.select().from(auditLog).where(and(eq(auditLog.userId, caller.id), eq(auditLog.objectId, connectorId), eq(auditLog.effect, "allow"))).orderBy(desc(auditLog.at)).limit(10);
      const decisionRow = rows.find((x) => (x.detail as Record<string, unknown>).receiptClass === "decision" && (x.detail as Record<string, unknown>).agentResponse);
      expect(decisionRow?.detail).toMatchObject({ agentResponse: { kind: "advise", policyId: id } });
    } finally {
      await dropPolicy(id);
    }
  });
});
