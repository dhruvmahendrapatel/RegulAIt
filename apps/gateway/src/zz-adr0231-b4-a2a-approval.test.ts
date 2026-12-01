/**
 * ADR-0231 B4 — an approval per call and a per-agent rate bucket for remote (A2A) agents.
 *
 * A real A2A 1.0 JSON-RPC agent on a loopback port (private ranges opted in), so a released call is actually sent and
 * a held one demonstrably is not. Pinned:
 *  - `requires_approval` HOLDS every call in the one approvals queue (202 `approval_pending`, an `a2a_call` approval
 *    naming the agent and its approver, bound to the message text): nothing is sent and nothing is billed;
 *  - an identical pending call reuses its row, another message is another consent, the caller cannot approve their
 *    own call, an approval for one message does not release another, and the approved identical call runs ONCE;
 *  - with nobody named to sign, every call is refused (403 `approval_required`), audited, and nothing is sent;
 *  - turning the approval off, or changing who signs it, is a relaxation: a step-up, audited;
 *  - the rate bucket (30 calls per person per hour): the 31st call in the hour is refused 429, audited and not costed,
 *    and the bucket counts per person.
 * Scoped to the rows this file creates (M-008); org settings restored in afterAll (M-068).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import http from "node:http";
import { AgentCard, Role, type Message } from "@a2a-js/sdk";
import { AgentEvent, DefaultRequestHandler, InMemoryTaskStore, JsonRpcTransportHandler, ServerCallContext, type AgentExecutor } from "@a2a-js/sdk/server";
import {
  a2aAgentGrants,
  a2aAgents,
  and,
  approvals,
  auditLog,
  desc,
  eq,
  orgSettings,
  ORG_SETTINGS_ID,
  resourceApprovalRules,
  resourceRateLimits,
  resourceRateReservations,
  usageEvents,
  users,
} from "@regulait/db";
import { builderKit, type BuilderKit, type Person } from "./testing/builder-fixture.js";
import { relaxApprovalSigningForTest } from "./testing/approval-signing-posture.js";
import { grantStepUpForTest, stepUpRequest } from "./testing/step-up-grant.js";
import { A2A_RULE_IDS } from "./a2a.js";
import { SAP_AGENT_RATE_BUCKET } from "./a2a-gateway.js";

let k: BuilderKit;
let caller: Person;
let other: Person;
let approver: Person;
let admin: Person;
let agentId = "";
let agentName = "";
let priorA2a = false;
let restoreSigning: () => Promise<void> = async () => {};
let server: http.Server;
let posts = 0;

async function startAgent(): Promise<string> {
  let base = "";
  const card = () =>
    AgentCard.fromJSON({
      name: "b4 echo",
      description: "echoes",
      version: "1.0.0",
      supportedInterfaces: [{ url: `${base}/rpc`, protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
      capabilities: { streaming: false },
      defaultInputModes: ["text/plain"],
      defaultOutputModes: ["text/plain"],
      skills: [{ id: "echo", name: "Echo", description: "repeats the message", tags: ["test"] }],
    });
  const executor: AgentExecutor = {
    execute: async (ctx, bus) => {
      const text = ctx.userMessage.parts.map((p) => (p.content?.$case === "text" ? p.content.value : "")).join("");
      const reply: Message = {
        messageId: `m-${Math.random()}`,
        contextId: ctx.contextId,
        taskId: "",
        role: Role.ROLE_AGENT,
        parts: [{ content: { $case: "text", value: `echo: ${text}` }, metadata: undefined, filename: "", mediaType: "text/plain" }],
        metadata: undefined,
        extensions: [],
        referenceTaskIds: [],
      };
      bus.publish(AgentEvent.message(reply));
      bus.finished();
    },
    cancelTask: async () => {},
  };
  let handler: JsonRpcTransportHandler | null = null;
  server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      void (async () => {
        if (req.method === "POST" && req.url === "/rpc") {
          posts += 1;
          handler ??= new JsonRpcTransportHandler(new DefaultRequestHandler(card(), new InMemoryTaskStore(), executor));
          const out = await handler.handle(body, new ServerCallContext());
          res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(out));
          return;
        }
        res.writeHead(404).end();
      })().catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  if (typeof addr !== "object" || !addr) throw new Error("no address");
  base = `http://127.0.0.1:${addr.port}`;
  agentName = `b4-echo-${k.RUN}`;
  const [agent] = await k.db
    .insert(a2aAgents)
    .values({ name: agentName, url: base, card: AgentCard.toJSON(card()) as Record<string, unknown>, allowPrivateRanges: true, pricePerCallUsd: 0.01, requiresApproval: true, approverUserId: approver.id })
    .returning();
  return agent!.id;
}

const send = (who: Person, text: string, extra: Record<string, unknown> = {}) =>
  k.req("POST", `/v1/a2a/agents/${agentId}/messages`, who.auth, { text, projectId: who.projectId, ...extra });
const decide = (id: string, who: Person, decision: "approved" | "denied" = "approved") => k.req("POST", `/v1/approvals/${id}/decide`, who.auth, { decision });
const usage = async (userId: string) =>
  (await k.db.select({ id: usageEvents.id }).from(usageEvents).where(and(eq(usageEvents.userId, userId), eq(usageEvents.objectType, "a2a_agent")))).length;
const setAgent = (v: Partial<typeof a2aAgents.$inferInsert>) => k.db.update(a2aAgents).set(v).where(eq(a2aAgents.id, agentId));

beforeAll(async () => {
  k = await builderKit("adr0231-b4");
  restoreSigning = await relaxApprovalSigningForTest(k.db);
  caller = await k.person("caller");
  other = await k.person("other");
  approver = await k.person("approver");
  admin = await k.person("admin", { admin: true });
  // a browser session for the step-up below; a fresh account's one-time password would refuse it first
  await k.db.update(users).set({ mustChangePassword: false }).where(eq(users.id, admin.id));
  const [org] = await k.db.select({ on: orgSettings.a2aEnabled }).from(orgSettings).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  priorA2a = org?.on ?? false;
  await k.db.update(orgSettings).set({ a2aEnabled: true }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  agentId = await startAgent();
  await k.db.insert(a2aAgentGrants).values([
    { agentId, userId: caller.id, skillId: null },
    { agentId, userId: other.id, skillId: null },
  ]);
}, 120_000);

afterAll(async () => {
  if (agentId) await k.db.delete(a2aAgents).where(eq(a2aAgents.id, agentId));
  await k.db.update(orgSettings).set({ a2aEnabled: priorA2a }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  await restoreSigning();
  await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
  await k.close();
});

describe("ADR-0231 B4: an approval per call", () => {
  it("holds the call (nothing sent or billed), runs the approved IDENTICAL call once, and holds the next", async () => {
    const text = `post invoice ${k.RUN}`;
    const [sent0, billed0] = [posts, await usage(caller.id)];
    const held = await send(caller, text);
    expect(held.statusCode, held.body).toBe(202);
    expect(held.json()).toMatchObject({ error: "approval_pending" });
    const approvalId = held.json().approvalId as string;
    const [row] = await k.db.select().from(approvals).where(eq(approvals.id, approvalId));
    expect(row).toMatchObject({
      status: "pending",
      objectType: "a2a_call",
      a2aAgentId: agentId,
      agentId: null,
      approverUserId: approver.id,
      approvalScope: "action",
      projectId: caller.projectId,
      toolName: `${agentName}.message`,
    });
    // the message text is bound into the approval payload (ADR-0104): the digest, and what the approver reads
    expect(row!.argumentsDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(row!.argumentsPreview)).toContain(text);
    expect([posts, await usage(caller.id)]).toEqual([sent0, billed0]);
    // the hold is one audited decision row on the remote agent, naming the approval
    const [audit] = await k.db
      .select()
      .from(auditLog)
      .where(and(eq(auditLog.userId, caller.id), eq(auditLog.objectId, agentId), eq(auditLog.effect, "require_approval")))
      .orderBy(desc(auditLog.seq))
      .limit(1);
    expect(audit).toMatchObject({ objectType: "a2a_agent", ruleId: A2A_RULE_IDS.approvalPerCall });
    expect(audit!.detail).toMatchObject({ approvalId });

    // an identical pending call reuses its row; another message is another consent
    expect((await send(caller, text)).json().approvalId).toBe(approvalId);
    const otherMessage = await send(caller, `${text} and pay it`);
    expect(otherMessage.statusCode).toBe(202);
    expect(otherMessage.json().approvalId).not.toBe(approvalId);
    // the caller cannot approve their own call
    expect((await decide(approvalId, caller)).statusCode).toBeGreaterThanOrEqual(400);
    const decided = await decide(approvalId, approver);
    expect(decided.statusCode, decided.body).toBeLessThan(300);
    // an approval for one message does not authorise another
    expect((await send(caller, `${text} and pay it`)).statusCode).toBe(202);
    expect(posts).toBe(sent0);

    // THE REPLAY: the identical call is sent, once, and billed
    const ran = await send(caller, text);
    expect(ran.statusCode, ran.body).toBe(200);
    expect(ran.json()).toMatchObject({ reply: `echo: ${text}`, costUsd: 0.01 });
    expect(posts).toBe(sent0 + 1);
    expect(await usage(caller.id)).toBe(billed0 + 1);
    expect((await k.db.select().from(approvals).where(eq(approvals.id, approvalId)))[0]).toMatchObject({ status: "consumed" });
    const [allowed] = await k.db.select().from(auditLog).where(eq(auditLog.id, ran.json().auditId as string));
    expect(allowed).toMatchObject({ ruleId: A2A_RULE_IDS.callAllowed, effect: "allow" });
    expect(allowed!.detail).toMatchObject({ approvedApprovalIds: [approvalId] });

    // spent once: the same message is held again, under a fresh approval
    const again = await send(caller, text);
    expect(again.statusCode, again.body).toBe(202);
    expect(again.json().approvalId).not.toBe(approvalId);
    expect(posts).toBe(sent0 + 1);
  });

  it("a denied consent releases nothing, and the next identical call is held again", async () => {
    const text = `denied ${k.RUN}`;
    const sent0 = posts;
    const approvalId = (await send(caller, text)).json().approvalId as string;
    expect((await decide(approvalId, approver, "denied")).statusCode).toBeLessThan(300);
    const next = await send(caller, text);
    expect(next.statusCode, next.body).toBe(202);
    expect(next.json().approvalId).not.toBe(approvalId);
    expect(posts).toBe(sent0);
  });

  it("with nobody named to sign, every call is refused and audited, and nothing is sent", async () => {
    await setAgent({ approverUserId: null });
    try {
      const sent0 = posts;
      const out = await send(caller, `unroutable ${k.RUN}`);
      expect(out.statusCode, out.body).toBe(403);
      expect(out.json()).toMatchObject({ error: "approval_required", ruleId: A2A_RULE_IDS.approvalUnroutable });
      const [row] = await k.db.select().from(auditLog).where(eq(auditLog.id, out.json().auditId as string));
      expect(row).toMatchObject({ effect: "deny", objectType: "a2a_agent", objectId: agentId, ruleId: A2A_RULE_IDS.approvalUnroutable });
      expect(posts).toBe(sent0);
    } finally {
      await setAgent({ approverUserId: approver.id });
    }
  });

  it("with nobody named, another approver's consent cannot release the agent's own hold (review #1387 [1])", async () => {
    // an A2A approval rule names someone else, and its approver has already approved this exact message (given while
    // the agent's own hold was off); once the hold is on with nobody named, that consent must release nothing
    const [rule] = await k.db.insert(resourceApprovalRules).values({ resourceType: "a2a", a2aAgentId: agentId, scope: "user", userId: caller.id, approverUserId: other.id }).returning();
    try {
      const text = `rule-only ${k.RUN}`;
      await setAgent({ requiresApproval: false });
      const queued = await send(caller, text);
      expect(queued.statusCode, queued.body).toBe(202);
      const ruleConsent = queued.json().approvalId as string;
      expect((await decide(ruleConsent, other)).statusCode).toBeLessThan(300);
      await setAgent({ requiresApproval: true, approverUserId: null });
      const sent0 = posts;
      const out = await send(caller, text);
      expect(out.statusCode, out.body).toBe(403);
      expect(out.json()).toMatchObject({ error: "approval_required", ruleId: A2A_RULE_IDS.approvalUnroutable });
      expect(posts).toBe(sent0);
      // the rule's consent was not spent
      expect((await k.db.select().from(approvals).where(eq(approvals.id, ruleConsent)))[0]).toMatchObject({ status: "approved" });
    } finally {
      await setAgent({ requiresApproval: true, approverUserId: approver.id });
      await k.db.delete(resourceApprovalRules).where(eq(resourceApprovalRules.id, rule!.id));
    }
  });

  it("the agent's own approver calling it is refused at queue time, never left pending (review #1387 [2])", async () => {
    await k.db.insert(a2aAgentGrants).values({ agentId, userId: approver.id, skillId: null });
    const sent0 = posts;
    const out = await send(approver, `self ${k.RUN}`);
    expect(out.statusCode, out.body).toBe(403);
    expect(out.json()).toMatchObject({ error: "approval_quorum_unsatisfiable" });
    const pending = await k.db.select({ id: approvals.id }).from(approvals).where(and(eq(approvals.userId, approver.id), eq(approvals.a2aAgentId, agentId)));
    expect(pending).toEqual([]);
    expect(posts).toBe(sent0);
  });
});

describe("ADR-0231 B4: turning the approval off, or changing who signs, is a relaxation", () => {
  it("an admin without a step-up is refused; tightening needs none; a stepped-up relaxation is audited", async () => {
    const off = await k.req("PATCH", `/v1/a2a/agents/${agentId}`, admin.auth, { requiresApproval: false });
    expect(off.statusCode, off.body).toBeGreaterThanOrEqual(400);
    const move = await k.req("PATCH", `/v1/a2a/agents/${agentId}`, admin.auth, { approverUserId: other.id });
    expect(move.statusCode, move.body).toBeGreaterThanOrEqual(400);
    const [still] = await k.db.select().from(a2aAgents).where(eq(a2aAgents.id, agentId));
    expect(still).toMatchObject({ requiresApproval: true, approverUserId: approver.id });
    // keeping it on, or clearing the approver (every call is then refused), is not a relaxation
    const same = await k.req("PATCH", `/v1/a2a/agents/${agentId}`, admin.auth, { requiresApproval: true });
    expect(same.statusCode, same.body).toBe(200);
    const cleared = await k.req("PATCH", `/v1/a2a/agents/${agentId}`, admin.auth, { approverUserId: null });
    expect(cleared.statusCode, cleared.body).toBe(200);
    expect(cleared.json()).toMatchObject({ requiresApproval: true, approverUserId: null });
    await setAgent({ approverUserId: approver.id });
    // the step-up is bound to the exact change
    const patch = async (body: Record<string, unknown>, facts: Record<string, unknown>) => {
      const g = stepUpRequest(await grantStepUpForTest(k.db, admin.id, { kind: "settings_relax", facts: { op: "a2a_agent_approval", agentId, values: facts } }));
      return k.app.inject({ method: "PATCH", url: `/v1/a2a/agents/${agentId}`, headers: g.headers, cookies: g.cookies, payload: body });
    };
    const wrongFacts = await patch({ requiresApproval: false }, { requiresApproval: false, approverUserId: other.id });
    expect(wrongFacts.statusCode, wrongFacts.body).toBeGreaterThanOrEqual(400);
    const relaxed = await patch({ requiresApproval: false }, { requiresApproval: false, approverUserId: approver.id });
    expect(relaxed.statusCode, relaxed.body).toBe(200);
    try {
      const [audit] = await k.db
        .select()
        .from(auditLog)
        .where(and(eq(auditLog.objectId, agentId), eq(auditLog.ruleId, A2A_RULE_IDS.updated)))
        .orderBy(desc(auditLog.seq))
        .limit(1);
      expect(audit!.detail).toMatchObject({ relaxed: ["requiresApproval"], stepUp: "settings_relax", before: { requiresApproval: true }, after: { requiresApproval: false } });
      // with the approval off, the call is sent at once
      const ran = await send(caller, `unheld ${k.RUN}`);
      expect(ran.statusCode, ran.body).toBe(200);
      // an approver that is not an active person is refused
      expect((await k.req("PATCH", `/v1/a2a/agents/${agentId}`, admin.auth, { approverUserId: "00000000-0000-4000-a000-00000000b4b4" })).statusCode).toBe(400);
    } finally {
      await setAgent({ requiresApproval: true, approverUserId: approver.id });
    }
  });
});

describe("ADR-0231 B4: the per-agent rate bucket", () => {
  it("the 31st call in the hour is refused 429, audited and not costed; the bucket counts per person", async () => {
    await setAgent({ requiresApproval: false });
    const [bucket] = await k.db
      .insert(resourceRateLimits)
      .values({ resourceType: "a2a", a2aAgentId: agentId, scope: "fleet", maxCalls: SAP_AGENT_RATE_BUCKET.maxCalls, windowSeconds: SAP_AGENT_RATE_BUCKET.windowSeconds })
      .returning();
    try {
      expect(SAP_AGENT_RATE_BUCKET).toEqual({ maxCalls: 30, windowSeconds: 3600 });
      // the caller's earlier calls this hour, then fill the window to 30 (what an allowed call reserves)
      const taken = await k.db
        .select({ id: resourceRateReservations.id })
        .from(resourceRateReservations)
        .where(and(eq(resourceRateReservations.userId, caller.id), eq(resourceRateReservations.a2aAgentId, agentId)));
      const fill = SAP_AGENT_RATE_BUCKET.maxCalls - taken.length;
      if (fill > 0) {
        await k.db.insert(resourceRateReservations).values(Array.from({ length: fill }, () => ({ userId: caller.id, resourceType: "a2a" as const, a2aAgentId: agentId })));
      }
      const [sent0, billed0] = [posts, await usage(caller.id)];
      const refused = await send(caller, `the 31st ${k.RUN}`);
      expect(refused.statusCode, refused.body).toBe(429);
      expect(refused.json()).toMatchObject({ error: "rate_limited", ruleId: bucket!.id });
      const [row] = await k.db.select().from(auditLog).where(eq(auditLog.id, refused.json().auditId as string));
      expect(row).toMatchObject({ effect: "deny", objectType: "a2a_agent", objectId: agentId });
      expect([posts, await usage(caller.id)]).toEqual([sent0, billed0]);
      // per person: another person's window is their own
      expect((await send(other, `mine ${k.RUN}`)).statusCode).toBe(200);
    } finally {
      await k.db.delete(resourceRateLimits).where(eq(resourceRateLimits.id, bucket!.id));
      await setAgent({ requiresApproval: true });
    }
  });
});
