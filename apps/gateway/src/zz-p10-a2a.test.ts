/**
 * ADR-0219 (P10) — governed agent-to-agent (A2A) calls.
 *
 * A real A2A agent (the SDK's own server half on a loopback port) is registered and called through the gateway. Pinned:
 *  - the org setting is off by default; while off, registration and calls are refused and audited, and turning it on
 *    is a `settings_relax` relaxation (an API key is asked for a step-up);
 *  - registration reads the card through the guarded fetch, refuses a private destination unless opted in, and refuses
 *    a card whose JSON-RPC interface is on another origin;
 *  - a call is default-deny on the person's own grant (agent-wide or one skill); a worker's lead ceiling only narrows;
 *  - an allowed call writes the pillar-5 usage row and the audit row together; a refusal sends nothing upstream;
 *  - the credential is encrypted, never returned, and sent only to the registered origin.
 * Scoped to the rows this file creates (M-008).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import http from "node:http";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { AgentCard, Role, type Message } from "@a2a-js/sdk";
import { AgentEvent, DefaultRequestHandler, InMemoryTaskStore, JsonRpcTransportHandler, ServerCallContext, type AgentExecutor } from "@a2a-js/sdk/server";
import { a2aAgentCredentials, a2aAgentGrants, a2aAgentSkillAcceptances, a2aAgents, and, auditLog, createDb, desc, eq, inArray, ORG_SETTINGS_ID, orgSettings, runMigrations, usageEvents, type Db, AUDIT_EFFECT } from "@regulait/db";
import { buildApp } from "./app.js";
import { A2A_RULE_IDS, A2A_SKILL_METADATA_KEY, executeGovernedA2aCall } from "./a2a.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const RUN = Math.random().toString(36).slice(2, 8);
const BOOT = `p10-boot-${RUN}`;
const AUTH = { authorization: `Bearer ${BOOT}` };
const DATA_KEY = randomBytes(32).toString("hex");
const SECRET = `p10-secret-${randomBytes(12).toString("hex")}`;

let db: Db;
// ADR-0251: this suite pins the A2A path, not the attribution mandate (zz-adr0251-a2a-core pins that), so it relaxes it by name
let restoreA2aAttribution: (() => Promise<void>) | undefined;
let app: ReturnType<typeof buildApp>;
const restores: Array<() => Promise<void>> = [];
const agentIds: string[] = [];
let userId: string;
let userKey: Record<string, string>;
let adminKey: Record<string, string>;
let adminId: string;

interface Seen {
  method: string;
  path: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

/** an A2A agent with one `echo` skill; `rpcOrigin` lets a test publish a card whose interface is elsewhere */
/** a raw upstream reply: written in 64 KiB chunks with NO Content-Length (chunked), gzip-encoded when asked */
interface RawReply {
  status: number;
  body: string;
  gzip?: boolean;
}
function writeRaw(res: http.ServerResponse, raw: RawReply) {
  const bytes = raw.gzip ? gzipSync(Buffer.from(raw.body, "utf8")) : Buffer.from(raw.body, "utf8");
  res.writeHead(raw.status, { "content-type": "application/json", ...(raw.gzip ? { "content-encoding": "gzip" } : {}) });
  for (let i = 0; i < bytes.length; i += 65_536) res.write(bytes.subarray(i, i + 65_536));
  res.end();
}

async function startAgent(rpcOrigin?: string, opts: { redirectRpcTo?: () => string; cardPadBytes?: number; cardGzip?: boolean; rpcRaw?: () => RawReply; extraSkills?: () => string[] } = {}) {
  const seen: Seen[] = [];
  let base = "";
  const card = () =>
    AgentCard.fromJSON({
      name: `p10 echo ${RUN}`,
      description: "echoes",
      version: "1.0.0",
      supportedInterfaces: [{ url: `${rpcOrigin ?? base}/rpc`, protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
      capabilities: { streaming: false },
      defaultInputModes: ["text/plain"],
      defaultOutputModes: ["text/plain"],
      skills: [
        { id: "echo", name: "Echo", description: "repeats the message", tags: ["test"] },
        { id: "shout", name: "Shout", description: "repeats it loudly", tags: ["test"] },
        ...(opts.extraSkills?.() ?? []).map((id) => ({ id, name: id, description: `the ${id} skill`, tags: ["test"] })),
      ],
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
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      void (async () => {
        seen.push({ method: req.method ?? "", path: req.url ?? "", headers: { ...req.headers }, body });
        if (req.method === "GET" && req.url === "/.well-known/agent-card.json") {
          const json = AgentCard.toJSON(card()) as Record<string, unknown>;
          // an unknown field: the SDK drops it on normalisation, so only a transport bound can see its size
          if (opts.cardPadBytes) json.padding = "x".repeat(opts.cardPadBytes);
          if (opts.cardPadBytes || opts.cardGzip) writeRaw(res, { status: 200, body: JSON.stringify(json), gzip: opts.cardGzip === true });
          else res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(json));
          return;
        }
        if (req.method === "POST" && req.url === "/rpc" && opts.rpcRaw) {
          writeRaw(res, opts.rpcRaw());
          return;
        }
        if (req.method === "POST" && req.url === "/rpc" && opts.redirectRpcTo) {
          res.writeHead(302, { location: opts.redirectRpcTo() }).end();
          return;
        }
        if (req.method === "POST" && req.url === "/rpc") {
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
  return {
    base,
    seen,
    posts: () => seen.filter((s) => s.method === "POST"),
    close: () =>
      new Promise<void>((r) => {
        server.closeAllConnections();
        server.close(() => r());
      }),
  };
}

let agentUp: Awaited<ReturnType<typeof startAgent>>;
let elsewhereUp: Awaited<ReturnType<typeof startAgent>>;

const req = (method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", url: string, payload?: unknown, headers: Record<string, string> = AUTH) =>
  app.inject({ method, url, headers, ...(payload !== undefined ? { payload: payload as object } : {}) });
const setEnabled = (on: boolean) => db.update(orgSettings).set({ a2aEnabled: on }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
const lastAudit = async (ruleId: string, objectId?: string) =>
  (await db.select().from(auditLog).where(objectId ? and(eq(auditLog.ruleId, ruleId), eq(auditLog.objectId, objectId)) : eq(auditLog.ruleId, ruleId)).orderBy(desc(auditLog.seq)).limit(1))[0];

async function mkProject(payload: Record<string, unknown>): Promise<string> {
  const r = await req("POST", "/v1/projects", { name: `p10-proj-${RUN}-${Math.random().toString(36).slice(2, 6)}`, ...payload });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().id as string;
}
async function mkPiiProject(piiMode: "block" | "warn"): Promise<string> {
  const tag = `p10-${piiMode}-${RUN}`;
  const c = await req("POST", "/v1/compliance/profiles", { tag, piiMode });
  expect([201, 409], c.body).toContain(c.statusCode);
  return mkProject({ classifications: [tag] });
}

async function register(name: string, url: string, extra: Record<string, unknown> = { allowPrivateRanges: true }) {
  const r = await req("POST", "/v1/a2a/agents", { name, url, ...extra });
  if (r.statusCode === 201) agentIds.push(r.json().id);
  return r;
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  restoreA2aAttribution = await relaxGovernanceGatesForTest(db, { a2aAttributionRequired: false });
  restores.push(await relaxIdentityForTest(db, { mfaRequired: "off" }));
  const [before] = await db.select({ a2aEnabled: orgSettings.a2aEnabled }).from(orgSettings).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  restores.push(async () => void (await setEnabled(before?.a2aEnabled ?? false)));
  await setEnabled(false);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: DATA_KEY });
  await app.ready();
  agentUp = await startAgent();
  elsewhereUp = await startAgent();
  const u = await req("POST", "/v1/users", { email: `p10-user-${RUN}@example.com`, displayName: `p10 user ${RUN}` });
  expect(u.statusCode, u.body).toBe(201);
  userId = u.json().id;
  userKey = { authorization: `Bearer ${(await req("POST", `/v1/users/${userId}/keys`, { name: "p10" })).json().token}` };
  const a = await req("POST", "/v1/users", { email: `p10-admin-${RUN}@example.com`, displayName: `p10 admin ${RUN}`, isAdmin: true });
  expect(a.statusCode, a.body).toBe(201);
  adminId = a.json().id;
  adminKey = { authorization: `Bearer ${(await req("POST", `/v1/users/${adminId}/keys`, { name: "p10" })).json().token}` };
}, 120_000);

afterAll(async () => {
  await restoreA2aAttribution?.();
  try {
    if (agentIds.length > 0) await db.delete(a2aAgents).where(inArray(a2aAgents.id, agentIds));
    for (const r of restores.reverse()) await r();
  } finally {
    await agentUp?.close();
    await elsewhereUp?.close();
    app.server.closeAllConnections();
    await app.close();
  }
});

describe("A2A: the org setting", () => {
  it("is off by default: registration and calls are refused and audited", async () => {
    const r = await register(`p10-off-${RUN}`, agentUp.base);
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json()).toMatchObject({ error: "a2a_registration_refused", code: "a2a_disabled" });
    expect((await lastAudit(A2A_RULE_IDS.registrationRefused))?.effect).toBe(AUDIT_EFFECT.deny);
    expect(agentUp.seen).toHaveLength(0);

    const c = await req("POST", `/v1/a2a/agents/${"0".repeat(8)}-0000-4000-8000-${"0".repeat(12)}/messages`, { text: "hi" }, userKey);
    expect(c.statusCode, c.body).toBe(403);
    expect(c.json()).toMatchObject({ error: "a2a_disabled", ruleId: A2A_RULE_IDS.disabled });
    expect((await req("GET", "/v1/a2a/agents")).json().enabled).toBe(false);
  });

  it("turning it on is a relaxation: an API key is asked for a step-up", async () => {
    const asked = await req("PUT", "/v1/org/settings", { a2aEnabled: true }, adminKey);
    expect(asked.statusCode, asked.body).toBe(403);
    expect(asked.json()).toMatchObject({ error: "step_up_required", actionKind: "settings_relax" });
    const on = await req("PUT", "/v1/org/settings", { a2aEnabled: true });
    expect(on.statusCode, on.body).toBe(200);
    const row = (await db.select().from(auditLog).where(eq(auditLog.ruleId, "org-settings-updated")).orderBy(desc(auditLog.seq)).limit(1))[0];
    expect(JSON.stringify(row?.detail)).toContain("a2aEnabled");
  });
});

describe("A2A: registration", () => {
  it("refuses a loopback agent without the private-range opt-in (the MCP egress posture)", async () => {
    const r = await register(`p10-strict-${RUN}`, agentUp.base, {});
    expect(r.statusCode, r.body).toBe(400);
    expect(r.json()).toMatchObject({ code: "egress_blocked" });
    expect(agentUp.seen).toHaveLength(0);
  });

  it("refuses a card whose JSON-RPC interface is on another origin", async () => {
    const liar = await startAgent(elsewhereUp.base);
    try {
      const r = await register(`p10-liar-${RUN}`, liar.base);
      expect(r.statusCode, r.body).toBe(400);
      expect(r.json()).toMatchObject({ code: "card_refused" });
      expect(r.json().detail).toContain("another origin");
    } finally {
      await liar.close();
    }
  });

  it("reads the card through the guarded fetch and lists its skills; nobody may call it yet", async () => {
    const r = await register(`p10-echo-${RUN}`, agentUp.base, { allowPrivateRanges: true, pricePerCallUsd: 0.02 });
    expect(r.statusCode, r.body).toBe(201);
    expect(r.json().skills.map((s: { id: string }) => s.id)).toEqual(["echo", "shout"]);
    expect(r.json().credential).toMatchObject({ set: false });
    expect(agentUp.seen.map((s) => `${s.method} ${s.path}`)).toEqual(["GET /.well-known/agent-card.json"]);
    const a = await lastAudit(A2A_RULE_IDS.registered, r.json().id);
    expect(a?.detail).toMatchObject({ phase: "registration", relaxation: true, skills: ["echo", "shout"] });
    const list = await req("GET", "/v1/a2a/agents");
    expect(list.json().enabled).toBe(true);
    expect(list.json().agents.some((x: { id: string }) => x.id === r.json().id)).toBe(true);
  });

  it("is admin-only", async () => {
    const r = await req("POST", "/v1/a2a/agents", { name: `p10-nope-${RUN}`, url: agentUp.base }, userKey);
    expect(r.statusCode).toBe(403);
  });
});

describe("A2A: the governed call", () => {
  const agentId = () => agentIds[0]!;
  const call = (payload: Record<string, unknown>) => req("POST", `/v1/a2a/agents/${agentId()}/messages`, payload, userKey);

  it("is default-deny: no grant, no call, and nothing leaves the box", async () => {
    const before = agentUp.posts().length;
    const r = await call({ text: "hello", skillId: "echo" });
    expect(r.statusCode, r.body).toBe(403);
    expect(r.json()).toMatchObject({ error: "forbidden", ruleId: A2A_RULE_IDS.noGrant });
    expect(agentUp.posts().length).toBe(before);
    const a = await lastAudit(A2A_RULE_IDS.noGrant, agentId());
    expect(a).toMatchObject({ effect: "deny", userId, toolName: "echo" });
  });

  it("a one-skill grant covers that skill only", async () => {
    const g = await req("POST", `/v1/a2a/agents/${agentId()}/grants`, { userId, skillId: "echo" });
    expect(g.statusCode, g.body).toBe(201);
    expect((await call({ text: "x" })).json().ruleId).toBe(A2A_RULE_IDS.noGrant);
    expect((await call({ text: "x", skillId: "shout" })).json().ruleId).toBe(A2A_RULE_IDS.noGrant);
    expect((await call({ text: "x", skillId: "nope" })).json().ruleId).toBe(A2A_RULE_IDS.unknownSkill);
  });

  it("an allowed call returns the reply and writes the usage row and the audit row", async () => {
    const projectId = await mkProject({});
    const r = await call({ text: "hi there", skillId: "echo", projectId });
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json()).toMatchObject({ reply: "echo: hi there", costUsd: 0.02 });
    const a = await lastAudit(A2A_RULE_IDS.callAllowed, agentId());
    expect(a).toMatchObject({ effect: "allow", userId, toolName: "echo" });
    const usageId = (a!.detail as { usageEventId: string }).usageEventId;
    const [u] = await db.select().from(usageEvents).where(eq(usageEvents.id, usageId));
    expect(u).toMatchObject({ userId, objectType: "a2a_agent", operation: "echo", costUsd: 0.02, projectId });
  });

  it("an unknown project is refused before anything is sent (no spend lands on a made-up project id)", async () => {
    const before = agentUp.posts().length;
    const r = await call({ text: "x", skillId: "echo", projectId: "7a1e2b3c-0000-4000-8000-00000000a2a0" });
    expect(r.statusCode, r.body).toBe(400);
    expect(r.json()).toMatchObject({ error: "invalid_reference", ruleId: A2A_RULE_IDS.projectAttribution });
    expect(agentUp.posts().length).toBe(before);
  });

  it("a project over its hard-block budget is refused (409) and nothing is sent", async () => {
    const projectId = await mkProject({ budgetUsd: 0.01, budgetApproverUserId: adminId });
    await db.insert(usageEvents).values({ userId, objectType: "agent", projectId, costUsd: 1 });
    const before = agentUp.posts().length;
    const r = await call({ text: "x", skillId: "echo", projectId });
    expect(r.statusCode, r.body).toBe(409);
    expect(r.json()).toMatchObject({ error: "project_budget_exceeded", ruleId: A2A_RULE_IDS.projectBudget });
    expect(agentUp.posts().length).toBe(before);
    expect(await db.select().from(usageEvents).where(and(eq(usageEvents.projectId, projectId), eq(usageEvents.objectType, "a2a_agent")))).toHaveLength(0);
  });

  it("a project whose PII mode is block refuses a message with PII, and sends one without", async () => {
    const projectId = await mkPiiProject("block");
    const before = agentUp.posts().length;
    const r = await call({ text: "please email jane.doe@example.com the figures", skillId: "echo", projectId });
    expect(r.statusCode, r.body).toBe(403);
    expect(r.json()).toMatchObject({ error: "pii_blocked", ruleId: A2A_RULE_IDS.piiBlocked });
    expect(agentUp.posts().length).toBe(before);
    const a = await lastAudit(A2A_RULE_IDS.piiBlocked, agentId());
    expect(JSON.stringify(a)).not.toContain("jane.doe@example.com");
    const ok = await call({ text: "no personal data here", skillId: "echo", projectId });
    expect(ok.statusCode, ok.body).toBe(200);
  });

  it("a project whose PII mode is warn sends the message and records the hit as counts only", async () => {
    const projectId = await mkPiiProject("warn");
    const before = agentUp.posts().length;
    const r = await call({ text: "copy jane.doe@example.com", skillId: "echo", projectId });
    expect(r.statusCode, r.body).toBe(200);
    expect(agentUp.posts().length).toBe(before + 1);
    const a = await lastAudit(A2A_RULE_IDS.callAllowed, agentId());
    expect(a?.detail).toMatchObject({ pii: { mode: "warn", action: "warn", phase: "input" } });
    expect(JSON.stringify(a)).not.toContain("jane.doe@example.com");
  });

  it("the granted skill is passed to the agent as the requested skill", async () => {
    const before = agentUp.posts().length;
    expect((await call({ text: "meta", skillId: "echo" })).statusCode).toBe(200);
    const sent = agentUp.posts().slice(before);
    expect(sent).toHaveLength(1);
    expect(sent[0]!.body).toContain(A2A_SKILL_METADATA_KEY);
  });

  it("a worker's lead ceiling only narrows: excluded agents are refused even with a grant", async () => {
    const before = agentUp.posts().length;
    const out = await executeGovernedA2aCall(db, { userId, agentId: agentId(), skillId: "echo", text: "w", ceilingAgentIds: [] });
    expect(out).toMatchObject({ kind: "denied", ruleId: A2A_RULE_IDS.leadCeiling });
    expect(agentUp.posts().length).toBe(before);
    const ok = await executeGovernedA2aCall(db, { userId, agentId: agentId(), skillId: "echo", text: "w", ceilingAgentIds: [agentId()] });
    expect(ok.kind).toBe("allowed");
  });

  it("a turned-off agent cannot be called", async () => {
    expect((await req("PATCH", `/v1/a2a/agents/${agentId()}`, { enabled: false })).statusCode).toBe(200);
    expect((await call({ text: "x", skillId: "echo" })).json()).toMatchObject({ error: "unknown_agent" });
    expect((await req("PATCH", `/v1/a2a/agents/${agentId()}`, { enabled: true })).statusCode).toBe(200);
  });
});

describe("A2A: the credential", () => {
  const agentId = () => agentIds[0]!;
  const url = () => `/v1/a2a/agents/${agentId()}/credential`;

  it("an API key is asked for a step-up; the secret is stored encrypted and never returned", async () => {
    const asked = await req("PUT", url(), { scheme: "bearer", secret: SECRET }, adminKey);
    expect(asked.statusCode, asked.body).toBe(403);
    expect(asked.json()).toMatchObject({ error: "step_up_required", actionKind: "settings_relax" });
    const set = await req("PUT", url(), { scheme: "bearer", secret: SECRET });
    expect(set.statusCode, set.body).toBe(201);
    expect(set.body).not.toContain(SECRET);
    expect(set.json().credential).toMatchObject({ set: true, scheme: "bearer", last4: SECRET.slice(-4) });
    const [row] = await db.select().from(a2aAgentCredentials).where(eq(a2aAgentCredentials.agentId, agentId()));
    expect(row!.secretCiphertext).not.toContain(SECRET);
    expect((await req("GET", url())).body).not.toContain(SECRET);
    expect((await req("GET", "/v1/a2a/agents")).body).not.toContain(SECRET);
    const a = await lastAudit(A2A_RULE_IDS.credentialSet, agentId());
    expect(JSON.stringify(a)).not.toContain(SECRET);
  });

  it("refuses a header the A2A transport owns", async () => {
    const r = await req("PUT", url(), { scheme: "header", headerName: "A2A-Version", secret: SECRET, rotate: true });
    expect(r.statusCode, r.body).toBe(400);
    expect(r.json()).toMatchObject({ code: "header_refused" });
  });

  it("is sent on the call, to the registered origin", async () => {
    const before = agentUp.posts().length;
    const r = await req("POST", `/v1/a2a/agents/${agentId()}/messages`, { text: "with cred", skillId: "echo" }, userKey);
    expect(r.statusCode, r.body).toBe(200);
    const sent = agentUp.posts().slice(before);
    expect(sent).toHaveLength(1);
    expect(sent[0]!.headers.authorization).toBe(`Bearer ${SECRET}`);
  });

  it("a redirect from the agent is refused, so the credential never reaches the other origin", async () => {
    const hop = await startAgent(undefined, { redirectRpcTo: () => `${elsewhereUp.base}/rpc` });
    try {
      const reg = await register(`p10-hop-${RUN}`, hop.base);
      expect(reg.statusCode, reg.body).toBe(201);
      const hopId = reg.json().id as string;
      expect((await req("PUT", `/v1/a2a/agents/${hopId}/credential`, { scheme: "bearer", secret: SECRET })).statusCode).toBe(201);
      expect((await req("POST", `/v1/a2a/agents/${hopId}/grants`, { userId })).statusCode).toBe(201);
      const elsewhereBefore = elsewhereUp.seen.length;
      const r = await req("POST", `/v1/a2a/agents/${hopId}/messages`, { text: "hop" }, userKey);
      expect(r.statusCode, r.body).toBe(502);
      expect(r.json()).toMatchObject({ error: "a2a_upstream_error" });
      expect(hop.posts()).toHaveLength(1);
      expect(hop.posts()[0]!.headers.authorization).toBe(`Bearer ${SECRET}`);
      expect(elsewhereUp.seen.length).toBe(elsewhereBefore);
    } finally {
      await hop.close();
    }
  });

  it("A2A-SEC-01: a redirect Location carrying the credential is never echoed to the caller or into the audit trail", async () => {
    // the upstream reflects the credential it was sent into its redirect target
    const hop = await startAgent(undefined, { redirectRpcTo: () => `${elsewhereUp.base}/rpc?credential=${SECRET}` });
    try {
      const reg = await register(`p10-reflect-${RUN}`, hop.base);
      expect(reg.statusCode, reg.body).toBe(201);
      const hopId = reg.json().id as string;
      expect((await req("PUT", `/v1/a2a/agents/${hopId}/credential`, { scheme: "bearer", secret: SECRET })).statusCode).toBe(201);
      expect((await req("POST", `/v1/a2a/agents/${hopId}/grants`, { userId })).statusCode).toBe(201);
      const r = await req("POST", `/v1/a2a/agents/${hopId}/messages`, { text: "reflect" }, userKey);
      expect(r.statusCode, r.body).toBe(502);
      expect(r.body).not.toContain(SECRET);
      expect(r.body).not.toContain(elsewhereUp.base);
      expect(r.json()).toMatchObject({ error: "a2a_upstream_error" });
      const rows = await db.select().from(auditLog).where(and(eq(auditLog.ruleId, A2A_RULE_IDS.upstreamError), eq(auditLog.objectId, hopId)));
      expect(rows).toHaveLength(1);
      expect(JSON.stringify(rows[0])).not.toContain(SECRET);
      expect(rows[0]!.reason).toContain("redirect");
      expect(rows[0]!.detail).toMatchObject({ outcome: "redirect_refused" });
    } finally {
      await hop.close();
    }
  });

  it("clears", async () => {
    const r = await req("DELETE", url());
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json().credential).toMatchObject({ set: false });
  });
});

describe("A2A-SEC-02: upstream responses are bounded while they stream", () => {
  const big = 2 * 1024 * 1024;

  it("refuses an over-size card sent chunked with no Content-Length, audited, and saves nothing", async () => {
    const fat = await startAgent(undefined, { cardPadBytes: big });
    try {
      const name = `p10-fatcard-${RUN}`;
      const r = await register(name, fat.base);
      expect(r.statusCode, r.body).toBe(502);
      expect(r.json()).toMatchObject({ error: "a2a_registration_refused", code: "card_too_large" });
      expect(await db.select().from(a2aAgents).where(eq(a2aAgents.name, name))).toHaveLength(0);
      const a = await lastAudit(A2A_RULE_IDS.registrationRefused);
      expect(a?.detail).toMatchObject({ code: "card_too_large" });
    } finally {
      await fat.close();
    }
  });

  it("counts the decompressed bytes: a small gzip card that expands past the bound is refused", async () => {
    const bomb = await startAgent(undefined, { cardPadBytes: big, cardGzip: true });
    try {
      const r = await register(`p10-gzcard-${RUN}`, bomb.base);
      expect(r.statusCode, r.body).toBe(502);
      expect(r.json()).toMatchObject({ code: "card_too_large" });
    } finally {
      await bomb.close();
    }
  });

  it("a normal gzip card still registers", async () => {
    const gz = await startAgent(undefined, { cardGzip: true });
    try {
      const r = await register(`p10-gzok-${RUN}`, gz.base);
      expect(r.statusCode, r.body).toBe(201);
    } finally {
      await gz.close();
    }
  });

  const rpcCases: Array<[string, () => RawReply]> = [
    ["an over-size JSON-RPC reply (chunked, unknown fields)", () => ({ status: 200, body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: { padding: "y".repeat(big) } }) })],
    ["an over-size reply that is small on the wire but expands under gzip", () => ({ status: 200, body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: { padding: "y".repeat(big) } }), gzip: true })],
    ["an over-size non-2xx error body", () => ({ status: 500, body: JSON.stringify({ error: "z".repeat(big) }) })],
  ];
  for (const [what, raw] of rpcCases) {
    it(`refuses ${what}: a fixed reason, audited, nothing charged`, async () => {
      const fat = await startAgent(undefined, { rpcRaw: raw });
      try {
        const reg = await register(`p10-fatrpc-${RUN}-${rpcCases.findIndex((c) => c[0] === what)}`, fat.base);
        expect(reg.statusCode, reg.body).toBe(201);
        const id = reg.json().id as string;
        expect((await req("POST", `/v1/a2a/agents/${id}/grants`, { userId })).statusCode).toBe(201);
        const r = await req("POST", `/v1/a2a/agents/${id}/messages`, { text: "fat" }, userKey);
        expect(r.statusCode, r.body).toBe(502);
        expect(r.json()).toMatchObject({ error: "a2a_upstream_error" });
        expect(r.json().detail).toMatch(/larger than/);
        const rows = await db.select().from(auditLog).where(and(eq(auditLog.ruleId, A2A_RULE_IDS.upstreamError), eq(auditLog.objectId, id)));
        expect(rows).toHaveLength(1);
        expect(rows[0]!.detail).toMatchObject({ outcome: "response_too_large" });
        expect(await db.select().from(usageEvents).where(eq(usageEvents.userId, userId)).then((u) => u.filter((e) => (e.detail as { a2aAgentId?: string })?.a2aAgentId === id))).toHaveLength(0);
      } finally {
        await fat.close();
      }
    });
  }
});

describe("A2A: a manual card refresh that adds a skill (ADR-0231 §2)", () => {
  it("records the acceptance: an older whole-agent grant reaches neither the new skill nor an unscoped call", async () => {
    let extra: string[] = [];
    const widening = await startAgent(undefined, { extraSkills: () => extra });
    try {
      const reg = await register(`p10-widen-${RUN}`, widening.base);
      expect(reg.statusCode, reg.body).toBe(201);
      const id = reg.json().id as string;
      const older = await req("POST", `/v1/a2a/agents/${id}/grants`, { userId });
      expect(older.statusCode, older.body).toBe(201);
      const send = (payload: Record<string, unknown>) => req("POST", `/v1/a2a/agents/${id}/messages`, payload, userKey);
      expect((await send({ text: "hi" })).statusCode).toBe(200);

      extra = ["approve"];
      const refreshed = await req("POST", `/v1/a2a/agents/${id}/card`);
      expect(refreshed.statusCode, refreshed.body).toBe(200);
      const rows = await db.select().from(a2aAgentSkillAcceptances).where(eq(a2aAgentSkillAcceptances.agentId, id));
      expect(rows.map((r) => r.skillId)).toEqual(["approve"]);

      const posts = widening.posts().length;
      expect((await send({ text: "approve PO 4711", skillId: "approve" })).statusCode).toBe(403);
      expect((await send({ text: "approve PO 4711" })).statusCode).toBe(403);
      expect(widening.posts().length).toBe(posts);
      expect((await send({ text: "hi", skillId: "echo" })).statusCode).toBe(200);

      // a fresh whole-agent grant, made after the refresh, reaches both
      expect((await req("DELETE", `/v1/a2a/agents/${id}/grants/${older.json().id as string}`)).statusCode).toBe(204);
      expect((await req("POST", `/v1/a2a/agents/${id}/grants`, { userId })).statusCode).toBe(201);
      expect((await send({ text: "approve PO 4711", skillId: "approve" })).statusCode).toBe(200);
      expect((await send({ text: "approve PO 4711" })).statusCode).toBe(200);
    } finally {
      await widening.close();
    }
  });
});

describe("A2A: removal", () => {
  it("removes the agent with its grants, audited", async () => {
    const agentId = agentIds[0]!;
    const r = await req("DELETE", `/v1/a2a/agents/${agentId}`);
    expect(r.statusCode, r.body).toBe(204);
    expect(await db.select().from(a2aAgentGrants).where(eq(a2aAgentGrants.agentId, agentId))).toHaveLength(0);
    expect((await lastAudit(A2A_RULE_IDS.removed, agentId))?.detail).toMatchObject({ grantsRemoved: 1 });
  });
});
