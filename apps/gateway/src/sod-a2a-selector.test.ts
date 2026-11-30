/**
 * ADR-0219 amendment (2026-11-29, lane N-SOD): an SoD rule side may name a remote (A2A) agent (`a2a_agent`).
 *
 * What this file makes impossible to fake:
 *
 *  1. A SELECTOR THAT IS ONLY ACCEPTED, NOT ENFORCED. A rule pairing a remote agent with a native agent refuses the
 *     completing mint on every path that confers either side: the direct A2A grant, the role A2A grant (per current
 *     assignee), the native agent grant against an A2A holding, and a role ASSIGNMENT whose bundle carries the remote
 *     agent. A one-side holder is the control on each path.
 *  2. A HOLDING COMPUTED DIFFERENTLY FROM THE KERNEL. An `a2a_agent_revocations` row removes the role-derived holding
 *     but never a direct grant (ADR-0019), exactly as `a2aGrantsFor` composes entitlement; a one-skill grant holds the
 *     side (the rule names the agent).
 *  3. A REFUSAL THAT POINTS AT A DEAD END. A refused A2A mint says it cannot be overridden yet (`escalate: null`); a
 *     native mint refused by the same rule still escalates.
 *  4. A WIDER VOCABULARY THAN THE KIND ALLOWS. An `a2a_agent` side is concrete only: no pattern dimension, tool name or
 *     mode, and the id must be a registered remote agent. Violators list the A2A holder (read-time, never revoked).
 *
 * Shares one DB with the other gateway suites; everything is prefixed `soda2a-<run>` and every rule names objects no
 * other file grants. Remote agents are inserted directly (no card fetch, so no network), and the org's A2A switch is
 * not touched: grants do not need it.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { a2aAgentGrants, a2aAgentRoleGrants, a2aAgents, count, createDb, eq, inArray, runMigrations, sodRules, type Db } from "@regulait/db";
import { buildApp } from "./app.js";
import { relaxIdentityForTest } from "./testing/identity-posture.js";
import { relaxStepUpForTest } from "./testing/step-up-posture.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const RUN = Math.random().toString(36).slice(2, 8);
const P = `soda2a-${RUN}`;
const BOOT = "soda2a-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };

let db: Db;
let app: ReturnType<typeof buildApp>;
const restores: Array<() => Promise<void>> = [];
const remoteIds: string[] = [];
const ruleIds: string[] = [];

let adminAuth: { authorization: string };
let remote: string; // the remote agent the rule names
let remoteOther: string; // a remote agent no rule names (control)
let agentPay: string; // the native agent paired with it

const inject = (method: "GET" | "POST" | "DELETE", url: string, payload?: object, headers = AUTH) =>
  app.inject({ method, url, headers, ...(payload ? { payload } : {}) });

async function makeUser(tag: string, opts: { admin?: boolean } = {}) {
  const u = await inject("POST", "/v1/users", { email: `${P}-${tag}@example.com`, displayName: `${P} ${tag}` });
  expect(u.statusCode, u.body).toBe(201);
  const id = u.json().id as string;
  if (opts.admin) expect((await inject("POST", `/v1/users/${id}/admin`, { isAdmin: true, reason: "soda2a coverage" })).statusCode).toBe(200);
  const k = await inject("POST", `/v1/users/${id}/keys`, { name: `${P}-key` });
  return { id, auth: { authorization: `Bearer ${k.json().token}` } };
}

async function mkRemote(name: string) {
  const [row] = await db
    .insert(a2aAgents)
    .values({ name: `${P}-${name}`, url: `https://${P}-${name}.example.com`, card: { name, skills: [{ id: "echo", name: "Echo" }, { id: "sum", name: "Sum" }] } })
    .returning({ id: a2aAgents.id });
  remoteIds.push(row!.id);
  return row!.id;
}

async function mkRole(tag: string) {
  const r = await inject("POST", "/v1/roles", { name: `${P}-${tag}` });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().id as string;
}

const assign = (userId: string, roleId: string) => inject("POST", `/v1/users/${userId}/roles`, { roleId });
const grantAgent = (userId: string, agentId: string) => inject("POST", "/v1/grants/agents", { userId, agentId });
const grantRemote = (agentId: string, userId: string, skillId?: string) =>
  inject("POST", `/v1/a2a/agents/${agentId}/grants`, { userId, ...(skillId ? { skillId } : {}) });
const roleGrantRemote = (agentId: string, roleId: string) => inject("POST", `/v1/a2a/agents/${agentId}/role-grants`, { roleId });
const revokeRemote = (agentId: string, userId: string) => inject("POST", `/v1/a2a/agents/${agentId}/revocations`, { userId, reason: "soda2a coverage" });
const createRule = (payload: Record<string, unknown>) => inject("POST", "/v1/sod/rules", payload, adminAuth);
const selRemote = (id: string) => ({ kind: "a2a_agent", objectId: id });
const selAgent = (id: string) => ({ kind: "agent", objectId: id });

async function remoteGrantCount(userId: string): Promise<number> {
  const [row] = await db.select({ n: count() }).from(a2aAgentGrants).where(eq(a2aAgentGrants.userId, userId));
  return row?.n ?? 0;
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  restores.push(await relaxStepUpForTest(db));
  restores.push(await relaxIdentityForTest(db, { mfaRequired: "off" }));
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "a1".repeat(32) });
  await app.ready();
  adminAuth = (await makeUser("admin", { admin: true })).auth;
  remote = await mkRemote("remote");
  remoteOther = await mkRemote("remote-other");
  const a = await inject("POST", "/v1/agents", { name: `${P}-pay`, provider: "mock", tier: 1, model: "mock-balanced", costPerMTokIn: 1, costPerMTokOut: 2 });
  expect(a.statusCode, a.body).toBe(201);
  agentPay = a.json().id;
  const rule = await createRule({ name: `${P}-rule`, reason: "a remote payments agent and the native payout agent together", a: selRemote(remote), b: selAgent(agentPay) });
  expect(rule.statusCode, rule.body).toBe(201);
  ruleIds.push(rule.json().id);
  expect(rule.json().sides[0]).toMatchObject({ kind: "a2a_agent", objectId: remote, label: `remote agent '${P}-remote'` });
});

afterAll(async () => {
  if (ruleIds.length) await db.delete(sodRules).where(inArray(sodRules.id, ruleIds));
  if (remoteIds.length) await db.delete(a2aAgents).where(inArray(a2aAgents.id, remoteIds));
  for (const r of restores.reverse()) await r();
  await app.close();
  await db.$client.end();
});

describe("authoring — an a2a_agent side is a concrete, registered remote agent", () => {
  it("refuses a pattern, a tool name, a mode and an unknown id by name", async () => {
    const pattern = await createRule({ name: `${P}-bad-pattern`, reason: "x", sides: [{ kind: "a2a_agent", pattern: { dimension: "provider", value: "mock" } }, selAgent(agentPay)] });
    expect(pattern.statusCode).toBe(422);
    expect(pattern.json().error).toBe("invalid_pattern_dimension");
    const tool = await createRule({ name: `${P}-bad-tool`, reason: "x", a: { ...selRemote(remote), toolName: "echo" }, b: selAgent(agentPay) });
    expect(tool.json().error).toBe("tool_name_not_allowed");
    const mode = await createRule({ name: `${P}-bad-mode`, reason: "x", a: { ...selRemote(remote), mode: "read" }, b: selAgent(agentPay) });
    expect(mode.json().error).toBe("mode_not_allowed");
    // a native agent id is not a remote agent: the kind decides which table the id must be in
    const wrongTable = await createRule({ name: `${P}-bad-ref`, reason: "x", a: selRemote(agentPay), b: selAgent(agentPay) });
    expect(wrongTable.statusCode).toBe(400);
    expect(wrongTable.json()).toMatchObject({ error: "invalid_reference", field: "a.objectId" });
  });

  it("stores an N-way rule with an a2a_agent side in sod_rule_sides (the widened kind check accepts it)", async () => {
    const r = await createRule({ name: `${P}-nway`, reason: "three together", sides: [selRemote(remoteOther), selAgent(agentPay), selRemote(remote)] });
    expect(r.statusCode, r.body).toBe(201);
    ruleIds.push(r.json().id);
    expect(r.json().sides.map((s: { kind: string }) => s.kind)).toEqual(["a2a_agent", "agent", "a2a_agent"]);
    expect((await inject("DELETE", `/v1/sod/rules/${r.json().id}`, undefined, adminAuth)).statusCode).toBeLessThan(300);
  });
});

describe("mint-time enforcement — every path that confers a side", () => {
  it("a direct A2A grant to a holder of the native agent is refused, says it cannot be overridden, and mints nothing", async () => {
    const u = await makeUser("direct");
    const ctl = await makeUser("direct-control");
    expect((await grantAgent(u.id, agentPay)).statusCode).toBe(201);
    const refused = await grantRemote(remote, u.id);
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ error: "sod_conflict", ruleName: `${P}-rule`, escalate: null });
    expect(refused.json().detail).toMatch(/cannot be overridden yet/);
    expect(refused.json().conflict.existingHolding).toBe("a direct agent grant");
    expect(await remoteGrantCount(u.id)).toBe(0);
    // controls: the same grant to a non-holder, and a remote agent no rule names
    expect((await grantRemote(remote, ctl.id)).statusCode).toBe(201);
    expect((await grantRemote(remoteOther, u.id)).statusCode).toBe(201);
  });

  it("a native agent grant to a holder of the remote agent (one skill) is refused and still escalates", async () => {
    const u = await makeUser("native");
    expect((await grantRemote(remote, u.id, "echo")).statusCode).toBe(201);
    const refused = await grantAgent(u.id, agentPay);
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ error: "sod_conflict", escalate: "POST /v1/sod/overrides" });
    expect(refused.json().conflict).toMatchObject({ existingHolding: "a direct remote agent grant", existingSide: `remote agent '${P}-remote'` });
  });

  it("a role A2A grant checks every current assignee; a role with no conflicting assignee mints", async () => {
    const holder = await makeUser("role-holder");
    const roleId = await mkRole("role-a2a");
    expect((await assign(holder.id, roleId)).statusCode).toBe(201);
    expect((await grantAgent(holder.id, agentPay)).statusCode).toBe(201);
    const refused = await roleGrantRemote(remote, roleId);
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json().escalate).toBeNull();
    const [n] = await db.select({ n: count() }).from(a2aAgentRoleGrants).where(eq(a2aAgentRoleGrants.roleId, roleId));
    expect(n?.n).toBe(0);
    const clean = await mkRole("role-a2a-clean");
    expect((await assign((await makeUser("role-clean")).id, clean)).statusCode).toBe(201);
    expect((await roleGrantRemote(remote, clean)).statusCode).toBe(201);
  });

  it("assigning a role whose bundle carries the remote agent is refused for a native-agent holder", async () => {
    const roleId = await mkRole("bundle");
    expect((await roleGrantRemote(remote, roleId)).statusCode).toBe(201);
    const u = await makeUser("bundle-holder");
    expect((await grantAgent(u.id, agentPay)).statusCode).toBe(201);
    const refused = await assign(u.id, roleId);
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ error: "sod_conflict", escalate: "POST /v1/sod/overrides" });
    // control: the same assignment for someone holding neither side
    expect((await assign((await makeUser("bundle-control")).id, roleId)).statusCode).toBe(201);
  });
});

describe("holdings — the kernel's composition: direct ∪ role-derived − revocations (role path only)", () => {
  it("a revocation removes the role-derived remote-agent holding but never a direct grant", async () => {
    const roleId = await mkRole("revoked");
    expect((await roleGrantRemote(remote, roleId)).statusCode).toBe(201);
    const viaRole = await makeUser("rev-role");
    expect((await assign(viaRole.id, roleId)).statusCode).toBe(201);
    // held through the role: the native grant is refused, naming the role
    const before = await grantAgent(viaRole.id, agentPay);
    expect(before.statusCode).toBe(409);
    expect(before.json().conflict.existingHolding).toBe(`role '${P}-revoked' (remote agent grant)`);
    // revoked: the role path is gone, so the native grant now mints
    expect((await revokeRemote(remote, viaRole.id)).statusCode).toBeLessThan(300);
    expect((await grantAgent(viaRole.id, agentPay)).statusCode).toBe(201);

    // a direct grant survives a revocation on the same agent
    const direct = await makeUser("rev-direct");
    expect((await grantRemote(remote, direct.id)).statusCode).toBe(201);
    expect((await revokeRemote(remote, direct.id)).statusCode).toBeLessThan(300);
    expect((await grantAgent(direct.id, agentPay)).statusCode).toBe(409);
  });
});

describe("read-time violators — listed, never revoked", () => {
  it("an identity holding both sides from before the rule is listed with its remote-agent holding", async () => {
    const both = await makeUser("pre-existing");
    expect((await grantAgent(both.id, agentPay)).statusCode).toBe(201);
    expect((await grantRemote(remoteOther, both.id)).statusCode).toBe(201);
    const r = await createRule({ name: `${P}-later`, reason: "declared after the holding", a: selRemote(remoteOther), b: selAgent(agentPay) });
    expect(r.statusCode, r.body).toBe(201);
    ruleIds.push(r.json().id);
    const violator = (r.json().currentViolators as Array<{ userId: string; holds: string[] }>).find((v) => v.userId === both.id);
    expect(violator?.holds).toEqual(["a direct remote agent grant", "a direct agent grant"]);
    expect(await remoteGrantCount(both.id)).toBe(1);
  });
});
