/**
 * ADR-0357 §4 (lane E38 follow-up): the effective policy enforced at call time, against a real database.
 *
 *  - the call path reads the layers through `regulait_governance_policy_chain`, which works for a NON-admin principal
 *    and a system task (the layers table stays admin-only for a direct read);
 *  - the chain is org → the project's business unit → the project, and a project that does not exist throws;
 *  - `governedEvaluateResource` refuses a model or connector outside its allow-list (`governance-policy`), and an
 *    unreadable policy is a core error (deny);
 *  - `governedEvaluate` (MCP) refuses a server outside its allow-list and a denied tool before any rule is evaluated.
 * Only business-unit and project layers are written (each row this file's own), never the org layer, so no other
 * suite's calls are affected.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  agents,
  businessUnits,
  connectors,
  createDb,
  eq,
  governancePolicyLayers,
  inArray,
  mcpServers,
  projects,
  runMigrations,
  runWithRlsPrincipal,
  runWithRlsSystem,
  users,
  type Db,
} from "@regulait/db";
import type { EntitlementDecision } from "@regulait/policy-kernel";
import { governedEvaluateResource } from "./governed-core.js";
import { governedEvaluate } from "./governed-evaluate.js";
import { effectivePolicyForCall } from "./governance-policy-enforcement.js";

const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) throw new Error("DATABASE_URL must name a disposable test database");
const RUN = Math.random().toString(36).slice(2, 8);
const n = (s: string) => `gpe-${s}-${RUN}`;
const allow: EntitlementDecision = { effect: "allow", ruleId: "test", reason: "test", ruleChain: [] };

let db: Db;
let userId: string;
let buId: string;
let projectId: string;
let looseProjectId: string;
let allowedAgentId: string;
let otherAgentId: string;
let allowedConnectorId: string;
let otherConnectorId: string;
let allowedServerId: string;
let otherServerId: string;

beforeAll(async () => {
  db = createDb(databaseUrl);
  await runMigrations(db, path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations"));
  [{ id: userId }] = (await db.insert(users).values({ email: `${n("u")}@example.test`, displayName: n("u") }).returning({ id: users.id })) as [{ id: string }];
  [{ id: buId }] = (await db.insert(businessUnits).values({ name: n("bu") }).returning({ id: businessUnits.id })) as [{ id: string }];
  [{ id: projectId }] = (await db.insert(projects).values({ name: n("p"), businessUnitId: buId }).returning({ id: projects.id })) as [{ id: string }];
  [{ id: looseProjectId }] = (await db.insert(projects).values({ name: n("loose") }).returning({ id: projects.id })) as [{ id: string }];
  const ag = await db
    .insert(agents)
    .values([
      { name: n("agent-ok"), provider: "anthropic", tier: 1 },
      { name: n("agent-no"), provider: "anthropic", tier: 1 },
    ] as (typeof agents.$inferInsert)[])
    .returning({ id: agents.id });
  [allowedAgentId, otherAgentId] = ag.map((r) => r.id) as [string, string];
  const co = await db
    .insert(connectors)
    .values([
      { name: n("conn-ok"), kind: "test" },
      { name: n("conn-no"), kind: "test" },
    ] as (typeof connectors.$inferInsert)[])
    .returning({ id: connectors.id });
  [allowedConnectorId, otherConnectorId] = co.map((r) => r.id) as [string, string];
  const sv = await db
    .insert(mcpServers)
    .values([
      { name: n("srv-ok"), url: "https://mcp-ok.example.test/mcp" },
      { name: n("srv-no"), url: "https://mcp-no.example.test/mcp" },
    ] as (typeof mcpServers.$inferInsert)[])
    .returning({ id: mcpServers.id });
  [allowedServerId, otherServerId] = sv.map((r) => r.id) as [string, string];
  await db.insert(governancePolicyLayers).values([
    { level: "business_unit", businessUnitId: buId, policy: { allowedAgents: [n("agent-ok")], allowedMcpServers: [n("srv-ok")] } },
    { level: "project", projectId, policy: { allowedConnectors: [n("conn-ok")], deniedTools: [`${n("srv-ok")}/delete_everything`] } },
  ]);
});

afterAll(async () => {
  if (!db) return;
  await db.delete(governancePolicyLayers).where(inArray(governancePolicyLayers.projectId, [projectId, looseProjectId]));
  await db.delete(governancePolicyLayers).where(eq(governancePolicyLayers.businessUnitId, buId));
  await db.delete(projects).where(inArray(projects.id, [projectId, looseProjectId]));
  await db.delete(businessUnits).where(eq(businessUnits.id, buId));
  await db.delete(mcpServers).where(inArray(mcpServers.id, [allowedServerId, otherServerId]));
  await db.delete(connectors).where(inArray(connectors.id, [allowedConnectorId, otherConnectorId]));
  await db.delete(agents).where(inArray(agents.id, [allowedAgentId, otherAgentId]));
});

const valueOf = (rules: Awaited<ReturnType<typeof effectivePolicyForCall>>, rule: string) => rules.find((r) => r.rule === rule)?.value ?? null;

describe("ADR-0357 §4 — the effective policy at call time", () => {
  it("reads the chain org → business unit → project for a non-admin principal and a system task; a direct read stays admin-only", async () => {
    for (const run of [
      <T>(fn: () => Promise<T>) => runWithRlsPrincipal({ userId }, fn),
      <T>(fn: () => Promise<T>) => runWithRlsSystem("system_task", "test/policy-enforcement", fn),
    ]) {
      const rules = await run(() => effectivePolicyForCall(db, projectId));
      expect(valueOf(rules, "allowedAgents")).toEqual([n("agent-ok")]);
      expect(rules.find((r) => r.rule === "allowedAgents")!.setBy).toEqual({ level: "business_unit", subjectId: buId });
      expect(valueOf(rules, "allowedConnectors")).toEqual([n("conn-ok")]);
      expect(valueOf(rules, "deniedTools")).toContain(`${n("srv-ok")}/delete_everything`);
      // a project outside the unit inherits none of the unit's rules
      expect(valueOf(await run(() => effectivePolicyForCall(db, looseProjectId)), "allowedAgents")).toBeNull();
    }
    // the read function does not open the table: a non-admin's own read still sees no layer
    const direct = await runWithRlsPrincipal({ userId }, () => db.select({ id: governancePolicyLayers.id }).from(governancePolicyLayers).where(eq(governancePolicyLayers.projectId, projectId)));
    expect(direct).toEqual([]);
  });

  it("refuses to decide a call attributed to a project that does not exist (fail closed)", async () => {
    await expect(effectivePolicyForCall(db, "00000000-0000-4000-8000-00000000dead")).rejects.toThrow(/does not exist/);
    const d = await governedEvaluateResource(db, {
      userId,
      resource: { type: "connector", id: allowedConnectorId, name: n("conn-ok"), operation: "read" },
      projectId: "00000000-0000-4000-8000-00000000dead",
      base: allow,
      canQueue: false,
    });
    expect(d).toMatchObject({ effect: "deny", ruleId: "governed-core-error" });
  });

  it("refuses a model or connector outside its allow-list on the resource path, as a non-admin caller", async () => {
    const decide = (resource: Parameters<typeof governedEvaluateResource>[1]["resource"], project: string | null = projectId) =>
      runWithRlsPrincipal({ userId }, () => governedEvaluateResource(db, { userId, resource, projectId: project, base: allow, canQueue: false }));
    const model = await decide({ type: "model", id: otherAgentId, name: n("agent-no"), mode: "chat" });
    expect(model).toMatchObject({ effect: "deny", ruleId: "governance-policy" });
    expect(model.reason).toContain("business unit policy");
    expect((await decide({ type: "model", id: allowedAgentId, name: n("agent-ok"), mode: "chat" })).ruleId).not.toBe("governance-policy");
    // the name is looked up when the caller did not pass it
    expect(await decide({ type: "model", id: otherAgentId, mode: "chat" })).toMatchObject({ ruleId: "governance-policy" });
    expect((await decide({ type: "model", id: allowedAgentId, mode: "chat" })).ruleId).not.toBe("governance-policy");
    const conn = await decide({ type: "connector", id: otherConnectorId, name: n("conn-no"), operation: "read" });
    expect(conn).toMatchObject({ effect: "deny", ruleId: "governance-policy" });
    expect(conn.reason).toContain("project policy");
    expect((await decide({ type: "connector", id: allowedConnectorId, name: n("conn-ok"), operation: "read" })).ruleId).not.toBe("governance-policy");
    // the same connector, attributed to a project with no layers, is not refused by the policy
    expect((await decide({ type: "connector", id: otherConnectorId, name: n("conn-no"), operation: "read" }, looseProjectId)).ruleId).not.toBe("governance-policy");
  });

  it("refuses an MCP server outside its allow-list and a denied tool before any rule is evaluated", async () => {
    const call = (serverId: string, name: string, project: string | null = projectId) =>
      runWithRlsPrincipal({ userId }, () =>
        governedEvaluate(db, userId, serverId, { serverId, name, kind: "write" }, {}, null, project, undefined, undefined, undefined, undefined, { actor: null }),
      );
    const outside = await call(otherServerId, "read_file");
    expect(outside.decision).toMatchObject({ effect: "deny", ruleId: "governance-policy" });
    expect(outside.decision.reason).toContain("allowedMcpServers");
    expect(outside.rateRecheck).toBeNull();
    const denied = await call(allowedServerId, "delete_everything");
    expect(denied.decision).toMatchObject({ effect: "deny", ruleId: "governance-policy" });
    expect(denied.decision.reason).toContain("delete_everything");
    // a tool the policy does not refuse goes on to the rules (this user holds no grant, so they deny it, not the policy)
    expect((await call(allowedServerId, "create_issue")).decision.ruleId).not.toBe("governance-policy");
    expect((await call(otherServerId, "read_file", looseProjectId)).decision.ruleId).not.toBe("governance-policy");
  });
});
