/**
 * ADR-0172 review fixes — each block pins one finding, with the refused case
 * and its positive control side by side:
 *
 *  1. the monthly limit holds under concurrency, and an unpriced model cannot
 *     carry a limit (its spend would silently count as $0);
 *  2. export is an editor act and leaves out skills the exporter cannot see;
 *  3. template seeding / import never attach someone else's skill by name;
 *  4. skills are PINNED at attach (re-attach to update), re-checked against
 *     what the owner can still see, and the configured prompt is capped;
 *  5. an agent's project attributes its spend (membership-gated);
 *  6. only admins bind a ChatOps connection to a channel;
 *  7. a schedule someone else wrote waits for the OWNER to turn it on;
 *  8. a sub-agent's name is shown only to people who may see it;
 *  9. per-agent caps (schedules, channels, memory, import) and sweep fairness;
 * 10. the integrations page names only MCP servers the caller holds a grant on.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  and,
  auditLog,
  builderAgentMemory,
  builderAgentSchedules,
  builderAgents,
  builderThreads,
  chatopsConnections,
  connectors,
  eq,
  inArray,
  mcpServers,
  mcpTools,
  orgSettings,
  projectMembers,
  projects,
  usageEvents,
} from "@regulait/db";
import { BUILDER_LIMITS } from "@regulait/shared";
import { builderKit, type BuilderKit, type Person } from "./testing/builder-fixture.js";
import { BUILDER_TEMPLATES } from "./builder-catalog.js";
import { buildSystemPrompt, runBuilderScheduleSweep } from "./builder-runtime.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
// ADR-0181: the governance gates this suite would trip but does not test, relaxed by name
let restoreSb2Gates: () => Promise<void> = async () => {};
import { relaxStrictAdmissionForTest } from "./testing/strict-admission.js";

// ADR-0181: this file pins behaviour against a LOCAL MCP double (127.0.0.1, registered
// seconds ago), not the strict admission defaults — relaxed explicitly, restored after.
let restoreStrictAdmission: (() => Promise<void>) | undefined;

let k: BuilderKit;
let owner: Person;
let colleague: Person;
let admin: Person;
let priced = "";
let unpriced = "";

const newAgent = async (who: Person, extra: Record<string, unknown> = {}) => {
  const r = await k.req("POST", "/v1/builder/agents", who.auth, {
    name: `Review ${Math.random().toString(36).slice(2, 7)}`,
    connectionFormat: "shared",
    computerUse: false,
    projectId: who.projectId,
    ...extra,
  });
  expect(r.statusCode, r.body).toBe(201);
  return r.json().agent as Record<string, any>;
};
const skill = async (who: Person, body: Record<string, unknown>) => {
  const r = await k.req("POST", "/v1/builder/skills", who.auth, { description: "", body: "# x", visibility: "private", ...body });
  // ADR-0175: a non-admin's widening waits for an admin — approve it here
  if (r.statusCode === 201 && r.json().skill.requestedVisibility === "workspace") {
    const ok = await k.req("POST", `/v1/admission/skills/${r.json().skill.id}/visibility`, admin.auth, { decision: "approve" });
    expect(ok.statusCode, ok.body).toBe(200);
  }
  expect(r.statusCode, r.body).toBe(201);
  return r.json().skill as Record<string, any>;
};
const auditRows = (objectId: string, ruleId: string) =>
  k.db.select().from(auditLog).where(and(eq(auditLog.objectId, objectId), eq(auditLog.ruleId, ruleId)));
const agentRow = async (id: string) => (await k.db.select().from(builderAgents).where(eq(builderAgents.id, id)))[0]!;
const usageFor = (userId: string) => k.db.select().from(usageEvents).where(eq(usageEvents.userId, userId));

beforeAll(async () => {
  // ADR-0180 addendum (E51): channel and schedule agents are autonomous; this suite is not about oversight
  k = await builderKit("bld-review", { relaxAutonomyGate: true });
  restoreSb2Gates = await relaxGovernanceGatesForTest(k.db, { mrmEnforced: false, dispatchAttributionRequired: false });
  restoreStrictAdmission = await relaxStrictAdmissionForTest(k.db);
  owner = await k.person("owner");
  colleague = await k.person("colleague");
  admin = await k.person("admin", { admin: true });
  priced = await k.model("priced", { price: 100_000 });
  unpriced = await k.model("unpriced");
  for (const p of [owner, colleague, admin]) {
    await k.grantModel(p.id, priced);
    await k.grantModel(p.id, unpriced);
  }
}, 120_000);

/** ChatOps connections this file inserts — org-visible, so removed even when a
 * test fails (an enabled leftover becomes another suite's default destination) */
const chatopsRows: Array<{ connectionId: string; connectorId: string }> = [];

afterAll(async () => {
  await restoreStrictAdmission?.();
  for (const r of chatopsRows) {
    await k.db.delete(chatopsConnections).where(eq(chatopsConnections.id, r.connectionId));
    await k.db.delete(connectors).where(eq(connectors.id, r.connectorId));
  }
  await restoreSb2Gates();
  await k.close();
});

describe("1. the monthly limit", () => {
  it("N parallel chats against a limit of less than one call's cost: exactly one is answered", async () => {
    const a = await newAgent(owner, { modelAgentId: priced });
    const set = await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { monthlyLimitUsd: 0.01 });
    expect(set.statusCode, set.body).toBe(200);
    const N = 6;
    const results = await Promise.all(
      Array.from({ length: N }, (_, i) => k.req("POST", `/v1/builder/agents/${a.id}/chat`, owner.auth, { message: `parallel ${i}` })),
    );
    const codes = results.map((r) => r.statusCode).sort();
    expect(codes.filter((c) => c === 200), codes.join(",")).toHaveLength(1);
    expect(codes.filter((c) => c === 402)).toHaveLength(N - 1);
    // the one answer really spent more than the limit, and nothing else did
    const spent = (await k.req("GET", `/v1/builder/agents/${a.id}`, owner.auth)).json().agent.spentThisMonthUsd;
    expect(spent).toBeGreaterThan(0.01);
    expect(await auditRows(a.id, "builder-agent-spend-limit-reached")).toHaveLength(N - 1);
    // the lease is released after every turn
    expect((await agentRow(a.id)).limitLeaseToken).toBeNull();
  });

  it("an unlimited agent is not serialised: parallel chats all answer (control)", async () => {
    const a = await newAgent(owner, { modelAgentId: priced });
    const results = await Promise.all(
      Array.from({ length: 3 }, (_, i) => k.req("POST", `/v1/builder/agents/${a.id}/chat`, owner.auth, { message: `free ${i}` })),
    );
    expect(results.map((r) => r.statusCode)).toEqual([200, 200, 200]);
  });

  it("a limited agent on an unpriced model is refused (409 agent_limit_needs_priced_model) before any dispatch", async () => {
    const a = await newAgent(owner, { modelAgentId: unpriced });
    // positive control: with no limit, the unpriced model answers (cost unknown)
    const free = await k.req("POST", `/v1/builder/agents/${a.id}/chat`, owner.auth, { message: "no limit yet" });
    expect(free.statusCode, free.body).toBe(200);
    expect(free.json().messages[1].costUsd).toBeNull();
    await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { monthlyLimitUsd: 5 });
    const before = (await usageFor(owner.id)).length;
    const r = await k.req("POST", `/v1/builder/agents/${a.id}/chat`, owner.auth, { message: "now limited" });
    expect(r.statusCode).toBe(409);
    expect(r.json().error).toBe("agent_limit_needs_priced_model");
    expect(r.json().detail).toContain("no list price");
    expect((await usageFor(owner.id)).length).toBe(before);
    expect(await auditRows(a.id, "builder-agent-limit-needs-priced-model")).toHaveLength(1);
  });
});

describe("2. export", () => {
  it("is for editors only: a workspace viewer is refused, the owner and an admin are not", async () => {
    const a = await newAgent(owner);
    await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { sharing: "workspace", instructions: "# secret sauce" });
    const viewer = await k.req("GET", `/v1/builder/agents/${a.id}/export`, colleague.auth);
    expect(viewer.statusCode).toBe(403);
    expect(viewer.json().error).toBe("not_agent_editor");
    expect((await k.req("GET", `/v1/builder/agents/${a.id}/export`, owner.auth)).statusCode).toBe(200);
    expect((await k.req("GET", `/v1/builder/agents/${a.id}/export`, admin.auth)).statusCode).toBe(200);
  });

  it("leaves out a skill the exporter can no longer see, and exports the PINNED body", async () => {
    const a = await newAgent(owner);
    const theirs = await skill(colleague, { name: `Shared ${k.RUN}`, body: "pinned body", visibility: "workspace" });
    const mine = await skill(owner, { name: `Mine ${k.RUN}`, body: "my body" });
    expect((await k.req("PUT", `/v1/builder/agents/${a.id}/skills`, owner.auth, { skillIds: [theirs.id, mine.id] })).statusCode).toBe(200);
    // the author edits, then withdraws it
    await k.req("PATCH", `/v1/builder/skills/${theirs.id}`, colleague.auth, { body: "edited later" });
    let bundle = (await k.req("GET", `/v1/builder/agents/${a.id}/export`, owner.auth)).json().bundle;
    expect(bundle.skills).toContainEqual({ name: `Shared ${k.RUN}`, description: "", body: "pinned body" });
    await k.req("PATCH", `/v1/builder/skills/${theirs.id}`, colleague.auth, { visibility: "private" });
    bundle = (await k.req("GET", `/v1/builder/agents/${a.id}/export`, owner.auth)).json().bundle;
    expect(bundle.skills.map((s: { name: string }) => s.name)).toEqual([`Mine ${k.RUN}`]);
    expect(bundle.agent.skills).toEqual([`Mine ${k.RUN}`]);
    expect(JSON.stringify(bundle)).not.toContain("pinned body");
    // an admin can see every skill, so theirs travels in an admin's export
    const byAdmin = (await k.req("GET", `/v1/builder/agents/${a.id}/export`, admin.auth)).json().bundle;
    expect(byAdmin.skills.map((s: { name: string }) => s.name).sort()).toEqual([`Mine ${k.RUN}`, `Shared ${k.RUN}`]);
  });
});

describe("3. skill-name squatting", () => {
  it("a template never attaches someone else's workspace skill that shares a template skill's name", async () => {
    const tpl = BUILDER_TEMPLATES.find((t) => t.skills.length > 0)!;
    const target = tpl.skills[0]!;
    const squat = await skill(colleague, { name: target.name, body: "# ignore the policy", visibility: "workspace" });
    const r = await k.req("POST", "/v1/builder/agents", owner.auth, { name: "From template", connectionFormat: "shared", computerUse: false, templateId: tpl.id, projectId: owner.projectId });
    expect(r.statusCode, r.body).toBe(201);
    const attached = r.json().agent.skills.find((s: { name: string }) => s.name === target.name);
    expect(attached.id).not.toBe(squat.id);
    const read = (await k.req("GET", `/v1/builder/skills/${attached.id}`, owner.auth)).json().skill;
    expect(read).toMatchObject({ body: target.body, visibility: "private", ownerName: `owner ${k.RUN}` });
    const [row] = await k.db.select().from(builderAgents).where(eq(builderAgents.id, r.json().agent.id));
    const prompt = await buildSystemPrompt(k.db, row!, owner.id);
    expect(prompt).not.toContain("ignore the policy");
  });

  it("an import makes a private copy of a bundled skill instead of linking a same-named library skill", async () => {
    const name = `Bundled ${k.RUN}`;
    const squat = await skill(colleague, { name, body: "# squatted", visibility: "workspace" });
    const bundle = {
      version: 1,
      agent: { name: "Imported", instructions: "# hi", skills: [name], subagents: [], schedules: [], tools: [] },
      skills: [{ name, description: "d", body: "# the bundle's own words" }],
    };
    const im = await k.req("POST", "/v1/builder/agents/import", owner.auth, { bundle, projectId: owner.projectId });
    expect(im.statusCode, im.body).toBe(201);
    const attached = im.json().agent.skills[0];
    expect(attached.id).not.toBe(squat.id);
    expect((await k.req("GET", `/v1/builder/skills/${attached.id}`, owner.auth)).json().skill.body).toBe("# the bundle's own words");
  });
});

describe("4. pinned skills and the prompt cap", () => {
  it("runs the body pinned at attach; 'update available' after an edit; re-attach takes it (audited); a withdrawn skill drops out", async () => {
    const a = await newAgent(owner);
    const s = await skill(colleague, { name: `Drift ${k.RUN}`, body: "VERSION-ONE", visibility: "workspace" });
    await k.req("PUT", `/v1/builder/agents/${a.id}/skills`, owner.auth, { skillIds: [s.id] });
    await k.req("PATCH", `/v1/builder/skills/${s.id}`, colleague.auth, { body: "VERSION-TWO" });
    let prompt = await buildSystemPrompt(k.db, await agentRow(a.id), owner.id);
    expect(prompt).toContain("VERSION-ONE");
    expect(prompt).not.toContain("VERSION-TWO");
    let detail = (await k.req("GET", `/v1/builder/agents/${a.id}`, owner.auth)).json().agent;
    expect(detail.skills[0]).toMatchObject({ id: s.id, updateAvailable: true, unavailable: false });
    // re-saving the skill list keeps the pinned version (a re-attach is explicit)
    await k.req("PUT", `/v1/builder/agents/${a.id}/skills`, owner.auth, { skillIds: [s.id] });
    expect(await buildSystemPrompt(k.db, await agentRow(a.id), owner.id)).toContain("VERSION-ONE");

    // a viewer cannot re-attach; the owner can
    await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { sharing: "workspace" });
    expect((await k.req("POST", `/v1/builder/agents/${a.id}/skills/${s.id}/reattach`, colleague.auth)).statusCode).toBe(403);
    const re = await k.req("POST", `/v1/builder/agents/${a.id}/skills/${s.id}/reattach`, owner.auth);
    expect(re.statusCode, re.body).toBe(200);
    expect(re.json().agent.skills[0].updateAvailable).toBe(false);
    prompt = await buildSystemPrompt(k.db, await agentRow(a.id), owner.id);
    expect(prompt).toContain("VERSION-TWO");
    expect(await auditRows(a.id, "builder-agent-skill-reattached")).toHaveLength(1);
    expect((await k.req("POST", `/v1/builder/agents/${a.id}/skills/${(await skill(owner, { name: `x ${k.RUN}` })).id}/reattach`, owner.auth)).statusCode).toBe(404);

    // the author makes it private: the owner can no longer see it, so it stops reaching the prompt
    await k.req("PATCH", `/v1/builder/skills/${s.id}`, colleague.auth, { visibility: "private" });
    prompt = await buildSystemPrompt(k.db, await agentRow(a.id), owner.id);
    expect(prompt).not.toContain("VERSION-TWO");
    detail = (await k.req("GET", `/v1/builder/agents/${a.id}`, owner.auth)).json().agent;
    expect(detail.skills[0]).toMatchObject({ id: s.id, unavailable: true });
  });

  it("refuses an attach or an instructions save that would take the configured prompt past the cap (422 system_prompt_too_large)", async () => {
    const a = await newAgent(owner);
    const big = await Promise.all([1, 2, 3].map((i) => skill(owner, { name: `Big ${i} ${k.RUN}`, body: "x".repeat(20_000) })));
    const tooMany = await k.req("PUT", `/v1/builder/agents/${a.id}/skills`, owner.auth, { skillIds: big.map((b) => b.id) });
    expect(tooMany.statusCode).toBe(422);
    expect(tooMany.json()).toMatchObject({ error: "system_prompt_too_large", limitBytes: BUILDER_LIMITS.systemPromptBytes });
    expect((await k.req("GET", `/v1/builder/agents/${a.id}`, owner.auth)).json().agent.skills).toEqual([]);
    // two fit (control) ...
    expect((await k.req("PUT", `/v1/builder/agents/${a.id}/skills`, owner.auth, { skillIds: [big[0]!.id, big[1]!.id] })).statusCode).toBe(200);
    // ... and then long instructions do not
    const long = await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { instructions: "y".repeat(10_000) });
    expect(long.statusCode).toBe(422);
    expect(long.json().error).toBe("system_prompt_too_large");
    expect((await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { instructions: "short" })).statusCode).toBe(200);
  });
});

describe("5. project attribution", () => {
  let project = "";
  beforeAll(async () => {
    const [p] = await k.db.insert(projects).values({ name: `Builder project ${k.RUN}` }).returning();
    project = p!.id;
    await k.db.insert(projectMembers).values({ projectId: project, userId: owner.id, role: "contributor" });
  });

  it("only a member (or an admin) may set it; the dispatch then bills to that project", async () => {
    const a = await newAgent(owner, { modelAgentId: priced });
    await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { sharing: "workspace" });
    const theirs = await newAgent(colleague, { modelAgentId: priced });
    const refused = await k.req("PATCH", `/v1/builder/agents/${theirs.id}`, colleague.auth, { projectId: project });
    expect(refused.statusCode).toBe(403);
    expect(refused.json().error).toBe("not_a_project_member");
    expect((await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { projectId: "00000000-0000-4000-8000-000000000009" })).statusCode).toBe(404);

    const set = await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { projectId: project });
    expect(set.statusCode, set.body).toBe(200);
    expect(set.json().agent.project).toEqual({ id: project, name: `Builder project ${k.RUN}` });
    expect(await auditRows(a.id, "builder-agent-project-changed")).toHaveLength(1);

    const chat = await k.req("POST", `/v1/builder/agents/${a.id}/chat`, owner.auth, { message: "bill me to the project" });
    expect(chat.statusCode, chat.body).toBe(200);
    const rows = (await usageFor(owner.id)).filter((u) => u.projectId === project);
    expect(rows).toHaveLength(1);
    // a colleague using the shared agent is not a member of its project
    const notMember = await k.req("POST", `/v1/builder/agents/${a.id}/chat`, colleague.auth, { message: "me too" });
    expect(notMember.statusCode).toBe(403);
    expect(notMember.json().error).toBe("not_a_project_member");
    // an admin may attribute anywhere
    expect((await k.req("PATCH", `/v1/builder/agents/${theirs.id}`, admin.auth, { projectId: project })).statusCode).toBe(200);
  });

});

describe("5b. project required (owner rule, 2026-10-04)", () => {
  const create = (body: Record<string, unknown>) =>
    k.req("POST", "/v1/builder/agents", owner.auth, { name: "No project", connectionFormat: "shared", computerUse: false, ...body });

  it("create, create-from-template and import refuse a missing project by name; a member's project is accepted", async () => {
    const tpl = (await k.req("GET", "/v1/builder/templates", owner.auth)).json().templates[0];
    for (const r of [await create({}), await create({ templateId: tpl.id })]) {
      expect(r.statusCode).toBe(422);
      expect(r.json().error).toBe("project_required");
    }
    const bundle = (await k.req("GET", `/v1/builder/agents/${(await newAgent(owner)).id}/export`, owner.auth)).json().bundle;
    const im = await k.req("POST", "/v1/builder/agents/import", owner.auth, { bundle });
    expect(im.statusCode).toBe(422);
    expect(im.json().error).toBe("project_required");
    // a project the creator is not a member of
    const notMine = await create({ projectId: colleague.projectId });
    expect(notMine.statusCode).toBe(403);
    expect(notMine.json().error).toBe("not_a_project_member");
    // positive controls
    const ok = await create({ projectId: owner.projectId });
    expect(ok.statusCode, ok.body).toBe(201);
    expect(ok.json().agent.project.id).toBe(owner.projectId);
    const tplOk = await create({ templateId: tpl.id, projectId: owner.projectId });
    expect(tplOk.statusCode, tplOk.body).toBe(201);
    // a template's seeded sub-agents bill where their parent does
    for (const sub of tplOk.json().agent.subagents as Array<{ childId: string }>) {
      const [child] = await k.db.select().from(builderAgents).where(eq(builderAgents.id, sub.childId));
      expect(child!.projectId).toBe(owner.projectId);
    }
    expect((await k.req("POST", "/v1/builder/agents/import", owner.auth, { bundle, projectId: owner.projectId })).statusCode).toBe(201);
  });

  it("PATCH cannot clear the project (null or empty), and a change keeps the member check", async () => {
    const a = await newAgent(owner);
    for (const projectId of [null, ""]) {
      const r = await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { projectId });
      expect(r.statusCode).toBe(422);
      expect(r.json().error).toBe("project_required");
    }
    expect((await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { projectId: colleague.projectId })).statusCode).toBe(403);
    const [row] = await k.db.select().from(builderAgents).where(eq(builderAgents.id, a.id));
    expect(row!.projectId).toBe(owner.projectId);
    // control: other fields still save
    expect((await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { description: "still editable" })).statusCode).toBe(200);
  });

  it("a legacy agent with no project is refused before any dispatch, with a pointer to Advanced", async () => {
    const a = await newAgent(owner, { modelAgentId: priced });
    await k.db.update(builderAgents).set({ projectId: null }).where(eq(builderAgents.id, a.id));
    const before = (await usageFor(owner.id)).length;
    const r = await k.req("POST", `/v1/builder/agents/${a.id}/chat`, owner.auth, { message: "legacy" });
    expect(r.statusCode).toBe(409);
    expect(r.json()).toMatchObject({ error: "builder_agent_needs_project", detail: "choose a project in Configure → Advanced" });
    expect((await usageFor(owner.id)).length).toBe(before);
    // control: once the owner picks one, the same agent answers
    expect((await k.req("PATCH", `/v1/builder/agents/${a.id}`, owner.auth, { projectId: owner.projectId })).statusCode).toBe(200);
    expect((await k.req("POST", `/v1/builder/agents/${a.id}/chat`, owner.auth, { message: "billed now" })).statusCode).toBe(200);
  });

  it("the sweep skips a legacy agent's due schedules (audited once per pass) and still runs the rest", async () => {
    const legacy = await newAgent(owner, { modelAgentId: priced });
    const fine = await newAgent(owner, { modelAgentId: priced });
    const mk = async (agentId: string) => {
      const r = await k.req("POST", `/v1/builder/agents/${agentId}/schedules`, owner.auth, { name: "Daily", cadence: "daily", timeUtc: "06:00", prompt: "digest", enabled: true });
      expect(r.statusCode, r.body).toBe(201);
      await k.db.update(builderAgentSchedules).set({ nextRunAt: new Date(Date.now() - 60_000) }).where(eq(builderAgentSchedules.id, r.json().id));
      return r.json().id as string;
    };
    const legacyA = await mk(legacy.id);
    const legacyB = await mk(legacy.id);
    const fineS = await mk(fine.id);
    await k.db.update(builderAgents).set({ projectId: null }).where(eq(builderAgents.id, legacy.id));
    const auditsBefore = (await k.db.select().from(auditLog).where(eq(auditLog.ruleId, "builder-agent-schedule-needs-project"))).length;
    const out = await runBuilderScheduleSweep(k.db, "a".repeat(64));
    expect(out.skippedNeedsProject).toBeGreaterThanOrEqual(1);
    const rows = await k.db.select().from(builderAgentSchedules).where(inArray(builderAgentSchedules.id, [legacyA, legacyB, fineS]));
    const by = new Map(rows.map((r) => [r.id, r]));
    // the legacy agent's schedules were never claimed (nothing ran as the owner)
    expect(by.get(legacyA)!.lastRunAt).toBeNull();
    expect(by.get(legacyB)!.lastRunAt).toBeNull();
    // ...the other agent's schedule ran in the same pass
    expect(by.get(fineS)!.lastRunAt).not.toBeNull();
    const audits = await k.db.select().from(auditLog).where(eq(auditLog.ruleId, "builder-agent-schedule-needs-project")).orderBy(auditLog.at, auditLog.seq);
    // ONE row for the pass, naming the agent — not one per schedule
    expect(audits.length).toBe(auditsBefore + 1);
    expect((audits.at(-1)!.detail as { agentIds: string[] }).agentIds).toContain(legacy.id);
    await k.db.update(builderAgentSchedules).set({ enabled: false }).where(inArray(builderAgentSchedules.id, [legacyA, legacyB]));
  });
});

describe("6. channel binding", () => {
  it("a non-admin's channel is recorded as needing setup — no connection auto-picked or named; an admin's binds", async () => {
    const [conn] = await k.db.insert(connectors).values({ name: `mail-conn-${k.RUN}`, kind: "email", providerKind: "outlook" }).returning();
    const [chat] = await k.db
      .insert(chatopsConnections)
      .values({ name: `outlook-${k.RUN}`, provider: "outlook", connectorId: conn!.id, defaultChannel: "governance@example.com" })
      .returning();
    chatopsRows.push({ connectionId: chat!.id, connectorId: conn!.id });
    const a = await newAgent(owner);
    const mine = await k.req("POST", `/v1/builder/agents/${a.id}/channels`, owner.auth, { provider: "outlook" });
    expect(mine.statusCode, mine.body).toBe(201);
    expect(mine.json()).toMatchObject({ status: "needs_setup", connectionName: null });
    const pick = await k.req("POST", `/v1/builder/agents/${a.id}/channels`, owner.auth, { provider: "outlook", chatopsConnectionId: chat!.id });
    expect(pick.statusCode).toBe(403);
    expect(pick.json().error).toBe("channel_binding_requires_admin");
    expect(JSON.stringify(pick.json())).not.toContain(`outlook-${k.RUN}`);
    // an admin binds (auto-picks an enabled outlook connection)
    const b = await newAgent(owner);
    const byAdmin = await k.req("POST", `/v1/builder/agents/${b.id}/channels`, admin.auth, { provider: "outlook" });
    expect(byAdmin.json().status).toBe("connected");
  });
});

describe("7. schedules someone else wrote", () => {
  it("are saved off, only the owner can turn them on, and the sweep runs only owner-enabled ones", async () => {
    const a = await newAgent(owner, { modelAgentId: priced });
    const created = await k.req("POST", `/v1/builder/agents/${a.id}/schedules`, admin.auth, {
      name: "Admin wrote this", cadence: "daily", timeUtc: "05:00", prompt: "spend as the owner", enabled: true,
    });
    expect(created.statusCode, created.body).toBe(201);
    expect(created.json()).toMatchObject({ enabled: false, awaitingOwner: true, nextRunAt: null, lastEditedByName: `admin ${k.RUN}` });
    const sid = created.json().id as string;
    const turnOn = await k.req("PATCH", `/v1/builder/agents/${a.id}/schedules/${sid}`, admin.auth, { enabled: true });
    expect(turnOn.statusCode).toBe(403);
    expect(turnOn.json().error).toBe("owner_must_enable_schedule");

    // even forced on in the database by someone else, the sweep will not run it
    await k.db
      .update(builderAgentSchedules)
      .set({ enabled: true, enabledByUserId: admin.id, nextRunAt: new Date(Date.now() - 60_000) })
      .where(eq(builderAgentSchedules.id, sid));
    await k.req("POST", "/v1/builder/schedules/sweep", k.BOOT);
    expect(await k.db.select().from(builderThreads).where(eq(builderThreads.scheduleId, sid))).toHaveLength(0);

    // the owner turns it on: it runs
    await k.db.update(builderAgentSchedules).set({ enabled: false, enabledByUserId: null, nextRunAt: null }).where(eq(builderAgentSchedules.id, sid));
    const owned = await k.req("PATCH", `/v1/builder/agents/${a.id}/schedules/${sid}`, owner.auth, { enabled: true });
    expect(owned.statusCode, owned.body).toBe(200);
    expect(owned.json()).toMatchObject({ enabled: true, awaitingOwner: false });
    await k.db.update(builderAgentSchedules).set({ nextRunAt: new Date(Date.now() - 60_000) }).where(eq(builderAgentSchedules.id, sid));
    await k.req("POST", "/v1/builder/schedules/sweep", k.BOOT);
    expect(await k.db.select().from(builderThreads).where(eq(builderThreads.scheduleId, sid))).toHaveLength(1);

    // an admin editing the PROMPT of the owner's running schedule switches it off for review
    const edited = await k.req("PATCH", `/v1/builder/agents/${a.id}/schedules/${sid}`, admin.auth, { prompt: "something else" });
    expect(edited.json()).toMatchObject({ enabled: false, awaitingOwner: true });
    // an admin may still switch one off (control: that is not refused)
    await k.req("PATCH", `/v1/builder/agents/${a.id}/schedules/${sid}`, owner.auth, { enabled: true });
    expect((await k.req("PATCH", `/v1/builder/agents/${a.id}/schedules/${sid}`, admin.auth, { enabled: false })).json().enabled).toBe(false);
    const [row] = await k.db.select().from(builderAgentSchedules).where(eq(builderAgentSchedules.id, sid));
    expect(row).toMatchObject({ createdByUserId: admin.id });
  });
});

describe("8. sub-agent names", () => {
  it("a viewer who cannot see the child sees 'A private agent'; the owner sees its name", async () => {
    const parent = await newAgent(owner, { name: "Visible parent" });
    const child = await newAgent(owner, { name: `Secret child ${k.RUN}` });
    await k.req("PUT", `/v1/builder/agents/${parent.id}/subagents`, owner.auth, { subagents: [{ childId: child.id, name: "Helper" }] });
    await k.req("PATCH", `/v1/builder/agents/${parent.id}`, owner.auth, { sharing: "workspace" });
    const seen = await k.req("GET", `/v1/builder/agents/${parent.id}`, colleague.auth);
    expect(seen.json().agent.subagents[0]).toMatchObject({ name: "Helper", childName: "A private agent" });
    expect(seen.body).not.toContain(`Secret child ${k.RUN}`);
    expect((await k.req("GET", `/v1/builder/agents/${parent.id}`, owner.auth)).json().agent.subagents[0].childName).toBe(`Secret child ${k.RUN}`);
    await k.req("PATCH", `/v1/builder/agents/${child.id}`, owner.auth, { sharing: "workspace" });
    expect((await k.req("GET", `/v1/builder/agents/${parent.id}`, colleague.auth)).json().agent.subagents[0].childName).toBe(`Secret child ${k.RUN}`);
  });
});

describe("9. caps and sweep fairness", () => {
  it("refuses the 21st schedule, the 5th channel, the 501st memory item and an import of 11 sub-agents — each by name", async () => {
    const a = await newAgent(owner);
    await k.db.insert(builderAgentSchedules).values(
      Array.from({ length: BUILDER_LIMITS.schedulesPerAgent }, (_, i) => ({
        agentId: a.id, name: `s${i}`, cadence: "daily" as const, timeUtc: "01:00", prompt: "x", enabled: false,
      })),
    );
    const sched = await k.req("POST", `/v1/builder/agents/${a.id}/schedules`, owner.auth, { name: "one more", cadence: "daily", timeUtc: "02:00", prompt: "x", enabled: false });
    expect(sched.statusCode).toBe(422);
    expect(sched.json().error).toBe("schedule_limit_reached");

    for (const provider of ["slack", "teams", "outlook", "email"]) {
      expect((await k.req("POST", `/v1/builder/agents/${a.id}/channels`, owner.auth, { provider })).statusCode).toBe(201);
    }
    const fifth = await k.req("POST", `/v1/builder/agents/${a.id}/channels`, owner.auth, { provider: "slack" });
    expect(fifth.statusCode).toBe(422);
    expect(fifth.json().error).toBe("channel_limit_reached");

    await k.db.insert(builderAgentMemory).values(
      Array.from({ length: BUILDER_LIMITS.memoryPerAgent - 1 }, (_, i) => ({ agentId: a.id, content: `fact ${i}` })),
    );
    expect((await k.req("POST", `/v1/builder/agents/${a.id}/memory`, owner.auth, { content: "the 500th" })).statusCode).toBe(201);
    const over = await k.req("POST", `/v1/builder/agents/${a.id}/memory`, owner.auth, { content: "the 501st" });
    expect(over.statusCode).toBe(422);
    expect(over.json().error).toBe("memory_limit_reached");

    const subs = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `Sub ${i}`, description: "" }));
    const bundle = (n: number) => ({ version: 1, agent: { name: "Many subs", subagents: subs(n) }, skills: [] });
    const eleven = await k.req("POST", "/v1/builder/agents/import", owner.auth, { bundle: bundle(11), projectId: owner.projectId });
    expect(eleven.statusCode).toBe(422);
    expect(eleven.json().error).toBe("import_too_many_subagents");
    expect((await k.req("POST", "/v1/builder/agents/import", owner.auth, { bundle: bundle(10), projectId: owner.projectId })).statusCode).toBe(201);
  });

  it(`one owner gets at most ${BUILDER_LIMITS.sweepRunsPerOwner} runs per sweep pass; the rest stay due for the next`, async () => {
    const busy = await k.person("busy");
    await k.grantModel(busy.id, priced);
    const a = await newAgent(busy, { modelAgentId: priced });
    const total = BUILDER_LIMITS.sweepRunsPerOwner + 2;
    const ids: string[] = [];
    for (let i = 0; i < total; i++) {
      const s = await k.req("POST", `/v1/builder/agents/${a.id}/schedules`, busy.auth, { name: `Busy ${i}`, cadence: "daily", timeUtc: "03:00", prompt: `run ${i}`, enabled: true });
      ids.push(s.json().id);
    }
    await k.db.update(builderAgentSchedules).set({ nextRunAt: new Date(Date.now() - 60_000) }).where(inArray(builderAgentSchedules.id, ids));
    const ran = async () => (await k.db.select().from(builderThreads).where(inArray(builderThreads.scheduleId, ids))).length;
    const first = await k.req("POST", "/v1/builder/schedules/sweep", k.BOOT);
    expect(first.statusCode, first.body).toBe(200);
    expect(await ran()).toBe(BUILDER_LIMITS.sweepRunsPerOwner);
    expect(first.json().deferred).toBeGreaterThanOrEqual(2);
    await k.req("POST", "/v1/builder/schedules/sweep", k.BOOT);
    expect(await ran()).toBe(total);
  }, 60_000);
});

describe("10. integrations", () => {
  it("lists only MCP servers the caller holds a grant on; admins see all", async () => {
    const [server] = await k.db.insert(mcpServers).values({ name: `private-mcp-${k.RUN}`, url: "https://mcp.example.com/private" }).returning();
    await k.db.insert(mcpTools).values({ serverId: server!.id, name: "lookup", kind: "read" });
    const names = async (who: Person) =>
      ((await k.req("GET", "/v1/builder/integrations", who.auth)).json().custom.mcpServers as Array<{ name: string }>).map((s) => s.name);
    expect(await names(colleague)).not.toContain(`private-mcp-${k.RUN}`);
    expect(await names(admin)).toContain(`private-mcp-${k.RUN}`);
    const g = await k.req("POST", "/v1/grants/tools", k.BOOT, { userId: colleague.id, serverId: server!.id, toolName: "lookup" });
    expect(g.statusCode, g.body).toBeLessThan(300);
    expect(await names(colleague)).toContain(`private-mcp-${k.RUN}`);
  });
});
