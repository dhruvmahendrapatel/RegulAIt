import { beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { and, approvals, auditLog, createDb, eq, projects, runMigrations, type Db } from "@regulait/db";
import { buildApp } from "./app.js";
import { applyFirstClassificationTx, proposeReclassificationTx } from "./projects.js";

/**
 * CXR-CMP-001 (PR #1184 iteration 13; owner decision 2026-11-30: REFUSE): a
 * reclassification decision is bound to the proposal the reviewer saw. While
 * one proposal is pending, every other classification write is refused with
 * 409 under the project lock, so nothing is silently superseded and an
 * approval can only ever apply the tags it reviewed. Prefix cmp1-.
 */

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../packages/db/migrations",
);
const BOOT = "cmp1-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
// unique per run, so the file can be re-run against a kept local database
const RUN = Math.random().toString(36).slice(2, 8);

let db: Db;
let app: ReturnType<typeof buildApp>;
let reviewerId: string;
let reviewerAuth: { authorization: string };

async function makeUser(email: string) {
  const u = await app.inject({ method: "POST", headers: AUTH, url: "/v1/users", payload: { email, displayName: email.split("@")[0] } });
  const k = await app.inject({ method: "POST", headers: AUTH, url: `/v1/users/${u.json().id}/keys`, payload: { name: "cmp1" } });
  return { id: u.json().id as string, auth: { authorization: `Bearer ${k.json().token}` } };
}

async function classifiedProject(name: string): Promise<string> {
  const p = await app.inject({ method: "POST", headers: AUTH, url: "/v1/projects", payload: { name: `${name}-${RUN}` } });
  const projectId = p.json().id as string;
  const first = await app.inject({
    method: "POST", headers: AUTH, url: `/v1/projects/${projectId}/classifications`,
    payload: { classifications: ["cmp1-base"] },
  });
  expect(first.statusCode).toBe(200);
  return projectId;
}

const proposeRaw = (projectId: string, classifications: string[]) =>
  app.inject({
    method: "POST", headers: AUTH, url: `/v1/projects/${projectId}/classifications`,
    payload: { classifications, reviewerUserId: reviewerId },
  });

async function propose(projectId: string, classifications: string[]) {
  const r = await proposeRaw(projectId, classifications);
  expect(r.statusCode).toBe(202);
  return r.json() as { approvalId: string };
}

const decide = (approvalId: string, decision: "approved" | "denied") =>
  app.inject({
    method: "POST", headers: reviewerAuth, url: `/v1/approvals/${approvalId}/decide`,
    payload: { decision, reason: "cmp1 review" },
  });

async function projectTags(projectId: string) {
  const [row] = await db
    .select({ classifications: projects.classifications, pending: projects.pendingClassifications })
    .from(projects)
    .where(eq(projects.id, projectId));
  return row!;
}

async function statusOf(approvalId: string) {
  const [row] = await db.select({ status: approvals.status }).from(approvals).where(eq(approvals.id, approvalId));
  return row!.status;
}

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  app = buildApp(db, { bootstrapToken: BOOT });
  const reviewer = await makeUser(`cmp1-reviewer-${RUN}@example.com`);
  reviewerId = reviewer.id;
  reviewerAuth = reviewer.auth;
});

async function pendingCount(projectId: string) {
  const rows = await db
    .select({ id: approvals.id })
    .from(approvals)
    .where(and(eq(approvals.projectId, projectId), eq(approvals.stageId, "__reclassification__"), eq(approvals.status, "pending")));
  return rows.length;
}

describe("CXR-CMP-001 — one pending reclassification at a time; a decision applies only what it reviewed", () => {
  it("a second proposal is refused with 409 while A pends; approving A applies exactly A", async () => {
    const projectId = await classifiedProject("cmp1-approve");
    const a = await propose(projectId, ["cmp1-a"]);
    const b = await proposeRaw(projectId, ["cmp1-b"]);
    expect(b.statusCode).toBe(409);
    expect(b.json()).toMatchObject({ error: "reclassification_pending", pendingApprovalId: a.approvalId });
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: ["cmp1-a"] });
    expect(await pendingCount(projectId)).toBe(1);

    const ok = await decide(a.approvalId, "approved");
    expect(ok.statusCode).toBe(200);
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-a"], pending: null });
    const [decided] = await db
      .select({ detail: auditLog.detail })
      .from(auditLog)
      .where(and(eq(auditLog.objectId, projectId), eq(auditLog.ruleId, "project-reclassified")));
    expect(decided!.detail).toMatchObject({ approvalId: a.approvalId, proposed: ["cmp1-a"] });
  });

  it("denying A clears only A; a new proposal is accepted afterwards", async () => {
    const projectId = await classifiedProject("cmp1-deny");
    const a = await propose(projectId, ["cmp1-a"]);
    expect((await decide(a.approvalId, "denied")).statusCode).toBe(200);
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: null });
    const b = await propose(projectId, ["cmp1-b"]);
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: ["cmp1-b"] });
    expect(await statusOf(b.approvalId)).toBe("pending");
  });

  it("an unbound approval (two pending rows, as a pre-fix database could hold) is refused, approve or deny", async () => {
    const projectId = await classifiedProject("cmp1-legacy");
    await propose(projectId, ["cmp1-b"]);
    // simulate the pre-fix state: an older proposal left pending beside B
    const [legacy] = await db
      .insert(approvals)
      .values({
        userId: reviewerId,
        objectType: "project",
        projectId,
        stageId: "__reclassification__",
        approverUserId: reviewerId,
      })
      .returning({ id: approvals.id });
    for (const decision of ["approved", "denied"] as const) {
      const r = await decide(legacy!.id, decision);
      expect(r.statusCode).toBe(409);
      expect(r.json().error).toBe("reclassification_not_bound");
    }
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: ["cmp1-b"] });
    expect(await statusOf(legacy!.id)).toBe("pending");
  });

  it("simultaneous proposals: exactly one is accepted, the rest are refused, and the slot holds the winner's tags", async () => {
    const projectId = await classifiedProject("cmp1-race");
    const results = await Promise.all(["cmp1-r1", "cmp1-r2", "cmp1-r3"].map((t) => proposeRaw(projectId, [t])));
    const accepted = results.filter((r) => r.statusCode === 202);
    expect(accepted).toHaveLength(1);
    for (const r of results.filter((x) => x.statusCode !== 202)) {
      expect(r.statusCode).toBe(409);
      expect(r.json().error).toBe("reclassification_pending");
    }
    expect(await pendingCount(projectId)).toBe(1);
    expect((await projectTags(projectId)).pending).toEqual(accepted[0]!.json().diff.to);
  });

  it("a compliance-pack apply is refused while a reclassification pends, before anything is written", async () => {
    const projectId = await classifiedProject("cmp1-pack");
    const a = await propose(projectId, ["cmp1-a"]);
    const r = await app.inject({
      method: "POST", headers: AUTH, url: "/v1/onboarding/compliance-pack",
      payload: { pack: "soc2", mode: "apply", projectId },
    });
    expect(r.statusCode).toBe(409);
    expect(r.json()).toMatchObject({ error: "reclassification_pending", pendingApprovalId: a.approvalId });
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: ["cmp1-a"] });
    expect(await statusOf(a.approvalId)).toBe("pending");
  });

  it("a proposal whose base moved after the route read it is refused (classifications_changed)", async () => {
    const projectId = await classifiedProject("cmp1-stale-base");
    const out = await db.transaction((tx) =>
      proposeReclassificationTx(tx, {
        projectId,
        base: ["cmp1-something-else"],
        proposed: ["cmp1-a"],
        reviewerUserId: reviewerId,
        actorUserId: reviewerId,
        diff: {},
      }),
    );
    expect(out).toMatchObject({ refusal: { status: 409, body: { error: "classifications_changed" } } });
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: null });
    expect(await pendingCount(projectId)).toBe(0);
  });

  it("a first classification is not written over tags another writer added after the route's read (R8 #1349 [1])", async () => {
    // the route read [] and is about to apply [y]; meanwhile the project became [x]
    const projectId = await classifiedProject("cmp1-first-race");
    const refused = await db.transaction((tx) => applyFirstClassificationTx(tx, projectId, ["cmp1-y"]));
    expect(refused).toMatchObject({ status: 409, body: { error: "classifications_changed" } });
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: null });

    // control: on a still-untagged project the same helper writes the tags
    const p = await app.inject({ method: "POST", headers: AUTH, url: "/v1/projects", payload: { name: `cmp1-first-pending-${RUN}` } });
    const fresh = p.json().id as string;
    const asPending = await db.transaction((tx) => applyFirstClassificationTx(tx, fresh, ["cmp1-y"]));
    expect(asPending).toBeNull();
    expect((await projectTags(fresh)).classifications).toEqual(["cmp1-y"]);
  });
});
