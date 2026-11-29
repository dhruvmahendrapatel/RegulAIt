import { beforeAll, describe, expect, it } from "vitest";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { and, approvals, auditLog, createDb, eq, projects, runMigrations, type Db } from "@regulait/db";
import { buildApp } from "./app.js";

/**
 * CXR-CMP-001 (PR #1184 iteration 13): a reclassification decision is bound to
 * the proposal the reviewer saw. A newer proposal supersedes an older pending
 * one under the project lock, so deciding the older approval is refused and
 * can neither apply nor clear the newer proposal. Prefix cmp1-.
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

async function propose(projectId: string, classifications: string[]) {
  const r = await app.inject({
    method: "POST", headers: AUTH, url: `/v1/projects/${projectId}/classifications`,
    payload: { classifications, reviewerUserId: reviewerId },
  });
  expect(r.statusCode).toBe(202);
  return r.json() as { approvalId: string; supersededApprovalIds: string[] };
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

describe("CXR-CMP-001 — a reclassification decision applies only the proposal it reviewed", () => {
  it("proposal B supersedes pending A; approving A is refused and B stays pending and intact", async () => {
    const projectId = await classifiedProject("cmp1-approve");
    const a = await propose(projectId, ["cmp1-a"]);
    const b = await propose(projectId, ["cmp1-b"]);
    expect(b.supersededApprovalIds).toEqual([a.approvalId]);
    expect(await statusOf(a.approvalId)).toBe("superseded");

    const stale = await decide(a.approvalId, "approved");
    expect(stale.statusCode).toBe(409);
    expect(stale.json().error).toBe("approval_superseded");
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: ["cmp1-b"] });
    expect(await statusOf(b.approvalId)).toBe("pending");

    const audited = await db
      .select({ detail: auditLog.detail })
      .from(auditLog)
      .where(and(eq(auditLog.objectId, projectId), eq(auditLog.ruleId, "project-reclassification-superseded")));
    expect(audited).toHaveLength(1);
    expect(audited[0]!.detail).toMatchObject({ supersededApprovalIds: [a.approvalId] });

    const ok = await decide(b.approvalId, "approved");
    expect(ok.statusCode).toBe(200);
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-b"], pending: null });
  });

  it("denying stale A cannot clear pending B", async () => {
    const projectId = await classifiedProject("cmp1-deny");
    const a = await propose(projectId, ["cmp1-a"]);
    const b = await propose(projectId, ["cmp1-b"]);
    const stale = await decide(a.approvalId, "denied");
    expect(stale.statusCode).toBe(409);
    expect(await projectTags(projectId)).toEqual({ classifications: ["cmp1-base"], pending: ["cmp1-b"] });
    expect(await statusOf(b.approvalId)).toBe("pending");
  });

  it("an unbound approval (two pending rows, as a pre-fix database could hold) is refused, approve or deny", async () => {
    const projectId = await classifiedProject("cmp1-legacy");
    const b = await propose(projectId, ["cmp1-b"]);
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

  it("simultaneous proposals leave exactly one live proposal, and the slot holds its tags", async () => {
    const projectId = await classifiedProject("cmp1-race");
    const results = await Promise.all(
      ["cmp1-r1", "cmp1-r2", "cmp1-r3"].map((t) =>
        app.inject({
          method: "POST", headers: AUTH, url: `/v1/projects/${projectId}/classifications`,
          payload: { classifications: [t], reviewerUserId: reviewerId },
        }),
      ),
    );
    for (const r of results) expect(r.statusCode).toBe(202);
    const live = await db
      .select({ id: approvals.id })
      .from(approvals)
      .where(
        and(
          eq(approvals.projectId, projectId),
          eq(approvals.stageId, "__reclassification__"),
          eq(approvals.status, "pending"),
        ),
      );
    expect(live).toHaveLength(1);
    const winner = results.find((r) => r.json().approvalId === live[0]!.id)!;
    expect((await projectTags(projectId)).pending).toEqual(winner.json().diff.to);
  });
});
