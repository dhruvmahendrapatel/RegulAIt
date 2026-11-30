/**
 * CXR-PM-001 (PR #1184 iteration 13) — a decision's success clears only what
 * was sent. Hold decision A's POST, type draft B and its rationale while the
 * save is pending, then let A succeed: B stays in the fields, unsent. Without
 * a later edit, the fields clear as before. Mocked gateway; no PM tool call.
 */
import { expect, test, type Page, type Route } from "@playwright/test";

const RUN = "e1111111-1111-4111-8111-111111111111";
const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

const runDetail = {
  run: {
    id: RUN,
    name: "pm1-run",
    status: "running",
    createdAt: "2026-10-05T09:00:00Z",
    initiatingUserId: "ada",
    graph: { nodes: [{ id: "plan", title: "Plan", instruction: "Plan it", ownerAgentId: "a", dependsOn: [] }] },
    state: { nodeStatuses: { plan: "in_progress" }, owners: {} },
  },
  events: [],
  pendingApprovals: [],
};

async function mockApi(page: Page, hold: Promise<void>) {
  const posted: unknown[] = [];
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (route.request().resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me")
      return json(route, { userId: "ada", isAdmin: true, via: "session", user: { id: "ada", email: "ada@example.test", displayName: "Ada Admin" }, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: "ada", isAdmin: true, user: { id: "ada", email: "ada@example.test", displayName: "Ada Admin" } });
    if (p === `/v1/runs/${RUN}`) return json(route, runDetail);
    if (p === "/v1/users/ada/agents") return json(route, { agents: [], defaultAgentId: null });
    if (p === "/v1/pm/links") return json(route, { links: [] });
    if (p === "/v1/decisions" && route.request().method() === "POST") {
      posted.push(route.request().postDataJSON());
      await hold;
      return json(route, { id: "d1", decision: "A", pmMirror: null }, 201);
    }
    if (p === "/v1/decisions") return json(route, { decisions: [] });
    return json(route, {});
  });
  return posted;
}

test("an edit typed while decision A saves is kept after A succeeds", async ({ page }) => {
  let release!: () => void;
  const posted = await mockApi(page, new Promise<void>((r) => (release = r)));
  await page.goto(`/ui/runs/${RUN}`);
  const card = page.locator("section", { hasText: "Decision ledger" }).first();
  const decision = card.getByLabel("Decision", { exact: true });
  const rationale = card.getByLabel(/Rationale/);

  await decision.fill("decision A");
  await rationale.fill("rationale A");
  const sent = page.waitForRequest((r) => r.url().includes("/v1/decisions") && r.method() === "POST");
  await card.getByRole("button", { name: "Record decision" }).click();
  await sent;
  await decision.fill("draft B");
  await rationale.fill("rationale B");
  const done = page.waitForResponse((r) => r.url().includes("/v1/decisions") && r.request().method() === "POST");
  release();
  await done;
  await expect(card.getByRole("button", { name: "Record decision" })).toBeEnabled();
  await expect(decision).toHaveValue("draft B");
  await expect(rationale).toHaveValue("rationale B");
  expect(posted).toEqual([expect.objectContaining({ decision: "decision A", rationale: "rationale A" })]);
});

test("with no later edit, a successful decision clears the fields", async ({ page }) => {
  await mockApi(page, Promise.resolve());
  await page.goto(`/ui/runs/${RUN}`);
  const card = page.locator("section", { hasText: "Decision ledger" }).first();
  const decision = card.getByLabel("Decision", { exact: true });
  await decision.fill("decision A");
  await card.getByLabel(/Rationale/).fill("rationale A");
  await card.getByRole("button", { name: "Record decision" }).click();
  await expect(decision).toHaveValue("");
  await expect(card.getByLabel(/Rationale/)).toHaveValue("");
});
