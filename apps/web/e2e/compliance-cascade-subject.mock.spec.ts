/**
 * CXR-CMP-002 (PR #1184 iteration 13) — the cascade preview shows only the
 * policy of the project it was read for. Load A, select B and fail B's read:
 * A's policy must not remain under B's name. A late answer for A, arriving
 * after the selection moved to B, is ignored. Mocked gateway.
 */
import { expect, test, type Page, type Route } from "@playwright/test";

const A = "a1111111-1111-4111-8111-111111111111";
const B = "b2222222-2222-4222-8222-222222222222";
const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

const project = (id: string, name: string) => ({ id, name, costCenter: null, budgetUsd: null, classifications: [] });
const compliance = (tag: string, piiMode: string) => ({
  classifications: [tag],
  pendingClassifications: null,
  profiles: [],
  effective: { requiredTemplateIds: [], mcpDefaultMode: "read_only", auditRetentionDays: 365, piiMode },
  enforcement: {},
});

async function mockApi(page: Page, opts: { failB?: boolean; holdA?: Promise<void> } = {}) {
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (route.request().resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me")
      return json(route, { userId: "ada", isAdmin: true, via: "session", user: { id: "ada", email: "ada@example.test", displayName: "Ada Admin" }, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: "ada", isAdmin: true, user: { id: "ada", email: "ada@example.test", displayName: "Ada Admin" } });
    if (p === "/v1/projects") return json(route, { projects: [project(A, "alpha-project"), project(B, "beta-project")] });
    if (p === "/v1/compliance/profiles") return json(route, { profiles: [] });
    if (p === `/v1/projects/${A}/compliance`) {
      if (opts.holdA) await opts.holdA;
      return json(route, compliance("cmp2-alpha-tag", "block"));
    }
    if (p === `/v1/projects/${B}/compliance`) {
      if (opts.failB) return json(route, { error: "internal", detail: "read failed" }, 500);
      return json(route, compliance("cmp2-beta-tag", "warn"));
    }
    return json(route, {});
  });
}

const previewCard = (page: Page) => page.locator("section", { hasText: "Cascade preview" }).first();

test("a failed read of B never leaves A's policy under B's name", async ({ page }) => {
  await mockApi(page, { failB: true });
  await page.goto("/ui/admin/compliance");
  const card = previewCard(page);
  await card.getByLabel("Project").selectOption({ label: "alpha-project" });
  await card.getByRole("button", { name: "Preview cascade" }).click();
  await expect(page.getByTestId("cascade-preview-subject")).toContainText("alpha-project");
  await expect(page.getByTestId("cascade-preview")).toContainText("cmp2-alpha-tag");

  // retargeting alone clears A's preview
  await card.getByLabel("Project").selectOption({ label: "beta-project" });
  await expect(page.getByTestId("cascade-preview")).toHaveCount(0);

  await card.getByRole("button", { name: "Preview cascade" }).click();
  await expect(card.getByRole("alert")).toBeVisible();
  await expect(page.getByTestId("cascade-preview")).toHaveCount(0);
  await expect(card).not.toContainText("cmp2-alpha-tag");
});

test("a late answer for A, after the selection moved to B, is ignored", async ({ page }) => {
  let releaseA!: () => void;
  const holdA = new Promise<void>((r) => (releaseA = r));
  await mockApi(page, { holdA });
  await page.goto("/ui/admin/compliance");
  const card = previewCard(page);
  await card.getByLabel("Project").selectOption({ label: "alpha-project" });
  const aAsked = page.waitForRequest((r) => r.url().includes(`/v1/projects/${A}/compliance`));
  await card.getByRole("button", { name: "Preview cascade" }).click();
  await aAsked;
  await card.getByLabel("Project").selectOption({ label: "beta-project" });
  const aAnswered = page.waitForResponse((r) => r.url().includes(`/v1/projects/${A}/compliance`));
  releaseA();
  await aAnswered;
  await expect(page.getByTestId("cascade-preview")).toHaveCount(0);
  await expect(card).not.toContainText("cmp2-alpha-tag");

  await card.getByRole("button", { name: "Preview cascade" }).click();
  await expect(page.getByTestId("cascade-preview-subject")).toContainText("beta-project");
  await expect(page.getByTestId("cascade-preview")).toContainText("cmp2-beta-tag");
});
