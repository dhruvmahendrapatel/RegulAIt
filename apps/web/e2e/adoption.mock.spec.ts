/**
 * ADR-0358 (lane E39): the Adoption analytics screen against a mocked gateway:
 *  - a suppressed row reads "fewer than 5", never 0;
 *  - the People tab with ranking off shows the notice and a button to the policy tab, and reads no named list;
 *  - with ranking on, the named list is read only after "Show people";
 *  - turning ranking on asks to confirm it is you and resends the same PUT once;
 *  - keyboard through the tabs, and axe in light and dark.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { confirmStepUp, requireStepUpOn } from "./step-up-harness";

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

const WINDOW = { from: "2026-11-01T00:00:00.000Z", to: "2026-12-01T00:00:00.000Z" };
const TOOL = { kind: "agent", id: "11111111-1111-4111-8111-111111111111", name: "Code assistant" };
const POLICY_BASE = { minCohortSize: 5, defaults: { perPersonRanking: false, minCohortSize: 5 }, updatedAt: null };

interface Captured {
  peopleReads: number;
  policyPuts: Array<Record<string, unknown>>;
}

async function mockApi(page: Page, rankingOn = false): Promise<Captured> {
  const cap: Captured = { peopleReads: 0, policyPuts: [] };
  const me = { userId: "u-admin", isAdmin: true, user: { id: "u-admin", email: "avery@example.test", displayName: "Avery Admin" } };
  let ranking = rankingOn;
  await page.route("**/*", async (route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me") return json(route, { ...me, via: "session", mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, me);
    if (p === "/v1/adoption/active-users") {
      return json(route, {
        source: "metered",
        sourceNote: "Metered by the gateway.",
        window: WINDOW,
        bucket: "week",
        groupBy: "none",
        minCohortSize: 5,
        items: [
          { bucketStart: "2026-11-23", tool: TOOL, group: null, activeUsers: 12, calls: 340, suppressed: false },
          { bucketStart: "2026-11-16", tool: TOOL, group: null, activeUsers: null, calls: null, suppressed: true },
        ],
        nextOffset: null,
      });
    }
    if (p === "/v1/adoption/people") {
      cap.peopleReads += 1;
      return json(route, {
        source: "metered",
        sourceNote: "Metered by the gateway.",
        window: WINDOW,
        items: [{ rank: 1, user: { id: "22222222-2222-4222-8222-222222222222", name: "Ada Analyst" }, tool: TOOL, calls: 99, activeDays: 12 }],
        nextOffset: null,
      });
    }
    if (p === "/v1/adoption/policy" && req.method() === "GET") return json(route, { ...POLICY_BASE, perPersonRanking: ranking, strictDefault: !ranking });
    if (p === "/v1/adoption/policy" && req.method() === "PUT") {
      cap.policyPuts.push(req.postDataJSON() as Record<string, unknown>);
      ranking = true;
      return json(route, { ...POLICY_BASE, perPersonRanking: true, strictDefault: false });
    }
    if (p === "/v1/adoption/top-tools") {
      return json(route, { window: WINDOW, minCohortSize: 5, metered: { sourceNote: "Metered.", items: [], nextOffset: null }, imported: { sourceNote: "Imported.", items: [], truncated: false } });
    }
    return json(route, {});
  });
  return cap;
}

const THEMES = ["light", "dark"] as const;
async function expectAxeClean(page: Page, label: string) {
  for (const theme of THEMES) {
    await page.evaluate(async (next) => {
      document.documentElement.dataset.theme = next;
      localStorage.setItem("regulait.theme", next);
      await Promise.race([
        Promise.all(document.getAnimations().map((a) => a.finished.catch(() => undefined))),
        new Promise((r) => setTimeout(r, 1000)),
      ]);
    }, theme);
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    const summary = results.violations.map((v) => `${v.id} (${v.impact}) — ${v.help}\n    ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join("\n    ")}`);
    expect(summary, `axe on "${label}" (${theme})`).toEqual([]);
  }
}

test.describe("E39: adoption analytics", () => {
  test("a suppressed cohort reads fewer than 5, never 0; axe clean", async ({ page }) => {
    await mockApi(page);
    await page.goto("/ui/admin/adoption");
    const table = page.getByRole("table");
    await expect(table).toContainText("fewer than 5");
    await expect(table).toContainText("12");
    await expect(table.getByRole("cell", { name: /^0$/ })).toHaveCount(0);
    await expectAxeClean(page, "active users");
  });

  test("people with ranking off shows the notice and reads no named list", async ({ page }) => {
    const cap = await mockApi(page);
    await page.goto("/ui/admin/adoption?tab=people");
    await expect(page.getByText("Named adoption figures are not available")).toBeVisible();
    await expectAxeClean(page, "people off");
    await page.getByRole("button", { name: "Open the privacy policy" }).click();
    await expect(page.getByRole("switch", { name: "Allow ranking individuals by name" })).toBeVisible();
    expect(cap.peopleReads).toBe(0);
  });

  test("with ranking on, the named list is read only after Show people", async ({ page }) => {
    const cap = await mockApi(page, true);
    await page.goto("/ui/admin/adoption?tab=people");
    await expect(page.getByRole("button", { name: "Show people" })).toBeVisible();
    expect(cap.peopleReads).toBe(0);
    await page.getByRole("button", { name: "Show people" }).click();
    await expect(page.getByRole("table")).toContainText("Ada Analyst");
    expect(cap.peopleReads).toBe(1);
    await expectAxeClean(page, "people list");
  });

  test("turning ranking on is confirmed and resent once through step-up", async ({ page }) => {
    const cap = await mockApi(page);
    const su = await requireStepUpOn(page, { method: "PUT", path: "/v1/adoption/policy", kind: "settings_relax" });
    await page.goto("/ui/admin/adoption?tab=policy");
    await page.getByRole("switch", { name: "Allow ranking individuals by name" }).click();
    await page.getByLabel("Reason (audited)").fill("pilot review");
    await page.getByRole("button", { name: "Save policy" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    expect(cap.policyPuts).toEqual([{ reason: "pilot review", perPersonRanking: true }]);
    await expectAxeClean(page, "privacy policy");
  });

  test("the tabs work from the keyboard", async ({ page }) => {
    await mockApi(page);
    await page.goto("/ui/admin/adoption");
    await page.getByRole("tab", { name: "Active users" }).focus();
    await page.keyboard.press("ArrowRight");
    await expect(page.getByRole("tab", { name: "Top tools" })).toBeFocused();
  });
});
