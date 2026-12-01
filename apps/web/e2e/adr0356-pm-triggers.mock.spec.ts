/**
 * ADR-0356 (lane N-PM) — a PM connection's work triggers screen, against a mocked gateway:
 *
 *  - the connections list links each connection to its triggers;
 *  - each hand-over shows when and how it arrived, its state in words, the server's reason when nothing started, and
 *    what the work item has been told, including "undoing its steps" for a compensating workflow and the moves the
 *    server says are allowed next;
 *  - the next page is read with the server's keyset cursor and appended;
 *  - a failed read is an error with Retry, never an empty list;
 *  - axe (WCAG 2.x A/AA) in light and dark.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";

const CONN = "live-jira";
const INSTANCE = "66666666-6666-4666-8666-666666666666";
const THEMES = ["light", "dark"] as const;
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

async function expectAxeClean(page: Page, label: string) {
  for (const theme of THEMES) {
    await page.evaluate(async (next) => {
      document.documentElement.dataset.theme = next;
      await Promise.all(document.getAnimations().map((a) => a.finished.catch(() => undefined)));
    }, theme);
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    const summary = results.violations.map((v) => `${v.id} (${v.impact}) — ${v.help}\n    ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join("\n    ")}`);
    expect(summary, `axe on "${label}" (${theme})`).toEqual([]);
  }
}

const move = (event: string, to: string, allowed: boolean) => ({ event, to, allowed, by: ["system"], summary: `${event} summary`, ...(allowed ? {} : { reason: `'${event}' is not allowed from here` }) });
const mirror = (state: string, allowed: string[], terminal = false) => ({
  machine: "pm_item_mirror",
  state,
  terminal,
  transitions: [
    move("compensate", "compensating", allowed.includes("compensate")),
    move("complete", "completed", allowed.includes("complete")),
    move("abort", "aborted", allowed.includes("abort")),
    move("deny", "denied", allowed.includes("deny")),
    move("roll_back", "rolled_back", allowed.includes("roll_back")),
  ],
});
const trigger = (over: Record<string, unknown>) => ({
  id: `t-${String(over.externalId)}`,
  mechanism: "assignment",
  actorPmUserId: "557058:alex",
  userId: null,
  state: "running",
  outcomeCode: null,
  outcomeDetail: null,
  instanceId: null,
  createdAt: "2026-12-01T10:00:00.000Z",
  updatedAt: "2026-12-01T10:05:00.000Z",
  itemMirror: null,
  ...over,
});
const PAGE_1 = {
  triggers: [
    trigger({ externalId: "OPS-12", instanceId: INSTANCE, userId: "u1", itemMirror: mirror("compensating", ["abort", "deny"]) }),
    trigger({
      externalId: "OPS-11",
      mechanism: "mention",
      state: "written_back",
      outcomeCode: "not_linked",
      outcomeDetail: "RegulAIt did not start this work: the person who handed it over is not linked to a RegulAIt user.",
      createdAt: "2026-12-01T09:00:00.000Z",
    }),
  ],
  nextBefore: "2026-12-01T09:00:00.000Z",
};
const PAGE_2 = {
  triggers: [trigger({ externalId: "OPS-10", state: "written_back", instanceId: INSTANCE, itemMirror: mirror("completed", [], true), createdAt: "2026-11-30T09:00:00.000Z" })],
  nextBefore: null,
};

async function mock(page: Page, opts: { failFirst?: boolean } = {}) {
  const seen: string[] = [];
  // the app retries a transient failure once (App.tsx), so the first read fails on both tries
  let failures = opts.failFirst ? 2 : 0;
  const me = { id: "riley", email: "riley@example.test", displayName: "Riley Admin" };
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me") return json(route, { userId: me.id, isAdmin: true, via: "session", user: me, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: me.id, isAdmin: true, user: me });
    if (p === "/v1/pm/connections") {
      return json(route, { connections: [{ id: "c1", name: CONN, provider: "jira", project: "OPS", baseUrl: "https://jira.example.test", apiVersion: 2, createdAt: "2026-11-01T00:00:00Z" }] });
    }
    if (p === "/v1/pm/triggers") {
      seen.push(url.search);
      if (failures > 0) {
        failures -= 1;
        return json(route, { error: "internal" }, 500);
      }
      expect(url.searchParams.get("connectionName")).toBe(CONN);
      return json(route, url.searchParams.get("before") ? PAGE_2 : PAGE_1);
    }
    if (req.method() === "GET") return json(route, {});
    return json(route, { error: "not_found" }, 404);
  });
  return seen;
}

test.describe("PM work triggers (ADR-0356)", () => {
  test("the connections list links to a connection's triggers", async ({ page }) => {
    await mock(page);
    await page.goto("/ui/admin/pm-connections");
    await page.getByRole("link", { name: `Work triggers: ${CONN}` }).click();
    await expect(page).toHaveURL(new RegExp(`/admin/pm-connections/${CONN}/triggers$`));
    await expect(page.getByRole("heading", { name: `Work triggers: ${CONN}` })).toBeVisible();
  });

  test("shows each hand-over, what its item was told, and pages with the server's cursor", async ({ page }) => {
    const seen = await mock(page);
    await page.goto(`/ui/admin/pm-connections/${CONN}/triggers`);
    const rows = page.getByRole("row");
    const compensating = rows.filter({ hasText: "OPS-12" });
    await expect(compensating).toContainText("Assigned to the agent");
    await expect(compensating).toContainText("Running");
    await expect(compensating).toContainText("Told it is undoing its steps");
    await expect(compensating).toContainText("Next it can be told: it was aborted, it was denied.");
    await expect(compensating.getByRole("link", { name: "Open the workflow for work item OPS-12" })).toHaveAttribute("href", `/ui/workflows/${INSTANCE}`);

    const denied = rows.filter({ hasText: "OPS-11" });
    await expect(denied).toContainText("Agent mentioned");
    await expect(denied).toContainText("Done, item told");
    await expect(denied).toContainText("is not linked to a RegulAIt user");
    await expect(denied).toContainText("Not linked");
    await expect(denied).toContainText("None started");
    await expect(denied).not.toContainText("not_linked");
    await expectAxeClean(page, "work triggers");

    await page.getByRole("button", { name: "Load more hand-overs" }).click();
    await expect(rows.filter({ hasText: "OPS-10" })).toContainText("Final: the item is told nothing more.");
    await expect(page.getByRole("button", { name: "Load more hand-overs" })).toHaveCount(0);
    expect(seen).toEqual([`?connectionName=${CONN}`, `?connectionName=${CONN}&before=2026-12-01T09%3A00%3A00.000Z`]);
  });

  test("a failed read is an error with Retry, never an empty list", async ({ page }) => {
    await mock(page, { failFirst: true });
    await page.goto(`/ui/admin/pm-connections/${CONN}/triggers`);
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.getByText("Nothing handed over yet")).toHaveCount(0);
    await page.getByRole("button", { name: /retry/i }).click();
    await expect(page.getByRole("row").filter({ hasText: "OPS-12" })).toBeVisible();
  });
});
