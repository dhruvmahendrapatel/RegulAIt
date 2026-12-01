/**
 * ADR-0310 (lane E1) — the endpoint decision and managed-settings drift screens, against a mocked gateway:
 *
 *  - Coding sessions: a permission-bypass session is flagged, an agent that reports no mode reads "Not reported";
 *    switching the filter sends it to the gateway; Download Excel sends the visible columns and the gateway accepts them;
 *  - Managed files: a changed file is a finding; Download Excel works with the default visible columns (the first
 *    review's blocker: a visible column the export did not know returned 400);
 *  - Drift: an unmeasured tool reads "Unknown", never zero, and the headline never says "no drift" then; the tool
 *    filter is sent; axe (WCAG 2.x A/AA) in light and dark on each page.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";

const DEV = "11111111-1111-4111-8111-111111111111";
const THEMES = ["light", "dark"] as const;
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
const device = { id: DEV, pseudonym: "dev-7f3a", userPseudonym: "usr-91b2" };
// the columns the gateway's export accepts (CODING_SESSIONS_LIST / MANAGED_FILES_LIST), kept here on purpose so a web
// column the gateway does not know fails this spec
const SESSION_EXPORT_COLUMNS = ["agent", "device", "user", "bypass", "decisions", "denies", "asks", "audit", "lastSeen", "firstSeen"];
const TAMPER_EXPORT_COLUMNS = ["device", "user", "findings", "files", "attention"];

async function expectAxeClean(page: Page, label: string) {
  for (const theme of THEMES) {
    await page.evaluate(async (next) => {
      document.documentElement.dataset.theme = next;
      await Promise.all(document.getAnimations().map((a) => a.finished.catch(() => undefined)));
    }, theme);
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    const summary = results.violations.map((v) => `${v.id} (${v.impact}) — ${v.help}`);
    expect(summary, `axe on "${label}" (${theme})`).toEqual([]);
  }
}

interface State {
  sessionQueries: string[];
  exports: string[];
  driftQueries: string[];
}

const session = (id: string, agent: string, bypass: boolean | null) => ({
  id,
  agent,
  sessionIdentified: true,
  device,
  firstSeenAt: "2026-11-20T00:00:00Z",
  lastSeenAt: "2026-11-21T00:00:00Z",
  counts: { decisions: 12, denies: 3, asks: 1, wouldDenies: 0, wouldAsks: 0 },
  permissionModeReported: bypass !== null,
  permissionModes: [],
  permissionBypass: bypass,
  finding: bypass ? "permission_bypass" : null,
});

async function mock(page: Page): Promise<State> {
  const state: State = { sessionQueries: [], exports: [], driftQueries: [] };
  const me = { id: "riley", email: "riley@example.test", displayName: "Riley Admin" };
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me") return json(route, { userId: me.id, isAdmin: true, via: "session", user: me, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: me.id, isAdmin: true, user: me });
    const page1 = { nextCursor: null, nextOffset: null, total: 2, totalIsEstimate: false };
    if (p === "/v1/endpoint-decisions/sessions") {
      state.sessionQueries.push(url.search);
      return json(route, { items: [session("s1", "claude-code", true), session("s2", "cursor", null)], ...page1 });
    }
    if (p === "/v1/endpoint-decisions/sessions/export.xlsx" || p === "/v1/endpoint-decisions/tamper/export.xlsx") {
      const cols = (url.searchParams.get("columns") ?? "").split(",").filter(Boolean);
      const known = p.includes("sessions") ? SESSION_EXPORT_COLUMNS : TAMPER_EXPORT_COLUMNS;
      state.exports.push(`${p}?columns=${cols.join(",")}`);
      if (cols.some((c) => !known.includes(c))) return json(route, { error: "unknown_column" }, 400);
      return route.fulfill({ status: 200, contentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", body: "x" });
    }
    if (p === "/v1/endpoint-decisions/tamper") {
      return json(route, {
        note: "Tamper is measured from what each device reports.",
        items: [
          {
            identityId: "i1",
            device,
            findings: 1,
            files: [{ file: "claude-code/managed-settings.json", status: "changed", finding: true, state: "present", lastSeenAt: "2026-11-21T00:00:00Z", bundleMatch: "none" }],
          },
        ],
        ...page1,
        total: 1,
      });
    }
    if (p === "/v1/managed-settings/drift") {
      state.driftQueries.push(url.search);
      return json(route, {
        latestBundle: { id: "b1", createdAt: "2026-11-20T00:00:00Z" },
        gatewayHost: "gw.example.test",
        summary: { driftServers: 0, devices: 0, complete: false },
        coverage: [
          { vendor: "claude-code", status: "collected", driftServers: 0 },
          { vendor: "cursor", status: "not_collected", driftServers: null },
        ],
        collectionEnabled: true,
        coverageNote: "Not fully measured: cursor.",
        items: [],
        nextCursor: null,
      });
    }
    return json(route, {});
  });
  return state;
}

test.describe("ADR-0310: endpoint decisions and managed-settings drift", () => {
  test("coding sessions: flags a bypass, never calls an unreported mode safe, filters and exports", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/endpoint-decisions");
    await expect(page.getByRole("heading", { name: "Endpoint decisions" })).toBeVisible();
    await expect(page.getByText("Permission bypass", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("Not reported")).toBeVisible();
    await expectAxeClean(page, "endpoint decisions sessions");
    await page.getByRole("combobox", { name: "Permission bypass" }).selectOption("true");
    await expect.poll(() => state.sessionQueries.some((q) => q.includes("bypass=true"))).toBe(true);
    await page.getByRole("button", { name: /download excel/i }).click();
    await expect.poll(() => state.exports.length).toBeGreaterThan(0);
    await expect(page.getByRole("alert")).toHaveCount(0);
  });

  test("managed files: shows the finding and exports with the visible columns", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/endpoint-decisions");
    await page.getByRole("tab", { name: "Managed files" }).click();
    await expect(page.getByText("1 finding")).toBeVisible();
    await expect(page.getByText("Changed", { exact: true })).toBeVisible();
    await expectAxeClean(page, "endpoint decisions managed files");
    await page.getByRole("button", { name: /download excel/i }).click();
    await expect.poll(() => state.exports.some((e) => e.includes("tamper"))).toBe(true);
    await expect(page.getByRole("alert")).toHaveCount(0);
  });

  test("drift: an unmeasured tool reads Unknown and the headline does not claim no drift", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/managed-settings-drift");
    await expect(page.getByRole("heading", { name: "Managed-settings drift" })).toBeVisible();
    await expect(page.getByText("Unknown", { exact: true })).toBeVisible();
    await expect(page.getByTestId("drift-headline")).toContainText("not fully measured");
    await expect(page.getByTestId("drift-headline")).not.toContainText("No drift found on any device");
    await expectAxeClean(page, "managed-settings drift");
    await page.getByRole("combobox", { name: "Tool" }).selectOption("cursor");
    await expect.poll(() => state.driftQueries.some((q) => q.includes("vendor=cursor"))).toBe(true);
  });
});
