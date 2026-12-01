/**
 * ADR-0353 — the OpenAPI tool source screens, against a mocked gateway:
 *
 *  - the list shows each source with its operations by state and flags the ones that need review;
 *  - the import form is checked in the browser first (name, address, document), then sent as one POST; skipped
 *    operations are listed with their reasons before the review page opens;
 *  - the review page offers every event and disables the ones the lifecycle does not allow, with the reason;
 *  - approve names the digest of the definition shown, is confirmed, then goes through the step-up prompt and is
 *    resent once, unchanged; reject takes a reason; a drifted operation shows approved and new side by side;
 *  - re-import says what moved;
 *  - axe (WCAG 2.x A/AA) in light and dark on both pages.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { confirmStepUp, requireStepUpOn } from "./step-up-harness";

const SRC = "11111111-1111-4111-8111-111111111111";
const NEW_SRC = "22222222-2222-4222-8222-222222222222";
const OP_STAGED = "33333333-3333-4333-8333-333333333333";
const OP_DRIFT = "44444444-4444-4444-8444-444444444444";
const OP_LIVE = "55555555-5555-4555-8555-555555555555";
const D_STAGED = "a".repeat(64);
const D_NEW = "b".repeat(64);
const D_OLD = "c".repeat(64);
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

const def = (name: string, method: string, path: string, description: string) => ({
  tool: { name, description, inputSchema: { type: "object", properties: { id: { type: "string" } } } },
  request: { method, path, mapper: [{ inputKey: "id", type: "path", key: "id" }] },
});
const lifecycle = (allowed: string[]) => ({
  transitions: ["approve", "reject", "revoke"].map((event) => ({ event, to: "x", allowed: allowed.includes(event), ...(allowed.includes(event) ? {} : { reason: `${event} is not allowed from this state` }) })),
});
const operations = [
  { id: OP_STAGED, operationKey: "GET /orders/{id}", toolName: "getOrder", state: "staged", served: false, allowedEvents: ["approve", "reject"], lifecycle: lifecycle(["approve", "reject"]), importedDigest: D_STAGED, approvedDigest: null, imported: def("getOrder", "GET", "/orders/{id}", "Get one order"), approved: null, decidedAt: null, stateChangedAt: "2026-11-30T00:00:00Z" },
  { id: OP_DRIFT, operationKey: "DELETE /orders/{id}", toolName: "deleteOrder", state: "drifted", served: false, allowedEvents: ["approve", "reject"], lifecycle: lifecycle(["approve", "reject"]), importedDigest: D_NEW, approvedDigest: D_OLD, imported: def("deleteOrder", "DELETE", "/orders/{id}", "Delete an order permanently"), approved: def("deleteOrder", "DELETE", "/orders/{id}", "Delete a draft order"), decidedAt: null, stateChangedAt: "2026-11-30T00:00:00Z" },
  { id: OP_LIVE, operationKey: "GET /orders", toolName: "listOrders", state: "approved", served: true, allowedEvents: ["revoke"], lifecycle: lifecycle(["revoke"]), importedDigest: D_OLD, approvedDigest: D_OLD, imported: def("listOrders", "GET", "/orders", "List orders"), approved: def("listOrders", "GET", "/orders", "List orders"), decidedAt: "2026-11-29T00:00:00Z", stateChangedAt: "2026-11-29T00:00:00Z" },
];

interface State {
  imports: unknown[];
  decisions: Array<{ id: string; event: string; body: unknown }>;
  reimports: unknown[];
}

async function mock(page: Page): Promise<State> {
  const state: State = { imports: [], decisions: [], reimports: [] };
  const me = { id: "riley", email: "riley@example.test", displayName: "Riley Admin" };
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    const m = req.method();
    if (p === "/auth/me") return json(route, { userId: me.id, isAdmin: true, via: "session", user: me, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: me.id, isAdmin: true, user: me });
    if (p === "/v1/openapi-tool-sources" && m === "GET") {
      return json(route, { sources: [{ id: SRC, serverId: "s1", serverName: "orders-api", baseUrl: "https://api.example.com", sourceKind: "openapi", specTitle: "Orders", specVersion: "1.2.0", importedAt: "2026-11-30T00:00:00Z", operationsByState: { staged: 1, drifted: 1, approved: 1 } }], hasMore: false });
    }
    if (p === "/v1/openapi-tool-sources" && m === "POST") {
      state.imports.push(req.postDataJSON());
      return json(route, { id: NEW_SRC, serverId: "s2", baseUrl: "https://api.example.com", sourceKind: "openapi", specTitle: "Orders", specVersion: "1.2.0", importedAt: "2026-12-01T00:00:00Z", operations: [operations[0]], skipped: [{ operationKey: "POST /upload", reason: "multipart bodies are not supported" }] }, 201);
    }
    if ((p === `/v1/openapi-tool-sources/${SRC}` || p === `/v1/openapi-tool-sources/${NEW_SRC}`) && m === "GET") {
      return json(route, { id: p.endsWith(SRC) ? SRC : NEW_SRC, serverId: "s1", baseUrl: "https://api.example.com", sourceKind: "openapi", specTitle: "Orders", specVersion: "1.2.0", importedAt: "2026-11-30T00:00:00Z", operations });
    }
    const dec = p.match(new RegExp(`^/v1/openapi-tool-sources/${SRC}/operations/([0-9a-f-]+)/(approve|reject|revoke)$`));
    if (dec && m === "POST") {
      state.decisions.push({ id: dec[1]!, event: dec[2]!, body: req.postDataJSON() });
      return json(route, { ...operations[0], state: dec[2] === "approve" ? "approved" : "rejected" });
    }
    if (p === `/v1/openapi-tool-sources/${SRC}/reimport` && m === "POST") {
      state.reimports.push(req.postDataJSON());
      return json(route, { sourceId: SRC, transitions: [{ operationKey: "DELETE /orders/{id}", event: "drift", from: "approved", to: "drifted" }], unchanged: 2, skipped: [], operations });
    }
    if (m === "GET") return json(route, {});
    return json(route, { error: "not_found" }, 404);
  });
  return state;
}

test.describe("OpenAPI tool sources (ADR-0353)", () => {
  test("lists sources, checks the import form, and shows skipped operations before the review page", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/openapi-tools");
    await expect(page.getByRole("heading", { name: "API tools" })).toBeVisible();
    await expect(page.getByRole("link", { name: "orders-api" })).toBeVisible();
    await expect(page.getByText("Needs review")).toBeVisible();
    await expectAxeClean(page, "API tools list");

    await page.getByRole("button", { name: "Import an API" }).first().click();
    const dialog = page.getByRole("dialog", { name: "Import an API" });
    await dialog.getByRole("textbox", { name: "Name" }).fill("Bad Name");
    await dialog.getByRole("button", { name: "Import and stage for review" }).click();
    await expect(dialog.getByText(/lower-case letters, digits or '-'/)).toBeVisible();
    expect(state.imports).toHaveLength(0);

    await dialog.getByRole("textbox", { name: "Name" }).fill("orders-api-2");
    await dialog.getByRole("textbox", { name: "API address" }).fill("https://api.example.com");
    await dialog.getByRole("textbox", { name: "OpenAPI document" }).fill("openapi: 3.0.0\ninfo: {title: Orders, version: '1'}\npaths: {}");
    await dialog.getByRole("button", { name: "Import and stage for review" }).click();
    await expect(page.getByRole("dialog", { name: "Imported, with some operations skipped" })).toContainText("multipart bodies are not supported");
    expect(state.imports).toEqual([{ name: "orders-api-2", baseUrl: "https://api.example.com", spec: "openapi: 3.0.0\ninfo: {title: Orders, version: '1'}\npaths: {}" }]);
    await page.getByRole("button", { name: "Review the operations" }).click();
    await expect(page).toHaveURL(new RegExp(`/admin/openapi-tools/${NEW_SRC}$`));
  });

  test("reviews operations: disabled events say why, approve goes through step-up, reject takes a reason", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "POST", path: `/v1/openapi-tool-sources/${SRC}/operations/${OP_STAGED}/approve`, kind: "settings_relax" });
    await page.goto(`/ui/admin/openapi-tools/${SRC}`);
    await expect(page.getByRole("heading", { name: "Orders" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Revoke getOrder" })).toHaveAttribute("aria-disabled", "true");
    await expect(page.getByRole("button", { name: "Revoke getOrder" })).toHaveAttribute("title", "revoke is not allowed from this state");
    await expect(page.getByRole("button", { name: "Approve listOrders" })).toHaveAttribute("aria-disabled", "true");

    // a changed operation shows both definitions
    await page.getByRole("row", { name: /deleteOrder/ }).getByRole("button", { name: "Read definition" }).click();
    await expect(page.getByText("Delete a draft order")).toBeVisible();
    await expect(page.getByText("Delete an order permanently").first()).toBeVisible();
    await expectAxeClean(page, "API tool source");

    await page.getByRole("button", { name: "Approve getOrder" }).click();
    const dialog = page.getByRole("dialog", { name: "Approve getOrder?" });
    await expect(dialog).toContainText(D_STAGED.slice(0, 12));
    await dialog.getByRole("button", { name: "Approve and serve" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    // the step-up harness answers the first attempt; the mock gateway sees only the resend, with the digest shown
    expect(state.decisions).toEqual([{ id: OP_STAGED, event: "approve", body: { definitionDigest: D_STAGED } }]);

    await page.getByRole("button", { name: "Reject getOrder" }).click();
    const reject = page.getByRole("dialog", { name: "Reject getOrder?" });
    await reject.getByRole("button", { name: "Reject" }).click();
    await expect(reject.getByText(/reason is required/i)).toBeVisible();
    await reject.getByRole("textbox").fill("Not needed by any agent");
    await reject.getByRole("button", { name: "Reject" }).click();
    await expect.poll(() => state.decisions.some((d) => d.event === "reject")).toBe(true);
    expect(state.decisions.find((d) => d.event === "reject")?.body).toEqual({ reason: "Not needed by any agent" });
  });

  test("re-imports and says what moved", async ({ page }) => {
    const state = await mock(page);
    await page.goto(`/ui/admin/openapi-tools/${SRC}`);
    await page.getByRole("button", { name: "Re-import" }).click();
    const dialog = page.getByRole("dialog", { name: "Re-import this API" });
    await dialog.getByRole("button", { name: "Re-import" }).click();
    await expect(dialog.getByText("Paste or choose an OpenAPI document.")).toBeVisible();
    await dialog.getByRole("textbox", { name: "OpenAPI document" }).fill("openapi: 3.0.0");
    await dialog.getByRole("button", { name: "Re-import" }).click();
    await expect(page.getByRole("dialog", { name: "Re-import finished" })).toContainText("1 approved operation changed and is withheld until approved again.");
    expect(state.reimports).toEqual([{ spec: "openapi: 3.0.0" }]);
  });
});
