/**
 * ADR-0358 (lane E39): the CMDB connector screen against a mocked gateway:
 *  - a connector is created disabled and export-only, and refuses a non-https address before any call;
 *  - storing a credential and enabling are each confirmed (step-up) and resent once;
 *  - revoking the credential is confirmed, calls DELETE once, and disables the connector;
 *  - moving the instance warns that the credential is revoked; the runs and exported items load with their owners;
 *  - axe in light and dark.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { confirmStepUp, requireStepUpOn } from "./step-up-harness";

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

const ID = "11111111-1111-4111-8111-111111111111";
const ISO = "2026-12-01T00:00:00.000Z";
const CLASSES = { agent: "cmdb_ci_appl", mcp_server: "cmdb_ci_appl", model: "cmdb_ci_appl", endpoint: "cmdb_ci_appl" };

interface Captured {
  creates: Array<Record<string, unknown>>;
  credentialPuts: Array<Record<string, unknown>>;
  enabledPuts: Array<Record<string, unknown>>;
  configPuts: Array<Record<string, unknown>>;
  deletes: number;
}

async function mockApi(page: Page, seed: { created: boolean; credential?: boolean; enabled?: boolean } = { created: true }): Promise<Captured> {
  const cap: Captured = { creates: [], credentialPuts: [], enabledPuts: [], configPuts: [], deletes: 0 };
  const me = { userId: "u-admin", isAdmin: true, user: { id: "u-admin", email: "avery@example.test", displayName: "Avery Admin" } };
  const state = { exists: seed.created, credential: seed.credential ?? false, enabled: seed.enabled ?? false, instanceUrl: "https://acme.service-now.com" };
  const view = () => ({
    id: ID,
    name: "acme",
    kind: "servicenow",
    instanceUrl: state.instanceUrl,
    sourceName: "RegulAIt",
    ciClasses: CLASSES,
    enabled: state.enabled,
    readBackOwnership: false,
    credential: state.credential ? { id: "22222222-2222-4222-8222-222222222222", username: "svc-regulait", createdAt: ISO } : null,
    posture: { exportOnly: true, airGapped: false, egressAllowed: true, canRun: state.enabled && state.credential, setup: ["add acme.service-now.com to the egress allow-list"] },
    lastRun: null,
    createdAt: ISO,
    updatedAt: ISO,
  });
  await page.route("**/*", async (route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    const m = req.method();
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me") return json(route, { ...me, via: "session", mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, me);
    if (p === "/v1/cmdb/connectors" && m === "GET") return json(route, { connectors: state.exists ? [view()] : [] });
    if (p === "/v1/cmdb/connectors" && m === "POST") {
      cap.creates.push(req.postDataJSON() as Record<string, unknown>);
      state.exists = true;
      return json(route, { connector: view() }, 201);
    }
    if (p === `/v1/cmdb/connectors/${ID}/credential` && m === "PUT") {
      cap.credentialPuts.push(req.postDataJSON() as Record<string, unknown>);
      state.credential = true;
      return json(route, { connector: view() });
    }
    if (p === `/v1/cmdb/connectors/${ID}/credential` && m === "DELETE") {
      cap.deletes += 1;
      state.credential = false;
      state.enabled = false;
      return json(route, { revoked: "22222222-2222-4222-8222-222222222222" });
    }
    if (p === `/v1/cmdb/connectors/${ID}/enabled` && m === "PUT") {
      const body = req.postDataJSON() as { enabled: boolean };
      cap.enabledPuts.push(body as unknown as Record<string, unknown>);
      state.enabled = body.enabled;
      return json(route, { connector: view() });
    }
    if (p === `/v1/cmdb/connectors/${ID}/config` && m === "PUT") {
      cap.configPuts.push(req.postDataJSON() as Record<string, unknown>);
      return json(route, { connector: view() });
    }
    if (p === `/v1/cmdb/connectors/${ID}/runs`) {
      return json(route, { items: [{ id: "r1", trigger: "manual", status: "succeeded", errorCode: null, startedAt: ISO, finishedAt: ISO, itemsExamined: 10, itemsPushed: 6, itemsUnchanged: 3, itemsFailed: 1, ownershipRead: 0 }], nextOffset: null });
    }
    if (p === `/v1/cmdb/connectors/${ID}/links`) {
      return json(route, {
        items: [{ assetKind: "agent", sourceKey: "code-assistant", ci: { class: "cmdb_ci_appl", sysId: "abcdef0123456789" }, lastPushedAt: ISO, cmdbOwnership: { email: "owner@example.test", matchedUserId: null, readAt: ISO } }],
        nextOffset: null,
      });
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

test.describe("E39: CMDB connectors", () => {
  test("creating refuses a non-https address before any call, then creates disabled and export-only", async ({ page }) => {
    const cap = await mockApi(page, { created: false });
    await page.goto("/ui/admin/cmdb");
    await expect(page.getByText("No CMDB connector yet")).toBeVisible();
    await expectAxeClean(page, "empty list");
    await page.getByRole("textbox", { name: "Name", exact: true }).fill("acme");
    await page.getByRole("textbox", { name: "Instance address" }).first().fill("http://acme.service-now.com");
    await page.getByRole("button", { name: "Add connector" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "https" })).toBeVisible();
    expect(cap.creates).toHaveLength(0);
    await page.getByRole("textbox", { name: "Instance address" }).first().fill("https://acme.service-now.com");
    await page.getByRole("button", { name: "Add connector" }).click();
    await expect(page.getByText("Disabled").first()).toBeVisible();
    expect(cap.creates).toHaveLength(1);
    expect(cap.creates[0]).toMatchObject({ name: "acme", kind: "servicenow", instanceUrl: "https://acme.service-now.com" });
    await expect(page.getByText("Export only").first()).toBeVisible();
  });

  test("storing a credential and enabling are each confirmed and resent once", async ({ page }) => {
    const cap = await mockApi(page);
    const cred = await requireStepUpOn(page, { method: "PUT", path: `/v1/cmdb/connectors/${ID}/credential`, kind: "settings_relax" });
    await page.goto(`/ui/admin/cmdb?connector=${ID}`);
    await expect(page.getByRole("button", { name: "Enable connector" })).toBeDisabled();
    await page.getByLabel("User name").fill("svc-regulait");
    await page.getByLabel("Password").fill("s3cret-value");
    await page.getByLabel("Reason (audited)").last().fill("initial credential");
    await page.getByRole("button", { name: "Store credential" }).click();
    await confirmStepUp(page);
    await cred.expectResentOnce();
    expect(cap.credentialPuts).toEqual([{ username: "svc-regulait", password: "s3cret-value", replacesCredentialId: null, reason: "initial credential" }]);
    // the secret is not shown back
    await expect(page.getByText("s3cret-value")).toHaveCount(0);
    await expect(page.getByText("svc-regulait").first()).toBeVisible();
    await expectAxeClean(page, "overview with credential");
  });

  test("enabling asks to confirm it's you and resends once", async ({ page }) => {
    const cap = await mockApi(page, { created: true, credential: true });
    const su = await requireStepUpOn(page, { method: "PUT", path: `/v1/cmdb/connectors/${ID}/enabled`, kind: "settings_relax" });
    await page.goto(`/ui/admin/cmdb?connector=${ID}`);
    await page.getByLabel("Reason (audited)").first().fill("go live");
    await page.getByRole("button", { name: "Enable connector" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    expect(cap.enabledPuts).toEqual([{ enabled: true, reason: "go live" }]);
    await expect(page.getByRole("button", { name: "Disable connector" })).toBeVisible();
  });

  test("revoking the credential is confirmed, calls DELETE once and disables the connector", async ({ page }) => {
    const cap = await mockApi(page, { created: true, credential: true, enabled: true });
    await page.goto(`/ui/admin/cmdb?connector=${ID}`);
    await page.getByRole("button", { name: "Revoke credential" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("destroyed");
    expect(cap.deletes).toBe(0);
    await dialog.getByRole("button", { name: "Revoke credential" }).click();
    await expect.poll(() => cap.deletes).toBe(1);
    await expect(page.getByRole("button", { name: "Enable connector" })).toBeDisabled();
  });

  test("moving the instance warns and is confirmed; runs and exported items load", async ({ page }) => {
    const cap = await mockApi(page, { created: true, credential: true });
    const su = await requireStepUpOn(page, { method: "PUT", path: `/v1/cmdb/connectors/${ID}/config`, kind: "settings_relax", when: (b) => (b as { readBackOwnership?: boolean }).readBackOwnership === true });
    await page.goto(`/ui/admin/cmdb?connector=${ID}&tab=config`);
    await page.getByRole("textbox", { name: "Instance address" }).last().fill("https://other.service-now.com");
    await expect(page.getByText("revokes its credential")).toBeVisible();
    await page.getByRole("textbox", { name: "Reason (audited)" }).fill("new instance");
    await page.getByRole("button", { name: "Save configuration" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Move the connector" }).click();
    await expect.poll(() => cap.configPuts.length).toBe(1);
    expect(cap.configPuts[0]).toEqual({ reason: "new instance", instanceUrl: "https://other.service-now.com" });
    void su;
    await expectAxeClean(page, "configuration");
    await page.goto(`/ui/admin/cmdb?connector=${ID}&tab=runs`);
    await expect(page.getByRole("table").last()).toContainText("6 sent, 3 unchanged, 1 failed of 10");
    await page.goto(`/ui/admin/cmdb?connector=${ID}&tab=links`);
    await expect(page.getByRole("table").last()).toContainText("owner@example.test");
    await expect(page.getByRole("table").last()).toContainText("no matching user");
    await expectAxeClean(page, "exported items");
  });
});
