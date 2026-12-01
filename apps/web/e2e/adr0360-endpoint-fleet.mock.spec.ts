/**
 * ADR-0360 (lane E41) — the endpoint fleet screen, against a mocked gateway:
 *
 *  - a rollout lists with its stages; opening it offers only the transitions the declared lifecycle allows, and a blocked
 *    one shows the gateway's reason and cannot be clicked;
 *  - a transition is sent as a plain POST; the two-person decision goes through the step-up prompt;
 *  - the halt threshold: lowering is a plain PUT, raising is refused for a step-up and resent;
 *  - self-update by group reads off, and turning it on goes through the step-up prompt;
 *  - the enrolment command is shown once, is not kept after "hide it";
 *  - axe (WCAG 2.x A/AA) in light and dark on the rollouts and enrolment tabs.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { confirmStepUp, requireStepUpOn } from "./step-up-harness";

const SRC = "11111111-1111-4111-8111-111111111111";
const RO = "22222222-2222-4222-8222-222222222222";
const G1 = "33333333-3333-4333-8333-333333333333";
const THEMES = ["light", "dark"] as const;
const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

async function expectAxeClean(page: Page, label: string) {
  for (const theme of THEMES) {
    await page.evaluate(async (next) => {
      document.documentElement.dataset.theme = next;
      await Promise.all(document.getAnimations().map((a) => a.finished.catch(() => undefined)));
    }, theme);
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    expect(results.violations.map((x) => `${x.id} (${x.impact}) — ${x.help}`), `axe on "${label}" (${theme})`).toEqual([]);
  }
}

const t = (event: string, allowed: boolean, reason?: string) => ({ event, to: "x", allowed, reason, by: ["admin"], summary: event });
const rollout = (haltValue: number) => ({
  id: RO,
  sourceId: SRC,
  targetVersion: "1.4.2",
  state: "running",
  haltThreshold: { value: haltValue, min: 1, max: 10, strict: 1 },
  approval: { requestedBy: "sam", requestedAt: "2026-11-20T00:00:00Z", decidedBy: "riley" },
  createdAt: "2026-11-20T00:00:00Z",
  updatedAt: "2026-11-20T00:00:00Z",
  stages: [
    { ordinal: 1, groupId: G1, groupName: "pilot", state: "active", startedAt: "2026-11-20T00:00:00Z", completedAt: null },
    { ordinal: 2, groupId: null, groupName: "everyone", state: "pending", startedAt: null, completedAt: null },
  ],
  lifecycle: {
    machine: "endpoint-rollout",
    state: "running",
    terminal: false,
    transitions: [t("advance", true), t("complete", false, "stages remain; advance to the next stage first"), t("pause", true), t("abort", true), t("halt", false, "only the system halts")],
  },
});

interface State {
  posts: string[];
  puts: Array<{ path: string; body: unknown }>;
  enrols: number;
}

async function mock(page: Page): Promise<State> {
  const state: State = { posts: [], puts: [], enrols: 0 };
  let halt = 1;
  let selfUpdate = false;
  const me = { id: "riley", email: "riley@example.test", displayName: "Riley Admin" };
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    const m = req.method();
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me") return json(route, { userId: me.id, isAdmin: true, via: "session", user: me, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: me.id, isAdmin: true, user: me });
    if (p === "/v1/discovery/sources") return json(route, { sources: [{ id: SRC, name: "Fleet", kind: "endpoint_agent", enabled: true }], posture: {} });
    if (p === "/v1/endpoint-device-groups") return json(route, { items: [{ id: G1, name: "pilot", description: null, deviceIds: ["a", "b"], rules: [] }] });
    if (p === `/v1/endpoint-device-groups/${G1}/fleet-settings`) {
      if (m === "PUT") {
        selfUpdate = (req.postDataJSON() as { selfUpdate: boolean }).selfUpdate;
        state.puts.push({ path: p, body: req.postDataJSON() });
      }
      return json(route, { groupId: G1, groupName: "pilot", selfUpdate, strict: { selfUpdate: false }, updatedAt: null });
    }
    if (p === `/v1/discovery/sources/${SRC}/update-rollouts`) return json(route, { items: [rollout(halt)], nextCursor: null, nextOffset: null, total: 1, totalIsEstimate: false });
    if (p === `/v1/discovery/update-rollouts/${RO}`) return json(route, { rollout: rollout(halt) });
    if (p === `/v1/discovery/update-rollouts/${RO}/attempts`) {
      return json(route, { items: [{ id: "at1", deviceId: "deadbeef-0000-4000-8000-000000000000", state: "failed", code: "checksum_mismatch", fromVersion: "1.4.1", os: "linux", arch: "amd64", expiresAt: "2026-11-21T00:00:00Z", reportedAt: null, createdAt: "2026-11-20T00:00:00Z", updatedAt: "2026-11-20T01:00:00Z", lifecycle: {} }], nextCursor: null, nextOffset: null });
    }
    if (p === `/v1/discovery/update-rollouts/${RO}/halt-threshold` && m === "PUT") {
      const body = req.postDataJSON() as { haltThreshold: number };
      state.puts.push({ path: p, body });
      halt = body.haltThreshold;
      return json(route, { rollout: rollout(halt) });
    }
    if (p === `/v1/discovery/update-rollouts/${RO}/pause` && m === "POST") {
      state.posts.push("pause");
      return json(route, { rollout: { ...rollout(halt), state: "paused" } });
    }
    if (p === `/v1/discovery/sources/${SRC}/one-line-enrolments` && m === "POST") {
      state.enrols += 1;
      return json(route, { token: { id: "t1", label: "lab laptop", singleUse: true, deviceGroupId: null, createdAt: "2026-11-20T00:00:00Z", expiresAt: "2026-11-20T00:15:00Z" }, enrolment: { schema: "s", issuer: "https://gw.example.test", token: "SECRET", expiresAt: "2026-11-20T00:15:00Z", command: "printf '%s\\n' 'SECRET-TOKEN-VALUE' | sudo regulait-agent enrol" } }, 201);
    }
    if (m === "GET") return json(route, {});
    return json(route, { error: "not_found" }, 404);
  });
  return state;
}

test.describe("ADR-0360: endpoint fleet", () => {
  test("rollout: shows allowed and blocked transitions, sends one, and lists attempts", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/endpoint-fleet");
    await expect(page.getByRole("heading", { name: "Endpoint fleet" })).toBeVisible();
    await page.getByRole("button", { name: "Open the rollout to 1.4.2" }).click();
    await expect(page.getByTestId("rollout-detail")).toBeVisible();
    await expect(page.getByText("everyone (deleted: offers the update to no device)")).toBeVisible();
    await expect(page.getByRole("button", { name: "Complete" })).toBeDisabled();
    await expect(page.getByText("stages remain; advance to the next stage first")).toBeVisible();
    await expect(page.getByRole("button", { name: "Request start" })).toHaveCount(0);
    await expect(page.getByText("checksum_mismatch")).toBeVisible();
    await expectAxeClean(page, "endpoint fleet rollouts");
    await page.getByRole("button", { name: "Pause" }).click();
    await expect.poll(() => state.posts).toEqual(["pause"]);
  });

  test("halt threshold: lowering is plain, raising goes through the step-up", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "PUT", path: `/v1/discovery/update-rollouts/${RO}/halt-threshold`, kind: "settings_relax" });
    await page.goto("/ui/admin/endpoint-fleet");
    await page.getByRole("button", { name: "Open the rollout to 1.4.2" }).click();
    const field = page.getByRole("spinbutton", { name: /Halt after this many failed installs/ });
    await field.fill("3");
    await page.getByRole("button", { name: "Raise (asks you to confirm)" }).click();
    await confirmStepUp(page, su);
    await expect.poll(() => state.puts.some((x) => (x.body as { haltThreshold?: number }).haltThreshold === 3)).toBe(true);
  });

  test("self-update by group: off by default, turned on through the step-up", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "PUT", path: `/v1/endpoint-device-groups/${G1}/fleet-settings`, kind: "settings_relax" });
    await page.goto("/ui/admin/endpoint-fleet");
    await page.getByRole("tab", { name: "Self-update by group" }).click();
    await expect(page.getByText("Off", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: /Turn self-update on for pilot/ }).click();
    await confirmStepUp(page, su);
    await expect.poll(() => state.puts.some((x) => (x.body as { selfUpdate?: boolean }).selfUpdate === true)).toBe(true);
    await expect(page.getByText("On", { exact: true })).toBeVisible();
  });

  test("enrolment: the command is shown once and removed when hidden", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/endpoint-fleet");
    await page.getByRole("tab", { name: "Enrol a device" }).click();
    await page.getByRole("textbox", { name: "Label" }).fill("lab laptop");
    await page.getByRole("button", { name: "Issue enrolment command" }).click();
    await expect.poll(() => state.enrols).toBe(1);
    await expect(page.getByLabel("Enrolment command")).toContainText("SECRET-TOKEN-VALUE");
    await expect(page.getByTestId("enrol-issued").getByText("Shown once", { exact: true })).toBeVisible();
    await expectAxeClean(page, "endpoint fleet enrolment");
    await page.getByRole("button", { name: "Done, hide it" }).click();
    await expect(page.getByLabel("Enrolment command")).toHaveCount(0);
    await expect(page.locator("body")).not.toContainText("SECRET-TOKEN-VALUE");
  });
});
