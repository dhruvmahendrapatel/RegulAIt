/**
 * ADR-0361 slice 3 — the conversation-deletion screen, against a mocked gateway:
 *
 *  - the switch: turning deletion on asks for a reason, then the step-up, and resends the same request once;
 *  - the list of deletions with each state in words; a drawer shows what may happen next from the gateway's lifecycle,
 *    with the reason when a step is not allowed;
 *  - running an approved deletion is confirmed first, then goes through the step-up; the requester only;
 *  - a deletion whose result is unknown is settled; a pending one is withdrawn with a reason;
 *  - a deletion is requested from an interaction's drawer, with an approver other than the requester;
 *  - axe (WCAG 2.x A/AA) in light and dark.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { confirmStepUp, requireStepUpOn } from "./step-up-harness";

const C2 = "22222222-2222-4222-8222-222222222222";
const R_PENDING = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const R_APPROVED = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const R_UNKNOWN = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const INTERACTION = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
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

const t = (event: string, to: string, allowed: boolean, summary: string, reason?: string) => ({ event, to, allowed, by: [], summary, ...(reason ? { reason } : {}) });
const lifecycle = (state: string, terminal: boolean, allowed: { execute?: boolean; cancel?: boolean; succeed?: boolean }) => ({
  machine: "ai_saas_remediation",
  state,
  terminal,
  transitions: [
    t("execute", "executing", allowed.execute === true, "The requester ran it with a fresh step-up.", allowed.execute ? undefined : "waiting for approval"),
    t("cancel", "cancelled", allowed.cancel === true, "The requester or an admin withdrew it.", allowed.cancel ? undefined : `the action is ${state}`),
    t("succeed", "succeeded", allowed.succeed === true, "The vendor confirmed the conversation is deleted.", allowed.succeed ? undefined : `the action is ${state}`),
  ],
});
const row = (id: string, status: string, life: ReturnType<typeof lifecycle>, extra: Record<string, unknown> = {}) => ({
  id,
  connectorId: C2,
  interactionId: INTERACTION,
  action: "delete_conversation",
  conversationRef: `${id.slice(0, 8)}-conversation-ref`,
  status,
  approvalId: "appr-1",
  requestedBy: "riley",
  outcomeCode: null,
  vendorStatus: null,
  createdAt: "2026-12-01T08:00:00Z",
  updatedAt: "2026-12-01T08:05:00Z",
  finishedAt: null,
  lifecycle: life,
  ...extra,
});

interface State {
  switchWrites: unknown[];
  executes: number;
  settles: number;
  cancels: unknown[];
  requests: unknown[];
}

async function mock(page: Page): Promise<State> {
  const state: State = { switchWrites: [], executes: 0, settles: 0, cancels: [], requests: [] };
  const policy = { enabled: true, contentCapture: "none", remediationEnabled: false, deployMode: "hosted", airGapped: false };
  const rows: Record<string, ReturnType<typeof row>> = {
    [R_PENDING]: row(R_PENDING, "requested", lifecycle("requested", false, { cancel: true })),
    [R_APPROVED]: row(R_APPROVED, "approved", lifecycle("approved", false, { execute: true, cancel: true })),
    [R_UNKNOWN]: row(R_UNKNOWN, "unknown", lifecycle("unknown", false, { succeed: true }), { outcomeCode: "outcome_unknown" }),
  };
  const catalogue = [{ vendor: "chatgpt_enterprise", label: "Acme Chat Suite (compliance export)", hosts: ["api.example.test"], permissions: ["read"], scopeCheck: "no probe", scopeVerifiable: false, remediation: "delete", docs: "https://example.test/d", built: true }];
  const connectors = [
    { id: C2, vendor: "chatgpt_enterprise", name: "Fabrikam workspace", enabled: true, config: { principal: "workspace", principalId: "ws-1", backfillDays: 7 }, complianceTags: [], monitoredThrough: null, credential: { id: "cred-2", scopePosture: "read_only", storedAt: "2026-11-28T09:00:00Z", verifiedAt: null }, remediation: "delete", createdAt: "2026-11-28T09:00:00Z" },
  ];
  const me = { id: "riley", email: "riley@example.test", displayName: "Riley Admin" };
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    const m = req.method();
    if (p === "/auth/me") return json(route, { userId: me.id, isAdmin: true, via: "session", user: me, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: me.id, isAdmin: true, user: me });
    if (p === "/v1/users") return json(route, { users: [{ id: "riley", email: me.email, displayName: me.displayName, isAdmin: true, disabledAt: null }, { id: "sam", email: "sam@example.test", displayName: "Sam Approver", isAdmin: true, disabledAt: null }] });
    if (p === "/v1/ai-saas-monitoring" && m === "GET") return json(route, { policy, statement: "Read-only.", catalogue, connectors });
    if (p === "/v1/ai-saas-monitoring/remediation" && m === "PUT") {
      const body = req.postDataJSON() as { enabled: boolean };
      state.switchWrites.push(body);
      policy.remediationEnabled = body.enabled;
      return json(route, { remediation: { enabled: body.enabled } });
    }
    if (p === "/v1/ai-saas-monitoring/remediations" && m === "GET") return json(route, { remediations: Object.values(rows), machine: {}, nextBefore: null });
    if (p === "/v1/ai-saas-monitoring/remediations" && m === "POST") {
      state.requests.push(req.postDataJSON());
      return json(route, { remediation: rows[R_PENDING], status: "pending_approval" }, 202);
    }
    const one = p.match(/^\/v1\/ai-saas-monitoring\/remediations\/([0-9a-f-]{36})(\/(execute|settle|cancel))?$/);
    if (one) {
      const r = rows[one[1]!]!;
      if (!one[3] && m === "GET") return json(route, { remediation: r });
      if (one[3] === "execute") {
        state.executes += 1;
        Object.assign(r, { status: "succeeded", outcomeCode: "deleted", lifecycle: lifecycle("succeeded", true, {}) });
        return json(route, { remediation: r });
      }
      if (one[3] === "settle") {
        state.settles += 1;
        Object.assign(r, { status: "succeeded", outcomeCode: "verified_absent", lifecycle: lifecycle("succeeded", true, {}) });
        return json(route, { remediation: r, settled: true });
      }
      if (one[3] === "cancel") {
        state.cancels.push(req.postDataJSON());
        Object.assign(r, { status: "cancelled", outcomeCode: "withdrawn", lifecycle: lifecycle("cancelled", true, {}) });
        return json(route, { remediation: r });
      }
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C2}/runs`) return json(route, { runs: [], nextBefore: null });
    if (p === `/v1/ai-saas-monitoring/connectors/${C2}/interactions`) {
      return json(route, {
        interactions: [{ id: INTERACTION, vendorInteractionId: "v-1", conversationRef: "conv-abc", kind: "prompt", occurredAt: "2026-12-01T07:00:00Z", actorRef: "user-1", appRef: null, contentSha256: null, contentChars: 10, truncated: false, redactedContent: null, findings: [{ detector: "pii", category: "Payment card", hitCount: 1, action: "warn" }], receivedAt: "2026-12-01T07:01:00Z" }],
        nextBefore: null,
      });
    }
    if (m === "GET") return json(route, {});
    return json(route, { error: "not_found" }, 404);
  });
  return state;
}

test.describe("ADR-0361 slice 3: conversation deletion", () => {
  test("turns deletion on through a reason and the step-up", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "PUT", path: "/v1/ai-saas-monitoring/remediation", kind: "settings_relax" });
    await page.goto("/ui/admin/ai-saas-monitoring/remediation");
    await expect(page.getByRole("heading", { name: "AI SaaS conversation deletion", level: 1 })).toBeVisible();
    await expect(page.getByText("Conversation deletion is off.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Store delete key for Fabrikam workspace" })).toHaveAttribute("aria-disabled", "true");
    await page.getByRole("switch", { name: "Allow conversation deletion" }).click();
    const dialog = page.getByRole("dialog", { name: "Turn conversation deletion on" });
    await dialog.getByRole("textbox", { name: "Reason" }).fill("Legal hold review is done");
    await dialog.getByRole("button", { name: "Turn on" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    expect(state.switchWrites).toEqual([{ enabled: true, reason: "Legal hold review is done" }]);
    await expect(page.getByText("Conversation deletion is on.")).toBeVisible();
  });

  test("lists each deletion in words, and the drawer says what may happen next and why not", async ({ page }) => {
    await mock(page);
    await page.goto("/ui/admin/ai-saas-monitoring/remediation");
    await expect(page.getByText("Waiting for approval").first()).toBeVisible();
    await expect(page.getByText("Approved, not run yet")).toBeVisible();
    await expect(page.getByText("Outcome unknown")).toBeVisible();
    await expectAxeClean(page, "AI SaaS conversation deletion");
    await page.getByRole("button", { name: /^aaaaaaaa/ }).click();
    const drawer = page.getByRole("dialog", { name: /Fabrikam workspace/ });
    await expect(drawer.getByText("Waiting for a different admin to decide it")).toBeVisible();
    await expect(drawer.getByText("waiting for approval", { exact: true })).toBeVisible();
    await expect(drawer.getByRole("button", { name: "Run the deletion" })).toHaveAttribute("aria-disabled", "true");
    await expect(drawer.getByRole("button", { name: "Settle" })).toHaveAttribute("aria-disabled", "true");
    await expectAxeClean(page, "deletion drawer");
  });

  test("runs an approved deletion only after a confirmation and the step-up", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "POST", path: new RegExp(`/remediations/${R_APPROVED}/execute$`), kind: "settings_relax" });
    await page.goto("/ui/admin/ai-saas-monitoring/remediation");
    await page.getByRole("button", { name: /^bbbbbbbb/ }).click();
    const drawer = page.getByRole("dialog", { name: /Fabrikam workspace/ });
    await drawer.getByRole("button", { name: "Run the deletion" }).click();
    const confirm = page.getByRole("dialog", { name: "Delete this conversation at the vendor?" });
    await expect(confirm.getByText(/cannot be undone from here/)).toBeVisible();
    expect(state.executes).toBe(0);
    await confirm.getByRole("button", { name: "Delete conversation" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    expect(state.executes).toBe(1);
    await expect(page.getByText("The vendor deleted the conversation.").first()).toBeVisible();
  });

  test("settles an unknown outcome and withdraws a pending deletion with a reason", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "POST", path: new RegExp(`/remediations/${R_UNKNOWN}/settle$`), kind: "settings_relax" });
    await page.goto("/ui/admin/ai-saas-monitoring/remediation");
    await page.getByRole("button", { name: /^cccccccc/ }).click();
    let drawer = page.getByRole("dialog", { name: /Fabrikam workspace/ });
    await drawer.getByRole("button", { name: "Settle" }).click();
    await page.getByRole("dialog", { name: "Read the vendor to settle this deletion?" }).getByRole("button", { name: "Settle" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    expect(state.settles).toBe(1);
    await expect(page.getByText("Reading the vendor again confirmed the conversation is gone.").first()).toBeVisible();
    await drawer.getByRole("button", { name: /Close/ }).click();

    await page.getByRole("button", { name: /^aaaaaaaa/ }).click();
    drawer = page.getByRole("dialog", { name: /Fabrikam workspace/ });
    await drawer.getByRole("button", { name: "Withdraw" }).click();
    const dialog = page.getByRole("dialog", { name: "Withdraw this deletion" });
    await dialog.getByRole("textbox", { name: "Reason" }).fill("Raised in error");
    await dialog.getByRole("button", { name: "Withdraw" }).click();
    await expect.poll(() => state.cancels).toEqual([{ reason: "Raised in error" }]);
  });

  test("requests a deletion from an interaction, naming an approver other than the requester", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/ai-saas-monitoring/remediation");
    await page.getByRole("switch", { name: "Allow conversation deletion" }).click();
    const sw = page.getByRole("dialog", { name: "Turn conversation deletion on" });
    await sw.getByRole("textbox", { name: "Reason" }).fill("Pilot");
    await sw.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByText("Conversation deletion is on.")).toBeVisible();

    await page.goto(`/ui/admin/ai-saas-monitoring/${C2}`);
    await page.getByRole("button", { name: /Prompt$/ }).click();
    const drawer = page.getByRole("dialog", { name: /Prompt at/ });
    await drawer.getByRole("button", { name: "Request deletion" }).click();
    const dialog = page.getByRole("dialog", { name: "Request a conversation deletion" });
    // the requester is never offered as their own approver
    await expect(dialog.getByRole("option", { name: "Riley Admin" })).toHaveCount(0);
    await dialog.getByRole("combobox", { name: "Approver" }).selectOption({ label: "Sam Approver" });
    await dialog.getByRole("textbox", { name: "Reason" }).fill("Customer asked for erasure");
    await dialog.getByRole("button", { name: "Request deletion" }).click();
    await expect.poll(() => state.requests).toEqual([{ interactionId: INTERACTION, action: "delete_conversation", approverUserId: "sam", reason: "Customer asked for erasure" }]);
    await expect(page.getByText("Deletion requested. It now waits for approval.").first()).toBeVisible();
  });
});
