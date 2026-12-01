/**
 * ADR-0361 — the AI SaaS monitoring screens, against a mocked gateway:
 *
 *  - the policy: turning monitoring on asks for a reason, then the step-up, and resends the same request once; the
 *    air-gapped state says why it cannot be turned on;
 *  - a connector is added switched off after the browser checks the form like the gateway does;
 *  - one connector: its state, the guided setup checklist (a step RegulAIt cannot check is never "done"), the credential
 *    (typed once, attestation required for a vendor with no scope probe), turning on with a step-up, and a run that was
 *    refused says why;
 *  - runs and interactions page with Load more; an interaction opens in a drawer with its counts-only findings;
 *  - axe (WCAG 2.x A/AA) in light and dark on both pages.
 */
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { confirmStepUp, requireStepUpOn } from "./step-up-harness";

const C1 = "11111111-1111-4111-8111-111111111111";
const C2 = "22222222-2222-4222-8222-222222222222";
const TENANT = "33333333-3333-4333-8333-333333333333";
const CLIENT = "44444444-4444-4444-8444-444444444444";
const USER = "55555555-5555-4555-8555-555555555555";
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

const catalogue = [
  {
    vendor: "m365_copilot",
    label: "Microsoft 365 Copilot (Graph interaction export)",
    hosts: ["graph.microsoft.com", "login.microsoftonline.com"],
    permissions: ["AiEnterpriseInteraction.Read.All (application)"],
    scopeCheck: "the issued token's roles must include AiEnterpriseInteraction.Read.All",
    scopeVerifiable: true,
    remediation: "none",
    docs: "https://example.test/docs/m365",
    built: true,
  },
  {
    vendor: "chatgpt_enterprise",
    label: "ChatGPT Enterprise (Compliance Logs Platform)",
    hosts: ["api.chatgpt.com"],
    permissions: ["a workspace Admin key with only the conversation read scope"],
    scopeCheck: "the vendor offers no scope probe: storing the key needs your attestation that it holds only the read scope",
    scopeVerifiable: false,
    remediation: "delete",
    docs: "https://example.test/docs/chat",
    built: true,
  },
];

interface State {
  policyWrites: unknown[];
  creates: unknown[];
  enables: unknown[];
  credentials: unknown[];
  runs: unknown[];
  interactionQueries: string[];
  runQueries: string[];
}

async function mock(page: Page, opts: { airGapped?: boolean; runOutcome?: "refused" | "succeeded"; capture?: boolean } = {}): Promise<State> {
  const state: State = { policyWrites: [], creates: [], enables: [], credentials: [], runs: [], interactionQueries: [], runQueries: [] };
  const policy = { enabled: false, contentCapture: opts.capture ? "redacted" : "none", remediationEnabled: false, deployMode: opts.airGapped ? "air_gapped" : "hosted", airGapped: opts.airGapped === true };
  const connectors: Array<Record<string, unknown>> = [
    {
      id: C1,
      vendor: "m365_copilot",
      name: "Contoso Copilot",
      enabled: false,
      config: { tenantId: TENANT, clientId: CLIENT, users: { mode: "listed", ids: [USER] }, appClasses: [], backfillDays: 7 },
      complianceTags: [],
      monitoredThrough: null,
      credential: { id: "cred-1", scopePosture: "unverified", storedAt: "2026-11-30T09:00:00Z", verifiedAt: null },
      remediation: "none",
      createdAt: "2026-11-29T09:00:00Z",
    },
    {
      id: C2,
      vendor: "chatgpt_enterprise",
      name: "Fabrikam workspace",
      enabled: true,
      config: { principal: "workspace", principalId: "ws-1", backfillDays: 7 },
      complianceTags: [],
      monitoredThrough: "2026-12-01T08:00:00Z",
      credential: { id: "cred-2", scopePosture: "read_only", storedAt: "2026-11-28T09:00:00Z", verifiedAt: null },
      remediation: "delete",
      createdAt: "2026-11-28T09:00:00Z",
    },
  ];
  const me = { id: "riley", email: "riley@example.test", displayName: "Riley Admin" };
  const run = (n: number, status = "succeeded") => ({
    id: `run-${n}`,
    trigger: n % 2 ? "schedule" : "manual",
    status,
    startedAt: `2026-12-01T0${n}:00:00Z`,
    finishedAt: `2026-12-01T0${n}:01:00Z`,
    window: { start: "2026-11-30T00:00:00Z", end: "2026-12-01T00:00:00Z" },
    usersRead: 1,
    pages: 1,
    interactionsSeen: 10,
    interactionsNew: n,
    findingsCreated: 1,
    errorCode: status === "failed" ? "egress_refused" : null,
    errorDetail: status === "failed" ? "graph.microsoft.com is not on the egress allow-list" : null,
  });
  const interaction = (n: number, findings: unknown[]) => ({
    id: `int-${n}`,
    vendorInteractionId: `vendor-${n}`,
    conversationRef: `conv-${n}`,
    kind: n % 2 ? "prompt" : "response",
    occurredAt: `2026-12-01T0${n}:00:00Z`,
    actorRef: USER,
    appRef: "BizChat",
    contentSha256: "ab".repeat(32),
    contentChars: 420,
    truncated: false,
    redactedContent: null,
    findings,
    receivedAt: `2026-12-01T0${n}:05:00Z`,
  });
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    const m = req.method();
    if (p === "/auth/me") return json(route, { userId: me.id, isAdmin: true, via: "session", user: me, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, { userId: me.id, isAdmin: true, user: me });
    if (p === "/v1/compliance/profiles") return json(route, { profiles: [{ id: "p1", tag: "eu-ai-act", status: "active" }] });
    if (p === "/v1/ai-saas-monitoring" && m === "GET") {
      return json(route, { policy, statement: "Read-only monitoring of your own AI SaaS tenants.", catalogue, connectors });
    }
    if (p === "/v1/ai-saas-monitoring/policy" && m === "PUT") {
      const body = req.postDataJSON() as { enabled: boolean; contentCapture: string };
      state.policyWrites.push(body);
      Object.assign(policy, { enabled: body.enabled, contentCapture: body.contentCapture });
      return json(route, { policy: body });
    }
    if (p === "/v1/ai-saas-monitoring/connectors" && m === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      state.creates.push(body);
      const created = { id: "99999999-9999-4999-8999-999999999999", vendor: body.vendor, name: body.name, enabled: false, config: body.config, complianceTags: body.complianceTags, monitoredThrough: null, credential: null, remediation: "none", createdAt: "2026-12-01T10:00:00Z" };
      connectors.push(created);
      return json(route, { connector: created }, 201);
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C1}/enabled` && m === "PUT") {
      state.enables.push(req.postDataJSON());
      connectors[0]!.enabled = true;
      return json(route, { connector: connectors[0] });
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C1}/credential` && m === "PUT") {
      state.credentials.push(req.postDataJSON());
      return json(route, { credential: { id: "cred-3", purpose: "read", scopePosture: "unverified", storedAt: "2026-12-01T10:00:00Z" } }, 200);
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C1}/setup`) {
      return json(route, {
        setup: {
          vendor: "m365_copilot",
          adminConsentUrl: "https://login.example.test/consent",
          next: "admin_consent",
          steps: [
            { id: "register_app", title: "Register an application in your Entra tenant", detail: "Create a single-tenant app registration.", state: "done" },
            { id: "admin_consent", title: "Grant tenant-wide admin consent", detail: "A Global Administrator accepts the consent link.", state: "unknown", link: "https://login.example.test/consent" },
            { id: "egress", title: "Allow the two Microsoft hosts", detail: "Add both hosts to the egress allow-list.", state: "to_do" },
          ],
        },
      });
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C1}/runs` && m === "POST") {
      state.runs.push(req.postDataJSON());
      if (opts.runOutcome === "refused") return json(route, { run: { ...run(5, "refused"), errorCode: "disabled", errorDetail: "the connector is disabled" } }, 409);
      return json(route, { run: run(5) });
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C1}/runs` && m === "GET") {
      state.runQueries.push(url.search);
      return url.searchParams.get("before")
        ? json(route, { runs: [run(1)], nextBefore: null })
        : json(route, { runs: [run(3), run(2, "failed")], nextBefore: "run-2" });
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C1}/interactions` && m === "GET") {
      state.interactionQueries.push(url.search);
      const withFinding = interaction(2, [{ detector: "pii", category: "Payment card", hitCount: 2, action: "warn" }]);
      return json(route, { interactions: url.searchParams.get("withFindings") === "true" ? [withFinding] : [interaction(1, []), withFinding], nextBefore: null });
    }
    if (p === `/v1/ai-saas-monitoring/connectors/${C2}/runs` && m === "GET") return json(route, { runs: [], nextBefore: null });
    if (p === `/v1/ai-saas-monitoring/connectors/${C2}/interactions` && m === "GET") return json(route, { interactions: [], nextBefore: null });
    if (m === "GET") return json(route, {});
    return json(route, { error: "not_found" }, 404);
  });
  return state;
}

test.describe("ADR-0361: AI SaaS monitoring", () => {
  test("lists the policy and connectors, and turns monitoring on through a reason and the step-up", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "PUT", path: "/v1/ai-saas-monitoring/policy", kind: "settings_relax" });
    await page.goto("/ui/admin/ai-saas-monitoring");
    await expect(page.getByRole("heading", { name: "AI SaaS monitoring", level: 1 })).toBeVisible();
    await expect(page.getByRole("cell", { name: /Contoso Copilot/ })).toBeVisible();
    await expect(page.getByText("1 listed user")).toBeVisible();
    await expect(page.getByText("Read-only, verified")).toBeVisible();
    await expect(page.getByText("Monitoring is off, so no connector runs even if it is switched on.")).toBeVisible();
    await expectAxeClean(page, "AI SaaS monitoring");

    await page.getByRole("switch", { name: "Monitor AI SaaS conversations" }).click();
    const dialog = page.getByRole("dialog", { name: "Turn AI SaaS monitoring on" });
    await expect(dialog.getByRole("button", { name: "Save policy" })).toHaveAttribute("aria-disabled", "true");
    await dialog.getByRole("textbox", { name: "Reason" }).fill("Pilot for the legal team");
    await dialog.getByRole("button", { name: "Save policy" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    expect(state.policyWrites).toEqual([{ enabled: true, contentCapture: "none", reason: "Pilot for the legal team" }]);
    await expect(page.getByText("Policy saved").first()).toBeVisible();
  });

  test("says why monitoring cannot be turned on while air-gapped", async ({ page }) => {
    await mock(page, { airGapped: true });
    await page.goto("/ui/admin/ai-saas-monitoring");
    await expect(page.getByText(/air-gapped, so monitoring cannot be turned on/)).toBeVisible();
    await expect(page.getByRole("switch", { name: "Monitor AI SaaS conversations" })).toHaveAttribute("aria-disabled", "true");
  });

  test("adds a connector only once the form passes the browser's checks, and it starts off", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/ai-saas-monitoring");
    await page.getByRole("button", { name: "Add connector" }).first().click();
    const dialog = page.getByRole("dialog", { name: "Add a connector" });
    await dialog.getByRole("combobox", { name: "Vendor" }).selectOption("chatgpt_enterprise");
    await dialog.getByRole("textbox", { name: "Name" }).fill("Fabrikam EU workspace");
    await dialog.getByRole("textbox", { name: "Workspace ID" }).fill("bad id!");
    await dialog.getByRole("textbox", { name: "Reason" }).fill("Second workspace");
    await expect(dialog.getByText(/letters, digits/).first()).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Add connector" })).toHaveAttribute("aria-disabled", "true");
    await dialog.getByRole("textbox", { name: "Workspace ID" }).fill("ws-eu");
    await dialog.getByRole("checkbox", { name: "eu-ai-act" }).check();
    await dialog.getByRole("button", { name: "Add connector" }).click();
    await expect.poll(() => state.creates).toEqual([
      { vendor: "chatgpt_enterprise", name: "Fabrikam EU workspace", config: { principal: "workspace", principalId: "ws-eu", backfillDays: 7 }, complianceTags: ["eu-ai-act"], reason: "Second workspace" },
    ]);
    await expect(page.getByText("Connector added, switched off").first()).toBeVisible();
  });

  test("one connector: checklist, credential, turning on through the step-up, and a refused run says why", async ({ page }) => {
    const state = await mock(page, { runOutcome: "refused" });
    const su = await requireStepUpOn(page, { method: "PUT", path: `/v1/ai-saas-monitoring/connectors/${C1}/enabled`, kind: "settings_relax" });
    await page.goto(`/ui/admin/ai-saas-monitoring/${C1}`);
    await expect(page.getByRole("heading", { name: "Contoso Copilot", level: 1 })).toBeVisible();
    await expect(page.getByText("Stored, read-only not verified")).toBeVisible();

    // the checklist: a step RegulAIt cannot check is "Not checkable yet", never "Done"
    await expect(page.getByText("Register an application in your Entra tenant")).toBeVisible();
    await expect(page.getByText("Not checkable yet")).toBeVisible();
    await expect(page.getByRole("link", { name: "Open the admin consent page (opens in a new tab)" })).toHaveAttribute("rel", /noopener/);

    // runs and interactions
    await expect(page.getByText("A vendor host is not on the egress allow-list")).toBeVisible();
    await page.getByRole("button", { name: "Load more" }).first().click();
    await expect.poll(() => state.runQueries.some((q) => q.includes("before=run-2"))).toBe(true);
    await expect(page.getByText("Payment card × 2")).toBeVisible();
    await expect.poll(() => state.interactionQueries[0]).toContain("withFindings=true");
    await expectAxeClean(page, "AI SaaS connector");

    // an interaction opens in a drawer with counts, never text
    await page.getByRole("button", { name: /Response$/ }).click();
    const drawer = page.getByRole("dialog", { name: /Response at/ });
    await expect(drawer.getByText("No copy was kept.")).toBeVisible();
    await expect(drawer.getByText("Payment card, 2 matches")).toBeVisible();
    await drawer.getByRole("button", { name: /Close/ }).click();

    // turning on: a reason, then the step-up, then the same request once
    await page.getByRole("button", { name: "Turn on" }).click();
    const dialog = page.getByRole("dialog", { name: "Turn this connector on" });
    await dialog.getByRole("textbox", { name: "Reason" }).fill("Credential verified by the Entra admin");
    await dialog.getByRole("button", { name: "Turn on" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    expect(su.attempts[0]!.body).toEqual({ enabled: true, reason: "Credential verified by the Entra admin" });
    await expect(page.getByText("Connector turned on").first()).toBeVisible();

    // run now, refused by the gateway: the sentence names why, not just the status
    await page.getByRole("button", { name: "Run now" }).click();
    await expect(page.getByText("The run did not start: Monitoring or the connector is off.").first()).toBeVisible();
    expect(state.runs).toEqual([{}]);
  });

  test("storing a credential for a vendor with no scope probe needs the read-only attestation, and the secret is typed once", async ({ page }) => {
    const state = await mock(page);
    await page.goto(`/ui/admin/ai-saas-monitoring/${C2}`);
    await expect(page.getByRole("heading", { name: "Fabrikam workspace", level: 1 })).toBeVisible();
    await expect(page.getByText("What this vendor needs")).toBeVisible();
    await page.getByRole("button", { name: "Replace credential" }).click();
    const dialog = page.getByRole("dialog", { name: "Replace the read credential" });
    await dialog.getByLabel("Secret").fill("a-long-secret-value");
    await dialog.getByRole("textbox", { name: "Reason" }).fill("Rotation");
    await expect(dialog.getByRole("button", { name: "Replace credential" })).toHaveAttribute("aria-disabled", "true");
    await dialog.getByRole("checkbox", { name: /holds only the read permission/ }).check();
    await expect(dialog.getByLabel("Secret")).toHaveAttribute("type", "password");
    await expect(dialog.getByRole("button", { name: "Replace credential" })).not.toHaveAttribute("aria-disabled", "true");
    expect(state.credentials).toEqual([]);
  });

  test("with a redacted copy kept, interactions are read only when the admin chooses to show them", async ({ page }) => {
    const state = await mock(page, { capture: true });
    await page.goto(`/ui/admin/ai-saas-monitoring/${C1}`);
    await expect(page.getByRole("heading", { name: "Contoso Copilot", level: 1 })).toBeVisible();
    await expect(page.getByText(/Showing interactions reads it/)).toBeVisible();
    expect(state.interactionQueries).toEqual([]);
    await page.getByRole("button", { name: "Show interactions" }).click();
    await expect.poll(() => state.interactionQueries.length).toBe(1);
    await expect(page.getByText("Payment card × 2")).toBeVisible();
  });
});
