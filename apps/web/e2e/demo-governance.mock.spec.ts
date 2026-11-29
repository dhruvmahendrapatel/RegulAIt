import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const SHOTS = path.join(here, "artifacts", "demo");
mkdirSync(SHOTS, { recursive: true });
const ID = "11111111-1111-4111-8111-111111111111";
const AGENT = "22222222-2222-4222-8222-222222222222";
const RISK = "33333333-3333-4333-8333-333333333333";

const trust = {
  generatedAt: "2026-10-02T12:00:00.000Z", window: { start: "2026-09-02", end: "2026-10-02", days: 30 }, scope: { projectId: null, label: "Organization" }, packsEvaluated: [{ framework: "eu-ai-act", version: 2, controls: 12 }],
  dimensions: [
    ["bias", "Bias", true, 64], ["security", "Security", true, 82], ["privacy", "Privacy", true, 71], ["reliability", "Reliability", true, 58], ["safety", "Safety", false, null], ["compliance", "Compliance", true, 76],
  ].map(([key, label, measured, pct]) => ({ key, label, measured, evidenceCoveragePct: pct, controlsEvidenced: measured ? 7 : 0, controlsApplicable: measured ? 10 : 0, risks: { open: 2, mitigating: 1, accepted: 0, closed: 3 } })),
  totals: { risksFound: 31, risksMitigated: 22, risksAccepted: 2, risksOpen: 9, risksUnmitigated: 7, evidenceCoveragePct: 71, controlsEvidenced: 30, controlsApplicable: 42, useCases: { approved: 4 } },
  heatmap: ["low", "medium", "high"].flatMap((likelihood, li) => ["low", "medium", "high"].map((impact, ii) => ({ likelihood, impact, count: li + ii }))),
  residualHeatmap: ["low", "medium", "high"].flatMap((likelihood, li) => ["low", "medium", "high"].map((impact, ii) => ({ likelihood, impact, count: Math.max(0, 3 - li - ii) }))),
  definitions: { evidenceCoveragePct: "Applicable controls with current evidence.", risksMitigated: "Risks with linked controls or residual position.", heatmap: "Open, mitigating, and accepted risks.", measured: "Whether applicable controls are available." },
};

const overview = {
  useCase: { id: ID, name: "Credit-limit-increase assistant", description: "Recommends credit-limit increases with human review.", businessContext: "Improve customer service while preserving accountable lending decisions.", status: "under_review", euAiActTier: "high", ownerName: "Avery Admin", complianceTags: ["eu-ai-act", "nist-ai-rmf", "iso-42001"] },
  screening: { tier: "high", reasons: [{ reason: "Access to essential financial services and profiling of natural persons." }], rulesetVersion: 1, screened: true },
  questionnaire: { submitted: true, artifactId: "a", version: 1, submittedAt: "2026-10-02T12:00:00Z" },
  stack: { agents: [{ id: AGENT, name: "Credit assistant", provider: "mock", model: "mock-balanced", lifecycleStatus: "active", halted: false, modelCards: [{ id: "c", intendedUse: "Credit support", signOff: "approved" }], modelCardApproved: true }], vendors: [{ id: "v", name: "Acme Model Services", category: "model_provider", status: "approved", linkedVia: ["agent provider"] }] },
  risks: [{ id: RISK, title: "Disparate credit recommendation outcomes", category: "bias_fairness", dimension: "bias", status: "mitigating", inherent: { likelihood: "medium", impact: "high" }, residual: { likelihood: "low", impact: "medium" }, controls: [{ controlRef: "eu-ai-act:art-14-human-oversight", title: "Human oversight", linkedAt: "2026-10-02" }] }],
  summary: { risks: 1, liveRisks: 1, liveWithoutControls: 0, agentsWithoutApprovedModelCard: 0, pendingApprovals: 1 },
  approvals: [{ id: "ap", status: "pending", stageId: "signoff", approverUserId: null, requestedAt: "2026-10-02T12:00:00Z", decidedAt: null, decisionReason: null }],
  audit: [{ id: 1, at: "2026-10-02T12:00:00Z", userId: "u", ruleId: "use-case-questionnaire-submitted", effect: "allow", reason: "Questionnaire submitted for review" }],
};

const graph = {
  generatedAt: "2026-10-02", scope: { useCaseId: ID, includeObserved: true }, window: { days: 90, applies: "observed edges only" }, summary: { nodes: 4, edges: 3, byType: { use_case: 1, agent: 1, model: 1, vendor: 1 }, propagatedHigh: 3, inheritedExposure: 2, unattachedRisks: 0 },
  nodes: [
    { key: `use_case:${ID}`, type: "use_case", id: ID, label: "Credit-limit assistant", attributes: {}, ownRisk: { score: 4, band: "medium", riskId: RISK, openRisks: 1 }, propagatedRisk: { score: 9, band: "high", sourceNodeKey: "vendor:v", sourceRiskId: RISK, path: [`use_case:${ID}`, `agent:${AGENT}`, "model:mock:balanced", "vendor:v"] } },
    { key: `agent:${AGENT}`, type: "agent", id: AGENT, label: "Credit assistant", attributes: {}, ownRisk: { score: 0, band: "none", riskId: null, openRisks: 0 }, propagatedRisk: { score: 9, band: "high", sourceNodeKey: "vendor:v", sourceRiskId: RISK, path: [`agent:${AGENT}`, "model:mock:balanced", "vendor:v"] } },
    { key: "model:mock:balanced", type: "model", id: null, label: "mock-balanced", attributes: {}, ownRisk: { score: 0, band: "none", riskId: null, openRisks: 0 }, propagatedRisk: { score: 9, band: "high", sourceNodeKey: "vendor:v", sourceRiskId: RISK, path: ["model:mock:balanced", "vendor:v"] } },
    { key: "vendor:v", type: "vendor", id: "v", label: "Acme Model Services", attributes: {}, ownRisk: { score: 9, band: "high", riskId: RISK, openRisks: 1 }, propagatedRisk: { score: 9, band: "high", sourceNodeKey: "vendor:v", sourceRiskId: RISK, path: ["vendor:v"] } },
  ],
  edges: [{ from: `use_case:${ID}`, to: `agent:${AGENT}`, kind: "uses_agent", basis: "declared" }, { from: `agent:${AGENT}`, to: "model:mock:balanced", kind: "runs_on", basis: "declared" }, { from: "model:mock:balanced", to: "vendor:v", kind: "supplied_by", basis: "observed", observedCount: 42 }], notes: { propagation: "Highest reachable live risk.", ratings: "Declared likelihood × impact.", observed: "Observed calls are evidence, not intent.", unattached: "Unattached risks are reported separately." },
};

const alerts = { alerts: [{ id: "al", ruleId: "use_case_inherited_high_risk", ruleLabel: "Approved use case carries a high rating", severity: "high", status: "open", subject: { key: `use_case:${ID}`, type: "use_case", id: ID, label: "Credit-limit assistant", context: null }, title: "Credit-limit assistant inherits a HIGH rating from Acme Model Services", detail: { sourceNodeKey: "vendor:v", sourceRiskId: RISK, pathLabels: ["Credit-limit assistant", "Credit assistant", "mock-balanced", "Acme Model Services"] }, firstDetectedAt: "2026-10-02T10:00:00Z", lastDetectedAt: "2026-10-02T12:00:00Z", acknowledgedAt: null, acknowledgedBy: null, ackNote: null, resolvedAt: null }], counts: { open: 1, acknowledged: 0, resolved: 2 }, lastEvaluatedAt: "2026-10-02T12:00:00Z", rules: [] };
const remediation = { alert: { id: "al", ruleId: "use_case_inherited_high_risk", status: "open", title: alerts.alerts[0]!.title }, candidates: [{ kind: "link_control", executable: true, title: "Link human-oversight control to the source risk", rationale: "The source risk has no current mitigating control.", params: { riskId: RISK, controlRef: "eu-ai-act:art-14-human-oversight" }, steps: [] }, { kind: "assess_vendor", executable: false, title: "Reassess Acme Model Services", rationale: "Vendor assurance is an operator-led workflow.", params: { vendorId: "v" }, steps: ["Open the vendor assessment.", "Request current assurance evidence."] }], proposals: [], note: "Executable changes are proposed into the one approvals queue and do not apply until independently approved." };
let remediationProposed = false;

const regulatory = {
  generatedAt: "2026-10-02T12:00:00.000Z", window: { days: 30 },
  summary: { total: 2, inForce: 1, upcoming: 0, proposed: 0, published: 1, withdrawn: 0, byKind: { law: 1, guidance: 0, voluntary_standard: 1 }, withControlGaps: 1, nextEffective: null },
  updates: [
    { key: "nist-ai-rmf-genai-profile", jurisdiction: "US", instrument: "NIST AI RMF", title: "Generative AI Profile available", summary: "The GenAI profile adds risk-management considerations for generative systems.", instrumentKind: "voluntary_standard", effectiveDate: "2024-07-26", enforcementDate: null, withdrawnOn: null, daysUntilEnforcement: null, status: "published", daysUntilEffective: -798, sourceUrl: "https://www.nist.gov/itl/ai-risk-management-framework", verifiedOn: "2026-10-02", frameworks: [{ framework: "nist-ai-rmf", packActive: true, activeVersion: 1 }], controls: [{ controlRef: "nist-ai-rmf:map-1.1", title: "Context is established", framework: "nist-ai-rmf", status: "satisfied" }], impact: { scopeBasis: "framework_mapping", useCases: [{ id: ID, name: "Credit-limit-increase assistant", status: "under_review", euAiActTier: "high" }], controlsMapped: 1, controlsEvidenced: 1, controlGaps: 0, frameworkGaps: 0 } },
    { key: "eu-ai-act-high-risk", jurisdiction: "EU", instrument: "EU AI Act (Regulation (EU) 2024/1689)", title: "High-risk AI obligations apply", summary: "Requirements for in-scope high-risk systems enter their application phase.", instrumentKind: "law", effectiveDate: "2026-08-02", enforcementDate: null, withdrawnOn: null, daysUntilEnforcement: null, status: "in_force", daysUntilEffective: -61, sourceUrl: "https://eur-lex.europa.eu/eli/reg/2024/1689/oj", verifiedOn: "2026-10-02", frameworks: [{ framework: "eu-ai-act", packActive: true, activeVersion: 2 }, { framework: "iso-42001", packActive: false, activeVersion: null }], controls: [{ controlRef: "eu-ai-act:art-14-human-oversight", title: "Human oversight", framework: "eu-ai-act", status: "attestation_required" }, { controlRef: "iso-42001:6.1.2", title: null, framework: null, status: "not_in_active_pack" }], impact: { scopeBasis: "eu_ai_act_tier", useCases: [{ id: ID, name: "Credit-limit-increase assistant", status: "under_review", euAiActTier: "high" }], controlsMapped: 2, controlsEvidenced: 0, controlGaps: 2, frameworkGaps: 1 } },
  ],
  filter: { status: null, kind: null, framework: null },
  notes: { source: "Curated from linked primary and official sources.", evidence: "Control status is computed from active packs and evidence.", scope: "Use-case impact follows explicit applicability fields.", feed: "2 curated entries; absence is not assurance." },
};

async function mock(route: Route) {
  const url = new URL(route.request().url());
  const p = url.pathname;
  const method = route.request().method();
  let body: unknown = {};
  if (p === "/auth/me") body = { userId: "u", isAdmin: true, via: "session", user: { id: "u", email: "admin@example.test", displayName: "Avery Admin" }, mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false };
  else if (p === "/v1/me") body = { userId: "u", isAdmin: true, user: { id: "u", email: "admin@example.test", displayName: "Avery Admin" } };
  else if (p === "/v1/users") body = { users: [{ id: "u", email: "admin@example.test", displayName: "Avery Admin" }, { id: "reviewer", email: "reviewer@example.test", displayName: "Riley Reviewer" }] };
  else if (p === "/v1/agents") body = { agents: [{ id: AGENT, name: "Credit assistant", provider: "mock", model: "mock-balanced" }] };
  else if (p === "/v1/vendors") body = { vendors: [{ id: "v", name: "Acme Model Services", category: "model_provider", status: "approved" }] };
  else if (p === "/v1/use-cases/intake/assist") body = { tier: { value: "high", reasons: [{ ruleId: "annex-iii", tier: "high", ref: "Annex III", reason: "Essential service" }], rulesetVersion: 1, source: "rules", disclaimer: "Screening, not legal advice." }, frameworks: [{ framework: "eu-ai-act", title: "EU AI Act", why: "EU nexus and high-risk purpose", source: "rules" }, { framework: "nist-ai-rmf", title: "NIST AI RMF", why: "Agentic financial workflow", source: "rules" }], risks: [{ scenarioKey: "credit-bias", title: "Disparate credit recommendation outcomes", description: "Profiling data may produce materially different recommendations across protected groups.", category: "bias_fairness", dimension: "bias", likelihood: "medium", impact: "high", suggestedControls: ["eu-ai-act:art-14-human-oversight"], why: "Profiles natural persons", source: "rules" }], euAiActBlock: "```eu-ai-act-answers\n{\"purposeDomain\":\"essential-services\",\"profilesNaturalPersons\":true}\n```", questionnaire: Array.from({ length: 8 }, (_, i) => ({ id: `q${i + 1}`, heading: `${i + 1}. ${["Purpose and business context", "Affected people", "Data", "Human oversight", "Operations", "Monitoring", "Security", "Accountability"][i]}`, text: `Draft answer ${i + 1}`, source: "rules" })), blocking: null, narrative: { status: "drafted", source: "mock" }, disclaimer: "Suggestions only." };
  else if (p === "/v1/use-cases" && method === "POST") {
    // AER-042: the mock enforces the gateway's create contract for the field a
    // past build got wrong, so a mocked pass can no longer hide a real 400
    const sent = route.request().postDataJSON() as { dataSensitivity?: string };
    if (!["public", "internal", "confidential", "regulated"].includes(String(sent.dataSensitivity))) {
      await route.fulfill({ status: 400, contentType: "application/json", body: JSON.stringify({ error: "validation", detail: `dataSensitivity: Invalid enum value, received '${sent.dataSensitivity}'` }) });
      return;
    }
    body = { id: ID, instance: { id: "instance" } };
  }
  else if (p === "/v1/risks" && method === "POST") body = { id: RISK };
  else if (p === "/v1/reports/trust") body = trust;
  else if (p === `/v1/use-cases/${ID}/overview`) body = overview;
  else if (p === `/v1/use-cases/${ID}/frameworks`) body = { evidenceScope: { kind: "project", projectId: "p", period: "last_30_days", periodLabel: "Last 30 days", note: "Evidence covers the whole project, not this use case alone." }, frameworks: [{ id: "f", framework: "eu-ai-act", version: 2, title: "EU AI Act", cascadeTag: "eu-ai-act", profileExists: true, carriedByUseCase: true, controls: [{ controlRef: "eu-ai-act:art-14-human-oversight", title: "Human oversight", coverage: "measured", attestationRequired: false }] }], disclaimer: "Evidence is a point-in-time view." };
  else if (p === `/v1/agents/${AGENT}/card`) body = { agent: { id: AGENT, name: "Credit assistant", provider: "mock", model: "mock-balanced", tier: "standard", modes: ["chat"], enabled: true, lifecycleStatus: "active", halted: false, haltedReason: null, hasSystemPrompt: true }, owner: { id: "u", name: "Avery Admin", state: "owned" }, purpose: { intendedUses: ["Draft credit-limit recommendations"], limitations: ["Human decision required"], source: "declared model card" }, dataSources: { declared: [], note: "Declared by approved model card." }, guardrails: { modes: {}, blocksInput: true, blocksOutput: true, provenance: [] }, oversight: { modelCards: 1, modelCardApproved: true, note: "Approved model card available." } };
  else if (p === "/v1/inventory/graph") body = graph;
  else if (p === "/v1/governance/alerts") body = alerts;
  else if (p === "/v1/governance/alerts/al/remediation") {
    if (method === "POST") {
      remediationProposed = true;
      body = { id: "proposal", status: "pending_approval", approvalId: "approval" };
    } else {
      body = { ...remediation, proposals: remediationProposed ? [{ id: "proposal", kind: "link_control", title: "Link human-oversight control to the source risk", rationale: "The source risk has no current mitigating control.", status: "pending_approval", approvalId: "approval", proposedByUserId: "u", decidedByUserId: null, decidedAt: null, result: null, createdAt: "2026-10-02T12:05:00Z" }] : [] };
    }
  }
  else if (p === "/v1/governance/monitor/evaluate") body = { evaluatedAt: "2026-10-02T12:01:00Z", raised: 0, refreshed: 1, resolved: 0, active: 1 };
  else if (p === "/v1/governance/alerts/al/post") body = { posted: true, connection: "security-slack", channel: "C-GOVERNANCE" };
  else if (p === "/v1/regulatory/updates") {
    const selectedStatus = url.searchParams.get("status");
    const selectedFramework = url.searchParams.get("framework");
    body = {
      ...regulatory,
      updates: regulatory.updates.filter((update) =>
        (!selectedStatus || update.status === selectedStatus) &&
        (!selectedFramework || update.frameworks.some((item) => item.framework === selectedFramework))),
      filter: { status: selectedStatus, framework: selectedFramework },
    };
  }
  else if (p === "/v1/risks/scenarios") body = { scenarios: [{ key: "destructive-tool-invocation", title: "Agent invokes destructive tool during routine query", description: "An agent with a database connector issues a destructive command during a routine request.", category: "tool_misuse", dimension: "security", domains: ["financial-services"], suggestedControls: ["eu-ai-act:art-15-accuracy-robustness", "eu-ai-act:art-14-human-oversight"] }], note: "Scenarios suggest structure only. The registrant declares likelihood and impact." };
  else if (p === "/v1/shadow-ai/catalogue") body = { signatures: [], total: 0, enabled: 0, oldestEntryAt: null, posture: "No collector ships." };
  else if (p === "/v1/shadow-ai/findings") body = { findings: [{ id: "finding", subjectKind: "user", subject: "team-17", provider: "Unregistered AI", signalSources: ["egress_log"], severity: "high", confidence: "high", disposition: "open", observationCount: 12, firstSeenAt: "2026-10-01", lastSeenAt: "2026-10-02", replacementAgent: null, replacementNote: null, dispositionStale: false }], coverage: { sources: [], sourcesOn: 1, sourcesPossible: 4, statement: "Coverage reflects only supplied evidence." }, posture: "Detection is signal, not proof." };
  else if (p === "/v1/shadow-ai/imports") body = { imports: [] };
  else if (p === "/v1/shadow-ai/adapters") body = { adapters: [], posture: "Operator supplied evidence only.", pipeline: "No raw content retained." };
  else if (p === "/v1/shadow-ai/discovery/catalog") body = { catalogVersion: 1, total: 0, endpoints: 0, sdks: 0, entries: [], governedHosts: [], posture: "Catalogue classification only.", limits: "No scan is performed." };
  else if (p === "/v1/discovery/scanners") body = { kinds: [{ kind: "repo_github", label: "GitHub repositories", family: "repo", slice: "SD1", evidenceKinds: ["repo_scan"], subjectKinds: ["repo"], built: true, requiresCredential: true }] };
  else if (p === "/v1/discovery/sources") body = { sources: [], posture: { sourcesTotal: 0, sourcesEnabled: [], staticCredentials: [], staleCredentials: [], writeScopeUnverified: [], credentialWarningAgeDays: 90, endpointRetentionDays: 90, statement: "Nothing is scanned." } };
  else if (p === "/v1/discovery/runs") body = { runs: [] };
  else if (p === "/v1/discovery/settings") body = { credentialWarningAgeDays: 90, endpointRetentionDays: 90, version: 1 };
  else if (p === "/v1/discovery/federation") body = { enabled: false, issuer: null, jwksUri: null, tokenTtlSeconds: 300, keys: [], awsPrincipal: { configured: false, roleArn: null, subject: "" }, subjectFormat: "", audiences: { aws: "", azure: "", gcp: "" } };
  else if (p === "/v1/shadow-ai/mcp-discovery") body = { posture: "Evidence triage only; no scan, connection, or crawl was performed.", observed: 1, unregistered: 1, registryCount: 2, results: [{ host: "tools.unknown.example", path: "/mcp", indicators: ["protocol-version-header", "transport-path:/mcp"], confidence: "high", occurrences: 1, samples: [], registered: false, registeredAs: null, verdict: "UNREGISTERED — this host appears in supplied evidence and matches no MCP server in this deployment's registry." }] };
  await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
}

async function shotBoth(page: Page, name: string) {
  for (const theme of ["light", "dark"] as const) {
    await page.evaluate((next) => { document.documentElement.dataset.theme = next; localStorage.setItem("regulait.theme", next); window.scrollTo(0, 0); }, theme);
    // colour transitions (button fills, theme switch) are fast-forwarded to their end state, so a review shot
    // never shows a mid-transition slab and no fixed wait is spent per shot (18 shots in the first test)
    await page.screenshot({ path: path.join(SHOTS, `${name}-${theme}.png`), fullPage: true, animations: "disabled" });
  }
}

test.beforeEach(async ({ page }) => { await page.route("**/*", async (route) => route.request().resourceType() === "document" || !new URL(route.request().url()).pathname.startsWith("/v1") && !new URL(route.request().url()).pathname.startsWith("/auth") ? route.continue() : mock(route)); });

test("enterprise governance demo surfaces render and complete their core actions", async ({ page }) => {
  // ITS OWN BUDGET, NOT THE CONFIG'S 60s. This one test walks seven surfaces
  // (intake, trust, a use case and its tabs, alerts, graph, regulatory, MCP
  // discovery) and takes 18 full-page review shots (light and dark). Measured on
  // a dev box: 55s with the shots skipped, 66s with them, after the fixed waits
  // were removed (300ms per shot, 4s for the alert toasts). 60s left no margin
  // and timed out on a cold Vite; 120s still fails a genuinely hung page.
  test.setTimeout(120_000);
  await page.goto("/ui/admin/governance/intake");
  // UXJ-06: the page opens blank; the worked example is loaded on request
  await page.getByRole("button", { name: "Fill in an example" }).click();
  // ADR-0168: Describe and Classify are separate steps
  await page.getByRole("button", { name: "Continue" }).click();
  const assistRequest = page.waitForRequest((request) => new URL(request.url()).pathname === "/v1/use-cases/intake/assist" && request.method() === "POST");
  await page.getByRole("button", { name: "Draft suggestions" }).click();
  expect((await assistRequest).postDataJSON().context).toMatchObject({
    sectors: ["financial-services"],
    dataCategories: ["personal", "financial"],
  });
  await expect(page.getByText("Review suggestions", { exact: true })).toBeVisible();
  await shotBoth(page, "01-intake-suggestions");
  // nothing is accepted until the proposer decides (ADR-0149)
  await expect(page.getByText("not reviewed").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue" })).toBeDisabled();
  await page.getByRole("button", { name: /Accept all remaining/ }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Submit for human review" }).click();
  await expect(page.getByText("Submitted for human review.")).toBeVisible();
  await shotBoth(page, "02-intake-submitted");

  await page.goto("/ui/admin/governance/trust");
  await expect(page.getByRole("heading", { name: "Trust & evidence" })).toBeVisible();
  // G4: Bars is the default view; the radar is one click away and keeps its unmeasured label
  await expect(page.getByRole("button", { name: "Bars" })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "Radar" }).click();
  await expect(page.locator('svg[aria-label^="Evidence coverage radar"]').getByText("unmeasured", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Bars" }).click();
  await shotBoth(page, "03-trust-dashboard");

  await page.goto(`/ui/admin/governance/use-cases/${ID}`);
  await expect(page.getByRole("heading", { name: "Credit-limit-increase assistant" })).toBeVisible();
  await shotBoth(page, "04-use-case-overview");
  // A5: grouped tabs keep their plain names (the group caption is not part of the name) and show counts
  await expect(page.getByRole("tab", { name: "Risks 1" })).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Frameworks$/ })).toBeVisible();
  // owner decision on #453 (2026-10-20): a screen reader also hears each tab's group, as its description
  await expect(page.getByRole("tab", { name: /^Frameworks$/ })).toHaveAccessibleDescription("Assessment group");
  await expect(page.getByRole("tab", { name: "Risks 1" })).toHaveAccessibleDescription("Assessment group");
  await expect(page.getByRole("tab", { name: /^Audit/ })).toHaveAccessibleDescription("Evidence group");
  await expect(page.getByRole("tab", { name: /^Overview$/ })).toHaveAccessibleDescription("Overview group");
  await page.getByRole("tab", { name: "Frameworks" }).click();
  await expect(page.getByText("EU AI Act · v2")).toBeVisible();
  await page.getByRole("tab", { name: "Risks" }).click();
  await expect(page.getByText("Inherent")).toBeVisible();
  await page.getByLabel("Search scenarios").fill("destructive tool");
  await page.getByRole("button", { name: "Assess and add" }).click();
  const addAssessedRisk = page.getByRole("button", { name: "Add assessed risk" });
  await expect(addAssessedRisk).toBeDisabled();
  await page.getByLabel("Likelihood", { exact: true }).selectOption("high");
  await page.getByLabel("Impact", { exact: true }).selectOption("low");
  const riskRequest = page.waitForRequest((request) => new URL(request.url()).pathname === "/v1/risks" && request.method() === "POST");
  await addAssessedRisk.click();
  const postedRisk = await riskRequest;
  expect(postedRisk.postDataJSON()).toMatchObject({ likelihood: "high", impact: "low" });
  await expect(page.getByText(/Risk added from/)).toBeVisible();
  await shotBoth(page, "05-use-case-risks");
  await page.getByRole("tab", { name: "Stack" }).click();
  await expect(page.getByText("Declared purpose")).toBeVisible();
  await expect(page.getByText(/Credit support/)).toBeVisible();
  await page.getByRole("tab", { name: "Dependencies" }).click();
  await expect(page.getByRole("group", { name: /AI dependency/ })).toBeVisible();
  await expect(page.getByText("Unattached risks", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "What is rating propagation?" }).click();
  await expect(page.getByRole("note").getByText(graph.notes.unattached)).toBeVisible();
  await page.getByRole("tab", { name: "Approvals" }).click();
  await expect(page.getByText("Approval history")).toBeVisible();
  await page.getByRole("tab", { name: "Audit" }).click();
  await expect(page.getByText("Recent use-case audit evidence")).toBeVisible();

  await page.goto("/ui/admin/governance/alerts");
  await page.getByRole("button", { name: /inherits a HIGH rating/ }).click();
  await page.getByRole("button", { name: "Post to chat" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Posted to" })).toHaveText("Posted to security-slack · C-GOVERNANCE");
  // the alert's detail is a drawer over the page: close it to reach Evaluate now, then reopen it
  await page.getByRole("button", { name: "Close alert" }).click();
  await page.getByRole("button", { name: "Evaluate now" }).click();
  await expect(page.getByText(/Evaluation raised 0, refreshed 1/)).toBeVisible();
  await page.getByRole("button", { name: /inherits a HIGH rating/ }).click();
  const acknowledgement = page.getByLabel("Acknowledgement note — required and audited");
  await acknowledgement.fill("x".repeat(501));
  await expect(acknowledgement).toHaveValue("x".repeat(500));
  await acknowledgement.fill("Owner assigned; vendor evidence review scheduled.");
  await page.getByRole("button", { name: "Acknowledge" }).click();
  await expect(page.getByText("Alert acknowledged")).toBeVisible();
  await expect(page.getByText("Reassess Acme Model Services")).toBeVisible();
  await page.getByLabel("Independent approver").selectOption("reviewer");
  await page.getByRole("button", { name: "Propose for approval" }).click();
  await expect(page.getByTestId("alert-detail").getByText("Waiting for approval", { exact: true })).toBeVisible();
  // the review shot must not catch the action toasts: wait for them to leave
  // (they auto-dismiss after 3.8s) rather than a fixed 4s
  await page.waitForFunction(
    () => !Array.from(document.querySelectorAll('[aria-live="polite"]')).some((el) => getComputedStyle(el).position === "fixed" && el.childElementCount > 0),
    null,
    { timeout: 5_000 },
  );
  await shotBoth(page, "06-governance-alerts");

  await page.goto("/ui/admin/governance/graph");
  await expect(page.getByRole("group", { name: /AI dependency/ })).toBeVisible();
  await shotBoth(page, "07-dependency-graph");

  await page.goto("/ui/admin/governance/regulatory");
  await expect(page.getByRole("heading", { name: "Regulatory & policy intelligence" })).toBeVisible();
  await expect(page.getByText("In force", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("No upcoming effective date is present in this feed.")).toBeVisible();
  await expect(page.getByText("pack not active (gap)", { exact: false }).first()).toBeVisible();
  // I-2 (#453): an entry's impact detail is in its expanded timeline row
  await page.getByRole("button", { name: /^Details: / }).last().click();
  await page.getByText("Mapped controls and impacted use cases").last().click();
  await expect(page.getByRole("link", { name: "Credit-limit-increase assistant" }).last()).toBeVisible();
  await shotBoth(page, "09-regulatory-intelligence");
  await page.getByLabel("Status").selectOption("proposed");
  await expect(page.getByText("No entries match these filters")).toBeVisible();
  await expect(page.getByText("2 curated entries; absence is not assurance.", { exact: true }).first()).toBeVisible();

  // A2 (#453): the MCP importer is on the Import evidence tab
  await page.goto("/ui/admin/shadow-ai?tab=import");
  await page.getByLabel("MCP log evidence").fill('POST https://tools.unknown.example/mcp MCP-Protocol-Version: 2025-06-18 {"method":"tools/list"}');
  await page.getByRole("button", { name: "Compare with registry (writes nothing)" }).click();
  await expect(page.getByText("tools.unknown.example", { exact: true })).toBeVisible();
  await shotBoth(page, "08-mcp-discovery");
});

test("alerts distinguish a monitor that has never run and use a valid agent inventory link", async ({ page }) => {
  await page.route("**/v1/governance/alerts?status=active*", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ alerts: [], counts: { open: 0, acknowledged: 0, resolved: 0 }, lastEvaluatedAt: null, rules: [] }),
    });
  });
  await page.goto("/ui/admin/governance/alerts");
  await expect(page.getByText("The governance monitor has not run yet. Select Evaluate now before treating this as an all-clear state.")).toBeVisible();

  await page.unroute("**/v1/governance/alerts?status=active*");
  await page.route("**/v1/governance/alerts?status=active*", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        alerts: [{ ...alerts.alerts[0], subject: { key: `agent:${AGENT}`, type: "agent", id: AGENT, label: "Credit assistant", context: null } }],
        counts: { open: 1, acknowledged: 0, resolved: 0 },
        lastEvaluatedAt: "2026-10-02T12:00:00Z",
        rules: [],
      }),
    });
  });
  await page.reload();
  await page.getByRole("button", { name: /inherits a HIGH rating/ }).click();
  await expect(page.getByRole("link", { name: "Open agent" })).toHaveAttribute("href", `/ui/admin/agents#agent-${AGENT}`);
});

test("trust dashboard does not show an all-clear badge before the monitor runs", async ({ page }) => {
  await page.route("**/v1/governance/alerts?status=active*", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ alerts: [], counts: { open: 0, acknowledged: 0, resolved: 0 }, lastEvaluatedAt: null, rules: [] }),
    });
  });
  await page.goto("/ui/admin/governance/trust");
  await expect(page.getByText("Governance monitor not evaluated", { exact: true })).toBeVisible();
  await expect(page.getByText("0 active governance alert(s)", { exact: true })).toHaveCount(0);
});

test("shadow-AI registration prefills evidence only and requires proposer answers", async ({ page }) => {
  await page.goto("/ui/admin/shadow-ai");
  await page.getByRole("link", { name: "Register as use case" }).click();
  await expect(page).toHaveURL(/source=shadow-ai/);
  await expect(page.getByLabel("Use-case name")).toHaveValue("Govern team-17");
  await expect(page.getByLabel("What will the system do?")).toHaveValue(/Evidence: Egress logs/);
  await shotBoth(page, "08-shadow-ai-intake-prefill");
  // the finding supplied the name and purpose only; the classification is the proposer's
  await page.getByRole("button", { name: "Continue" }).click();
  const draft = page.getByRole("button", { name: "Draft suggestions" });
  await expect(draft).toBeDisabled();
  await expect(page.getByLabel("Primary purpose domain")).toHaveValue("");
  expect(await page.getByLabel("Primary purpose domain").locator("option").evaluateAll((options) => options.map((option) => (option as HTMLOptionElement).value))).toEqual([
    "", "essential-services", "employment-hr", "education", "law-enforcement", "migration-border", "justice-democracy", "critical-infrastructure", "general-business", "internal-productivity",
  ]);
  await expect(page.getByLabel("Decision autonomy")).toHaveValue("");
  await expect(page.getByLabel("Profiles natural persons")).toHaveValue("");

  await page.getByLabel("Primary purpose domain").selectOption("general-business");
  await page.getByLabel("People affected").selectOption("employees");
  await page.getByLabel("Decision autonomy").selectOption("narrow-procedural");
  await page.getByLabel("Biometric use").selectOption("verification");
  await page.getByLabel("Sectors: Healthcare", { exact: true }).check();
  await page.getByLabel("Data categories: Health", { exact: true }).check();
  await page.getByLabel("Deployment audience").selectOption("internal");
  for (const label of [
    "Emotion recognition", "Social scoring", "Manipulative techniques", "Profiles natural persons",
    "Safety component", "Interacts directly with people", "Generates synthetic content", "Has an EU nexus",
    "Can take autonomous actions", "Uses an external AI vendor",
  ]) {
    await page.getByLabel(label).selectOption("no");
  }
  await expect(draft).toBeEnabled();
  const assistRequest = page.waitForRequest((request) => new URL(request.url()).pathname === "/v1/use-cases/intake/assist" && request.method() === "POST");
  await draft.click();
  const payload = (await assistRequest).postDataJSON();
  expect(payload.euAiAct).toMatchObject({
    purposeDomain: "general-business",
    affectedPersons: ["employees"],
    decisionAutonomy: "narrow-procedural",
    biometricUse: "verification",
    profilesNaturalPersons: false,
  });
  expect(payload.context).toMatchObject({
    sectors: ["healthcare"],
    dataCategories: ["health"],
    deployment: "internal",
    euNexus: false,
    usesExternalVendor: false,
    generative: false,
    autonomousActions: false,
  });
});

test("prohibited screening remains reviewable and can be submitted for an independent refusal", async ({ page }) => {
  await page.route("**/v1/use-cases/intake/assist", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        tier: {
          value: "prohibited",
          reasons: [{ ruleId: "art-5-social-scoring", tier: "prohibited", ref: "EU AI Act Art. 5", reason: "Social scoring of natural persons is prohibited." }],
          rulesetVersion: 1,
          source: "rules",
          disclaimer: "Screening, not legal advice.",
        },
        frameworks: [{ framework: "eu-ai-act", title: "EU AI Act", why: "EU nexus and an Article 5 trigger", source: "rules" }],
        risks: [],
        euAiActBlock: "```eu-ai-act-answers\n{\"socialScoring\":true}\n```",
        questionnaire: [],
        blocking: { reason: "Social scoring of natural persons is prohibited." },
        narrative: { status: "not_requested" },
        disclaimer: "Suggestions only.",
      }),
    });
  });
  await page.goto("/ui/admin/governance/intake");
  // UXJ-06: the page opens blank; the worked example is loaded on request
  await page.getByRole("button", { name: "Fill in an example" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("Social scoring").selectOption("yes");
  await page.getByRole("button", { name: "Draft suggestions" }).click();
  await expect(page.getByRole("alert")).toContainText("Screened PROHIBITED (Art. 5) — a reviewer must refuse it at sign-off; it cannot go live.");
  await page.getByRole("button", { name: /Accept all remaining/ }).click();
  for (let step = 0; step < 3; step += 1) await page.getByRole("button", { name: "Continue" }).click();
  const submit = page.getByRole("button", { name: "Submit for human review" });
  await expect(submit).toBeEnabled();
  const created = page.waitForRequest((request) => new URL(request.url()).pathname === "/v1/use-cases" && request.method() === "POST");
  await submit.click();
  const body = (await created).postDataJSON();
  expect(body.dataSensitivity).toBe("regulated"); // personal + financial → strictest
  // every Classify answer is stored with the use case, in the gateway's keys
  expect(Object.keys(body.screeningAnswers).sort()).toEqual([
    "affectedPersons", "autonomousActions", "biometricUse", "dataCategories", "decisionAutonomy", "deployment",
    "emotionRecognition", "euNexus", "generatesSyntheticContent", "generative", "interactsWithHumans",
    "manipulativeTechniques", "profilesNaturalPersons", "purposeDomain", "safetyComponent", "sectors",
    "socialScoring", "toolsUsed", "usesExternalVendor",
  ]);
  expect(body.screeningAnswers).toMatchObject({ socialScoring: true, dataCategories: expect.arrayContaining(["personal", "financial"]) });
  await expect(page.getByText("Submitted for human review.")).toBeVisible();
});

test("zero live risks and unmeasured residual ratings do not imply assurance or user choices", async ({ page }) => {
  await page.route(`**/v1/use-cases/${ID}/overview`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        ...overview,
        risks: [{ ...overview.risks[0], residual: null }],
        summary: { ...overview.summary, liveRisks: 0, liveWithoutControls: 0 },
      }),
    });
  });
  await page.goto(`/ui/admin/governance/use-cases/${ID}?tab=overview`);
  // ADR-0168: the lifecycle tracker derives the risks activity — an unrated residual is never "Complete"
  const risksActivity = page.getByRole("row").filter({ hasText: "Risks and safeguards" });
  await expect(risksActivity).toContainText("residual rated for 0 of 1");
  await expect(risksActivity).toContainText("In progress");
  await expect(risksActivity).not.toContainText("Complete");
  await expect(page.getByText("Live risks have controls", { exact: true })).toHaveCount(0);
  await page.getByRole("tab", { name: "Risks" }).click();
  await expect(page.getByLabel("Residual likelihood")).toHaveValue("");
  await expect(page.getByLabel("Residual impact")).toHaveValue("");
  await expect(page.getByRole("button", { name: "Save residual" })).toBeDisabled();
});

test("ChatOps workspace alert threshold is editable and the exact post refusal is visible", async ({ page }) => {
  await page.route("**/v1/chatops/connections", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        connections: [{ id: "44444444-4444-4444-8444-444444444444", name: "security-slack", provider: "slack", connectorId: "c", defaultChannel: "C-GOVERNANCE", allowFencedDecide: false, notifyAlertMinSeverity: "high", enabled: true, createdAt: "2026-10-02T12:00:00Z" }],
        posture: "Chat is a governed courier.",
      }),
    });
  });
  await page.goto("/ui/admin/chatops");
  const threshold = page.getByLabel("Governance alerts for security-slack");
  await expect(threshold).toHaveValue("high");
  const patchRequest = page.waitForRequest((request) => request.method() === "PATCH" && new URL(request.url()).pathname.endsWith("/v1/chatops/connections/44444444-4444-4444-8444-444444444444"));
  await threshold.selectOption("medium");
  expect((await patchRequest).postDataJSON()).toEqual({ notifyAlertMinSeverity: "medium" });

  await page.route("**/v1/governance/alerts/al/post", async (route) => {
    await route.fulfill({ status: 502, contentType: "application/json", body: JSON.stringify({ error: "post_failed", detail: "see the chatops-alert-post-failed audit row" }) });
  });
  await page.goto("/ui/admin/governance/alerts");
  await page.getByRole("button", { name: /inherits a HIGH rating/ }).click();
  await page.getByRole("button", { name: "Post to chat" }).click();
  await expect(page.getByRole("alert")).toContainText("Post failed — see the chatops-alert-post-failed audit row");
});

test("discovery sources highlights only its own nav entry and keeps Add source off until a kind is chosen", async ({ page }) => {
  await page.goto("/ui/admin/shadow-ai/discovery-sources");
  await expect(page.getByRole("heading", { name: "Discovery sources" })).toBeVisible();
  // the shorter /admin/shadow-ai entry is a prefix of this route; only the more specific entry is current (AppShell `shadowed`)
  const nav = page.locator('aside[aria-label="Primary navigation"]');
  await expect(nav.locator('[aria-current="page"]')).toHaveCount(1);
  await expect(nav.locator('[aria-current="page"]')).toHaveAttribute("href", "/ui/admin/shadow-ai/discovery-sources");
  const parent = nav.getByRole("link", { name: "Shadow-AI discovery", exact: true });
  await expect(parent).toBeVisible();
  await expect(parent).not.toHaveAttribute("aria-current", "page");
  await expect(parent).not.toHaveClass(/navItemActive/);

  const add = page.getByRole("button", { name: "Add source", exact: true });
  await expect(add).toBeDisabled();
  await expect(add).toHaveAttribute("title", "Choose a kind first");
  await page.getByLabel("Kind").selectOption("repo_github");
  await expect(add).toBeEnabled();
});

test("use-case Audit tab never shows the capped row count as the total (M1)", async ({ page }) => {
  // the overview returns at most the newest 20 audit rows
  const full = Array.from({ length: 20 }, (_, i) => ({ ...overview.audit[0]!, id: i + 1 }));
  await page.route(`**/v1/use-cases/${ID}/overview`, (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...overview, audit: full }) }));
  await page.goto(`/ui/admin/governance/use-cases/${ID}`);
  const tab = page.getByRole("tab", { name: /^Audit/ });
  await expect(tab).toHaveText("Audit 20+");
  await tab.click();
  // a preview: the newest five rows and the count, which says the cap is a lower bound
  await expect(page.getByTestId("use-case-audit-partial")).toHaveText("Showing the newest 5 of 20+ rows.");
  await expect(page.getByRole("tabpanel").getByRole("row")).toHaveCount(6);
  await expect(page.getByRole("link", { name: "View all of this use case's audit trail" })).toBeVisible();
});

test("use-case Audit tab shows the true total and deep-links to that use case's own trail (owner decision 2026-10-20)", async ({ page }) => {
  const full = Array.from({ length: 20 }, (_, i) => ({ ...overview.audit[0]!, id: i + 1 }));
  await page.route(`**/v1/use-cases/${ID}/overview`, (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...overview, audit: full, auditTotal: 57 }) }));
  const asked: string[] = [];
  await page.route("**/v1/audit?**", (route) => {
    asked.push(new URL(route.request().url()).search);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ entries: [], pageSize: 0, maxPageSize: 500, hasMore: false, nextCursor: null }) });
  });
  await page.goto(`/ui/admin/governance/use-cases/${ID}`);
  const tab = page.getByRole("tab", { name: /^Audit/ });
  await expect(tab).toHaveText("Audit 57");
  await tab.click();
  await expect(page.getByTestId("use-case-audit-partial")).toHaveText("Showing the newest 5 of 57 rows.");
  const link = page.getByRole("link", { name: "View all of this use case's audit trail" });
  await expect(link).toHaveAttribute("href", `/ui/admin/audit?objectType=ai_use_case&objectId=${ID}`);
  await link.click();
  await expect(page.getByTestId("audit-only-object")).toContainText(`Showing the audit trail of one AI use case, ${ID}.`);
  await expect.poll(() => asked.some((q) => q.includes("objectType=ai_use_case") && q.includes(`objectId=${ID}`))).toBe(true);
  // #465 review L4: the CSV export carries the same object filter as the table, and is named for that object (L5)
  const exported: string[] = [];
  await page.route("**/v1/audit.csv**", (route) => {
    exported.push(new URL(route.request().url()).search);
    return route.fulfill({ status: 200, contentType: "text/csv", body: "at,ruleId\n" });
  });
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download CSV" }).click();
  expect((await download).suggestedFilename()).toBe(`audit-log-${ID.slice(0, 8)}.csv`);
  expect(exported).toHaveLength(1);
  expect(new URLSearchParams(exported[0]).get("objectType")).toBe("ai_use_case");
  expect(new URLSearchParams(exported[0]).get("objectId")).toBe(ID);
  await page.getByTestId("audit-only-object").getByRole("button", { name: "Show every row" }).click();
  await expect(page.getByTestId("audit-only-object")).toHaveCount(0);
  await expect(page).not.toHaveURL(/objectId=/);
  // #465 review L4: Back restores the filter, Forward clears it again
  await page.goBack();
  await expect(page).toHaveURL(new RegExp(`objectType=ai_use_case&objectId=${ID}`));
  await expect(page.getByTestId("audit-only-object")).toContainText(`Showing the audit trail of one AI use case, ${ID}.`);
  await page.goForward();
  await expect(page.getByTestId("audit-only-object")).toHaveCount(0);
  await expect(page).not.toHaveURL(/objectId=/);
});

test("the audit page never sends an object type no console link opens (owner decision 2026-10-21)", async ({ page }) => {
  const asked: string[] = [];
  await page.route("**/v1/audit?**", (route) => {
    asked.push(new URL(route.request().url()).search);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ entries: [], pageSize: 0, maxPageSize: 500, hasMore: false, nextCursor: null }) });
  });
  await page.route("**/v1/audit", (route) => {
    asked.push("");
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ entries: [], pageSize: 0, maxPageSize: 500, hasMore: false, nextCursor: null }) });
  });
  await page.goto(`/ui/admin/audit?objectType=not_a_type&objectId=${ID}`);
  await expect(page.getByTestId("audit-object-link-ignored")).toContainText("This link's object filter was not applied");
  await expect(page.getByTestId("audit-only-object")).toHaveCount(0);
  await expect.poll(() => asked.length).toBeGreaterThan(0);
  expect(asked.some((q) => q.includes("objectType") || q.includes("objectId"))).toBe(false);
  await page.getByTestId("audit-object-link-ignored").getByRole("button", { name: "Clear the link" }).click();
  await expect(page.getByTestId("audit-object-link-ignored")).toHaveCount(0);
  await expect(page).not.toHaveURL(/objectType=/);
});

test("use-case Audit tab under the cap shows the exact count, never a capped one (M1)", async ({ page }) => {
  await page.goto(`/ui/admin/governance/use-cases/${ID}`);
  const tab = page.getByRole("tab", { name: /^Audit/ });
  await expect(tab).toHaveText("Audit 1");
  await tab.click();
  await expect(page.getByTestId("use-case-audit-partial")).toHaveText("Showing all 1 row.");
});

test("trust coverage view is remembered across a reload (L3)", async ({ page }) => {
  await page.goto("/ui/admin/governance/trust");
  await page.getByRole("button", { name: "Radar" }).click();
  await page.reload();
  await expect(page.getByRole("button", { name: "Radar" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("button", { name: "Bars" })).toHaveAttribute("aria-pressed", "false");
});

test("trust coverage falls back to Bars when storage throws (L3)", async ({ page }) => {
  await page.addInitScript(() => {
    const boom = () => { throw new Error("storage blocked"); };
    Object.defineProperty(window, "localStorage", { configurable: true, get: () => ({ getItem: boom, setItem: boom, removeItem: boom, clear: boom, key: boom, length: 0 }) });
  });
  await page.goto("/ui/admin/governance/trust");
  await expect(page.getByRole("button", { name: "Bars" })).toHaveAttribute("aria-pressed", "true");
  // choosing Radar still works for this visit; only remembering it is skipped
  await page.getByRole("button", { name: "Radar" }).click();
  await expect(page.getByRole("button", { name: "Radar" })).toHaveAttribute("aria-pressed", "true");
});

test("each heatmap names every cell's count and zone in its accessible name (L2)", async ({ page }) => {
  await page.goto("/ui/admin/governance/trust");
  // L1: the Mitigated hint matches the gateway definition (closed, or a control AND a residual position)
  await page.getByRole("button", { name: "What is Mitigated?" }).click();
  await expect(page.getByRole("note").filter({ hasText: "Closed, or a linked control and a residual rating" })).toBeVisible();
  // fixture: inherent count = likelihood rank + impact rank, so high/high is 4
  const inherent = page.getByRole("img", { name: /^Inherent risk matrix by likelihood and impact\./ });
  await expect(inherent).toHaveAttribute("aria-label", /high likelihood, high impact: 4 \(high zone\)/);
  await expect(inherent).toHaveAttribute("aria-label", /low likelihood, low impact: 0 \(low zone\)/);
  const residual = page.getByRole("img", { name: /^Residual risk matrix by likelihood and impact\./ });
  await expect(residual).toHaveAttribute("aria-label", /low likelihood, low impact: 3 \(low zone\)/);
});

async function axeBoth(page: Page, label: string) {
  for (const theme of ["light", "dark"] as const) {
    await page.evaluate((next) => { document.documentElement.dataset.theme = next; localStorage.setItem("regulait.theme", next); }, theme);
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await page.waitForTimeout(300); // let the theme's colour transitions finish before contrast is measured
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    const summary = results.violations.map((v) => `${v.id} (${v.impact}) — ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(", ")}`);
    expect(summary, `axe on "${label}" (${theme})`).toEqual([]);
  }
}

test("FS-5 and D4: the populated trust dashboard passes axe, labels are sentence case and the scope is spelt the UI's way", async ({ page }) => {
  await page.goto("/ui/admin/governance/trust");
  const inherent = page.getByRole("img", { name: /^Inherent risk matrix by likelihood and impact\./ });
  await expect(inherent.getByText("Low impact", { exact: true })).toBeVisible();
  await expect(inherent.getByText("Low Impact", { exact: true })).toHaveCount(0);
  await expect(inherent).toContainText("Highlikelihood"); // the <br> joins the two words in textContent
  await expect(page.getByText("Organisation", { exact: true })).toBeVisible();
  await expect(page.getByText("Organization", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Measured", { exact: true }).first()).toBeVisible();
  // FS-41: the tile's focus indicator is the signal ring, as an outline
  const tile = page.getByRole("button", { name: /^Security/ }).first();
  await tile.focus();
  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Tab");
  await expect(tile).toBeFocused();
  expect(await tile.evaluate((el) => getComputedStyle(el).outlineStyle)).toBe("solid");
  await axeBoth(page, "trust dashboard, populated");
});

test("FS-18 and D5: the dependency graph is a group of buttons, names each band in words, and takes Space", async ({ page }) => {
  await page.goto("/ui/admin/governance/graph");
  const graphGroup = page.getByRole("group", { name: "AI dependency and propagated risk graph" });
  await expect(graphGroup).toBeVisible();
  await expect(page.getByRole("img", { name: /AI dependency/ })).toHaveCount(0);
  // the propagated band is written in the node, not carried by the outline colour alone
  const model = graphGroup.getByRole("button", { name: /^mock-balanced, (.+, )?propagated risk high$/ });
  await expect(model).toContainText("model · high");
  await expect(graphGroup.getByRole("button", { name: /^Acme Model Services, (.+, )?propagated risk high$/ })).toContainText("high");
  await model.focus();
  await page.keyboard.press("Space");
  await expect(page.getByText("Propagation path")).toBeVisible();
  // D2: the observed-call label sits clear of every node box
  const label = await graphGroup.getByText("42 calls").boundingBox();
  const boxes = await graphGroup.locator("rect").evaluateAll((rects) => rects.map((r) => { const b = r.getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, h: b.height }; }));
  expect(label).not.toBeNull();
  for (const b of boxes) {
    const overlaps = label!.x < b.x + b.w && label!.x + label!.width > b.x && label!.y < b.y + b.h && label!.y + label!.height > b.y;
    expect(overlaps, `"42 calls" ${JSON.stringify(label)} overlaps a node box at ${JSON.stringify(b)}`).toBe(false);
  }
  await axeBoth(page, "dependency graph");
});
