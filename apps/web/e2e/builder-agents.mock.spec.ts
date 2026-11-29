/**
 * ADR-0172 — builder agents list, the New agent dialog and import, against the
 * mocked Builder API (builder-fixtures.ts).
 */
import { expect, test } from "@playwright/test";
import { expectAxeClean, installBuilderMock, MODEL_B, PROJECT, PROJECT_2, sent } from "./builder-fixtures";

test.describe("ADR-0172: your agents", () => {
  test("cards show colour, model, sharing and spend against the limit; list view and search", async ({ page }) => {
    await installBuilderMock(page);
    await page.goto("/ui/builder/agents");
    await expect(page.getByRole("heading", { level: 1, name: "Your agents" })).toBeVisible();
    const cards = page.getByRole("list", { name: "Agents" }).getByRole("listitem");
    await expect(cards).toHaveCount(3);
    // each card's one link is the agent's name (WCAG 2.5.3: the link's name is its visible text); the card holds the rest
    const card = (name: string) => cards.filter({ has: page.getByRole("link", { name, exact: true }) });
    const intake = card("Intake reviewer");
    await expect(intake.getByRole("link")).toHaveCount(1);
    await expect(intake).toContainText("Workspace");
    await expect(intake).toContainText("claude-default");
    await expect(intake).toContainText("$42.5 of $50");
    await expect(intake.getByRole("img", { name: "anthropic" })).toBeVisible();
    await expect(intake.getByRole("meter")).toHaveAttribute("aria-valuemax", "50");
    await expect(card("Policy Q&A")).toContainText("Shared");
    await expect(card("Vendor risk assessor").getByRole("img", { name: "openai" })).toBeVisible();
    await expectAxeClean(page, "agents, cards");

    await page.getByLabel("Search agents").fill("vendor");
    await expect(cards).toHaveCount(1);
    await page.getByLabel("Search agents").fill("nothing like this");
    await expect(page.getByText("No matching agents")).toBeVisible();
    await page.getByLabel("Search agents").fill("");

    await page.getByRole("radio", { name: "List" }).check();
    await expect(page).toHaveURL(/view=list/);
    // the row's link sits in its name cell (UIS-04); the model is in the row beside it
    const row = page.getByRole("link", { name: "Vendor risk assessor", exact: true });
    await expect(page.getByRole("row").filter({ has: row })).toContainText("gpt-review");
    await expectAxeClean(page, "agents, list");
    await row.click();
    await expect(page).toHaveURL(/\/ui\/builder\/agents\/aaaaaaaa-/);
  });

  test("empty and error states", async ({ page }) => {
    await installBuilderMock(page, { empty: true });
    await page.goto("/ui/builder/agents");
    await expect(page.getByText("No agents yet")).toBeVisible();
    await expectAxeClean(page, "agents, empty");

    const page2 = await page.context().newPage();
    await installBuilderMock(page2, { fail: ["/agents"] });
    await page2.goto("/ui/builder/agents");
    await expect(page2.getByRole("alert").filter({ hasText: "Couldn't load agents" })).toBeVisible({ timeout: 15_000 });
    await expect(page2.getByRole("alert")).toContainText("builder store unavailable");
  });

  test("new agent dialog: name, description, the project it bills to, advanced choices, then the editor's setup steps", async ({ page }) => {
    const st = await installBuilderMock(page, { projects: [{ id: PROJECT, name: "Governance programme" }, { id: PROJECT_2, name: "Model risk" }] });
    await page.goto("/ui/builder/agents");
    await page.getByRole("button", { name: "New agent" }).first().click();
    const dialog = page.getByRole("dialog", { name: "New agent" });
    await expect(dialog).toBeVisible();
    const create = dialog.getByRole("button", { name: "Create agent" });
    await expect(create).toBeDisabled();
    await dialog.getByLabel("Name your agent").fill("Evidence collector");
    await dialog.getByLabel("Describe what it should do").fill("Gathers evidence for controls due this month.");
    // owner rule: no agent without a project — Create waits for one
    await expect(dialog.getByLabel("Bill to project")).toHaveValue("");
    await expect(create).toBeDisabled();
    await dialog.getByLabel("Bill to project").selectOption(PROJECT_2);
    await expect(create).toBeEnabled();
    await expect(dialog.getByRole("group", { name: "Connection format" })).toHaveCount(0);
    await dialog.getByRole("button", { name: "Advanced" }).click();
    await expect(dialog.getByRole("button", { name: "Advanced" })).toHaveAttribute("aria-expanded", "true");
    await expect(dialog.getByRole("radio", { name: /Shared/ })).toBeChecked();
    await expect(dialog.getByRole("radio", { name: /^No/ })).toBeChecked();
    await dialog.getByRole("radio", { name: /Per person/ }).check();
    await dialog.getByRole("radio", { name: /^Yes/ }).check();
    // the shared ModelPicker; the person's default model is shown until they choose
    await expect(dialog.getByLabel("Model")).toHaveAccessibleName(/^Model claude-default/);
    await dialog.getByLabel("Model").click();
    await page.getByRole("listbox", { name: "Models" }).getByRole("option", { name: /gpt-review/ }).click();
    await expect(dialog.getByLabel("Model")).toHaveAccessibleName(/^Model gpt-review/);
    await expect(dialog.getByText("isn't available in this workspace yet")).toBeVisible();
    await expectAxeClean(page, "new agent dialog, advanced open");
    await create.click();

    await expect(page).toHaveURL(/\/ui\/builder\/agents\/aaaaaaaa-.*\?setup=1/);
    expect(sent(st, "POST", "/v1/builder/agents")).toEqual([
      { name: "Evidence collector", description: "Gathers evidence for controls due this month.", modelAgentId: MODEL_B, connectionFormat: "per_user", computerUse: true, projectId: PROJECT_2 },
    ]);
    await expect(page.getByRole("heading", { level: 1, name: "Evidence collector" })).toBeVisible();
    const setup = page.getByRole("group", { name: "Agent setup" });
    await expect(setup.getByText("Instructions", { exact: true })).toBeVisible();
    await setup.getByRole("button", { name: "Save and continue" }).click();
    await expect(page).not.toHaveURL(/setup=1/);
    await expect(page.getByText("No conversations yet")).toBeVisible();
  });

  test("import: a valid bundle creates the agent and reports dropped tools; a bad file is refused before sending", async ({ page }) => {
    const st = await installBuilderMock(page);
    await page.goto("/ui/builder/agents");
    const file = page.getByLabel("Agent export file");
    await file.setInputFiles({ name: "bad.json", mimeType: "application/json", buffer: Buffer.from("{not json") });
    await expect(page.getByText("This file isn't valid JSON")).toBeVisible();
    expect(sent(st, "POST", "/v1/builder/agents/import")).toEqual([]);

    const bundle = { version: 1, agent: { name: "Imported reviewer", description: "From another workspace" }, skills: [] };
    await file.setInputFiles({ name: "imported.agent.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(bundle)) });
    // the importer chooses the project the agent bills to (never the bundle)
    const confirm = page.getByRole("dialog", { name: "Import Imported reviewer" });
    await expect(confirm.getByLabel("Bill to project")).toHaveValue(PROJECT); // the only one, preselected
    await expectAxeClean(page, "import: choose a project");
    await confirm.getByRole("button", { name: "Import" }).click();
    await expect(page.getByText(/Imported Imported reviewer\. Left out 1 tool you don't have access to: Payroll export/)).toBeVisible();
    expect(sent(st, "POST", "/v1/builder/agents/import")).toEqual([{ bundle, projectId: PROJECT }]);
    await expect(page.getByRole("heading", { level: 1, name: "Imported reviewer" })).toBeVisible();
  });

  test("with no project to bill to, the dialog says how to get one and cannot create", async ({ page }) => {
    const st = await installBuilderMock(page, { projects: [] });
    await page.goto("/ui/builder/agents");
    await page.getByRole("button", { name: "New agent" }).first().click();
    const dialog = page.getByRole("dialog", { name: "New agent" });
    await dialog.getByLabel("Name your agent").fill("Orphan");
    await expect(dialog.getByRole("note")).toContainText("No project to bill to");
    await expect(dialog.getByRole("note")).toContainText("Ask a project owner or an admin to add you");
    await expect(dialog.getByRole("button", { name: "Create agent" })).toBeDisabled();
    await expectAxeClean(page, "new agent, no project");
    expect(sent(st, "POST", "/v1/builder/agents")).toEqual([]);
  });
});
