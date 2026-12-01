/**
 * ADR-0342 slice 2 — the approval queue's priority and due-date controls, against a mocked gateway:
 *
 *  - the Triage table shows each pending task's priority;
 *  - "Schedule" opens one dialog per task; raising the priority is sent as a plain PUT with only what changed, and the
 *    queue reloads with the new priority;
 *  - lowering it (a loosening) says so before saving, then goes through the step-up prompt and is resent once, unchanged;
 *  - a warn time with no due time is refused in the dialog, with no request sent;
 *  - an approval with no assignment cannot be scheduled, and says why;
 *  - axe (WCAG 2.x A/AA, light and dark) on the dialog.
 */
import { expect, test, type Page, type Route } from "@playwright/test";
import { expectAxeClean } from "./prompts-fixtures";
import { confirmStepUp, requireStepUpOn } from "./step-up-harness";

const json = (route: Route, body: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
const U = (n: number) => `${String(n).padStart(8, "0")}-0000-4000-8000-0000000000b4`;
const ME = { userId: U(99), isAdmin: true, user: { id: U(99), email: "ada@example.test", displayName: "Ada Admin" } };
const DAY = 86_400_000;
const inDays = (n: number) => new Date(Date.now() + n * DAY).toISOString();

interface Task {
  id: string;
  label: string;
  assignment: Record<string, unknown> | null;
}

async function mock(page: Page) {
  const tasks: Task[] = [
    { id: U(1), label: "Stage sign-off one", assignment: { assigneeKind: "team", assigneeId: U(30), claimedByUserId: null, claimable: false, slaState: "ok", priority: "normal", warnAt: null, dueAt: inDays(3), escalationAssigneeKind: null } },
    { id: U(2), label: "Stage sign-off two", assignment: { assigneeKind: "team", assigneeId: U(30), claimedByUserId: null, claimable: false, slaState: "ok", priority: "urgent", warnAt: inDays(2), dueAt: inDays(3), escalationAssigneeKind: null } },
    { id: U(3), label: "Stage sign-off three", assignment: null },
  ];
  const puts: Array<{ id: string; body: Record<string, unknown> }> = [];
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    if (req.resourceType() === "document" || (!p.startsWith("/v1") && !p.startsWith("/auth"))) return route.continue();
    if (p === "/auth/me") return json(route, { ...ME, via: "session", mustChangePassword: false, totpEnabled: true, passwordSet: true, mfaSetupRequired: false });
    if (p === "/v1/me") return json(route, ME);
    if (p === "/v1/approvals" && req.method() === "GET") {
      const rows = tasks.map((t) => ({
        id: t.id,
        status: "pending",
        objectType: "workflow",
        objectLabel: t.label,
        stageId: null,
        requestedAt: "2026-11-30T12:00:00.000Z",
        userId: U(1),
        approverUserId: U(2),
        approverName: "Avery Approver",
        ...(t.assignment ? { assignment: t.assignment } : {}),
      }));
      return json(route, { approvals: rows, total: rows.length, hasMore: false, limit: 100 });
    }
    const put = p.match(/^\/v1\/approvals\/([0-9a-f-]+)\/schedule$/);
    if (put && req.method() === "PUT") {
      const body = req.postDataJSON() as Record<string, unknown>;
      puts.push({ id: put[1]!, body });
      const t = tasks.find((x) => x.id === put[1])!;
      if (typeof body.priority === "string") t.assignment = { ...t.assignment, priority: body.priority };
      return json(route, { assignment: t.assignment, relaxations: [] });
    }
    if (p === "/v1/approvals/sla-policies") return json(route, { policies: [], note: "" });
    if (p === "/v1/approvals/assignment-rules") return json(route, { rules: [], note: "" });
    if (p === "/v1/approvals/workload") return json(route, { workload: [], note: "" });
    if (p === "/v1/users") return json(route, { users: [] });
    if (p === "/v1/teams") return json(route, { teams: [] });
    if (p === "/v1/projects") return json(route, { projects: [] });
    return json(route, {});
  });
  return { puts };
}

test.describe("approval task priority and due date (ADR-0342 slice 2)", () => {
  test("shows each task's priority and saves a raised priority as a plain PUT", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/review-workbench");
    const row1 = page.getByRole("row", { name: /Stage sign-off one/ });
    await expect(row1.getByText("Normal", { exact: true })).toBeVisible();
    await expect(page.getByRole("row", { name: /Stage sign-off two/ }).getByText("Urgent", { exact: true })).toBeVisible();

    await page.getByRole("button", { name: "Schedule Stage sign-off one" }).click();
    const dialog = page.getByRole("dialog", { name: "Schedule: Stage sign-off one" });
    await expectAxeClean(page, "Schedule dialog");
    await dialog.getByRole("combobox", { name: "Priority" }).selectOption("high");
    await expect(dialog.getByRole("status")).toHaveCount(0); // raising it loosens nothing
    await dialog.getByRole("button", { name: "Save schedule" }).click();

    await expect(dialog).toHaveCount(0);
    expect(state.puts).toEqual([{ id: U(1), body: { priority: "high" } }]);
    await expect(row1.getByText("High", { exact: true })).toBeVisible();
  });

  test("lowering the priority says it loosens, asks to confirm it is you, and is resent once", async ({ page }) => {
    const state = await mock(page);
    const su = await requireStepUpOn(page, { method: "PUT", path: new RegExp(`^/v1/approvals/${U(2)}/schedule$`), kind: "settings_relax" });
    await page.goto("/ui/admin/review-workbench");
    await page.getByRole("button", { name: "Schedule Stage sign-off two" }).click();
    const dialog = page.getByRole("dialog", { name: "Schedule: Stage sign-off two" });
    await dialog.getByRole("combobox", { name: "Priority" }).selectOption("low");
    await expect(dialog.getByRole("status")).toContainText("This loosens the task (a lower priority)");
    await dialog.getByRole("button", { name: "Save schedule" }).click();
    await confirmStepUp(page);
    await su.expectResentOnce();
    // the harness answers the first attempt; the mock gateway sees only the resend
    expect(state.puts).toEqual([{ id: U(2), body: { priority: "low" } }]);
    await expect(page.getByRole("row", { name: /Stage sign-off two/ }).getByText("Low", { exact: true })).toBeVisible();
  });

  test("a warn time with no due time is refused in the dialog, and nothing is sent", async ({ page }) => {
    const state = await mock(page);
    await page.goto("/ui/admin/review-workbench");
    // a task with no due time: clear it, then try to keep a warn time
    await page.getByRole("button", { name: "Schedule Stage sign-off two" }).click();
    const dialog = page.getByRole("dialog", { name: "Schedule: Stage sign-off two" });
    await dialog.getByRole("textbox", { name: "Due", exact: true }).fill("");
    await dialog.getByRole("textbox", { name: "Warn", exact: true }).fill("2026-12-30T09:00");
    await dialog.getByRole("button", { name: "Save schedule" }).click();
    await expect(dialog.getByText("A warn time needs a due time.")).toBeVisible();
    expect(state.puts).toEqual([]);
  });

  test("an approval with no assignment cannot be scheduled, and says why", async ({ page }) => {
    await mock(page);
    await page.goto("/ui/admin/review-workbench");
    const button = page.getByRole("button", { name: "Schedule Stage sign-off three" });
    await expect(button).toHaveAttribute("aria-disabled", "true");
    await expect(button).toHaveAttribute("title", "This approval has no assignment to schedule.");
    // Playwright will not click an aria-disabled control by default; force it, as a person pressing it would
    await button.click({ force: true });
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });
});
