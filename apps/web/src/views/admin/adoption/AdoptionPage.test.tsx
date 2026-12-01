/** ADR-0358: the adoption screen shell renders its five sections, the window filter and the tab fallback (react-dom/server, no data). Data paths, the people notice and the step-up save are in e2e/adoption.mock.spec.ts. */
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import AdoptionPage from "./AdoptionPage";

const html = (url: string) =>
  renderToStaticMarkup(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={[url]}>
        <AdoptionPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );

describe("AdoptionPage", () => {
  it("lists all five sections and defaults to active users", () => {
    const out = html("/admin/adoption");
    for (const t of ["Active users", "Top tools", "Seat utilisation", "People", "Privacy policy"]) expect(out).toContain(t);
    expect(out).toContain('aria-selected="true"');
    expect(out).toContain("Window");
  });
  it("the policy tab has no window filter", () => {
    const out = html("/admin/adoption?tab=policy");
    expect(out).not.toContain("Last 30 days");
  });
  it("an unknown tab falls back to active users", () => {
    expect(html("/admin/adoption?tab=nope")).toContain("Last 30 days");
  });
});
