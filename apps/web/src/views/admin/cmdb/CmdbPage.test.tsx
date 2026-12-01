/** ADR-0358: the CMDB screen shell renders its sections (react-dom/server, no data). The data paths, step-ups and the revoke are in e2e/cmdb.mock.spec.ts. */
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import CmdbPage from "./CmdbPage";

describe("CmdbPage", () => {
  it("renders the add form, the connector list and no detail without a selection", () => {
    const out = renderToStaticMarkup(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter initialEntries={["/admin/cmdb"]}>
          <CmdbPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(out).toContain("CMDB connectors");
    expect(out).toContain("Add a connector");
    expect(out).toContain("Instance address");
    expect(out).not.toContain("Sync runs");
  });
});
