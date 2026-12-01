/**
 * ADR-0353 — the OpenAPI tool source model. The SPA mirrors the shared vocabularies and limits (it does not import
 * @regulait/shared at runtime), so these tests import the shared source and fail on drift.
 */
import { describe, expect, it } from "vitest";
import * as m from "./openApiToolsModel";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const shared = async (file: string): Promise<Any> => import(/* @vite-ignore */ new URL(`../../../../../../packages/shared/src/${file}`, import.meta.url).pathname);

const op = (state: m.OperationState, allowed: m.AdminEvent[], reason?: string): m.Operation =>
  ({
    state,
    allowedEvents: allowed,
    lifecycle: { transitions: [{ event: "approve", to: "approved", allowed: allowed.includes("approve"), ...(reason ? { reason } : {}) }] },
  }) as unknown as m.Operation;

describe("the mirrored vocabularies match @regulait/shared", () => {
  it("states, admin events, limit and name pattern", async () => {
    const s = await shared("openapi-tools.ts");
    expect(m.OPENAPI_OPERATION_STATES).toEqual(s.OPENAPI_OPERATION_STATES);
    expect(m.OPENAPI_OPERATION_ADMIN_EVENTS).toEqual(s.OPENAPI_OPERATION_ADMIN_EVENTS);
    expect(m.OPENAPI_MAX_SPEC_BYTES).toBe(s.OPENAPI_MAX_SPEC_BYTES);
    expect(String(m.SOURCE_NAME)).toBe(String(s.OPENAPI_SOURCE_NAME));
  });
  it("every state has a label, a tone and a sentence", () => {
    for (const st of m.OPENAPI_OPERATION_STATES) expect(m.STATE_LABEL[st] && m.STATE_TONE[st] && m.STATE_HELP[st]).toBeTruthy();
    for (const e of m.OPENAPI_OPERATION_ADMIN_EVENTS) expect(m.EVENT_LABEL[e]).toBeTruthy();
  });
});

describe("inputBody: the document's address (ADR-0353 follow-up (b))", () => {
  it("sends an http or https address as specUrl, trimmed", () => {
    expect(m.inputBody("url", " https://api.example.com/openapi.json ")).toEqual({ body: { specUrl: "https://api.example.com/openapi.json" } });
    expect(m.inputBody("url", "http://10.0.0.5/spec.yaml")).toEqual({ body: { specUrl: "http://10.0.0.5/spec.yaml" } });
  });

  it("refuses anything else before it is sent", () => {
    for (const bad of ["", "not a url", "ftp://x/spec", "https://user:pw@api.example.com/openapi.json", `https://x.test/${"a".repeat(2048)}`]) {
      expect(m.inputBody("url", bad)).toHaveProperty("error");
    }
  });
});

describe("importBody", () => {
  const ok = { ...m.EMPTY_DRAFT, name: "orders-api", baseUrl: "https://api.example.com", text: "openapi: 3.0.0" };
  it("builds a spec request, trimmed, with no private-range flag by default", () => {
    expect(m.importBody({ ...ok, name: " orders-api ", text: "  openapi: 3.0.0\n" })).toEqual({
      body: { name: "orders-api", baseUrl: "https://api.example.com", spec: "openapi: 3.0.0" },
    });
  });
  it("asks for private ranges only when chosen", () => {
    expect(m.importBody({ ...ok, privateRanges: "yes" })).toMatchObject({ body: { allowPrivateRanges: true } });
  });
  it("names the first thing to fix", () => {
    expect(m.importBody({ ...ok, name: "Bad Name" })).toMatchObject({ field: "name" });
    expect(m.importBody({ ...ok, baseUrl: "ftp://x" })).toMatchObject({ field: "baseUrl" });
    expect(m.importBody({ ...ok, baseUrl: "not a url" })).toMatchObject({ field: "baseUrl" });
    expect(m.importBody({ ...ok, text: " " })).toMatchObject({ field: "text" });
  });
  it("refuses a document over 2 MiB and an endpoint list that is not a JSON array", () => {
    expect(m.importBody({ ...ok, text: "x".repeat(m.OPENAPI_MAX_SPEC_BYTES + 1) })).toMatchObject({ field: "text" });
    expect(m.importBody({ ...ok, mode: "endpoints", text: "{" })).toMatchObject({ field: "text" });
    expect(m.importBody({ ...ok, mode: "endpoints", text: "[]" })).toMatchObject({ field: "text" });
    expect(m.importBody({ ...ok, mode: "endpoints", text: '[{"method":"GET","path":"/a","description":"d"}]' })).toMatchObject({ body: { endpoints: [{ path: "/a" }] } });
  });
});

describe("whyNot", () => {
  it("is null when the event is allowed, the server's reason when it is not, and a fallback sentence otherwise", () => {
    expect(m.whyNot(op("staged", ["approve"]), "approve")).toBeNull();
    expect(m.whyNot(op("approved", ["revoke"], "already served"), "approve")).toBe("already served");
    expect(m.whyNot(op("rejected", []), "revoke")).toMatch(/cannot be revoked/);
  });
});

describe("sentences", () => {
  it("counts by state in a fixed order and says when there are none", () => {
    expect(m.countsSentence({ approved: 2, staged: 3 })).toBe("3 waiting for review · 2 served");
    expect(m.countsSentence({})).toBe("No operations");
  });
  it("says what a re-import did and calls out withheld operations", () => {
    const r: m.ReimportResult = {
      sourceId: "s",
      unchanged: 4,
      skipped: [],
      transitions: [
        { operationKey: "GET /a", event: "import", from: null, to: "staged" },
        { operationKey: "GET /b", event: "drift", from: "approved", to: "drifted" },
      ],
    };
    expect(m.reimportSentence(r)).toBe("Re-imported: 1 new, 1 changed state, 4 unchanged. 1 approved operation changed and is withheld until approved again.");
  });
  it("shows the request line and digest compactly", () => {
    expect(m.requestLine({ request: { method: "get", path: "/o/{id}", mapper: [] } } as unknown as m.OperationDefinition)).toBe("GET /o/{id}");
    expect(m.requestLine(null)).toBe("—");
    expect(m.shortDigest("a".repeat(64))).toBe("aaaaaaaaaaaa");
  });
});
