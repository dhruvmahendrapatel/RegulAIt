import { describe, expect, it } from "vitest";
import {
  detectGroupsOverage,
  GRAPH_MAX_RESPONSE_BYTES,
  GRAPH_MEMBER_OBJECTS_URL,
  oidcLoginScope,
  resolveGroupsOverage,
} from "./oidc-groups-overage.js";
import type { EgressAllowEntry } from "./egress-guard.js";

const tid = "11111111-2222-4333-8444-555555555555";
const iss = `https://login.microsoftonline.com/${tid}/v2.0`;
const overageClaims = {
  iss,
  tid,
  _claim_names: { groups: "src1" },
  _claim_sources: { src1: { endpoint: "https://graph.windows.net/x/users/y/getMemberObjects" } },
};
const graphAllowed: EgressAllowEntry[] = [{ host: "graph.microsoft.com", allowPrivateRanges: false, allowPlaintextHttp: false }];
const publicDns = async () => [{ address: "20.190.128.1", family: 4 }];
const g1 = "0bbe91cc-b69e-414d-85a6-a043d6752215";
const g2 = "48931dac-3736-45e7-83e8-015e6dfd6f7c";

function graph(answer: () => Response) {
  const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init });
    return answer();
  }) as typeof fetch;
  return { calls, fetchImpl };
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("ADR-0038 amendment: detecting a groups overage", () => {
  it("Entra's _claim_names marker for the configured claim is an overage", () => {
    expect(detectGroupsOverage(overageClaims, "groups")).toBe("claim_sources");
  });
  it("hasgroups: true (implicit flow) is an overage for the groups claim only", () => {
    expect(detectGroupsOverage({ hasgroups: true }, "groups")).toBe("hasgroups");
    expect(detectGroupsOverage({ hasgroups: true }, "roles")).toBeNull();
    expect(detectGroupsOverage({ hasgroups: "true" }, "groups")).toBeNull();
  });
  it("a present claim is authoritative, even beside a marker", () => {
    expect(detectGroupsOverage({ ...overageClaims, groups: [g1] }, "groups")).toBeNull();
    expect(detectGroupsOverage({ ...overageClaims, groups: [] }, "groups")).toBeNull();
  });
  it("a marker for another claim, or a malformed marker, is not an overage of this one", () => {
    expect(detectGroupsOverage({ _claim_names: { roles: "src1" } }, "groups")).toBeNull();
    expect(detectGroupsOverage({ _claim_names: { groups: "" } }, "groups")).toBeNull();
    expect(detectGroupsOverage({ _claim_names: { groups: 1 } }, "groups")).toBeNull();
    expect(detectGroupsOverage({ _claim_names: ["groups"] }, "groups")).toBeNull();
    expect(detectGroupsOverage({}, "groups")).toBeNull();
  });
});

describe("ADR-0038 amendment: the login scope", () => {
  it("asks for User.Read only for an Entra tenant provider that maps groups", () => {
    expect(oidcLoginScope({ issuerUrl: iss, groupsClaim: "groups" })).toBe("openid email profile User.Read");
    expect(oidcLoginScope({ issuerUrl: `${iss}/`, groupsClaim: "groups" })).toBe("openid email profile User.Read");
    expect(oidcLoginScope({ issuerUrl: iss, groupsClaim: null })).toBe("openid email profile");
    expect(oidcLoginScope({ issuerUrl: "https://idp.example", groupsClaim: "groups" })).toBe("openid email profile");
    expect(oidcLoginScope({ issuerUrl: "https://login.microsoftonline.com/common/v2.0", groupsClaim: "groups" })).toBe("openid email profile");
  });
});

describe("ADR-0038 amendment: resolving an overage from Microsoft Graph", () => {
  it("calls me/getMemberObjects with the access token, never the URL in _claim_sources", async () => {
    const g = graph(() => json({ value: [g1, g2] }));
    const r = await resolveGroupsOverage(overageClaims, "at-123", { allowList: graphAllowed, resolve: publicDns, fetchImpl: g.fetchImpl });
    expect(r).toEqual({ ok: true, groups: [g1, g2] });
    expect(g.calls).toHaveLength(1);
    // the injected test fetch sees the guard's output; the host is the Graph host, never graph.windows.net
    expect(g.calls[0]!.url).not.toContain("graph.windows.net");
    expect(GRAPH_MEMBER_OBJECTS_URL).toBe("https://graph.microsoft.com/v1.0/me/getMemberObjects");
    expect(g.calls[0]!.url).toBe(GRAPH_MEMBER_OBJECTS_URL);
    const init = g.calls[0]!.init!;
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("authorization")).toBe("Bearer at-123");
    expect(JSON.parse(String(init.body))).toEqual({ securityEnabledOnly: true });
  });

  it("an issuer other than an Entra tenant fails closed without any request", async () => {
    const g = graph(() => json({ value: [g1] }));
    for (const claims of [
      { ...overageClaims, iss: "https://idp.example" },
      { ...overageClaims, tid: "99999999-2222-4333-8444-555555555555" },
      { ...overageClaims, iss: `https://sts.windows.net/${tid}/` },
    ]) {
      const r = await resolveGroupsOverage(claims, "at", { allowList: graphAllowed, resolve: publicDns, fetchImpl: g.fetchImpl });
      expect(r).toMatchObject({ ok: false, reason: "issuer_not_supported" });
    }
    expect(g.calls).toHaveLength(0);
  });

  it("no access token fails closed without any request", async () => {
    const g = graph(() => json({ value: [g1] }));
    const r = await resolveGroupsOverage(overageClaims, undefined, { allowList: graphAllowed, resolve: publicDns, fetchImpl: g.fetchImpl });
    expect(r).toMatchObject({ ok: false, reason: "no_access_token" });
    expect(g.calls).toHaveLength(0);
  });

  it("Graph not on the egress allow list fails closed (default deny), nothing is sent", async () => {
    const g = graph(() => json({ value: [g1] }));
    const r = await resolveGroupsOverage(overageClaims, "at", { allowList: [], resolve: publicDns, fetchImpl: g.fetchImpl });
    expect(r).toMatchObject({ ok: false, reason: "egress_blocked" });
    expect(g.calls).toHaveLength(0);
  });

  it("Graph resolving into a private range fails closed", async () => {
    const g = graph(() => json({ value: [g1] }));
    const r = await resolveGroupsOverage(overageClaims, "at", {
      allowList: graphAllowed,
      resolve: async () => [{ address: "169.254.169.254", family: 4 }],
      fetchImpl: g.fetchImpl,
    });
    expect(r).toMatchObject({ ok: false, reason: "egress_blocked" });
    expect(g.calls).toHaveLength(0);
  });

  it("a Graph error, a redirect, a malformed body or a network failure fails closed", async () => {
    const cases: Array<[() => Response, string]> = [
      [() => json({ error: { code: "Authorization_RequestDenied" } }, 403), "graph_error"],
      [() => new Response(null, { status: 302, headers: { location: "http://169.254.169.254/" } }), "egress_blocked"],
      [() => json({ value: "not-a-list" }), "malformed_response"],
      [() => json({ value: [g1, 7] }), "malformed_response"],
      [() => new Response("<html>", { status: 200 }), "malformed_response"],
      [() => { throw new Error("socket hang up"); }, "graph_unreachable"],
    ];
    for (const [answer, reason] of cases) {
      const g = graph(answer);
      const r = await resolveGroupsOverage(overageClaims, "at", { allowList: graphAllowed, resolve: publicDns, fetchImpl: g.fetchImpl });
      expect(r, reason).toMatchObject({ ok: false, reason });
    }
  });

  it("a body over the bound is refused, never truncated into a partial membership", async () => {
    const many = Array.from({ length: Math.ceil(GRAPH_MAX_RESPONSE_BYTES / 38) + 10 }, () => g1);
    const g = graph(() => json({ value: many }));
    const r = await resolveGroupsOverage(overageClaims, "at", { allowList: graphAllowed, resolve: publicDns, fetchImpl: g.fetchImpl });
    expect(r).toMatchObject({ ok: false, reason: "malformed_response" });
  });

  it("an empty membership from Graph is believed", async () => {
    const g = graph(() => json({ value: [] }));
    const r = await resolveGroupsOverage(overageClaims, "at", { allowList: graphAllowed, resolve: publicDns, fetchImpl: g.fetchImpl });
    expect(r).toEqual({ ok: true, groups: [] });
  });
});
