import { describe, expect, it } from "vitest";
import {
  configBody, configDraftOf, configMoves, configRelaxes, createBody, credentialBody, emptyCreateDraft, enableBlocker, instanceUrlProblem, reasonProblem, runSummary,
  type CmdbConnector,
} from "./cmdbModel";

const conn = (over: Partial<CmdbConnector> = {}): CmdbConnector => ({
  id: "c1",
  name: "prod",
  kind: "servicenow",
  instanceUrl: "https://acme.service-now.com",
  sourceName: "RegulAIt",
  ciClasses: { agent: "cmdb_ci_appl", mcp_server: "cmdb_ci_appl", model: "cmdb_ci_appl", endpoint: "cmdb_ci_appl" },
  enabled: false,
  readBackOwnership: false,
  credential: null,
  posture: { exportOnly: true, airGapped: false, egressAllowed: false, canRun: false, setup: [] },
  lastRun: null,
  createdAt: "2026-12-01T00:00:00Z",
  updatedAt: "2026-12-01T00:00:00Z",
  ...over,
});

describe("cmdb model (ADR-0358)", () => {
  it("accepts only an https origin", () => {
    expect(instanceUrlProblem("https://acme.service-now.com")).toBeNull();
    expect(instanceUrlProblem("https://acme.service-now.com/")).toBeNull();
    for (const bad of ["http://acme.service-now.com", "https://u:p@acme.service-now.com", "https://acme.service-now.com/x", "https://acme.service-now.com/?a=1", "nonsense"]) {
      expect(instanceUrlProblem(bad), bad).not.toBeNull();
    }
  });
  it("create body is checked field by field", () => {
    const d = { ...emptyCreateDraft(), name: " prod ", instanceUrl: "https://acme.service-now.com" };
    expect(createBody(d)).toEqual({ ok: true, body: { name: "prod", kind: "servicenow", instanceUrl: "https://acme.service-now.com", sourceName: "RegulAIt", ciClasses: d.ciClasses } });
    expect(createBody({ ...d, name: " " }).ok).toBe(false);
    expect(createBody({ ...d, sourceName: "-bad" }).ok).toBe(false);
    expect(createBody({ ...d, ciClasses: { ...d.ciClasses, model: "DROP TABLE" } }).ok).toBe(false);
  });
  it("config body carries only what changed, and a reason", () => {
    const c = conn();
    const d = { ...configDraftOf(c), reason: " tidy " };
    expect(configBody(d, c).ok).toBe(false); // nothing changed
    expect(configBody({ ...d, sourceName: "Gov AI" }, c)).toEqual({ ok: true, body: { reason: "tidy", sourceName: "Gov AI" } });
    expect(configBody({ ...d, ciClasses: { ...d.ciClasses, agent: "cmdb_ci_service" } }, c)).toEqual({ ok: true, body: { reason: "tidy", ciClasses: { agent: "cmdb_ci_service" } } });
    expect(configBody({ ...d, readBackOwnership: true }, c)).toEqual({ ok: true, body: { reason: "tidy", readBackOwnership: true } });
    expect(configBody({ ...d, sourceName: "Gov AI", reason: "" }, c).ok).toBe(false);
    expect(configBody({ ...d, instanceUrl: "http://x.service-now.com" }, c).ok).toBe(false);
  });
  it("a trailing slash is not a move; another host is", () => {
    const c = conn();
    expect(configMoves({ ...configDraftOf(c), instanceUrl: "https://acme.service-now.com/" }, c)).toBe(false);
    expect(configMoves({ ...configDraftOf(c), instanceUrl: "https://other.service-now.com" }, c)).toBe(true);
    expect(configBody({ ...configDraftOf(c), instanceUrl: "https://acme.service-now.com/", reason: "x" }, c).ok).toBe(false);
  });
  it("only turning the read-back on is a relaxation", () => {
    expect(configRelaxes({ ...configDraftOf(conn()), readBackOwnership: true }, conn())).toBe(true);
    expect(configRelaxes({ ...configDraftOf(conn({ readBackOwnership: true })), readBackOwnership: false }, conn({ readBackOwnership: true }))).toBe(false);
  });
  it("credential body is compare-and-set on the live credential", () => {
    const d = { username: " svc ", password: "pw", reason: "rotate" };
    expect(credentialBody(d, conn())).toEqual({ ok: true, body: { username: "svc", password: "pw", replacesCredentialId: null, reason: "rotate" } });
    const withCred = conn({ credential: { id: "cred-1", username: "svc", createdAt: "x" } });
    expect(credentialBody(d, withCred)).toMatchObject({ ok: true, body: { replacesCredentialId: "cred-1" } });
    expect(credentialBody({ ...d, password: "" }, conn()).ok).toBe(false);
    expect(credentialBody({ ...d, reason: "  " }, conn()).ok).toBe(false);
  });
  it("says why a connector cannot be enabled", () => {
    expect(enableBlocker(conn())).toBe("Store a credential first.");
    expect(enableBlocker(conn({ posture: { ...conn().posture, airGapped: true } }))).toMatch(/air-gapped/);
    expect(enableBlocker(conn({ credential: { id: "c", username: "u", createdAt: "x" } }))).toBeNull();
    expect(enableBlocker(conn({ enabled: true }))).toBeNull();
  });
  it("reason and run summary", () => {
    expect(reasonProblem("x".repeat(501))).not.toBeNull();
    expect(reasonProblem("ok")).toBeNull();
    expect(runSummary({ itemsExamined: 10, itemsPushed: 6, itemsUnchanged: 3, itemsFailed: 1 } as never)).toBe("6 sent, 3 unchanged, 1 failed of 10");
  });
});
