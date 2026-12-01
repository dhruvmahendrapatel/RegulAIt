/**
 * ADR-0361 — the AI SaaS model. The SPA mirrors the shared vocabularies (it does not import @regulait/shared at
 * runtime), so these tests import the shared source and fail on drift.
 */
import { describe, expect, it } from "vitest";
import * as m from "./aiSaasModel";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const shared = async (file: string): Promise<Any> => import(/* @vite-ignore */ new URL(`../../../../../../packages/shared/src/${file}`, import.meta.url).pathname);

const GUID_A = "11111111-1111-4111-8111-111111111111";
const GUID_B = "22222222-2222-4222-8222-222222222222";

describe("the mirrored vocabularies match @regulait/shared", () => {
  it("vendors, app classes, capture modes, remediation statuses, error codes and bounds", async () => {
    const s = await shared("ai-saas-monitor.ts");
    expect(m.AI_SAAS_VENDORS).toEqual(s.AI_SAAS_MONITOR_VENDORS);
    expect(m.M365_APP_CLASSES).toEqual(s.M365_COPILOT_APP_CLASSES);
    expect(m.AI_SAAS_CONTENT_CAPTURE_MODES).toEqual(s.AI_SAAS_CONTENT_CAPTURE_MODES);
    expect(m.AI_SAAS_REMEDIATION_STATUSES).toEqual(s.AI_SAAS_REMEDIATION_STATUSES);
    expect(m.AI_SAAS_ERROR_CODES).toEqual(s.AI_SAAS_MONITOR_ERROR_CODES);
    expect(m.AI_SAAS_MAX_BACKFILL_DAYS).toBe(s.AI_SAAS_MONITOR_MAX_BACKFILL_DAYS);
    expect(m.AI_SAAS_MAX_USERS).toBe(s.AI_SAAS_MONITOR_MAX_USERS);
  });

  it("every vocabulary value has words", () => {
    for (const c of m.AI_SAAS_CONTENT_CAPTURE_MODES) expect(m.CAPTURE_LABEL[c]).toBeTruthy();
    for (const st of m.AI_SAAS_REMEDIATION_STATUSES) expect(m.REMEDIATION_LABEL[st] && m.REMEDIATION_TONE[st]).toBeTruthy();
    for (const st of m.AI_SAAS_RUN_STATUSES) expect(m.RUN_STATUS_LABEL[st] && m.RUN_STATUS_TONE[st]).toBeTruthy();
    for (const c of m.AI_SAAS_ERROR_CODES) expect(m.ERROR_LABEL[c], c).toBeTruthy();
  });

  it("the remediation machine's events have the words the buttons use", async () => {
    const s = await shared("ai-saas-monitor.ts");
    const events = Object.keys(s.AI_SAAS_REMEDIATION_MACHINE.def.transitions);
    for (const e of ["execute", "cancel", "succeed"]) expect(events).toContain(e);
  });

  it("every outcome code the gateway records has a sentence", () => {
    const src = ["deleted", "already_absent", "verified_absent", "not_applied", "not_found_at_vendor", "outcome_unknown", "settle_unreadable", "lease_expired", "execution_mode_blocked", "no_remediation_credential", "vendor_unauthorized", "vendor_forbidden", "vendor_http_error", "unusable_vendor_ref", "approval_denied", "approval_expired", "withdrawn"];
    for (const c of src) expect(m.OUTCOME_LABEL[c], c).toBeTruthy();
    expect(m.outcomeSentence(null)).toBe("");
  });
});

describe("connector configuration forms", () => {
  it("Microsoft 365 Copilot: lists users one per line, checks GUIDs and builds the document", () => {
    const f = { ...m.EMPTY_CONFIG_FORM, tenantId: GUID_A, clientId: GUID_B, userIds: `${GUID_A}\n${GUID_B}, ${GUID_A}` };
    expect(m.configFormProblem("m365_copilot", f)).toBeNull();
    expect(m.configFromForm("m365_copilot", f)).toEqual({
      tenantId: GUID_A,
      clientId: GUID_B,
      users: { mode: "listed", ids: [GUID_A, GUID_B] },
      appClasses: [],
      backfillDays: 7,
    });
  });

  it("Microsoft 365 Copilot: refuses a bad GUID, an empty list and a backfill out of range", () => {
    const ok = { ...m.EMPTY_CONFIG_FORM, tenantId: GUID_A, clientId: GUID_B, userIds: GUID_A };
    expect(m.configFormProblem("m365_copilot", { ...ok, tenantId: "nope" })).toMatch(/tenant/i);
    expect(m.configFormProblem("m365_copilot", { ...ok, clientId: "" })).toMatch(/client/i);
    expect(m.configFormProblem("m365_copilot", { ...ok, userIds: "" })).toMatch(/at least one user/i);
    expect(m.configFormProblem("m365_copilot", { ...ok, userIds: "abc" })).toMatch(/not a GUID/);
    expect(m.configFormProblem("m365_copilot", { ...ok, backfillDays: "31" })).toMatch(/1 to 30/);
    expect(m.configFormProblem("m365_copilot", { ...ok, backfillDays: "2.5" })).toMatch(/whole number/);
  });

  it("Microsoft 365 Copilot: every user needs no list", () => {
    const f = { ...m.EMPTY_CONFIG_FORM, tenantId: GUID_A, clientId: GUID_B, usersMode: "all" as const };
    expect(m.configFormProblem("m365_copilot", f)).toBeNull();
    expect((m.configFromForm("m365_copilot", f) as Any).users).toEqual({ mode: "all" });
  });

  it("ChatGPT Enterprise and Claude Enterprise", () => {
    const chat = { ...m.EMPTY_CONFIG_FORM, principal: "organization" as const, principalId: "org-abc_1" };
    expect(m.configFormProblem("chatgpt_enterprise", chat)).toBeNull();
    expect(m.configFromForm("chatgpt_enterprise", chat)).toEqual({ principal: "organization", principalId: "org-abc_1", backfillDays: 7 });
    expect(m.configFormProblem("chatgpt_enterprise", { ...chat, principalId: "a b" })).toMatch(/letters, digits/);
    const claude = { ...m.EMPTY_CONFIG_FORM, organizationIds: "o1\no2" };
    expect(m.configFormProblem("claude_enterprise", claude)).toBeNull();
    expect(m.configFromForm("claude_enterprise", claude)).toEqual({ organizationIds: ["o1", "o2"], backfillDays: 7 });
    expect(m.configFormProblem("claude_enterprise", { ...claude, organizationIds: "bad id!" })).toMatch(/not a valid/);
    expect(m.configFormProblem("claude_enterprise", { ...claude, organizationIds: Array.from({ length: 21 }, (_, i) => `o${i}`).join(" ") })).toMatch(/at most 20/);
  });

  it("a stored configuration round-trips through the form", () => {
    const cfg = { tenantId: GUID_A, clientId: GUID_B, users: { mode: "listed", ids: [GUID_A] }, appClasses: [m.M365_APP_CLASSES[0]], backfillDays: 14 };
    expect(m.configFromForm("m365_copilot", m.formFromConfig("m365_copilot", cfg))).toEqual(cfg);
    const chat = { principal: "workspace", principalId: "ws-1", backfillDays: 3 };
    expect(m.configFromForm("chatgpt_enterprise", m.formFromConfig("chatgpt_enterprise", chat))).toEqual(chat);
  });

  it("scope summaries use real plurals", () => {
    expect(m.scopeSummary("m365_copilot", { users: { mode: "all" } })).toBe("Every user in the tenant");
    expect(m.scopeSummary("m365_copilot", { users: { mode: "listed", ids: ["a"] } })).toBe("1 listed user");
    expect(m.scopeSummary("m365_copilot", { users: { mode: "listed", ids: ["a", "b"] } })).toBe("2 listed users");
    expect(m.scopeSummary("claude_enterprise", { organizationIds: [] })).toBe("The whole organisation");
    expect(m.scopeSummary("claude_enterprise", { organizationIds: ["a", "b"] })).toBe("2 child organisations");
  });
});

describe("vendor names", () => {
  it("come from the catalogue, without the export's own name in brackets", () => {
    const label = m.vendorLabels([{ vendor: "m365_copilot", label: "Acme Suite Assistant (interaction export)" }]);
    expect(label("m365_copilot")).toBe("Acme Suite Assistant");
    expect(label("claude_enterprise")).toBe("claude enterprise");
  });
  it("the shared catalogue's labels are what the screen shows", async () => {
    const s = await shared("ai-saas-monitor.ts");
    const label = m.vendorLabels(Object.values(s.AI_SAAS_MONITOR_CATALOGUE) as m.CatalogueEntry[]);
    for (const v of m.AI_SAAS_VENDORS) expect(label(v).length).toBeGreaterThan(3);
  });
});

describe("run sentences", () => {
  const base = { interactionsNew: 3, interactionsSeen: 10, findingsCreated: 1, errorCode: null, errorDetail: null };
  it("says what a finished run read, with real plurals", () => {
    expect(m.runSentence({ ...base, status: "succeeded" })).toBe("Run finished: 3 new of 10 interactions read, 1 finding.");
    expect(m.runSentence({ ...base, status: "succeeded", interactionsNew: 1, interactionsSeen: 1, findingsCreated: 0 })).toBe("Run finished: 1 new of 1 interaction read, 0 findings.");
  });
  it("names why a run failed or did not start, and closes the detail with a full stop", () => {
    expect(m.runSentence({ ...base, status: "failed", errorCode: "egress_refused", errorDetail: "add graph.microsoft.com" })).toBe(
      "The run failed: A vendor host is not on the egress allow-list. add graph.microsoft.com.",
    );
    expect(m.runSentence({ ...base, status: "refused", errorCode: "disabled" })).toBe("The run did not start: Monitoring or the connector is off.");
  });
});

describe("remediation lifecycle and paging", () => {
  const row = (transitions: m.LifecycleTransition[]): m.RemediationView => ({
    id: "r",
    connectorId: "c",
    interactionId: "i",
    action: "delete_conversation",
    conversationRef: "conv-1",
    status: "approved",
    approvalId: "a",
    requestedBy: "u",
    outcomeCode: null,
    vendorStatus: null,
    createdAt: "2026-12-01T00:00:00Z",
    updatedAt: "2026-12-01T00:00:00Z",
    finishedAt: null,
    lifecycle: { machine: "ai_saas_remediation", state: "approved", terminal: false, transitions },
  });
  const t = (event: string, allowed: boolean, reason?: string): m.LifecycleTransition => ({ event, to: "x", allowed, ...(reason ? { reason } : {}), by: [], summary: "" });

  it("a button is allowed exactly when the server's lifecycle allows the event, and says why not", () => {
    const r = row([t("execute", true), t("cancel", true), t("succeed", false, "only an action whose outcome is unknown is settled")]);
    expect(m.eventState(r, "execute")).toEqual({ allowed: true, reason: null });
    expect(m.eventState(r, "succeed")).toEqual({ allowed: false, reason: "only an action whose outcome is unknown is settled" });
    expect(m.eventState(row([]), "cancel")).toEqual({ allowed: false, reason: null });
  });

  it("says what a deletion did, and what to do when the result is unknown", () => {
    expect(m.remediationSentence({ status: "succeeded", outcomeCode: "deleted" })).toBe("The vendor deleted the conversation.");
    expect(m.remediationSentence({ status: "succeeded", outcomeCode: null })).toBe("The conversation is deleted.");
    expect(m.remediationSentence({ status: "unknown", outcomeCode: "outcome_unknown" })).toBe(
      "The result is not known yet. The vendor did not answer in time, so the result is not known. Settle it to read the vendor again.",
    );
    expect(m.remediationSentence({ status: "failed", outcomeCode: "vendor_forbidden" })).toBe("The deletion failed. The vendor refused the delete credential.");
    expect(m.remediationSentence({ status: "denied", outcomeCode: "approval_denied" })).toBe("An approver refused it.");
    expect(m.remediationSentence({ status: "requested", outcomeCode: null })).toBe("Waiting for approval");
  });

  it("shortens a long vendor id and keeps a short one", () => {
    expect(m.shortRef("conv-1")).toBe("conv-1");
    expect(m.shortRef("0123456789abcdefghij")).toBe("01234567…ghij");
  });

  it("builds the keyset page url", () => {
    expect(m.nextPageUrl("/v1/x", null)).toBe("/v1/x");
    expect(m.nextPageUrl("/v1/x", "abc", { withFindings: "true" })).toBe("/v1/x?before=abc&withFindings=true");
    expect(m.nextPageUrl("/v1/x", undefined, { withFindings: undefined })).toBe("/v1/x");
  });
});
