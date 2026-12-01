/**
 * ADR-0357 §4 (lane E38 follow-up): which rule of an effective policy refuses a governed call. Pure; the database half
 * (the RLS read, both call paths) is zz-adr0357-policy-enforcement.test.ts.
 */
import { describe, expect, it } from "vitest";
import { POLICY_RULE_NAMES, effectivePolicy, type GovernancePolicy } from "@regulait/shared";
import { ENFORCED_AT_CALL_TIME, POLICY_ENFORCEMENT, policyCallRefusal, policyRefusalDecision } from "./governance-policy-enforcement.js";

const PROJECT = "00000000-0000-4000-8000-0000000000a1";
const rules = (org: GovernancePolicy, project: GovernancePolicy = {}) =>
  effectivePolicy([
    { level: "org", subjectId: null, policy: org },
    { level: "project", subjectId: PROJECT, policy: project },
  ]);
const mcp = (serverName: string | null, toolName: string, surface: "tool" | "protocol" = "tool") => ({ type: "mcp" as const, serverName, toolName, surface });

describe("policyCallRefusal", () => {
  it("applies nothing when no level sets a rule", () => {
    const none = effectivePolicy([]);
    expect(policyCallRefusal(none, { type: "model", name: "claude" })).toBeNull();
    expect(policyCallRefusal(none, { type: "connector", name: "jira" })).toBeNull();
    expect(policyCallRefusal(none, mcp("github", "create_issue"))).toBeNull();
    expect(policyCallRefusal(none, { type: "a2a" })).toBeNull();
  });

  it("refuses a model or connector outside its allow-list, naming the rule and the level that set it", () => {
    const r = rules({ allowedAgents: ["claude", "gpt"], allowedConnectors: ["jira"] }, { allowedAgents: ["claude"] });
    expect(policyCallRefusal(r, { type: "model", name: "claude" })).toBeNull();
    const gpt = policyCallRefusal(r, { type: "model", name: "gpt" });
    expect(gpt).toMatchObject({ rule: "allowedAgents", setBy: { level: "project", subjectId: PROJECT } });
    expect(gpt!.reason).toContain("'gpt'");
    expect(gpt!.reason).toContain("project policy");
    expect(policyCallRefusal(r, { type: "connector", name: "jira" })).toBeNull();
    expect(policyCallRefusal(r, { type: "connector", name: "slack" })).toMatchObject({ rule: "allowedConnectors", setBy: { level: "org" } });
    // the allow-lists never touch the other call types
    expect(policyCallRefusal(r, mcp("github", "create_issue"))).toBeNull();
    expect(policyCallRefusal(r, { type: "a2a" })).toBeNull();
  });

  it("fails closed: an unknown name is outside every allow-list, and an empty list allows nothing", () => {
    expect(policyCallRefusal(rules({ allowedAgents: ["claude"] }), { type: "model", name: null })).toMatchObject({ rule: "allowedAgents" });
    expect(policyCallRefusal(rules({ allowedConnectors: ["jira"] }), { type: "connector", name: undefined })).toMatchObject({ rule: "allowedConnectors" });
    expect(policyCallRefusal(rules({ allowedMcpServers: [] }), mcp("github", "x"))).toMatchObject({ rule: "allowedMcpServers" });
    expect(policyCallRefusal(rules({ allowedMcpServers: ["github"] }), mcp(null, "x"))).toMatchObject({ rule: "allowedMcpServers" });
    expect(policyCallRefusal(rules({ deniedTools: ["github/delete_repo"] }), mcp(null, "delete_repo"))).toMatchObject({ rule: "deniedTools" });
  });

  it("refuses an MCP server outside its allow-list, on the tool and the protocol surface alike", () => {
    const r = rules({ allowedMcpServers: ["github"] });
    expect(policyCallRefusal(r, mcp("github", "create_issue"))).toBeNull();
    expect(policyCallRefusal(r, mcp("filesystem", "read_file"))).toMatchObject({ rule: "allowedMcpServers" });
    expect(policyCallRefusal(r, mcp("filesystem", "mcp:resources", "protocol"))).toMatchObject({ rule: "allowedMcpServers" });
  });

  it("refuses a denied tool by server/tool, inherited from any level, and only on the tool surface", () => {
    const r = rules({ deniedTools: ["github/delete_repo"] }, { deniedTools: ["github/push"] });
    expect(policyCallRefusal(r, mcp("github", "delete_repo"))).toMatchObject({ rule: "deniedTools" });
    expect(policyCallRefusal(r, mcp("github", "push"))).toMatchObject({ rule: "deniedTools" });
    expect(policyCallRefusal(r, mcp("github", "create_issue"))).toBeNull();
    // the same tool name on another server is not denied
    expect(policyCallRefusal(r, mcp("gitlab", "delete_repo"))).toBeNull();
    // a protocol method is not a tool
    expect(policyCallRefusal(r, mcp("github", "delete_repo", "protocol"))).toBeNull();
  });

  it("checks the server allow-list before the denied tools", () => {
    const r = rules({ allowedMcpServers: ["github"], deniedTools: ["filesystem/rm"] });
    expect(policyCallRefusal(r, mcp("filesystem", "rm"))).toMatchObject({ rule: "allowedMcpServers" });
  });

  it("builds a deny decision under the governance-policy rule id", () => {
    const refusal = policyCallRefusal(rules({ allowedAgents: [] }), { type: "model", name: "claude" })!;
    expect(policyRefusalDecision(refusal)).toEqual({
      effect: "deny",
      ruleId: "governance-policy",
      reason: refusal.reason,
      ruleChain: [{ rule: "governance-policy", outcome: "deny" }],
    });
  });
});

describe("POLICY_ENFORCEMENT", () => {
  it("names exactly which rules are applied at call time and which are not", () => {
    expect(POLICY_ENFORCEMENT.enforced).toBe(false);
    expect(POLICY_ENFORCEMENT.status).toBe("partially_enforced");
    expect([...POLICY_ENFORCEMENT.enforcedRules]).toEqual([...ENFORCED_AT_CALL_TIME]);
    expect([...POLICY_ENFORCEMENT.enforcedRules, ...POLICY_ENFORCEMENT.notEnforcedRules].sort()).toEqual([...POLICY_RULE_NAMES].sort());
    expect(POLICY_ENFORCEMENT.notEnforcedRules).toContain("maxCallsPerHour");
  });
});
