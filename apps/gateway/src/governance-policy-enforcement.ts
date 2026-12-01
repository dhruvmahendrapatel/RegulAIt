/**
 * ADR-0357 §4 (lane E38 follow-up): the effective org → business unit → project policy, applied at call time by the
 * governed decision core (ADR-0251): `governedEvaluateResource` (model, connector, A2A) and `governedEvaluate` (MCP).
 *
 * Enforced here (`ENFORCED_AT_CALL_TIME`):
 *  - `allowedAgents`     a model call to an agent whose name is not on the list is refused;
 *  - `allowedConnectors` a connector call to a connector whose name is not on the list is refused;
 *  - `allowedMcpServers` an MCP call (tool or protocol method) to a server whose name is not on the list is refused;
 *  - `deniedTools`       an MCP tool call named `server/tool` on the list is refused.
 * An empty allow-list allows nothing (the merge intersects lists, so an empty list is the strictest value). A rule no
 * level sets is not applied, so with no layers stored every call is decided exactly as before.
 *
 * The call is keyed by its attributed project: the org layer, the project's business unit and the project. An
 * unattributed call is decided against the org layer. No governed call carries a use case yet, so the use-case level
 * is not consulted here.
 *
 * Fail closed:
 *  - the layers are read through `regulait_governance_policy_chain` (migration `governance_policy_call_read`), never
 *    through the admin-only table directly: a call path runs as its caller, and an empty RLS read would be a looser
 *    policy than the stored one;
 *  - a project the call names that does not exist, a layer that no longer parses, and any read error throw, and every
 *    caller turns a throw into a refusal;
 *  - a target whose name is unknown is outside every allow-list.
 * Each refusal is audited by the call path's own decision row, under rule id `governance-policy`; the reason names the
 * rule and the level that set it (the kernel's rule-chain trace has no field for either).
 */
import { eq, projects, sql, type Db } from "@regulait/db";
import {
  POLICY_LEVELS,
  POLICY_RULE_NAMES,
  effectivePolicy,
  governancePolicySchema,
  type EffectiveRule,
  type PolicyLayerInput,
  type PolicyLevel,
  type PolicyRuleName,
} from "@regulait/shared";

/** the rule id of a refusal by the effective policy (the decision row's `rule_id`) */
export const GOVERNANCE_POLICY_RULE_ID = "governance-policy" as const;

/** the rules the decision core applies today; every other rule is stored and resolved but not yet applied */
export const ENFORCED_AT_CALL_TIME = ["allowedAgents", "allowedConnectors", "allowedMcpServers", "deniedTools"] as const satisfies readonly PolicyRuleName[];

const enforcedSet: ReadonlySet<string> = new Set(ENFORCED_AT_CALL_TIME);

/**
 * What every layer and effective-policy response says about enforcement, so an admin (or an agent) is never told a
 * stored rule is in force when it is not (ADR-0180). `enforced` is true only once every rule is applied.
 */
export const POLICY_ENFORCEMENT = Object.freeze({
  enforced: false,
  status: "partially_enforced",
  enforcedRules: Object.freeze([...ENFORCED_AT_CALL_TIME]),
  notEnforcedRules: Object.freeze(POLICY_RULE_NAMES.filter((r) => !enforcedSet.has(r))),
  reason:
    "the agent, connector and MCP server allow-lists and the denied tools are applied to every governed call; " +
    "the other rules are stored and resolved, not yet applied at call time",
} as const);

/** what a governed call is aimed at, as the policy rules name it */
export type PolicyCallTarget =
  | { type: "model"; name: string | null | undefined }
  | { type: "connector"; name: string | null | undefined }
  | { type: "a2a" }
  | { type: "mcp"; serverName: string | null | undefined; toolName: string; surface: "tool" | "protocol" };

export interface PolicyCallRefusal {
  rule: PolicyRuleName;
  setBy: { level: PolicyLevel; subjectId: string | null } | null;
  reason: string;
}

const where = (r: EffectiveRule) => (r.setBy ? (r.setBy.level === "org" ? "the organization's policy" : `the ${r.setBy.level.replace("_", " ")} policy`) : "the policy");

/** Pure: the first rule of the effective policy that refuses this call, or null. Exported for its tests. */
export function policyCallRefusal(rules: readonly EffectiveRule[], target: PolicyCallTarget): PolicyCallRefusal | null {
  const set = (name: PolicyRuleName) => {
    const r = rules.find((x) => x.rule === name);
    return r && r.value !== null ? r : null;
  };
  const allowList = (name: "allowedAgents" | "allowedConnectors" | "allowedMcpServers", subject: string | null | undefined, what: string) => {
    const r = set(name);
    if (!r) return null;
    const list = r.value as readonly string[];
    if (typeof subject === "string" && list.includes(subject)) return null;
    return {
      rule: name,
      setBy: r.setBy,
      reason: `${what} ${subject ? `'${subject}'` : "(name unknown)"} is not on ${where(r)}'s ${name} list; the call was refused and nothing was sent`,
    };
  };
  switch (target.type) {
    case "model":
      return allowList("allowedAgents", target.name, "the model");
    case "connector":
      return allowList("allowedConnectors", target.name, "the connector");
    case "a2a":
      return null;
    case "mcp": {
      const server = allowList("allowedMcpServers", target.serverName, "the MCP server");
      if (server) return server;
      const denied = set("deniedTools");
      if (!denied || target.surface !== "tool") return null;
      const key = `${target.serverName ?? ""}/${target.toolName}`;
      // an unknown server name cannot be told apart from a denied one: refuse (fail closed)
      if (!target.serverName || (denied.value as readonly string[]).includes(key)) {
        return { rule: "deniedTools", setBy: denied.setBy, reason: `the tool '${key}' is denied by ${where(denied)}; the call was refused and nothing was sent` };
      }
      return null;
    }
  }
}

/**
 * The effective policy a call attributed to `projectId` is decided under (null = the org layer only). Throws when the
 * project does not exist or a stored layer no longer parses: the caller refuses the call.
 */
export async function effectivePolicyForCall(db: Pick<Db, "execute" | "select">, projectId: string | null): Promise<EffectiveRule[]> {
  const [layerRows, project] = await Promise.all([
    db.execute(sql`select level, subject_id, policy from regulait_governance_policy_chain(${projectId}::uuid)`),
    projectId ? db.select({ id: projects.id }).from(projects).where(eq(projects.id, projectId)) : Promise.resolve([{ id: null }]),
  ]);
  if (project.length === 0) throw new Error(`the call is attributed to project ${projectId}, which does not exist`);
  const rank = (l: string) => (POLICY_LEVELS as readonly string[]).indexOf(l);
  const layers: PolicyLayerInput[] = (layerRows.rows as Array<{ level: string; subject_id: string | null; policy: unknown }>)
    .filter((r) => r.level !== "use_case")
    .sort((a, b) => rank(a.level) - rank(b.level))
    .map((r) => ({ level: r.level as PolicyLevel, subjectId: r.subject_id, policy: governancePolicySchema.parse(r.policy) }));
  return effectivePolicy(layers);
}

/** the decision fields of a refusal (both decision shapes carry these); the reason names the rule and its level */
export function policyRefusalDecision(refusal: PolicyCallRefusal) {
  return {
    effect: "deny" as const,
    ruleId: GOVERNANCE_POLICY_RULE_ID,
    reason: refusal.reason,
    ruleChain: [{ rule: GOVERNANCE_POLICY_RULE_ID, outcome: "deny" as const }],
  };
}
