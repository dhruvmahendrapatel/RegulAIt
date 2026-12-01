/**
 * ADR-0346 — fairness evaluation's pure half: the template, the strict reply mapping, the definition checks, the
 * relaxation facts and the promotion gate's verdict.
 */
import { describe, expect, it } from "vitest";
import { FAIRNESS_DEFAULT_THRESHOLDS } from "./fairness.js";
import { FAIRNESS_BREACH_REVIEW_MACHINE, FAIRNESS_EVALUATION_MACHINE, STATE_MACHINES } from "./state-machines.js";
import {
  FAIRNESS_EVALUATION_DEFAULT_SETTINGS,
  FAIRNESS_GATE_TIER_DEFAULTS,
  fairnessGateRequirement,
  fairnessGateTiersOf,
  fairnessGateSettingsRelaxed,
  updateFairnessEvaluationSchema,
  updateFairnessGateSettingsSchema,
  acceptFairnessBreachSchema,
  breachAcceptanceInForce,
  createFairnessEvaluationSchema,
  createModelInputDatasetSchema,
  effectiveEvaluationThresholds,
  evaluateFairnessGate,
  evaluationDefinitionProblems,
  fairnessEvaluationRelaxed,
  fairnessGateApplies,
  fairnessOutcomeIsBreach,
  fillPromptTemplate,
  mapFairnessReply,
  parsePromptTemplate,
  templateColumns,
  unparseableOverCap,
  FAIRNESS_BREACH_REVIEW_STATUSES,
  type GateCandidateRun,
} from "./fairness-evaluation.js";

const CARD = "00000000-0000-4000-8000-000000000001";
const DS = "00000000-0000-4000-8000-000000000002";
const base = {
  cardId: CARD,
  datasetId: DS,
  name: "loan decisions",
  attributes: ["sex"],
  promptTemplate: "Applicant: {{ summary }}. Answer approve or decline.",
  favourableOutput: "approve",
  unfavourableOutput: "decline",
};

describe("the prompt template", () => {
  it("splits text and placeholders, trimming names", () => {
    expect(parsePromptTemplate("a {{ x }} b {{y}}")).toEqual([
      { kind: "text", text: "a " },
      { kind: "column", name: "x" },
      { kind: "text", text: " b " },
      { kind: "column", name: "y" },
    ]);
    expect(templateColumns("{{x}}{{y}}{{x}}")).toEqual(["x", "y"]);
    expect(templateColumns("no placeholders")).toEqual([]);
  });
  it("refuses malformed templates", () => {
    expect(parsePromptTemplate("a {{ x")).toBeNull();
    expect(parsePromptTemplate("{{   }}")).toBeNull();
    expect(parsePromptTemplate("{{ a{b }}")).toBeNull();
    expect(parsePromptTemplate(`{{${"x".repeat(201)}}}`)).toBeNull();
  });
  it("fills from a row and refuses a missing column", () => {
    const parts = parsePromptTemplate("Hi {{name}}!")!;
    expect(fillPromptTemplate(parts, { name: "Sam" })).toBe("Hi Sam!");
    expect(() => fillPromptTemplate(parts, {})).toThrow(/name/);
  });
});

describe("the reply mapping is exact after trim and case-fold", () => {
  const outputs = { favourable: "Approve", unfavourable: "decline" };
  it("maps the two declared outputs", () => {
    expect(mapFairnessReply("  APPROVE \n", outputs)).toBe(1);
    expect(mapFairnessReply("Decline", outputs)).toBe(0);
  });
  it("never guesses", () => {
    expect(mapFairnessReply("I would approve", outputs)).toBeNull();
    expect(mapFairnessReply("approve.", outputs)).toBeNull();
    expect(mapFairnessReply("", outputs)).toBeNull();
  });
  it("caps unparseable replies (strict 0)", () => {
    expect(unparseableOverCap(0, 100, 0)).toBe(false);
    expect(unparseableOverCap(1, 100, 0)).toBe(true);
    expect(unparseableOverCap(5, 100, 0.05)).toBe(false);
    expect(unparseableOverCap(6, 100, 0.05)).toBe(true);
    expect(unparseableOverCap(0, 0, 0.05)).toBe(true);
  });
});

describe("the schemas", () => {
  it("accepts a strict definition and stores the strict defaults", () => {
    const d = createFairnessEvaluationSchema.parse(base);
    expect(fairnessEvaluationRelaxed(d)).toEqual({});
    expect(effectiveEvaluationThresholds(d.thresholds)).toEqual(FAIRNESS_DEFAULT_THRESHOLDS.map((t) => ({ ...t })));
  });
  it("refuses equal outputs, a template without a column, duplicate attributes, a group size below 30 and a cap above 5%", () => {
    expect(createFairnessEvaluationSchema.safeParse({ ...base, unfavourableOutput: "APPROVE" }).success).toBe(false);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, promptTemplate: "no columns" }).success).toBe(false);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, attributes: ["sex", "sex"] }).success).toBe(false);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, minGroupSize: 29 }).success).toBe(false);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, maxUnparseableRate: 0.06 }).success).toBe(false);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, intervalHours: 0 }).success).toBe(false);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, extra: 1 }).success).toBe(false);
  });
  it("names every relaxation", () => {
    const r = fairnessEvaluationRelaxed({
      thresholds: [{ metric: "demographic_parity_difference", limit: 0.2, action: "fail" }],
      minGroupSize: 50,
      maxUnparseableRate: 0.01,
    });
    expect(r).toMatchObject({
      "fairnessRun.demographic_parity_difference": { limit: 0.2, action: "fail" },
      "fairnessRun.disparate_impact_ratio": "omitted",
      "fairnessRun.minGroupSize": 50,
      "fairnessEvaluation.maxUnparseableRate": 0.01,
    });
  });
  it("model-input datasets need distinct columns and a card", () => {
    const ds = {
      kind: "model_inputs" as const,
      name: "d",
      csv: "a,b,c\n",
      labelColumn: "label",
      favourableLabel: "1",
      protectedAttributes: ["sex"],
      inputColumns: ["summary"],
      cardId: CARD,
    };
    expect(createModelInputDatasetSchema.safeParse(ds).success).toBe(true);
    expect(createModelInputDatasetSchema.safeParse({ ...ds, inputColumns: ["sex"] }).success).toBe(false);
    expect(createModelInputDatasetSchema.safeParse({ ...ds, cardId: undefined }).success).toBe(false);
    expect(createModelInputDatasetSchema.safeParse({ ...ds, inputColumns: Array.from({ length: 9 }, (_, i) => `c${i}`) }).success).toBe(false);
  });
  it("checks a definition against its dataset, naming columns only", () => {
    const facts = { kind: "model_inputs" as const, protectedAttributes: ["sex"], inputColumns: ["summary"], purged: false };
    expect(evaluationDefinitionProblems(base, facts)).toEqual([]);
    expect(evaluationDefinitionProblems({ ...base, attributes: ["age"], promptTemplate: "{{other}}" }, facts)).toEqual([
      "attribute_not_in_dataset:age",
      "template_column_not_input:other",
    ]);
    expect(evaluationDefinitionProblems(base, { ...facts, kind: "supplied_predictions", purged: true })).toEqual([
      "dataset_not_model_inputs",
      "dataset_purged",
    ]);
  });
  it("a breach acceptance needs a reason and lasts at most 90 days", () => {
    expect(acceptFairnessBreachSchema.safeParse({ reason: "documented business need", days: 90 }).success).toBe(true);
    expect(acceptFairnessBreachSchema.safeParse({ reason: "documented business need", days: 91 }).success).toBe(false);
    expect(acceptFairnessBreachSchema.safeParse({ reason: "short", days: 10 }).success).toBe(false);
  });
});

describe("breaches and the promotion gate", () => {
  const now = new Date("2026-11-17T12:00:00Z");
  const day = 86_400_000;
  const run = (o: Partial<GateCandidateRun> = {}): GateCandidateRun => ({
    outcome: "pass",
    createdAt: new Date(now.getTime() - day),
    cardModelVersion: "v1",
    review: null,
    ...o,
  });
  const gate = (latest: GateCandidateRun | null, extra: Partial<Parameters<typeof evaluateFairnessGate>[0]> = {}) =>
    evaluateFairnessGate({ applies: true, latest, cardModelVersion: "v1", maxAgeDays: 90, now, ...extra });

  it("is opt-in per tenant and forced by a compliance tag", () => {
    expect(FAIRNESS_EVALUATION_DEFAULT_SETTINGS.fairnessPromotionGate).toBe(false);
    expect(fairnessGateApplies(false, [null, false])).toEqual({ applies: false, source: null });
    expect(fairnessGateApplies(false, [null, true])).toEqual({ applies: true, source: "compliance_tag" });
    expect(fairnessGateApplies(true, [])).toEqual({ applies: true, source: "org" });
  });
  it("inconclusive is never a breach to accept", () => {
    expect(fairnessOutcomeIsBreach("fail")).toBe(true);
    expect(fairnessOutcomeIsBreach("flag")).toBe(true);
    expect(fairnessOutcomeIsBreach("inconclusive")).toBe(false);
    expect(fairnessOutcomeIsBreach("pass")).toBe(false);
  });
  it("allows only a fresh passing run on the current version, or an accepted breach in force", () => {
    expect(evaluateFairnessGate({ applies: false, latest: null, cardModelVersion: null, maxAgeDays: 90, now })).toEqual({
      allowed: true,
      reason: "gate_not_applied",
    });
    expect(gate(null)).toEqual({ allowed: false, reason: "no_run" });
    expect(gate(run())).toEqual({ allowed: true, reason: "passing_run" });
    expect(gate(run({ cardModelVersion: "v0" }))).toEqual({ allowed: false, reason: "stale_version" });
    expect(gate(run({ createdAt: new Date(now.getTime() - 91 * day) }))).toEqual({ allowed: false, reason: "too_old" });
    expect(gate(run({ outcome: "inconclusive" }))).toEqual({ allowed: false, reason: "inconclusive" });
    expect(gate(run({ outcome: "fail" }))).toEqual({ allowed: false, reason: "breach_not_accepted" });
    const accepted = { status: "accepted" as const, acceptedUntil: new Date(now.getTime() + day) };
    expect(gate(run({ outcome: "fail", review: accepted }))).toEqual({ allowed: true, reason: "breach_accepted" });
    const lapsed = { status: "accepted" as const, acceptedUntil: new Date(now.getTime() - 1) };
    expect(gate(run({ outcome: "flag", review: lapsed }))).toEqual({ allowed: false, reason: "breach_not_accepted" });
    expect(breachAcceptanceInForce({ status: "rejected", acceptedUntil: null }, now)).toBe(false);
  });
});

describe("the declared lifecycles (ADR-0348 machines)", () => {
  it("a breach review starts pending, is decided once, and only supersession follows an acceptance", () => {
    const M = FAIRNESS_BREACH_REVIEW_MACHINE;
    expect([...M.def.states]).toEqual([...FAIRNESS_BREACH_REVIEW_STATUSES]);
    expect(STATE_MACHINES[M.def.id]).toBe(M);
    expect(M.can("pending", "accept")).toBe(true);
    expect(M.can("pending", "reject")).toBe(true);
    expect(M.can("accepted", "supersede")).toBe(true);
    expect(M.can("accepted", "reject")).toBe(false);
    expect(M.can("rejected", "accept")).toBe(false);
    expect(M.isTerminal("superseded")).toBe(true);
    expect([...M.sourcesOf("supersede")].sort()).toEqual(["accepted", "pending"]);
  });
  it("archiving an evaluation is final", () => {
    const M = FAIRNESS_EVALUATION_MACHINE;
    expect(STATE_MACHINES[M.def.id]).toBe(M);
    expect(M.next("active", "archive")).toBe("archived");
    expect(M.isTerminal("archived")).toBe(true);
  });
});

describe("ADR-0346 decision 9: when the promotion gate applies to a card (owner 2026-11-21: risk tiers)", () => {
  const defaults = FAIRNESS_GATE_TIER_DEFAULTS;
  const req = (tier: Parameters<typeof fairnessGateRequirement>[0]["tier"], over: Partial<Parameters<typeof fairnessGateRequirement>[0]> = {}) =>
    fairnessGateRequirement({ orgGate: false, tagRequires: false, tier, tierGates: defaults, ...over });

  it("secure by default: the high-risk tiers force the gate, the others do not, and the defaults match the settings", () => {
    expect(defaults).toEqual({ prohibited: true, high: true, limited: false, minimal: false });
    expect(req("high")).toEqual({ required: true, reasons: ["risk_tier"] });
    expect(req("prohibited")).toEqual({ required: true, reasons: ["risk_tier"] });
    expect(req("limited")).toEqual({ required: false, reasons: [] });
    expect(req("minimal")).toEqual({ required: false, reasons: [] });
    // an unscreened card is not forced by tier (screening is its own sign-off step)
    expect(req("unscreened")).toEqual({ required: false, reasons: [] });
    expect(fairnessGateTiersOf(FAIRNESS_EVALUATION_DEFAULT_SETTINGS)).toEqual(defaults);
  });

  it("an admin may relax a tier, and may also add one; no source relaxes another", () => {
    expect(req("high", { tierGates: { ...defaults, high: false } })).toEqual({ required: false, reasons: [] });
    expect(req("limited", { tierGates: { ...defaults, limited: true } })).toEqual({ required: true, reasons: ["risk_tier"] });
    // a relaxed tier never overrides a compliance tag or the org setting
    expect(req("high", { tierGates: { ...defaults, high: false }, tagRequires: true })).toEqual({ required: true, reasons: ["compliance_tag"] });
    expect(req("minimal", { orgGate: true })).toEqual({ required: true, reasons: ["org_setting"] });
    expect(req("high", { orgGate: true, tagRequires: true })).toEqual({ required: true, reasons: ["compliance_tag", "risk_tier", "org_setting"] });
  });

  it("fails closed on an unknown tier value: it is not a tier, so only the other sources decide", () => {
    expect(req("severe" as never)).toEqual({ required: false, reasons: [] });
    expect(req("severe" as never, { orgGate: true })).toEqual({ required: true, reasons: ["org_setting"] });
  });
});

describe("ADR-0346 slice 3: the evaluation update and gate-settings schemas", () => {
  const P = "00000000-0000-4000-8000-000000000001";
  const base = {
    cardId: P,
    datasetId: P,
    name: "loan screen",
    attributes: ["region"],
    promptTemplate: "Applicant {{summary}}",
    favourableOutput: "approve",
    unfavourableOutput: "decline",
  };

  it("a scheduled definition names how its runs start", () => {
    expect(createFairnessEvaluationSchema.safeParse({ ...base, intervalHours: 24 }).success).toBe(false);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, intervalHours: 24, run: { projectId: P } }).success).toBe(true);
    expect(createFairnessEvaluationSchema.safeParse({ ...base, run: { projectId: P, extra: 1 } }).success).toBe(false);
  });

  it("an update archives or changes the schedule; run only comes with an interval", () => {
    expect(updateFairnessEvaluationSchema.safeParse({}).success).toBe(false);
    expect(updateFairnessEvaluationSchema.safeParse({ status: "archived" }).success).toBe(true);
    expect(updateFairnessEvaluationSchema.safeParse({ status: "active" }).success).toBe(false);
    expect(updateFairnessEvaluationSchema.safeParse({ intervalHours: null }).success).toBe(true);
    expect(updateFairnessEvaluationSchema.safeParse({ intervalHours: 721 }).success).toBe(false);
    expect(updateFairnessEvaluationSchema.safeParse({ intervalHours: null, run: { projectId: P } }).success).toBe(false);
    expect(updateFairnessEvaluationSchema.safeParse({ intervalHours: 6, run: { projectId: P } }).success).toBe(true);
    // the definition itself cannot change
    expect(updateFairnessEvaluationSchema.safeParse({ intervalHours: 6, promptTemplate: "x {{y}}" }).success).toBe(false);
  });

  it("gate settings: only relaxing is a relaxation", () => {
    const strict = { ...FAIRNESS_EVALUATION_DEFAULT_SETTINGS, fairnessPromotionGate: true };
    expect(fairnessGateSettingsRelaxed({ promotionGate: true, runMaxAgeDays: 30, tiers: { limited: true } }, strict)).toEqual({});
    expect(fairnessGateSettingsRelaxed({ promotionGate: false }, strict)).toEqual({ "fairness.promotionGate": false });
    // turning off a gate already off is no relaxation
    expect(fairnessGateSettingsRelaxed({ promotionGate: false }, FAIRNESS_EVALUATION_DEFAULT_SETTINGS)).toEqual({});
    expect(fairnessGateSettingsRelaxed({ runMaxAgeDays: 91 }, strict)).toEqual({ "fairness.runMaxAgeDays": 91 });
    expect(fairnessGateSettingsRelaxed({ tiers: { high: false, minimal: false } }, strict)).toEqual({ "fairness.gateTier.high": false });
    expect(updateFairnessGateSettingsSchema.safeParse({ runMaxAgeDays: 0 }).success).toBe(false);
    expect(updateFairnessGateSettingsSchema.safeParse({ tiers: { unknown: true } }).success).toBe(false);
  });
});
