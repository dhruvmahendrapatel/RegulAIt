import { registerDetectionFeedRoutes } from "./detection-feed.js";
import Fastify, {
  LogController,
  type FastifyReply,
  type FastifyRequest,
  type FastifyServerOptions,
} from "fastify";
import {
  ContentCredentialError,
  and,
  desc,
  eq,
  gte,
  lte,
  agentRevocations,
  agents,
  aiUseCases,
  approvalAssignments,
  apiKeys,
  approvalDecisions,
  approvalDelegations,
  orgSettings,
  ORG_SETTINGS_ID,
  approvalRules,
  asc,
  approvals,
  auditLog,
  authSessions,
  backupRuns,
  certInventory,
  infraFindings,
  infraResources,
  patchRecords,
  connectorRevocations,
  connectors,
  dataScopeRules,
  grantCertificationItems,
  inArray,
  isNull,
  mcpServers,
  mcpTools,
  modelCards,
  ne,
  or,
  orchestrationRuns,
  projectContextItems,
  projects,
  rateLimits,
  revocations,
  roleAgentGrants,
  roleAssignments,
  roleConnectorGrants,
  roleServerGrants,
  roleToolGrants,
  roles,
  serverGrants,
  sodOverrideRequests,
  remediationProposals,
  sql,
  teamMembers,
  teams,
  toolGrants,
  users,
  workflowInstances,
  runWithAuditActor,
  runWithRlsPrincipal,
  runWithRlsSystem,
  runAsBootstrapAdmin,
  runWithRlsPrincipalStep,
  runWithoutRlsScope,
  currentRlsScope,
  complianceProfiles,
  configVersions,
  type Db,
  type SQL,
} from "@regulait/db";
import {
  csvBatchRows,
  csvMaxRows,
  resolveCsvWindow,
  collectCsv,
  streamCsv,
  type CsvStreamSpec,
} from "./csv-export.js";
import { afterCursorDesc, atTextSql, decodeCursor, encodeCursor } from "./pagination.js";
import { resolveTrustProxy, type TrustProxySetting } from "./trusted-proxy.js";
import { resolveHsts } from "./hsts.js";
import fastifyRateLimit from "@fastify/rate-limit";
import { schedulerHealth } from "./scheduler-health.js";
import { SharedRateLimitStore } from "./rate-limit-store.js";
import { resolveTimeoutConfig, setTimeoutConfig, type TimeoutConfig } from "./timeouts.js";
import { resolveBreakerConfig, setBreakerConfig, type BreakerConfig } from "./upstream-breaker.js";
import { resolveRetryConfig, setRetryConfig, type RetryConfig } from "./upstream-retry.js";
import {
  rateLimitCredentialKey,
  rateLimitKey,
  rateLimitMax,
  rateLimitWindowMs,
  resolveRateLimitConfig,
  type RateLimitConfig,
} from "./rate-limit.js";
import { errMessage, errSerializer } from "./err-serializer.js";
import { parserRefusal, parserRefusalLogFields, redactLogText, requestLogFields, unhandledErrorLogFields } from "./gateway-logger.js";
import { visibleTools, type ToolRef } from "@regulait/policy-kernel";
import {
  assignRoleSchema,
  createAgentRevocationSchema,
  createApiKeySchema,
  createApprovalRuleSchema,
  approvalDecidePasskeyField,
  TOOL_CALL_APPROVAL_OBJECT_TYPES,
  createDataScopeRuleSchema,
  createConnectorRevocationSchema,
  createRateLimitSchema,
  createRevocationSchema,
  createRoleAgentGrantSchema,
  createRoleConnectorGrantSchema,
  createRoleSchema,
  createRoleServerGrantSchema,
  createRoleToolGrantSchema,
  createServerGrantSchema,
  createServerSchema,
  mcpStdioSentinelUrl,
  createToolGrantSchema,
  createToolSchema,
  createUserSchema,
  createDelegationSchema,
  deactivateUserSchema,
  conditionDueInstant,
  validateMetricParams,
  deleteRoleSchema,
  evaluateRequestSchema,
  ruleKindParamSchema,
  RULE_IDENTITY_FIELDS,
  RULE_SELECTION_FIELDS,
  setUserAdminSchema,
  updateApprovalRuleSchema,
  updateDataScopeRuleSchema,
  updateRateLimitSchema,
  updateServerSchema,
  updateUserSchema,
  advisoryDetail,
  authzCheckRequestSchema,
  type AuthzDecision,
  // ADR-0173 batch 2c fix round A: the audit-log CSV row formatter
  csvRecord,
} from "@regulait/shared";
import { governedEvaluate } from "./governed-evaluate.js";
import { taskWidgetItem } from "./approval-priorities.js";
import { APPROVALS_PAGE_LIMIT, approvalsListQuery } from "./list-queries.js";
import { checkMcpTransportWrite, refuseMcpServerWrite } from "./mcp-egress.js";
import {
  agentIdDisclosureUpdate,
  assertionProfileUpdate,
  auditAssertionProfileChange,
  refuseAssertionProfile,
  refuseBearerConflict,
  auditAgentIdDisclosureChange,
  auditIdentityPropagationChange,
  identityPropagationUpdate,
  lockIdentityAudiences,
  refuseAgentIdDisclosureWithoutAssertion,
  refuseIdentityPropagationOnStdio,
  refuseSharedIdentityAudience,
} from "./mcp-identity-assertion.js";
import { loadEntitlements } from "./entitlements.js";
import {
  AUTH_REFUSAL_DETAIL,
  API_KEY_MFA_REFUSAL,
  CSRF_HEADER,
  SESSION_COOKIE,
  apiKeyMfaEnrollmentRequired,
  authenticate,
  workloadPreHandler,
  clearSessionCookie,
  isAuthRefusal,
  generateToken,
  governingIpPolicy,
  readCookie,
  registerAuthRoutes,
  requestIsSecure,
  resolveSession,
  type AuthContext,
} from "./auth.js";
import { registerSamlRoutes } from "./saml.js";
import { SCIM_ROUTES, registerScimAdminRoutes, registerScimRoutes } from "./scim.js";
import { registerGroupRoleMappingRoutes } from "./group-role-api.js";
import { registerAbacRoutes } from "./abac.js";
import { registerPolicySimulationRoutes } from "./policy-simulation.js";
import { registerGuardrailRoutes } from "./guardrails.js";
import { configureTrainedDetectorRuntime, registerTrainedDetectorRoutes } from "./trained-detectors.js";
import { registerEvalRoutes } from "./evals.js";
import { applyModelCardApprovalDecision, registerMrmRoutes } from "./mrm.js";
import { registerFairnessRoutes } from "./fairness.js";
import { registerFairnessEvaluationRoutes } from "./fairness-evaluation-routes.js";
import { applyFairnessBreachDecision, FAIRNESS_BREACH_PREFIX, precheckFairnessBreachDecision } from "./fairness-breach.js";
import { registerClassicalDriftRoutes } from "./classical-drift.js";
import { applyRuleStepSwitchDecision, precheckRuleStepSwitchDecision, registerRuleStepRoutes } from "./rule-steps.js";
import { applyDecisionTableDecision, precheckDecisionTableDecision, registerDecisionTableRoutes } from "./decision-tables.js";
import { applyDecisionTableSwitchDecision, registerDecisionTableSwitchRoutes } from "./decision-table-switch.js";
import { registerRepetitiveAskRoutes } from "./repetitive-asks.js";
import { registerContentInspectionRoutes } from "./content-inspection.js";
import { registerDriftIngestCredentialRoutes } from "./drift-ingest-credentials.js";
import { AiBomError } from "./ai-bom.js";
import { runAiBomSignoffs, type AiBomSignoff } from "./ai-bom-signoff.js";
import { registerRedTeamRoutes } from "./redteam.js";
import { registerReportingRoutes } from "./reporting.js";
import { registerPostureRoutes } from "./posture.js";
import { registerAssetScoreRoutes } from "./asset-score.js";
import { registerAgentRiskRoutes } from "./agent-risk.js";
import { registerAgentIdentityRoutes } from "./agent-identity.js";
import { registerTrustDashboardRoutes } from "./trust-dashboard.js";
import { registerUseCaseOverviewRoutes } from "./use-case-overview.js";
import { registerUseCaseDraftRoutes } from "./use-case-drafts.js";
import { registerAgentCardRoutes } from "./agent-card.js";
import { registerAgentSetupAssistRoutes } from "./agent-setup-assist.js";
import { registerDependencyGraphRoutes } from "./dependency-graph.js";
import { registerRunGraphRoutes } from "./run-graph.js";
import { registerGovernanceMonitorRoutes } from "./governance-monitor.js";
import { registerCredentialInventoryRoutes } from "./credential-inventory.js";
import { registerContentGuardRoutes } from "./content-guard-routes.js";
import { registerEnergyRoutes } from "./energy.js";
import { registerRegulatoryIntelRoutes } from "./regulatory-intel.js";
import { registerFrameworkImportRoutes } from "./framework-imports.js";
import {
  REMEDIATION_PREFIX as GOVERNANCE_REMEDIATION_PREFIX,
  applyRemediationDecision,
  precheckRemediationDecision,
  registerRemediationRoutes,
} from "./remediation.js";
import { runGovernanceMonitor } from "./governance-monitor.js";
import { registerTraceEvaluationRoutes } from "./trace-evaluation.js";
import { registerDeployGateRoutes } from "./deploy-gate.js";
import { registerPosturePresetRoutes } from "./posture-preset.js";
import { registerExecutionControlRoutes } from "./execution-control.js";
import { registerInventoryRoutes } from "./inventory.js";
import {
  auditOwnerChanged,
  changeOwner,
  checkOwnerTarget,
  ownerChangeGate,
  ownershipStateOf,
  registerOwnershipRoutes,
  resolveRegistrationOwner,
  withOwnership,
} from "./ownership.js";
// ADR-0090 — grant certification campaigns: the decide-path hooks (the ONE
// queue carries the keep/revoke decisions) and the campaign CRUD routes.
import {
  GRANT_CERT_PREFIX,
  applyGrantCertificationDecision,
  precheckGrantCertificationDecision,
  registerGrantCertificationRoutes,
} from "./grant-certification.js";
// ADR-0092 — access recommendations (gap L24): deterministic rules over the
// ledgers, computed at read time, read-only — the campaign feed above is the
// only action path.
import { registerAccessRecommendationRoutes } from "./access-recommendations.js";
// ADR-0091 — toxic-combination SoD (gap L23): the mint-time gate every
// grant-creating endpoint calls, the decide-path hooks for an escalated
// override (the ONE queue carries the decision), and the rules/override CRUD.
import {
  SOD_OVERRIDE_PREFIX,
  applySodOverrideDecision,
  auditSodRoleMintNeedsStepUp,
  precheckSodOverrideDecision,
  refuseSodMint,
  registerSodRoutes,
  SodRoleMintNeedsStepUpError,
  sodRoleMintNeedsStepUpBody,
} from "./sod.js";
import {
  deleteRoleAgentGrantById,
  deleteRoleConnectorGrantById,
  deleteRoleServerGrantById,
  deleteRoleToolGrantById,
  deleteServerGrantById,
  deleteToolGrantById,
} from "./grant-revocation.js";
import { deleteRuleArtifact, registerConfigVersionRoutes } from "./config-versions.js";
import { applyRuleEdit, isRuleEditRefusal } from "./rule-writes.js";
import { createApprovalRuleRow, scopedRuleColumns } from "./rule-creates.js";
import { ConfigVersionUnresolvableError } from "./rule-versions.js";
import { registerSpendMonitorRoutes } from "./spend-monitor.js";
import { registerLineageRoutes } from "./lineage.js";
import { registerBillingRoutes } from "./billing.js";
import {
  refuseIfExpansionBlocked,
  refuseIfSeatCapReached,
  registerLicensingRoutes,
  resolveLicense,
} from "./licensing.js";
import { registerAuditChainRoutes, resolveAnchorSink, type AnchorSink } from "./audit-chain.js";
import {
  assignedApprovalIdsFor,
  ensureAssignment,
  evaluateAssignmentSla,
  materializeAndEvaluate,
  pendingApprovalsNeedingAttention,
  registerWorkbenchRoutes,
  routingActive,
} from "./workbench.js";
import { abacPrincipalFromRequest } from "./abac-principal.js";
import { listLimitQuery } from "./list-limit.js";
import {
  filterParams,
  parseListExport,
  parseListPage,
  runListPage,
  sendListError,
  sendListExport,
  wantsListContract,
  type ListReader,
  type ListSpec,
} from "./list-contract.js";
import { USERS_LIST, usersFilterQuery, usersReader, usersWhere } from "./users-list.js";
import {
  AGENT_REVOCATIONS_LIST,
  API_KEYS_LIST,
  CONNECTOR_REVOCATIONS_LIST,
  MCP_REVOCATIONS_LIST,
  ROLE_HOLDERS_LIST,
  agentRevocationsReader,
  agentRevocationsWhere,
  answerListExport,
  answerListPage,
  apiKeysFilterQuery,
  apiKeysReader,
  apiKeysWhere,
  connectorRevocationsReader,
  connectorRevocationsWhere,
  mcpRevocationsFilterQuery,
  mcpRevocationsReader,
  mcpRevocationsWhere,
  noListFilters,
  roleHoldersFilterQuery,
  roleHoldersReader,
  roleHoldersWhere,
} from "./identity-lists.js";
import { DELEGATIONS_LIST, delegationsFilterQuery, delegationsReader, delegationsWhere, userNameSql } from "./delegations-list.js";
import { evaluateIpEnvelope } from "./net-policy.js";
import { APPROVALS_LIST, type ApprovalListRow } from "./approvals-list.js";
import { activeDelegatorsFor, activeDelegationFrom } from "./delegations.js";

declare module "fastify" {
  interface FastifyRequest {
    authCtx: AuthContext;
    /** ADR-0167: the post-auth bucket this request's RESOLVED credential counts
     * against, set immediately before the credential-tier limiter runs */
    rateLimitCredentialKey?: string;
  }
  interface FastifyInstance {
    /**
     * ADR-0167 — the credential tier of the HTTP rate limiter. Called by the
     * auth preHandler (api keys, virtual keys, bootstrap) and by the SCIM
     * scope's own token check, AFTER the bearer resolved to a stored row.
     * Sends the 429 itself and returns true when the request was refused;
     * returns false (and sets the x-ratelimit-* headers) otherwise. Absent
     * when the limiter is disabled.
     */
    rateLimitCredential?: (req: FastifyRequest, reply: FastifyReply, key: string) => Promise<boolean>;
  }
}

export interface BuildAppOptions {
  /** deploy-time admin token used to create the first real user + key */
  bootstrapToken?: string;
  /**
   * ADR-0167 amendment (S-02): the bootstrap token RETIRES once an active admin
   * exists. `true` is the relaxation (`REGULAIT_BOOTSTRAP_AFTER_ADMIN=1`), for an
   * in-process operator tool that already holds the database, and the test
   * suite. Absent = read that variable (unset = retire).
   */
  bootstrapAfterAdmin?: boolean;
  /** ROADMAP G2 deadlines; a test pins these rather than touching process.env */
  timeouts?: Partial<TimeoutConfig>;
  /** ADR-0126 circuit-breaker thresholds; same reason */
  breaker?: Partial<BreakerConfig>;
  /**
   * ADR-0128 retry/backoff policy; a test pins `maxAttempts: 1` to assert that
   * the whole mechanism is switchable off.
   *
   * PROCESS-WIDE, exactly like `timeouts` and `breaker` above: it sets a module
   * singleton, because a gateway process has one policy. So in a test file that
   * builds SEVERAL apps, the last `buildApp` wins for all of them — switch the
   * policy with `setRetryConfig` at the point it matters instead of expecting
   * two apps to disagree.
   */
  retry?: Partial<RetryConfig>;
  /** hex AES-256 key for encrypting stored git tokens (REGULAIT_DATA_KEY) */
  dataKey?: string;
  /** ADR-0220 test seams: the egress resolver and fetch the trained-detector
   * scorer calls ride (process-wide, like `retry` above). Production leaves
   * both unset, so the real DNS-pinned guarded fetch is used. */
  trainedDetectorResolve?: import("./egress-guard.js").EgressResolver;
  trainedDetectorFetch?: typeof fetch;
  /** ADR-0360 slice 2: tests only — the EDR connections' egress resolver and fetch (the guard still runs) */
  edrEgress?: ConnectionEgressDeps;
  /** ADR-0322 test seams: the transport the vendor usage pull's guarded fetch sends through, and its pinned DNS */
  vendorUsageFetch?: typeof fetch;
  vendorUsageResolve?: import("./egress-guard.js").EgressResolver;
  /** ADR-0361 test seams: the transport the AI SaaS monitor's guarded fetch sends through, its pinned DNS, and the
   * connector registry (production: `AI_SAAS_CONNECTORS`) */
  aiSaasMonitorFetch?: typeof fetch;
  aiSaasMonitorResolve?: import("./egress-guard.js").EgressResolver;
  aiSaasMonitorConnectors?: import("./ai-saas-monitor.js").AiSaasMonitorDeps["connectors"];
  /** ADR-0031: which peers may speak for the client via X-Forwarded-*.
   * Defaults to REGULAIT_TRUSTED_PROXIES (which itself defaults to trusting
   * nothing). Exposed so a test can assert both directions. */
  trustProxy?: TrustProxySetting;
  /** ADR-0031: per-IP / per-key HTTP rate limits. Defaults come from the
   * environment (see rate-limit.ts); this override exists so a test can pin
   * tiny windows without touching process.env. */
  rateLimit?: Partial<RateLimitConfig>;
  /** ADR-0221: the supplier portal's upload scan hook; none by default (files are stored as `not_scanned`) */
  supplierFileScanner?: SupplierFileScanner;
  /** ADR-0167 (CFG-02): Fastify's logger option. `false` (the default here)
   * keeps the ~100 test files that construct apps silent; `startGateway`
   * passes a redacting pino config resolved from the environment, so the
   * SERVING process logs refusals and failures. See gateway-logger.ts. */
  logger?: FastifyServerOptions["logger"];
  /** ADR-0029 amendment: the Strict-Transport-Security value sent on genuinely
   * secure responses, or `null` for none. Defaults to REGULAIT_HSTS (which
   * itself defaults to `max-age=31536000`, one year, since ADR-0181). Exposed so a test can assert both
   * directions without touching process.env — see hsts.ts for why this is a
   * deployment env var rather than an org_settings toggle. */
  hsts?: string | null;
  /** ADR-0060: where audit-chain head anchors are externalized. Defaults to
   * REGULAIT_AUDIT_ANCHOR_DIR (and to NO sink at all when that is unset, which
   * is a disclosed state, not a misconfiguration). `null` forces no sink.
   * Exposed so a test can drive a real WORM buffer without touching the
   * environment. */
  auditAnchorSink?: AnchorSink | null;
  /** ADR-0190 I3: the executor channel's stream cadence (tests shorten the poll) */
  executorChannel?: ExecutorChannelOptions;
  /** L6a TEST SEAM (ADR-0056 amendment): inject a deterministic copilot
   * narrator instead of the real, governed `ModelBackedNarrator`. Absent =
   * the real path. */
  copilotNarrator?: CopilotNarrator | null;
  /** L6c TEST SEAM (ADR-0092 amendment): inject a deterministic
   * recommendation judge instead of the real, governed, org-configured one.
   * Absent = the real path, which still requires the org knob to be ON. */
  recommendationJudge?: RecommendationJudge | null;
  /** ADR-0187 TEST SEAM: the shipped engine manifest and taxonomy table (a test
   * passes a manifest with a built digest, and taxonomy rows), and the gateway
   * base a runner is told to call. Code-only: never env or admin input. */
  engines?: Pick<EngineOptions, "manifest" | "taxonomy" | "gatewayBaseUrl">;
  /** ADR-0187 B5-M TEST SEAM: the model-artifact store (default: from the environment; none = uploads refused) */
  artifactStore?: ArtifactStore | null;
  /** ADR-0195 SD0 TEST SEAM: the discovery scanner registry (default: `DISCOVERY_SCANNERS`, empty in SD0). Code-only. */
  discoveryScanners?: ScannerRegistry;
  /** ADR-0331 TEST SEAM: the directive signer. Absent = the shared ADR-0334 device-policy key (owner decision B4),
   * resolved for every directive read, which is production; null = no signer (the directive route answers 503).
   * Code-only: never env or admin input. */
  directiveSigner?: DirectiveSigner | null;
  /** ADR-0338 TEST SEAM ONLY (code, never env or admin input): vendor control members and the credential resolver */
  vendorAgentControl?: VendorAgentControlDeps;
}
import { z } from "zod";
import { boundTargetsForApprovals, registerMcpProxy } from "./mcp-proxy.js";
import { clearUpstreamCredentialOnUrlMove, registerMcpUpstreamCredentialRoutes } from "./mcp-upstream-credential.js";
import { registerIntegrationLifecycleRoutes, withLifecycle } from "./integration-lifecycle.js";
import { disableUpstreamExchangeOnUrlMove, registerUpstreamTokenExchangeRoutes } from "./upstream-token-exchange.js";
import { registerA2aRoutes } from "./a2a.js";
import { registerA2aGatewayRoutes } from "./a2a-gateway.js";
import { registerMcpBundleRoutes } from "./mcp-bundles.js";
import { registerGovernanceConfigRoutes } from "./governance-config.js";
import { registerGovernancePolicyRoutes } from "./governance-policy.js";
import { registerGovernanceConfigApplyRoute } from "./governance-config-apply.js";
import { registerPrivacyOpsRoutes } from "./privacy-ops.js";
import { ExternalEffectBlockedError } from "./external-effects.js";
import { registerAgentConnectorRoutes } from "./agents-connectors.js";
import { registerCustomProviderRoutes } from "./custom-providers.js";
import { registerExternalScorerRoutes } from "./external-scorers.js";
import {
  applyTrainingJobApprovalDecision,
  registerRegulAItLlmRoutes,
} from "./regulait-llm.js";
import {
  API_KEY_HEADER_ROUTES,
  COMPAT_ANTHROPIC_ROUTE,
  COMPAT_MODELS_ROUTE,
  INTERCEPTION_GATED_ROUTES,
  MCP_PROXY_ROUTE,
  PROJECT_HEADER,
  interceptionScopeRulesExist,
  loadInterceptionSettings,
  notFoundBody,
  registerInterceptionRoutes,
  resolveInterceptionPolicy,
} from "./compat-core.js";
import { registerAnthropicCompat } from "./compat-anthropic.js";
import { registerOpenAiCompat } from "./compat-openai.js";
import { compatDialectFor, reshapeCompat401 } from "./compat-auth-errors.js";
import { registerResponsesCompat } from "./compat-responses.js";
import { registerModelsDiscovery } from "./compat-models.js";
import { registerVirtualKeyRoutes, routesForPurpose } from "./virtual-keys.js";
import { registerModelPolicyRoutes } from "./model-policy.js";
// ADR-0173 batch 2b — the governed prompt registry, outbound webhooks and the playground
import {
  applyPromptPromotionDecision,
  precheckPromptPromotionDecision,
  registerPromptRegistryRoutes,
} from "./prompt-registry.js";
import { registerOutboundWebhookRoutes } from "./outbound-webhooks.js";
import { annotationLabelsFor, registerAnnotationRoutes } from "./annotations.js";
import { calibrationLabelsFromAnnotations } from "./eval-judge-calibration.js";
// ADR-0173 batch 2c (K)
import { registerKriRoutes } from "./kri.js";
import { registerDashboardRoutes } from "./dashboards.js";
import { registerAutomationRuleRoutes } from "./automation-rules.js";
import { registerPlaygroundRoutes } from "./playground.js";
// ADR-0097 — the tool-poisoning admission gate (part A) and the RFC 9728
// protected-resource metadata + WWW-Authenticate challenge (part B).
import {
  admissionHidesTools,
  registerMcpAdmissionRoutes,
  REGISTRATION_ADMISSION_STATE,
} from "./mcp-admission.js";
import { registerMcpToolSyncRoutes } from "./mcp-tool-sync.js";
import { registerMcpDefinitionPinRoutes } from "./mcp-definition-pins.js";
import { registerOpenApiToolRoutes } from "./openapi-tool-routes.js";
import { registerAgentRiskProofRoutes } from "./agent-risk-proof-routes.js";
import { registerMcpHighRiskRoutes } from "./mcp-high-risk.js";
import { registerMcpSapBusinessRoutes, sapBusinessHint } from "./mcp-sap-business.js";
import { sapStoredToolKind, serverSystemClass } from "./sap-tool-kind.js";
// ADR-0101 — federated MCP registries. Admin-only through the default gate;
// a sync writes only the catalogue and an import is an explicit operator act.
import { privateRangesRelaxation, registerMcpRegistryRoutes } from "./mcp-registry.js";
import { registerMcpCatalogueRoutes } from "./mcp-catalogue.js";
import {
  MCP_PROXY_ROUTE_URL,
  registerMcpAuthMetadata,
  wwwAuthenticateFor,
} from "./mcp-auth-metadata.js";
import { registerConversationRoutes } from "./conversations.js";
import {
  applyProjectApprovalDecision,
  lockReclassificationForDecisionTx,
  RECLASSIFICATION_STAGE,
  reapplyReclassificationToInFlight,
  registerProjectRoutes,
  requiredTemplateIdsFor,
} from "./projects.js";
import {
  applyComplianceProfileDecision,
  COMPLIANCE_VERSION_PREFIX,
  precheckComplianceProfileDecision,
  registerComplianceProfileLifecycleRoutes,
} from "./compliance-profile-lifecycle.js";
import { applyInfraApprovalDecision, registerInfraRoutes } from "./infra.js";
import { applyRobotVersionDecision, precheckRobotVersionDecision, registerRobotRoutes } from "./robots.js";
import { robotEgressLogHook } from "./robot-runs.js";
import { registerOptimizationRoutes } from "./optimization.js";
import { applyRunApprovalDecision, registerOrchestrationRoutes } from "./orchestration.js";
import { registerDecomposeRoutes } from "./decompose.js";
import { mirrorApprovalDecision, registerPmRoutes } from "./pm.js";
import { RunStateError } from "@regulait/orchestration-kernel";
import { applyWorkflowApprovalDecision, registerWorkflowRoutes } from "./workflows.js";
import { registerTemplateGalleryRoutes } from "./template-gallery.js";
import { registerWorkflowBuilderRoutes } from "./workflow-builder.js";
import { applyFragmentDecision, precheckFragmentDecision, registerWorkflowFragmentRoutes } from "./workflow-fragments.js";
import { registerWorkflowTemplateVersionRoutes } from "./workflow-template-versions.js";
import { applyWorkflowMigrationDecision, precheckWorkflowMigrationDecision, registerWorkflowMigrationRoutes } from "./workflow-migrations.js";
import { registerWorkflowScheduleRoutes } from "./workflow-schedules.js";
import { registerPipelineRoutes } from "./pipelines.js";
// ADR-0080 — the AI use-case registry (L1 front-door) and its lifecycle join.
import {
  acceptUseCaseRisks,
  imposeUseCaseConditions,
  markUseCaseReturned,
  precheckRiskAcceptance,
  registerUseCaseRoutes,
  syncUseCaseForInstance,
  assertUseCaseSignoffPossibleForInstance,
  mirrorInstanceTransition,
  useCaseArtifactRefusal,
  useCaseForIntakeApproval,
} from "./use-cases.js";
// ADR-0168 amendment — the review policy (reviewer roles per tier, risk
// acceptors), multi-role review rounds and the recertification sweep.
import {
  isReviewRoleMember,
  loadReviewPolicy,
  registerReviewPolicyRoutes,
  reviewRoleIdsFor,
} from "./review-policy.js";
import { registerVendorRoutes, syncVendorForInstance } from "./vendors.js";
import { registerSupplierPortalRoutes, type SupplierFileScanner } from "./supplier-portal.js";
// ADR-0081 — the AI risk register (gap L2): evidence computed from the real
// ledgers at read time; acceptance is an audited record.
import { registerRiskRoutes } from "./risks.js";
// ADR-0098 — API-key lifetime: the pure arithmetic (issuance resolution
// against the org's default/ceiling, and the lifecycle state a listing shows).
// Enforcement itself is in auth.ts's `authenticate()`.
import { apiKeyState, resolveIssuedExpiry } from "./api-key-expiry.js";
import {
  loadOrgSettings,
  registerOrgSettingsRoutes,
  startAuditPruneScheduler,
} from "./org-settings.js";
import { registerAppearanceRoutes } from "./appearance.js";
import { registerModelRateLimitRoutes } from "./model-rate-limits.js";
import { registerResourceRuleRoutes } from "./resource-rule-routes.js";
import { registerUsageExtractorRoutes } from "./usage-extractors.js";
// ADR-0202 decision 4 — the per-beat simulated fallback for the hosted demo (admin-only, audited)
import { registerDemoBeatRoutes } from "./demo-beats.js";
import { registerProjectArchiveRoutes } from "./project-archive.js";
import { registerRoleTeamRenameRoutes } from "./role-team-rename.js";
import { registerConnectorCatalogueRoutes } from "./connector-catalogue.js";
// ADR-0185 G5 — request metrics (a no-op seam until the meter lands)
import { registerMetricsHooks } from "./metrics.js";
import {
  breakGlassLockoutRefusal,
  dropBreakGlassUser,
  signInInvariantChecked,
  signInInvariantWritten,
  withSignInInvariant,
} from "./break-glass.js";
import { registerSetupStatusRoutes } from "./setup-status.js";
import { registerSchedulerRoutes } from "./scheduler-api.js";
// ADR-0186 (batch 4) — the foundation registers every §4.9 route; each module
// answers 501 not_built until its slice lands (A/B Claude, R/S/V Codex)
import { registerPasskeyRoutes } from "./passkeys.js";
import { approvalRuleStepUp, CHANGED_CONCURRENTLY, checkStepUp, ownerChangeStepUpArgs, registerStepUpRoutes, requireStepUp, requireStepUps, revocationLiftStepUp, grantMintStepUp, rolesHoldingGrants, type StepUpCheckArgs } from "./step-up.js";
import { ApprovalRuleWriteRefusedError, approverPoolShiftFacts, isApproverRole, lockApprovalRuleRouting, lockApproverRoles, namedApproverSeatExists, sameApproverPoolShift, type ApproverPoolShift } from "./approval-pool.js";
import {
  decisionView,
  decideToolCallApproval,
  isToolCallApproval,
  approvingPrincipals,
  decidedByViewerCondition,
  poolVisibilityCondition,
  previewToolApprovalQueue,
  registerApprovalSigningRoutes,
} from "./approval-signatures.js";
import { registerDecisionReceiptRoutes } from "./decision-receipts.js";
import { registerAuditTimestampRoutes } from "./audit-timestamp.js";
import { registerDetectionContentRoutes } from "./detection-content-routes.js";
// ADR-0188 (batch 6 item 1) S1 — every identity route, a 501 stub until its slice lands
import { registerIdentityRoutes } from "./identity-routes.js";
import { auditRoleNotFound, insertRoleGrantLocked, lockPersonForRevocation, RoleNotFoundError, roleNotFoundBody } from "./workload-identity-admin.js";
// ADR-0189 (batch 6 item 2) B1 — every Decision BOM / AI BOM route, a 501 stub until its slice lands
import { registerBomRoutes } from "./bom-routes.js";
import { registerAiBomSpdxFieldRoutes } from "./ai-bom-spdx-fields.js";
// ADR-0190 (batch 6 item 3) I1 — every isolation route, a 501 stub until its slice lands
import { registerIsolationRoutes } from "./isolation-routes.js";
import { clearServerRelaxationOnProgramChange } from "./isolation-subject-routes.js";
// ADR-0190 I3 — the executor channel (in-route ADR-0188 proof) and the placement broker
import { registerExecutorChannelRoutes, type ExecutorChannelOptions } from "./executor-channel.js";
import { engineTaskChannelHooks } from "./engine-tasks.js";
// ADR-0187 (batch 5): the sidecar engines (foundation + runner core)
import { registerEngineRoutes, type EngineOptions } from "./engines.js";
import { applyEngineRunApprovalDecision, lockEngineRunOfApprovalTx, registerEngineRunRoutes } from "./engine-runs.js";
import { registerEngineRunnerScopeHook, engineCredentialRoutes } from "./engine-runner-auth.js";
import { registerModelArtifactRoutes, type ArtifactStore } from "./model-artifacts.js";
import { registerModelSupplyChainRoutes } from "./model-supply-chain.js";
import { registerModelLineageRoutes } from "./model-lineage.js";
import { schedulerJobRegistry } from "./scheduler-jobs.js";
import { registerDataKeyRoutes } from "./data-key.js";
import { registerDataKeyReencryptionRoutes } from "./data-key-reencrypt.js";
import { WEB_UI_ROUTES, defaultWebDistDir, registerWebServing } from "./web-serving.js";
// ADR-0053 — the auth-class sets the two gates below branch on. They live in
// their own module so the published OpenAPI document derives each route's
// documented credential requirement from the SAME objects that enforce it.
import { AUTH_EXEMPT_ROUTES, NON_ADMIN_ROUTES, requestRlsScope } from "./route-classes.js";
import { isDraining } from "./readiness.js";
import { registerOpenApiRoutes, type RouteInventoryEntry } from "./openapi.js";
import { registerOnboardingRoutes } from "./onboarding.js";
import { registerPmImportRoutes } from "./pm-import.js";
import { handlePmTriggers, registerPmTriggerRoutes } from "./pm-triggers.js";
import { syncPmWriteBacks } from "./pm-write-back.js";
import { registerPmAuditIngestRoutes } from "./pm-audit-ingest.js";
import { registerShadowAiRoutes } from "./shadow-ai.js";
import { registerDiscoveryRoutes } from "./discovery-routes.js";
import { registerSaasEntitlementRoutes } from "./saas-entitlement-routes.js";
import {
  applySaasFindingReviewDecision,
  precheckSaasFindingReviewDecision,
  registerSaasFindingReviewRoutes,
  saasFindingReviewApprovalLabels,
} from "./saas-finding-reviews.js";
import { registerContextGraphRoutes } from "./context-graph-routes.js";
import { registerAgentRegistryRoutes } from "./agent-registry-routes.js";
import { registerContentTrustRoutes } from "./content-trust-routes.js";
import { registerFederationRoutes } from "./federation-routes.js";
import { registerAgentCredentialRoutes } from "./agent-credential-routes.js";
import { registerMcpIdentityOidcRoutes } from "./mcp-identity-oidc-routes.js";
import { registerEndpointImportRoutes } from "./endpoint-import-routes.js";
import { registerThirdPartyIngestRoutes } from "./third-party-ingest-routes.js";
import { registerBrowserGovernanceRoutes } from "./browser-governance-routes.js";
import { registerSiemDeliveryRoutes } from "./siem-delivery.js";
import { registerBehaviourRoutes } from "./behaviour/routes.js";
import { registerDetectionRoutes } from "./detection/routes.js";
import { registerCostOutcomeRoutes } from "./cost-outcomes.js";
import { registerBudgetAlertRoutes } from "./budget-alerts.js";
import { registerPaidCallRoutes } from "./paid-calls.js";
import { registerEndpointAgentRoutes } from "./endpoint-agent-routes.js";
import { registerEndpointFleetRoutes } from "./endpoint-fleet-routes.js";
import { registerEdrRoutes } from "./edr/routes.js";
import type { ConnectionEgressDeps } from "./connection-egress.js";
import { registerEndpointMcpConfigRoutes } from "./endpoint-mcp-config.js";
import {
  applyEndpointAddonRemovalDecision,
  endpointAddonRemovalApprovalLabels,
  precheckEndpointAddonRemovalDecision,
  registerEndpointAddonRemovalRoutes,
  type DirectiveSigner,
} from "./endpoint-addon-removal.js";
import {
  applyVendorAgentControlDecision,
  precheckVendorAgentControlDecision,
  registerVendorAgentControlRoutes,
  vendorAgentControlApprovalLabels,
  VendorAgentControlDecideError,
  type VendorAgentControlDeps,
} from "./vendor-agent-control.js";
import {
  applyVendorControlDelegatedDecision,
  precheckVendorControlDelegatedDecision,
  vendorControlDelegatedApprovalLabels,
  VendorControlDelegatedDecideError,
} from "./vendor-agent-control-delegated.js";
import {
  applyContainmentDecision,
  containmentApprovalLabels,
  precheckContainmentDecision,
  registerContainmentRoutes,
} from "./rogue-containment.js";
// ADR-0310 (G2): vendor-native managed settings bundles
import { registerManagedSettingsRoutes } from "./managed-settings.js";
import { registerEndpointDecisionRoutes } from "./endpoint-decisions.js";
import { registerEndpointAddonInventoryRoutes } from "./endpoint-addon-inventory.js";
import { registerEndpointCredentialReuseRoutes } from "./endpoint-credential-reuse.js";
import { registerStateMachineRoutes } from "./state-machines-routes.js"; // ADR-0348
import { registerEndpointCommandExceptionRoutes } from "./endpoint-command-exceptions.js";
import { registerAgentMemoryQuarantineRoutes } from "./memory-quarantine.js";
import { registerProcessAnalyticsRoutes } from "./process-analytics.js";
import { registerAdoptionAnalyticsRoutes } from "./adoption-analytics.js";
import { registerCmdbSyncRoutes } from "./cmdb-sync.js";
import type { ScannerRegistry } from "./discovery-scanners.js";
import { registerCostImportRoutes } from "./cost-import.js";
import { registerVendorUsagePullRoutes } from "./vendor-usage-pull.js";
import { registerAiSaasMonitorRoutes } from "./ai-saas-monitor.js";
import { applyAiSaasRemediationDecision, precheckAiSaasRemediationDecision, registerAiSaasRemediationRoutes } from "./ai-saas-remediation.js";
import { registerCostReconciliationRoutes } from "./cost-reconcile.js";
import { registerTracingRoutes } from "./tracing.js";
import { registerCompliancePackRoutes } from "./compliance-packs.js";
import { registerDeployerRegisterRoutes } from "./deployer-register.js";
import { registerCopilotRoutes } from "./copilot.js";
import { registerCopilotRedteamGateRoutes } from "./copilot-redteam-gate.js";
import { registerBuilderRoutes } from "./builder.js";
// ADR-0180 (D3) — continuous assurance: P0's gate-mode setting and each item owner's routes
import { registerAssuranceSettingsRoutes } from "./assurance-settings.js";
import {
  applyCustomClassifierDecision,
  precheckCustomClassifierDecision,
  registerClassifierDataKey,
  registerCustomClassifierRoutes,
} from "./custom-classifiers.js";
import { registerSensitivityLabelRoutes } from "./sensitivity-labels.js";
import { registerAiAppRiskRoutes } from "./ai-app-risk.js";
import { registerRiskTreatmentSettingsRoutes } from "./risk-treatment-settings.js";
import { decideApprovalWithMeasuredSchema, registerConditionMetricRoutes } from "./condition-metrics.js";
import { registerRequiredTestRoutes } from "./required-tests.js";
import { registerAutonomyRoutes } from "./autonomy.js";
import { registerRiskToleranceRoutes } from "./risk-tolerance.js";
// ADR-0182 (D4) — accountability records: P0's EU AI Act role and each slice's routes
import { registerEuAiActRoleRoutes } from "./eu-ai-act-role.js";
import { registerDecisionRegressionRoutes } from "./decision-regression.js";
import { registerIncidentRoutes } from "./incidents.js";
import { registerFeedbackRoutes } from "./feedback.js";
import { registerTrustPagesRoutes } from "./trust-pages.js";
import { registerAiLiteracyRoutes } from "./ai-literacy.js";
import { registerAlertOwnershipRoutes } from "./alert-ownership.js";
import { builderStepsAwaitingApproval, resumeBuilderAfterApproval } from "./builder-runtime.js";
import { drainBackgroundWork, scheduleBackgroundWork } from "./background-work.js";
import type { CopilotNarrator, RecommendationJudge } from "@regulait/shared";
import { registerChatOpsRoutes } from "./chatops.js";
import path from "node:path";
import { registerSpaInlineScripts, securityHeaders } from "./security-headers.js";
import {
  buildExportBundle,
  exportBundleMaxCsvRows,
  resolveExportSigningKey,
} from "./export-bundle.js";
import { MergeConflictError, WorkflowStateError, type WorkflowDefinition } from "@regulait/workflow-kernel";
import { stageExcludesInitiator } from "./workflow-approvers.js";
import { activeAdminExists, bootstrapAfterAdminRelaxed, bootstrapRetired } from "./dev-secrets.js";

const uuidParam = z.object({ serverId: z.string().uuid() });
const visibleToolsParams = z.object({
  userId: z.string().uuid(),
  serverId: z.string().uuid(),
});

/**
 * A server grant is ONLY ever a read-only-all grant: the kernel matches it at
 * `server-read-only-all` / `role-server-read-only-all`, both of which require
 * `readOnlyAll` AND a read-kind tool. So `readOnlyAll: false` writes a row that
 * confers nothing — and, worse, one that then LISTS as a grant in
 * `GET /v1/roles/:id/grants`, so an admin building a bundle sees "1 server
 * grant" and reasonably concludes the role opens that server. It does not.
 *
 * That is the same defect this product already refuses to ship elsewhere:
 * ADR-0038's group→role mapping makes an inert mapping VISIBLE rather than
 * letting it read as an entitlement. Here there is nothing worth recording, so
 * the honest answer is to refuse the write rather than store a lie — a refusal
 * is a fact an operator can act on; a grant that grants nothing is not.
 *
 * Scope of a grant is expressed by TOOL grants; `readOnlyAll: false` has no
 * meaning to express.
 */
const INERT_SERVER_GRANT = {
  error: "inert_server_grant",
  reason:
    "a server grant with readOnlyAll=false confers nothing — the kernel only matches a " +
    "server grant for read-kind tools when readOnlyAll is true, so this row would list as " +
    "a grant while granting no access. Send readOnlyAll: true for read-all on this server, " +
    "or grant individual tools with POST /v1/grants/tools (or the role's /grants/tools).",
} as const;
/** ADR-0031: documented ceiling on one /v1/audit page. A caller that wants more
 * than this pages with `cursor`, or takes the streamed CSV export. */
export const AUDIT_MAX_PAGE_SIZE = 1000;
const AUDIT_DEFAULT_PAGE_SIZE = 100;
/** ADR-0167 (CFG-08): how long /health waits for `select 1` before answering
 * 503 degraded instead of queueing behind an exhausted pool */
export const HEALTH_DB_TIMEOUT_MS = 2_000;

/**
 * THE filter set for the audit trail. Both the screen read (`GET /v1/audit`)
 * and the compliance export (`GET /v1/audit.csv`) parse this same object and
 * build their WHERE with the same `auditFilters()` below — a downloaded trail
 * can never quietly cover a different set of rows than the one an admin saw.
 *
 * `deployMode` is A4 (ADR-0027) exposed as a QUERY dimension: it filters the
 * trail by the deploy mode a deploy-mode-scoped action acted on. The honest
 * fourth value is `unknown` → `deploy_mode IS NULL`. That bucket is NOT
 * "hosted by default" and never can be: pre-0044 rows never recorded a mode
 * (ADR-0027 §2a — un-backfillable by design), and the large majority of rows
 * (MCP calls, membership changes, settings edits …) are not deploy-scoped at
 * all, so they have no mode to have. Omitting the param = every row.
 *
 * `objectType`/`effect`/`from`/`to` are ADR-0031 additions; `from`/`to` are
 * also what lets an auditor take the export in bounded slices instead of
 * asking for the whole table at once.
 */
const auditFilterQuery = z.object({
  userId: z.string().uuid().optional(),
  deployMode: z.enum(["hosted", "byoc", "air_gapped", "unknown"]).optional(),
  objectType: z.string().min(1).max(64).optional(),
  /** owner decision on #453 (2026-10-20): one object's trail, e.g. a use case's (`objectType=ai_use_case&objectId=…`) */
  objectId: z.string().uuid().optional(),
  effect: z.enum(["allow", "deny", "require_approval"]).optional(),
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
  /** ADR-0190 owner decision C (A1): one row by id, the target of an evidence link (the Decision BOM's relaxation) */
  id: z.string().uuid().optional(),
});
type AuditFilterInput = z.infer<typeof auditFilterQuery>;

/**
 * Owner decision of 2026-10-21 (#453 row 2): the object types `audit_log.object_type` can hold. The column is plain
 * `text`; its single source of truth is the Drizzle enum every audit insert is typed against, so a type the writers
 * cannot write is refused rather than answered with an empty 200 (a public API contract change, ADR-0197 as built).
 */
const AUDIT_OBJECT_TYPES: ReadonlySet<string> = new Set(auditLog.objectType.enumValues);

/** the 400 for an `objectType` no audit row can carry; it names the parameter, never the value list */
function unknownAuditObjectType(q: AuditFilterInput): { error: string; detail: string } | null {
  if (q.objectType === undefined || AUDIT_OBJECT_TYPES.has(q.objectType)) return null;
  return {
    error: "unknown_object_type",
    detail: "objectType is not an object type the audit log records; omit it to read every object type",
  };
}

/** ADR-0226: the audit trail under the shared list contract (the screen's columns; the full CSV export is unchanged) */
type AuditListRow = { id: string; at: Date; userId: string; userName: string | null; objectType: string | null; objectId: string | null; effect: string; ruleId: string; reason: string | null; deployMode: string | null };
const AUDIT_LIST: ListSpec<AuditListRow> = {
  id: "audit-log",
  sorts: {
    at: { expr: auditLog.at, keysetAt: auditLog.at },
    user: { expr: sql`lower(${userNameSql(auditLog.userId)})` },
    event: { expr: sql`coalesce(${auditLog.objectType}, '') || ' ' || ${auditLog.ruleId}` },
    effect: { expr: auditLog.effect },
    deployMode: { expr: sql`coalesce(${auditLog.deployMode}, 'unknown')` },
  },
  columns: {
    at: { label: "At", value: (r) => r.at },
    user: { label: "User", value: (r) => r.userName ?? r.userId },
    event: { label: "Event", value: (r) => `${r.objectType ? `${r.objectType}: ` : ""}${r.ruleId}` },
    effect: { label: "Effect", value: (r) => r.effect.replace(/_/g, " ") },
    deployMode: { label: "Deploy mode", value: (r) => r.deployMode ?? "not recorded" },
    reason: { label: "Reason", value: (r) => r.reason },
    objectId: { label: "Object id", value: (r) => r.objectId },
    id: { label: "Audit id", value: (r) => r.id },
  },
  filters: ["id", "userId", "deployMode", "objectType", "objectId", "effect", "from", "to"],
  defaultSort: { col: "at", dir: "desc" },
  idCol: auditLog.id,
};

/** the screen read adds paging on top of the shared filter set */
const auditQuery = auditFilterQuery.extend({
  limit: z.coerce
    .number()
    .int()
    .min(1)
    .max(AUDIT_MAX_PAGE_SIZE)
    .default(AUDIT_DEFAULT_PAGE_SIZE),
  cursor: z.string().min(1).max(256).optional(),
});

/** the export takes the filter set unchanged — no paging params, because it
 * streams the whole (bounded, disclosed) selection rather than one page */
const auditCsvQuery = auditFilterQuery;
const UUID_ANY_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** every audit_log column, spelled out so a keyset read can select the row AND
 * a derived microsecond-exact `atText` cursor field in one query without
 * changing the row shape any existing caller sees */
const auditLogColumns = {
  id: auditLog.id,
  at: auditLog.at,
  userId: auditLog.userId,
  objectType: auditLog.objectType,
  objectId: auditLog.objectId,
  detail: auditLog.detail,
  serverId: auditLog.serverId,
  toolName: auditLog.toolName,
  effect: auditLog.effect,
  ruleId: auditLog.ruleId,
  ruleChain: auditLog.ruleChain,
  reason: auditLog.reason,
  deployMode: auditLog.deployMode,
} as const;

/**
 * THE WHERE terms for the audit trail — the single implementation behind both
 * `GET /v1/audit` and `GET /v1/audit.csv` (PR #79's `auditWhere`, extended with
 * ADR-0031's filters and its explicit date window). One function, so a filter
 * added on one side can never silently stop applying to the other.
 *
 * `from`/`to` are passed in rather than read off `q` because the export may
 * apply a DEFAULTED window the caller never asked for (see csv-export.ts), and
 * because the "are there rows outside the window?" disclosure probe needs the
 * same filters with the window inverted.
 */
function auditFilters(q: AuditFilterInput, from: Date | null, to: Date | null): SQL[] {
  const out: SQL[] = [];
  if (q.id) out.push(eq(auditLog.id, q.id));
  if (q.userId) out.push(eq(auditLog.userId, q.userId));
  if (q.deployMode) {
    // 'unknown' is deploy_mode IS NULL — an explicit, equal bucket, never an
    // inferred "hosted" (ADR-0027 §2a: those rows are un-backfillable).
    out.push(
      q.deployMode === "unknown"
        ? isNull(auditLog.deployMode)
        : eq(auditLog.deployMode, q.deployMode),
    );
  }
  // validated against AUDIT_OBJECT_TYPES by both routes before this runs
  if (q.objectType) out.push(eq(auditLog.objectType, q.objectType as (typeof auditLog.objectType.enumValues)[number]));
  if (q.objectId) out.push(eq(auditLog.objectId, q.objectId));
  if (q.effect) out.push(eq(auditLog.effect, q.effect));
  if (from) out.push(gte(auditLog.at, from));
  if (to) out.push(lte(auditLog.at, to));
  return out;
}

/** the same terms as one composed predicate (`undefined` = no filter at all) */
function auditWhere(q: AuditFilterInput, from: Date | null, to: Date | null): SQL | undefined {
  const conds = auditFilters(q, from, to);
  return conds.length === 0 ? undefined : conds.length === 1 ? conds[0] : and(...conds);
}

/** a step-up refused inside a write's transaction: thrown so the write rolls back, answered after it */
class StepUpRefusedInTx extends Error {
  constructor(
    readonly status: number,
    readonly body: Record<string, unknown>,
    /** the refused check, when it was claimed on the transaction's connection (its refusal row is re-recorded) */
    readonly args?: StepUpCheckArgs,
  ) {
    super("step_up_refused_in_transaction");
  }
}

export function buildApp(db: Db, opts: BuildAppOptions = {}) {
  // ADR-0363 slice 2: the EDM classifier key is opened with the deployment data key wherever a guardrail policy resolves
  registerClassifierDataKey(opts.dataKey);
  // ADR-0167 amendment (S-02): resolved once, so every credential path agrees
  const bootstrapAfterAdmin = opts.bootstrapAfterAdmin ?? bootstrapAfterAdminRelaxed(process.env);
  // trustProxy (ADR-0029, NARROWED by ADR-0031 item 3): the deployed stack runs
  // behind a Caddy TLS terminator, so the socket peer is the proxy, not the
  // user. Without trusting it, `req.ip` — recorded on every auth_sessions row
  // (ADR-0025/0028) — degrades to the proxy's container address and the session
  // audit trail loses the real client. That is why ADR-0029 turned it on.
  //
  // But `true` trusts X-Forwarded-* from ANY peer, and Caddy's overwrite
  // (`header_up X-Forwarded-For {remote_host}`) only protects the path that
  // actually goes through Caddy. Anything that reaches the gateway port
  // directly — host loopback, a sibling container on the compose network, a
  // future sidecar — bypasses Caddy entirely and could then choose the client
  // IP that lands on the compliance trail. So the peer is now named instead of
  // assumed: REGULAIT_TRUSTED_PROXIES (IPs/CIDRs/proxy-addr keywords), which
  // docker-compose.yml sets to the compose network for the `tls` profile.
  // Default when unset: trust nothing. See trusted-proxy.ts.
  const trustProxy = opts.trustProxy ?? resolveTrustProxy();
  // ROADMAP G2 — the two inbound bounds. `requestTimeout` was Fastify's `0`,
  // i.e. disabled; `bodyLimit` was ALREADY 1 MiB by default and is restated
  // here so it is findable and tunable rather than inherited invisibly — no
  // request that worked before this line stops working.
  //
  // `connectionTimeout` is deliberately absent. It is socket inactivity, and
  // this product holds sockets open on purpose: the MCP proxy hijacks the
  // reply and streams, both compat edges stream SSE, `/v1/audit.csv` streams a
  // batched DB walk. An idle-socket deadline would sever correct long streams
  // and report them as timeouts. See timeouts.ts.
  const timeoutCfg = resolveTimeoutConfig(process.env, opts.timeouts ?? {});
  setTimeoutConfig(timeoutCfg);
  setBreakerConfig(resolveBreakerConfig(process.env, opts.breaker ?? {}));
  setRetryConfig(resolveRetryConfig(process.env, opts.retry ?? {}));
  const app = Fastify({
    logger: opts.logger ?? false,
    // ADR-0167 §9: the gateway's own hook writes one line per refusal with the
    // route and the credential KIND. Fastify's per-request lines would print
    // the full URL — the OIDC callback's code and state, every query string —
    // unredacted at info, so they stay off whatever the level. (The top-level
    // `disableRequestLogging` is deprecated in fastify 5.12 — FSTDEP023 on
    // every boot — and goes away in 6; the LogController carries the same
    // switch.)
    logController: new LogController({ disableRequestLogging: true }),
    trustProxy,
    requestTimeout: timeoutCfg.requestTimeoutMs,
    bodyLimit: timeoutCfg.bodyLimitBytes,
  });

  // ADR-0053 — THE ROUTE INVENTORY. Registered FIRST, before any route, because
  // Fastify's `onRoute` hook only fires for routes added after it. Every
  // `app.get/post/...` call anywhere in this process — including the ones inside
  // the ~40 `register*Routes` modules below — lands here.
  //
  // This is what makes spec drift DETECTABLE rather than aspirational: the
  // OpenAPI document is built against this list, and `openapi.test.ts` fails
  // when a registered route has no spec entry, or a spec entry names a route
  // that no longer exists. Nobody has to remember to update a document.
  //
  // HEAD is excluded: Fastify auto-registers a HEAD twin for every GET, and
  // documenting a route the author never wrote would be noise, not contract.
  const routeInventory: RouteInventoryEntry[] = [];
  app.addHook("onRoute", (r) => {
    const methods = Array.isArray(r.method) ? r.method : [r.method];
    for (const m of methods) {
      if (m === "HEAD" || m === "OPTIONS") continue;
      const key = `${m} ${r.url}`;
      if (routeInventory.some((e) => `${e.method} ${e.url}` === key)) continue;
      routeInventory.push({ method: m, url: r.url });
    }
  });
  app.decorate("routeInventory", routeInventory);

  // ADR-0029 amendment — the Strict-Transport-Security value, resolved ONCE at
  // boot (never per request: the header must not depend on the database, and
  // an operator's posture must not drift mid-process). `undefined` means "not
  // overridden", which is different from `null` = "send no header", so the
  // nullish coalesce is deliberately on `undefined` only.
  const hsts = opts.hsts !== undefined ? opts.hsts : resolveHsts();

  // ADR-0031 item 4 — HTTP rate limiting. There was a per-ACCOUNT login
  // lockout (ADR-0025) and nothing bounding per-IP/per-key request rates on
  // any of the ~167 endpoints, so credential spraying across many accounts was
  // unmetered. Two buckets: a generous global one, and a much stricter one on
  // the three credential-accepting endpoints. Both key on `req.ip`, which is
  // only trustworthy because of item 3 above — with a blanket trustProxy an
  // attacker would rotate x-forwarded-for for a fresh bucket per request.
  //
  // The plugin is registered with global:false and driven from OUR onRequest
  // hook rather than its onRoute integration: onRoute only sees routes
  // registered after the plugin finishes loading, and `register()` defers that
  // to ready() — long after every route below is in place. Driving it from a
  // hook added here, before any route, makes coverage order-independent.
  //
  // ADR-0125 / ROADMAP G1 — the counters live in POSTGRES, not in this
  // process. The plugin's default store is a per-process Map, which meant that
  // with two replicas each one admitted the full ceiling: N processes enforced
  // N x the configured limit while the posture page still reported the
  // configured number. Every other enforcement counter in this product was
  // already shared because it was already SQL; this was the one exception.
  // `SharedRateLimitStore` keeps a local pre-filter in front of the database
  // so a flood cannot be turned into a write storm — see the header of
  // rate-limit-store.ts, which is where the reasoning lives.
  const rateCfg = resolveRateLimitConfig(process.env, opts.rateLimit ?? {});
  if (rateCfg.enabled) {
    app.register(fastifyRateLimit, {
      global: false,
      keyGenerator: rateLimitKey,
      max: (_req, key) => rateLimitMax(rateCfg, key),
      timeWindow: (_req, key) => rateLimitWindowMs(rateCfg, key),
      // a load balancer's liveness poll must never be throttled into a false
      // "gateway is down"
      allowList: (req) => req.url === "/health" || req.url === "/ready",
      // The plugin constructs this itself and hands it the whole options
      // object, so the db arrives through the closure rather than through a
      // constructor argument we control.
      store: class extends SharedRateLimitStore {
        constructor() {
          super(db);
        }
      } as unknown as NonNullable<Parameters<typeof fastifyRateLimit>[1]>["store"],
    });
    /** the shared 429 shape — both tiers refuse identically */
    const refuseRateLimited = (
      reply: FastifyReply,
      verdict: { max: number; timeWindow: number; ttlInSeconds: number },
    ) =>
      reply
        .status(429)
        .header("x-ratelimit-remaining", "0")
        .header("retry-after", String(verdict.ttlInSeconds))
        .send({
          error: "rate_limited",
          detail: `too many requests — limit ${verdict.max} per ${Math.round(verdict.timeWindow / 1000)}s`,
          retryAfterSeconds: verdict.ttlInSeconds,
        });
    let limiter: ReturnType<typeof app.createRateLimit> | null = null;
    app.addHook("onRequest", async (req, reply) => {
      limiter ??= app.createRateLimit();
      const verdict = await limiter(req);
      // isAllowed === true means allow-listed (never counted at all)
      if (verdict.isAllowed) return;
      reply
        .header("x-ratelimit-limit", String(verdict.max))
        .header("x-ratelimit-remaining", String(verdict.remaining))
        .header("x-ratelimit-reset", String(verdict.ttlInSeconds));
      if (!verdict.isExceeded) return;
      return refuseRateLimited(reply, verdict);
    });

    // ADR-0167 — THE CREDENTIAL TIER. The onRequest tier above keys every
    // bucket on the client IP, because before authentication the bearer is an
    // unverified string and a bucket named after it is a bucket the caller
    // mints at will (AUTHZ-01/CFG-01: rotating the header voided the per-IP
    // ceiling and cost one Postgres INSERT per request). The per-credential
    // allowance that lets a busy service account outrun its NAT neighbours
    // therefore runs HERE, after the bearer resolved to a stored row, keyed on
    // that row's id. Same plugin, same shared store (child() returns the one
    // instance), a second key generator that reads the key the caller stamped.
    let credLimiter: ReturnType<typeof app.createRateLimit> | null = null;
    app.decorate(
      "rateLimitCredential",
      async (req: FastifyRequest, reply: FastifyReply, key: string): Promise<boolean> => {
        credLimiter ??= app.createRateLimit({
          keyGenerator: (r: FastifyRequest) => r.rateLimitCredentialKey ?? `ip:${r.ip}`,
          max: (_r: FastifyRequest, k: string) => rateLimitMax(rateCfg, k),
          timeWindow: (_r: FastifyRequest, k: string) => rateLimitWindowMs(rateCfg, k),
          allowList: () => false,
        });
        req.rateLimitCredentialKey = key;
        const verdict = await credLimiter(req);
        if (verdict.isAllowed) return false;
        reply
          .header("x-ratelimit-limit", String(verdict.max))
          .header("x-ratelimit-remaining", String(verdict.remaining))
          .header("x-ratelimit-reset", String(verdict.ttlInSeconds));
        if (!verdict.isExceeded) return false;
        await refuseRateLimited(reply, verdict);
        return true;
      },
    );
  }

  // ADR-0167 (CFG-02) — every refusal and failure leaves a line. With the
  // logger off (tests) this is a no-op; in the serving process it is the one
  // place a 401/403/404/429 flood or a 5xx becomes visible to an operator
  // without a database query. Credential KIND only, never the credential.
  app.addHook("onResponse", async (req, reply) => {
    if (reply.statusCode < 400) return;
    const fields = requestLogFields(req, reply.statusCode);
    if (reply.statusCode >= 500) req.log.error(fields, "request failed");
    else req.log.warn(fields, "request refused");
  });
  // ADR-0185 G5 — route-template / status-class / duration metrics, and the
  // guarded `/metrics` route when REGULAIT_METRICS_ON_MAIN_LISTENER is set
  registerMetricsHooks(app);

  app.setErrorHandler(handleGatewayError);

  // ADR-0031 item 5 — security headers on every response. The gateway serves
  // the SPA itself and is directly reachable (the compose port, and every dev
  // machine), so it cannot delegate CSP / nosniff / frame-ancestors to an edge
  // proxy. Deliberately here rather than in web-serving.ts: these belong to
  // every response, not just static files.
  //
  // Set-if-absent, never overwrite: a route (or an edge) that already chose a
  // value keeps it, so nothing here can conflict with a header set upstream.
  // The one thing that is NOT set unconditionally is HSTS — announcing it over
  // plain http would be wrong in dev, so it rides only a genuinely secure
  // request (which, per item 3, means a real TLS hop or a hop from a trusted
  // proxy — never a forged x-forwarded-proto).
  //
  // ADR-0029 amendment: the VALUE is no longer hardcoded. It used to be a flat
  // `max-age=31536000; includeSubDomains`, which directly contradicted
  // ADR-0029's stated "HSTS deliberately OFF" — the Caddyfile abstained and the
  // gateway asserted a one-year pin anyway. The gateway is now the single
  // owner (it is what ships into BYOC/air-gapped installs where no Caddy of
  // ours exists). Since ADR-0181 the default is the strict `max-age=31536000`
  // (one year); an operator whose hostname may change hands relaxes it via
  // REGULAIT_HSTS (e.g. `max-age=86400` or `off`). See hsts.ts.
  app.addHook("onSend", async (req, reply, payload) => {
    const contentType = reply.getHeader("content-type");
    const headers = securityHeaders(
      typeof contentType === "string" ? contentType : undefined,
    );
    for (const [name, value] of Object.entries(headers)) {
      if (reply.getHeader(name) === undefined) reply.header(name, value);
    }
    if (
      hsts !== null &&
      req.protocol === "https" &&
      reply.getHeader("strict-transport-security") === undefined
    ) {
      reply.header("strict-transport-security", hsts);
    }
    // ADR-0097 part B — THE RFC 9728 CHALLENGE, and the 401/403 line it draws.
    //
    // It rides here, on the response, rather than at each refusal site, because
    // the MCP path can 401 from five different places (no credential, invalid
    // credential, deactivated owner, revoked/expired virtual key, IP envelope)
    // and a challenge that only some of them carried would be worse than none —
    // a client cannot discover anything from a header that is sometimes absent.
    //
    // 401 ONLY. A missing or invalid CREDENTIAL is 401 and carries the
    // challenge; an authenticated caller who lacks ENTITLEMENT (the bootstrap
    // token, which has no user identity; a virtual key out of its route
    // ceiling; a user without a tool grant) stays 403 and carries NOTHING.
    // RFC 6750 would permit a challenge on a 403 `insufficient_scope`, but it
    // would be noise here: a challenge says "authenticate differently, here is
    // where to learn how", and for those callers there IS no different
    // credential to fetch — the answer is a grant an admin makes, not a token
    // an authorization server issues. Set-if-absent, like every header above.
    if (
      reply.statusCode === 401 &&
      (req.routeOptions.url ?? "") === MCP_PROXY_ROUTE_URL &&
      reply.getHeader("www-authenticate") === undefined
    ) {
      reply.header(
        "www-authenticate",
        wwwAuthenticateFor(req, {
          credentialPresented:
            typeof req.headers.authorization === "string" && req.headers.authorization.length > 0,
        }),
      );
    }
    // ADR-0288 — a 401 on a COMPAT surface is re-enveloped in that surface's
    // provider dialect so an off-the-shelf SDK can read it. The auth hook still
    // decides every refusal; this only changes the body's shape (the code is
    // kept as regulait_code), and a body that is already provider-shaped passes.
    if (reply.statusCode === 401) {
      const dialect = compatDialectFor(req);
      if (dialect) {
        const reshaped = reshapeCompat401(payload, dialect);
        if (reshaped !== null) {
          reply.header("content-length", Buffer.byteLength(reshaped));
          return reshaped;
        }
      }
    }
    return payload;
  });

  app.decorateRequest("authCtx");

  // Every route requires a valid Bearer token (bootstrap or API key) or an
  // ADR-0025 session cookie — except the inbound PM webhook (ADR-0010), which
  // is called by external systems and authenticates with its per-connection
  // secret inside the route handler, the two shell redirects (/app, /admin),
  // the two unauthenticated entry points a browser or a load balancer hits
  // before it has any credential (/ and /health), and the ADR-0025 login surface itself
  // (login/mfa/key-exchange/OIDC — a browser has no credential yet; logout is
  // exempt so an expired session can still clear its cookie, and reads the
  // cookie in-route).
  // ADR-0053: the two sets below moved to route-classes.ts, VERBATIM, so the
  // published OpenAPI document can derive each route's documented auth class
  // from the very objects these hooks branch on. See that file's header.
  // ADR-0020 INTERCEPTION GATE. Runs in the onRequest phase — BEFORE auth — so
  // a surface the admin has not enabled answers Fastify's own 404 body and is
  // indistinguishable from a route that was never registered. Doing this after
  // auth would leak the surface's existence via a 401. Only the three
  // interception routes are consulted; every other route short-circuits with no
  // query at all.
  //
  // ADR-0024 (O13) makes the two COMPAT routes SCOPE-AWARE: a per-user /
  // per-project / per-role rule can enable a surface the org singleton has off
  // (staged rollout) or disable it for a scope the org has on. Resolution:
  //  - no scope rules exist (the common case): the org value decides, with no
  //    identity resolution at all — byte-identical to the pre-0041 gate;
  //  - rules exist: the caller's identity is resolved from the SAME headers
  //    the auth hook reads (Authorization, plus the x-api-key alias on the
  //    Anthropic route) and the effective value is user > project > role > org.
  //    An unauthenticated or invalid caller resolves at the ORG level, so a
  //    credential-less probe cannot detect that scope rules exist — a
  //    disabled-by-resolution surface answers the SAME indistinguishable 404.
  // The MCP route stays org-only: scope rules cover the compat surfaces.
  // SURFACE EXPOSURE IS NOT ENTITLEMENT — a rule passing this gate grants
  // nothing; evaluateAgent still gates the dispatch identically.
  // ADR-0234 batch 7a (#809 review): this gate runs before the authentication hook, with no principal yet. Its
  // credential lookup and policy resolution run under `authenticate`, like the authentication hook's own.
  const interceptionGate = async (req: FastifyRequest, reply: FastifyReply) => {
    const route = `${req.method} ${req.routeOptions.url ?? ""}`;
    if (!INTERCEPTION_GATED_ROUTES.has(route)) return;
    const settings = await loadInterceptionSettings(db);
    if (route === MCP_PROXY_ROUTE) {
      if (!settings.mcpInterceptionEnabled) {
        return reply.status(404).send(notFoundBody(req.method, req.url));
      }
      return;
    }
    // ADR-0066: `GET /v1/models` is the discovery endpoint for BOTH shims, so
    // it exists when EITHER is enabled. A deployment that intercepts nothing
    // still answers the same indistinguishable 404, and a client that can list
    // models can always call at least one of them.
    const orgEnabled =
      route === COMPAT_MODELS_ROUTE
        ? settings.anthropicCompatEnabled || settings.openaiCompatEnabled
        : route === COMPAT_ANTHROPIC_ROUTE
          ? settings.anthropicCompatEnabled
          : settings.openaiCompatEnabled;
    if (!(await interceptionScopeRulesExist(db))) {
      if (!orgEnabled) return reply.status(404).send(notFoundBody(req.method, req.url));
      return;
    }
    let authorization = req.headers.authorization;
    if (!authorization && API_KEY_HEADER_ROUTES.has(route)) {
      const alt = req.headers["x-api-key"];
      if (typeof alt === "string" && alt.length > 0) authorization = `Bearer ${alt}`;
    }
    const ctx = await authenticate(db, opts.bootstrapToken, authorization, { afterAdmin: bootstrapAfterAdmin });
    // ADR-0066: `authenticate` may now answer with a refusal STRING for a
    // credential that exists but may not be used (deactivated owner, revoked or
    // expired virtual key). None of those resolves to an identity, so scope
    // rules fall back to the org level exactly as an invalid token does — a
    // probe still cannot detect that scope rules exist.
    const userId = typeof ctx === "object" && ctx !== null ? ctx.userId : null;
    const projectHeader = req.headers[PROJECT_HEADER];
    const projectId =
      typeof projectHeader === "string" && UUID_ANY_RE.test(projectHeader) ? projectHeader : null;
    const policy = await resolveInterceptionPolicy(db, { userId, projectId }, settings);
    const enabled =
      route === COMPAT_MODELS_ROUTE
        ? policy.anthropicCompatEnabled || policy.openaiCompatEnabled
        : route === COMPAT_ANTHROPIC_ROUTE
          ? policy.anthropicCompatEnabled
          : policy.openaiCompatEnabled;
    if (!enabled) {
      return reply.status(404).send(notFoundBody(req.method, req.url));
    }
  };
  app.addHook("onRequest", async (req, reply) => {
    if (!INTERCEPTION_GATED_ROUTES.has(`${req.method} ${req.routeOptions.url ?? ""}`)) return;
    return runWithRlsSystem("authenticate", "gateway.interception-gate", () => interceptionGate(req, reply));
  });

  // ADR-0025: the session-authenticated auth self-service surface a user may
  // reach while a must-change-password or must-enroll-MFA gate is closed.
  const AUTH_SELF_SERVICE_ROUTES = new Set([
    "GET /auth/me",
    "POST /auth/change-password",
    "POST /auth/totp/enroll",
    "POST /auth/totp/activate",
    // ADR-0186 A (PR #198 review round 6): adding an authenticator app to an account that
    // already has a way to step up needs that step-up — so the ceremony is reachable from
    // the forced-enrolment gate (it only mints a grant for the caller's own session)
    "POST /v1/auth/step-up/options",
    "POST /v1/auth/step-up/verify",
    "GET /v1/auth/step-up/:stepUpId",
  ]);

  // ADR-0234 batch 2: credential resolution reads users and MFA challenges under the registered `authenticate`
  // system context (it opens nothing in approvals or audit_log). The hook after the auth hook replaces it with the
  // resolved principal, or with no scope at all when the request resolved none.
  app.addHook("preHandler", (_req, _reply, done) => {
    runWithRlsSystem("authenticate", "gateway.auth", () => done());
  });

  app.addHook("preHandler", async (req, reply) => {
    if (AUTH_EXEMPT_ROUTES.has(req.routeOptions.url ?? "")) {
      req.authCtx = { userId: null, isAdmin: false, via: "api-key" };
      return;
    }
    // ADR-0020: the Anthropic-shaped compat endpoint additionally accepts the
    // key in `x-api-key`, because that is the header Anthropic clients send.
    // It is the SAME RegulAIt API key resolved by the SAME authenticate() —
    // a second header name, never a second credential or a weaker path.
    let authorization = req.headers.authorization;
    if (!authorization && API_KEY_HEADER_ROUTES.has(`${req.method} ${req.routeOptions.url ?? ""}`)) {
      const alt = req.headers["x-api-key"];
      if (typeof alt === "string" && alt.length > 0) authorization = `Bearer ${alt}`;
    }

    // ADR-0025: no bearer credential -> try the session cookie. Header auth
    // ALWAYS wins when present, so the API-key request path is byte-identical
    // to pre-0042 even when a stale cookie rides along.
    if (!authorization) {
      const cookieToken = readCookie(req.headers.cookie, SESSION_COOKIE);
      if (cookieToken) {
        // ADR-0039: the client IP rides into the SAME update as the idle-slide
        // so last_seen_ip tracks where the session IS, not where it started
        const session = await resolveSession(
          db,
          cookieToken,
          async () => Boolean(opts.bootstrapToken) && !(await bootstrapRetired(db, bootstrapAfterAdmin)),
          req.ip ?? null,
        );
        if (session === "disabled") {
          return reply.status(401).send({
            error: "user_disabled",
            detail: "this account has been deactivated — an admin can reactivate it",
          });
        }
        if (session) {
          // CSRF: SameSite=Strict already blocks cross-site cookie sends in
          // modern browsers; the custom-header requirement is the second,
          // browser-model-independent wall — no cross-origin form or no-cors
          // fetch can attach a custom header, so a forged state-changing
          // request dies here even if the cookie were somehow attached.
          // Applies ONLY to cookie-authenticated mutations: header-credential
          // clients (API keys) are not CSRF-able and stay untouched.
          if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") {
            if (req.headers[CSRF_HEADER] !== "1") {
              return reply.status(403).send({
                error: "csrf_header_required",
                detail: `state-changing requests must carry ${CSRF_HEADER}: 1`,
              });
            }
          }
          // ADR-0039 enforce_continuous: EVERY authenticated use of a governed
          // session is checked against the org envelope; an out-of-range
          // request is refused AND the session force-revoked on the spot (the
          // "trusted network only" posture — a laptop leaving the corporate
          // VPN loses its session mid-flight). Fail closed: an undeterminable
          // client IP under a non-empty allow-list is outside the envelope.
          // Human sessions answer to session_ip_policy, exchanged api_key
          // sessions to api_key_ip_policy; bootstrap is never restricted.
          // Settings are re-read from the singleton row on every check, so a
          // tightened allow-list binds on the very next request — no cache.
          const org = await loadOrgSettings(db);
          const ipPolicy = governingIpPolicy(org, session.origin);
          if (ipPolicy === "enforce_continuous") {
            const decision = evaluateIpEnvelope(org.sessionIpAllowlist, req.ip ?? null);
            if (!decision.allowed) {
              const knob = session.origin === "api_key" ? "api_key_ip_policy" : "session_ip_policy";
              // ONE way sessions die: revoked_at — this is just a finer caller
              await db
                .update(authSessions)
                .set({ revokedAt: new Date() })
                .where(and(eq(authSessions.id, session.sessionId), isNull(authSessions.revokedAt)));
              await db.insert(auditLog).values({
                userId: session.ctx.userId ?? "00000000-0000-0000-0000-000000000000",
                objectType: "user",
                objectId: session.ctx.userId,
                detail: {
                  phase: "ip-policy-session-revoked",
                  knob,
                  policy: ipPolicy,
                  sessionId: session.sessionId,
                  origin: session.origin,
                  clientIp: req.ip ?? null,
                  reason: decision.reason,
                  allowlist: org.sessionIpAllowlist ?? [],
                },
                effect: "deny",
                ruleId: "ip-policy-session-revoked",
                ruleChain: [],
                reason: `session ${session.sessionId} force-revoked: request from ${req.ip ?? "an undeterminable client IP"} is outside the org IP allow-list under ${knob}='enforce_continuous'`,
              });
              void reply.header("set-cookie", clearSessionCookie(requestIsSecure(req)));
              return reply.status(401).send({
                error: "ip_not_allowed",
                detail:
                  "this session was signed out: requests from this network address are not permitted by organization policy",
              });
            }
          }
          const route = `${req.method} ${req.routeOptions.url ?? ""}`;
          // gate 1: a one-time password must be replaced before anything else
          if (session.mustChangePassword && !AUTH_SELF_SERVICE_ROUTES.has(route)) {
            return reply.status(403).send({
              error: "password_change_required",
              detail: "this account's password is one-time — set your own via POST /auth/change-password",
            });
          }
          // gate 2: org-mandated MFA enrollment (off|admins|all)
          // ADR-0174: a federated session whose identity provider ASSERTED
          // MFA (amr/acr, checked at the callback) already satisfies the dial.
          if (!session.totpEnabled && !session.idpMfa && !AUTH_SELF_SERVICE_ROUTES.has(route) && session.ctx.userId) {
            const mustEnroll =
              org.mfaRequired === "all" || (org.mfaRequired === "admins" && session.ctx.isAdmin);
            if (mustEnroll) {
              return reply.status(403).send({
                error: "mfa_enrollment_required",
                detail: "this organization requires TOTP MFA — enroll via POST /auth/totp/enroll",
              });
            }
          }
          req.authCtx = session.ctx;
          req.sessionAuth = session;
          return;
        }
        // an invalid/expired cookie falls through to the uniform 401 below
      }
    }

    // ADR-0188 S5: a gateway-issued delegated token (DPoP, or certificate-bound) is judged by its own path
    const workload = await workloadPreHandler(db, req, reply, { dataKey: opts.dataKey });
    if (workload === "refused") return reply;
    if (workload === "authenticated") {
      // ADR-0167 credential tier for a runner's or a PDP client's self token (ADR-0188 S7): its identity names the bucket
      const workloadKey = rateLimitCredentialKey(req.authCtx);
      if (workloadKey && app.rateLimitCredential && (await app.rateLimitCredential(req, reply, workloadKey))) return reply;
      return;
    }
    const ctx = await authenticate(db, opts.bootstrapToken, authorization, { afterAdmin: bootstrapAfterAdmin });
    // ADR-0022: a valid key whose user is DEACTIVATED gets its own reason —
    // the holder should learn "your account is disabled", not "bad token".
    if (ctx === "disabled") {
      return reply.status(401).send({
        error: "user_disabled",
        detail: "this account has been deactivated — an admin can reactivate it",
      });
    }
    // ADR-0066: a virtual key that really exists but is revoked or expired says
    // so, rather than reading as a bad token. Only someone holding the real
    // token ever sees this, so it leaks nothing.
    // ADR-0098: `api_key_expired` and `api_key_revoked` join the set on the
    // same terms and the same 401 — expiry rides the front door every other
    // credential state already rides, which is what makes the MCP proxy's
    // RFC 6750 challenge (ADR-0097, in the onSend hook above) cover it with no
    // new code at all: it fires on any 401 from that route.
    if (isAuthRefusal(ctx)) {
      return reply.status(401).send({ error: ctx, detail: AUTH_REFUSAL_DETAIL[ctx] });
    }
    if (!ctx) return reply.status(401).send({ error: "unauthenticated" });
    // ADR-0167 — the credential tier of the rate limiter, now that the bearer
    // is a stored row and its id can name a bucket nobody else can mint.
    const credKey = rateLimitCredentialKey(ctx);
    if (credKey && app.rateLimitCredential && (await app.rateLimitCredential(req, reply, credKey))) {
      return reply;
    }
    // ADR-0039: header API-key auth under api_key_ip_policy. Each request
    // presents the credential anew, so ANY enforcing level checks every
    // request (there is no session to distinguish "login" from "use", and
    // nothing to revoke — the deny IS the whole enforcement). The bootstrap
    // header is the break-glass path and is never IP-restricted; the human
    // knob never touches this path in either direction.
    // ADR-0066: a virtual key is a programmatic header credential like an API
    // key, so it answers to the SAME api_key_ip_policy. Leaving it out would
    // have made "issue a virtual key" a way around the network envelope.
    if (ctx.via === "api-key" || ctx.via === "virtual-key") {
      const org = await loadOrgSettings(db);
      if (org.apiKeyIpPolicy !== "off") {
        const decision = evaluateIpEnvelope(org.sessionIpAllowlist, req.ip ?? null);
        if (!decision.allowed) {
          await db.insert(auditLog).values({
            userId: ctx.userId ?? "00000000-0000-0000-0000-000000000000",
            objectType: "user",
            objectId: ctx.userId,
            detail: {
              phase: "ip-policy-api-key-denied",
              knob: "api_key_ip_policy",
              policy: org.apiKeyIpPolicy,
              clientIp: req.ip ?? null,
              reason: decision.reason,
              allowlist: org.sessionIpAllowlist ?? [],
            },
            effect: "deny",
            ruleId: "ip-policy-api-key-denied",
            ruleChain: [],
            reason: `API-key request refused: ${req.ip ?? "an undeterminable client IP"} is outside the org IP allow-list under api_key_ip_policy='${org.apiKeyIpPolicy}'`,
          });
          return reply.status(401).send({
            error: "ip_not_allowed",
            detail: "API-key requests from this network address are not permitted by organization policy",
          });
        }
      }
      // ADR-0181 (FX2, review finding 3): the org MFA requirement binds the
      // key path too. Gate 2 above covers the cookie session; without this an
      // admin who never enrolled TOTP kept full administrator power through
      // an API key. Settings are re-read per request, like the IP envelope,
      // so relaxing mfaRequired (audited) takes effect on the next request.
      if (apiKeyMfaEnrollmentRequired(org, ctx)) {
        await db.insert(auditLog).values({
          userId: ctx.userId ?? "00000000-0000-0000-0000-000000000000",
          objectType: "api_key",
          objectId: ctx.apiKeyId ?? null,
          detail: {
            phase: "api-key-mfa-enrollment-required",
            mfaRequired: org.mfaRequired,
            isAdmin: ctx.isAdmin,
            route: `${req.method} ${req.routeOptions.url ?? ""}`,
          },
          effect: "deny",
          ruleId: "api-key-mfa-enrollment-required",
          ruleChain: [],
          reason: `API-key request refused: the org requires MFA (mfaRequired='${org.mfaRequired}') for the key's owner, who has not enrolled TOTP`,
        });
        return reply.status(403).send(API_KEY_MFA_REFUSAL);
      }
    }
    req.authCtx = ctx;
  });

  // ADR-0234 batch 2: from here to the end of the request every statement on the slice-1 tables runs as the
  // authenticated principal (role regulait_app, FORCE row-level security), whatever the route forgets to filter.
  // Batch 7a: a request with no user runs under a named system reason instead of no scope, so it is also under the
  // policies (and works unchanged on the non-superuser runtime login of batch 7b):
  //   - an auth-exempt route: the reason its class needs (route-classes.ts exemptRouteRlsReason);
  //   - the bootstrap token (or a session exchanged for it), which the gateway treats as an admin: bootstrap_admin;
  //   - a non-user credential (engine runner or enrolment token, PDP client, endpoint agent): credential_request,
  //     which reads users and appends to the ledger and nothing else (#809 review: never system_task, which is for
  //     principal-less server work and opens every approval and the whole ledger).
  // Only a request with no credential at all (refused by the hook above before any handler) stays unscoped.
  app.addHook("preHandler", (req, _reply, done) => {
    const scope = requestRlsScope(req.authCtx, req.routeOptions.url ?? "");
    if (scope.kind === "principal") runWithRlsPrincipal({ userId: scope.userId }, () => done());
    else if (scope.kind === "exempt") runWithRlsSystem(scope.reason, `gateway.exempt.${scope.reason}`, () => done());
    else if (scope.kind === "bootstrap") runAsBootstrapAdmin("gateway.bootstrap", () => done());
    else if (scope.kind === "credential") runWithRlsSystem("credential_request", `gateway.credential.${scope.via}`, () => done());
    else runWithoutRlsScope(() => done());
  });

  // ADR-0187 — THE ENGINE RUNNER CEILING, both directions: a runner or
  // enrolment token reaches only its allow-list, and the runner routes refuse
  // every other credential. Before the admin gate, like the virtual-key one.
  registerEngineRunnerScopeHook(app);

  // ADR-0066 — THE VIRTUAL-KEY ROUTE CEILING. Runs BEFORE the admin gate,
  // because it is a stricter statement than "is this caller an admin": a
  // virtual key reaches the dispatch surfaces and nothing else, whatever its
  // owner may reach with their own credential.
  //
  // It is an ALLOW-LIST, not a deny-list, and that is the whole design. A route
  // added tomorrow is unreachable on a virtual key until someone deliberately
  // names it here — so the failure mode of forgetting is a 403, not a hole. The
  // routes most worth keeping out are the ones that would dissolve the ceiling:
  // minting credentials, editing grants, and reading model credentials.
  app.addHook("preHandler", async (req, reply) => {
    if (req.authCtx.via !== "virtual-key") return;
    const route = `${req.method} ${req.routeOptions.url ?? ""}`;
    // AER-027: the allow-list is chosen by the key's PURPOSE, and the
    // separation runs both ways — a dispatch key cannot ask an authorization
    // question about another person, and a PDP client cannot spend anybody's
    // budget. An unrecognised purpose resolves to the empty set rather than a
    // default, so a credential this build does not understand reaches nothing.
    const allowed = routesForPurpose(req.authCtx.virtualKeyPurpose);
    if (!allowed.has(route)) {
      const purpose = req.authCtx.virtualKeyPurpose ?? "dispatch";
      return reply.status(403).send({
        error: "virtual_key_scope",
        detail:
          `a '${purpose}' virtual key may only reach ${[...allowed].join(", ") || "<nothing: unrecognised purpose>"}; ` +
          `'${route}' is not one of them. Use the owner's own API key or session for anything else.`,
      });
    }
  });

  // Everything is admin-only except the routes where a non-admin identity is
  // the point: deciding an approval (named approver), viewing one's own
  // visible tools, and calling tools through the proxy.
  app.addHook("preHandler", async (req, reply) => {
    const route = `${req.method} ${req.routeOptions.url ?? ""}`;
    // AER-027: a purpose-scoped virtual key satisfies this gate for the routes
    // on ITS OWN allow-list, and nothing else. The hook above has already
    // refused it everywhere outside that set, so this is not a second chance —
    // it is the same one decision read once more.
    //
    // This changes exactly ONE route's behaviour: `POST /v1/authz/check` with a
    // PDP client's self token (ADR-0188 S7 retired the 'pdp' key that did this). Every dispatch route a virtual key can reach is already in
    // NON_ADMIN_ROUTES, so a dispatch key gains nothing here. Making the
    // endpoint plainly non-admin instead would have let ANY authenticated user
    // ask authorization questions about anyone, which is worse than the problem.
    const scopedKeyMayReach =
      (req.authCtx.via === "virtual-key" && routesForPurpose(req.authCtx.virtualKeyPurpose).has(route)) ||
      // ADR-0187: a runner credential on its own allow-list (the hook above refused it everywhere else)
      (engineCredentialRoutes(req.authCtx)?.has(route) ?? false);
    if (!NON_ADMIN_ROUTES.has(route) && !req.authCtx.isAdmin && !scopedKeyMayReach) {
      return reply.status(403).send({ error: "admin_only" });
    }
  });

  // ADR-0188 decision 9 (S4+S5 follow-up): every audit row, trace span and usage row a WORKLOAD caller's request
  // writes is stamped with its chain, through the same async context the in-process chains use (S4 amendment 5).
  // Callback style, so the handler runs INSIDE the context (the pattern @fastify/request-context uses).
  app.addHook("preHandler", (req, _reply, done) => {
    const c = req.authCtx;
    if (c?.via === "workload" && c.workloadIdentityId && c.delegationGrantId && c.actorChain) {
      void runWithAuditActor({ actorIdentityId: c.workloadIdentityId, delegationGrantId: c.delegationGrantId, actorChain: c.actorChain }, async () => done());
      return;
    }
    done();
  });

  // identity echo for UI clients — who am I, what may I see. Additively
  // carries the ADR-0021 org size ceilings any authenticated client needs to
  // pre-validate uploads (numbers only — no admin-only configuration leaks).
  app.get("/v1/me", async (req) => {
    const userId = req.authCtx.userId;
    let user = null;
    if (userId) {
      const [row] = await db
        .select({ id: users.id, email: users.email, displayName: users.displayName })
        .from(users)
        .where(eq(users.id, userId));
      user = row ?? null;
    }
    const org = await loadOrgSettings(db);
    return {
      userId,
      isAdmin: req.authCtx.isAdmin,
      user,
      limits: {
        maxAttachmentsPerDispatch: org.maxAttachmentsPerDispatch,
        maxAttachmentBytes: org.maxAttachmentBytes,
      },
    };
  });

  app.post("/v1/users", async (req, reply) => {
    const body = createUserSchema.parse(req.body);
    // ADR-0052 — THE SEAT GATE. A seat is an entitled user, so provisioning one
    // is an EXPANSION-class act: it is refused when the licensed cap is reached
    // or the license has lapsed past its grace window. It is a GROWTH gate and
    // never a service gate — nothing here can revoke, disable or degrade a user
    // who already exists, and a deployment that is over cap (which happens
    // legitimately when a smaller license is installed onto a larger estate)
    // simply cannot add the NEXT one. With no license installed there is no
    // authoritative cap and this is a no-op.
    const seatRefusal = await refuseIfSeatCapReached(db, {
      actorUserId: req.authCtx.userId ?? null,
      email: body.email,
    });
    if (seatRefusal) return reply.status(seatRefusal.status).send(seatRefusal.body);
    // B4S round 3 (owner principle, as POST /v1/users/:id/admin): creating an
    // account that is already an admin grants admin, so it needs the same
    // settings_relax step-up, bound to the new account's email (it has no id
    // yet); a member account needs none. Asked after the seat gate so a seat
    // refusal never spends a grant.
    if (
      body.isAdmin &&
      !(await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { email: body.email, values: { isAdmin: true } } })).ok
    ) {
      return reply;
    }
    const [row] = await db
      .insert(users)
      .values({ email: body.email, displayName: body.displayName, isAdmin: body.isAdmin ?? false })
      .returning();
    return reply.status(201).send(row);
  });

  // ADR-0012: portal-driven API-parity gap fill — the bulk user table needs
  // a list endpoint, not only POST. disabledAt rides along (ADR-0022) so the
  // portal can grey deactivated accounts and offer Reactivate.
  // REL-10: bounded — `limit` (default LIST_DEFAULT_LIMIT, max LIST_MAX_LIMIT)
  //
  // ADR-0226: with any of sort/dir/cursor/offset/count it answers the shared
  // list contract (list-contract.ts) with server-side search and filters;
  // with none of them, exactly the response above.
  app.get("/v1/users/export.xlsx", async (req, reply) => {
    try {
      const q = req.query as Record<string, unknown>;
      const filters = usersFilterQuery.parse(filterParams(q));
      const ex = parseListExport(USERS_LIST, q);
      await sendListExport(db, req, reply, USERS_LIST, usersReader(db), usersWhere(filters), ex, filters);
      return reply;
    } catch (e) {
      return sendListError(reply, e);
    }
  });
  app.get("/v1/users", async (req, reply) => {
    if (wantsListContract(req.query)) {
      try {
        const q = req.query as Record<string, unknown>;
        const filters = usersFilterQuery.parse(filterParams(q));
        const page = parseListPage(USERS_LIST, q);
        return await runListPage(db, USERS_LIST, usersReader(db), usersWhere(filters), page);
      } catch (e) {
        return sendListError(reply, e);
      }
    }
    return { users: await db
      .select({
        id: users.id,
        email: users.email,
        // ADR-0030: the second login identifier (null = email-only), so the
        // users table can show and manage it. Never a credential.
        username: users.username,
        displayName: users.displayName,
        isAdmin: users.isAdmin,
        disabledAt: users.disabledAt,
        createdAt: users.createdAt,
        // ADR-0025: sign-in posture flags for the portal (booleans only —
        // never a hash, never a secret)
        totpEnabled: users.totpEnabled,
        hasPassword: sql<boolean>`${users.passwordHash} is not null`,
        mustChangePassword: users.mustChangePassword,
      })
      .from(users)
      .orderBy(users.createdAt)
      .limit(listLimitQuery.parse(req.query).limit),
    };
  });

  // --- ADR-0022 identity lifecycle (admin-only via the default gate) --------
  // Deactivate ≠ delete: nothing is removed, audit history and FKs survive;
  // only authentication and dispatch-as stop. There is deliberately NO
  // hard-delete route.

  const userIdParam = z.object({ userId: z.string().uuid() });
  const loadUser = async (userId: string, x: Pick<Db, "select"> = db) => {
    const [row] = await x.select().from(users).where(eq(users.id, userId));
    return row ?? null;
  };
  /** lockout guard: true when the org would be left with NO active admin */
  const wouldOrphanAdmins = async (exceptUserId: string, x: Pick<Db, "select"> = db): Promise<boolean> => {
    const admins = await x
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.isAdmin, true), isNull(users.disabledAt)));
    return admins.every((a) => a.id === exceptUserId);
  };
  const auditUserAct = (
    actorId: string | null,
    targetId: string,
    ruleId: string,
    reason: string,
    detail: Record<string, unknown>,
    x: Pick<Db, "insert"> = db,
  ) =>
    x.insert(auditLog).values({
      userId: actorId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "user",
      objectId: targetId,
      detail,
      effect: "allow",
      ruleId,
      ruleChain: [],
      reason,
    });

  app.post("/v1/users/:userId/deactivate", async (req, reply) => {
    const { userId } = userIdParam.parse(req.params);
    const body = deactivateUserSchema.parse(req.body ?? {});
    const target = await loadUser(userId);
    if (!target) return reply.status(404).send({ error: "unknown_user" });
    if (target.disabledAt) return reply.status(409).send({ error: "already_disabled" });
    // an admin cannot deactivate THEMSELVES (no self-lockout), and the org
    // must never be left without an active admin
    if (req.authCtx.userId === userId) {
      return reply.status(409).send({
        error: "cannot_deactivate_self",
        detail: "deactivating your own account would lock you out — another admin must do it",
      });
    }
    // AER-056: the two lockout guards re-read the user and count what remains
    // under the sign-in invariant lock, and the write and its audit row commit
    // in the same transaction — two concurrent deactivations cannot both pass
    // a count that only one of them can afford.
    const out = await withSignInInvariant(db, async (tx, org) => {
      const current = await loadUser(userId, tx);
      if (!current) return { status: 404, body: { error: "unknown_user" } } as const;
      if (current.disabledAt) return { status: 409, body: { error: "already_disabled" } } as const;
      if (current.isAdmin && (await wouldOrphanAdmins(userId, tx))) {
        return {
          status: 409,
          body: {
            error: "last_active_admin",
            detail: "this is the last active admin — promote another admin before deactivating them",
          },
        } as const;
      }
      // ADR-0174 (finding 5): nor the last usable break-glass admin while email
      // sign-in is break-glass only
      const glass = await breakGlassLockoutRefusal(tx, org, { kind: "user", userId });
      if (glass) return { status: 409, body: glass } as const;
      await signInInvariantChecked("user-deactivate");
      const [row] = await tx
        .update(users)
        .set({ disabledAt: new Date() })
        .where(eq(users.id, userId))
        .returning({ id: users.id, disabledAt: users.disabledAt });
      await signInInvariantWritten("user-deactivate");
      await auditUserAct(
        req.authCtx.userId,
        userId,
        "user-deactivated",
        `user '${current.email}' deactivated${body.reason ? `: ${body.reason}` : ""}`,
        { phase: "deactivate", email: current.email, ...(body.reason ? { reason: body.reason } : {}) },
        tx,
      );
      return { row: row! };
    });
    if (out.status !== undefined) return reply.status(out.status).send(out.body);
    return out.row;
  });

  app.post("/v1/users/:userId/reactivate", async (req, reply) => {
    const { userId } = userIdParam.parse(req.params);
    const target = await loadUser(userId);
    if (!target) return reply.status(404).send({ error: "unknown_user" });
    if (!target.disabledAt) return reply.status(409).send({ error: "not_disabled" });
    // ADR-0186 A (Class C): reactivating restores everything the account still holds.
    // When that is admin, an approver role or a named approver seat, it is the same
    // restoration as granting it: a settings_relax step-up, decided on the LOCKED user
    // row and under the approver-role lock (Class A)
    const out = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      const [locked] = await tx.select().from(users).where(eq(users.id, userId)).for("update");
      if (!locked) return { status: 404, body: { error: "unknown_user" } } as const;
      if (!locked.disabledAt) return { status: 409, body: { error: "not_disabled" } } as const;
      const held = await tx.select({ roleId: roleAssignments.roleId }).from(roleAssignments).where(eq(roleAssignments.userId, userId));
      const approverRoles = await lockApproverRoles(tx, held.map((h) => h.roleId));
      // decision 27 (finding 41): a seat named by the base row or by a served (active/canary) version
      const namedSeat = await namedApproverSeatExists(tx, userId);
      if (locked.isAdmin || approverRoles.size > 0 || namedSeat) {
        const su = await checkStepUp(db, req, { kind: "settings_relax", facts: { userId, values: { reactivated: true } } });
        if (!su.ok) return { status: su.status, body: su.body } as const;
      }
      const [updated] = await tx
        .update(users)
        .set({ disabledAt: null })
        .where(eq(users.id, userId))
        .returning({ id: users.id, disabledAt: users.disabledAt });
      return { row: updated! } as const;
    });
    if (!("row" in out)) return reply.status(out.status).send(out.body);
    const row = out.row;
    await auditUserAct(req.authCtx.userId, userId, "user-reactivated", `user '${target.email}' reactivated`, {
      phase: "reactivate",
      email: target.email,
    });
    return row;
  });

  // rename — display fields only, deliberately (the email is an identity
  // anchor and stays immutable here)
  app.patch("/v1/users/:userId", async (req, reply) => {
    const { userId } = userIdParam.parse(req.params);
    const body = updateUserSchema.parse(req.body);
    const target = await loadUser(userId);
    if (!target) return reply.status(404).send({ error: "unknown_user" });
    const [row] = await db
      .update(users)
      .set({ displayName: body.displayName })
      .where(eq(users.id, userId))
      .returning({ id: users.id, displayName: users.displayName });
    await auditUserAct(
      req.authCtx.userId,
      userId,
      "user-renamed",
      `user '${target.email}' renamed '${target.displayName}' → '${body.displayName}'`,
      { phase: "rename", from: target.displayName, to: body.displayName },
    );
    return row;
  });

  // promote/demote the admin flag — same lockout guard as deactivation
  app.post("/v1/users/:userId/admin", async (req, reply) => {
    const { userId } = userIdParam.parse(req.params);
    const body = setUserAdminSchema.parse(req.body);
    const target = await loadUser(userId);
    if (!target) return reply.status(404).send({ error: "unknown_user" });
    if (target.isAdmin === body.isAdmin) return reply.status(409).send({ error: "no_change" });
    // B4S-02 (owner principle): granting admin widens who may override a
    // decision and administer every control, so it needs a settings_relax
    // step-up bound to the user; a demotion tightens and needs none
    if (body.isAdmin && !(await requireStepUp(db, req, reply, { kind: "settings_relax", facts: { userId, values: { isAdmin: true } } })).ok) {
      return reply;
    }
    /** the flag write, the break-glass list clean-up and the audit row */
    const apply = async (x: Pick<Db, "update" | "insert">, email: string) => {
      const [row] = await x
        .update(users)
        .set({ isAdmin: body.isAdmin })
        .where(eq(users.id, userId))
        .returning({ id: users.id, isAdmin: users.isAdmin });
      // a demoted user is no longer a break-glass admin: drop them from the list
      const droppedFromBreakGlass = !body.isAdmin && (await dropBreakGlassUser(x, userId));
      if (!body.isAdmin) await signInInvariantWritten("user-demote");
      await auditUserAct(
        req.authCtx.userId,
        userId,
        body.isAdmin ? "user-promoted-admin" : "user-demoted-admin",
        `user '${email}' ${body.isAdmin ? "promoted to" : "demoted from"} admin${body.reason ? `: ${body.reason}` : ""}`,
        { phase: "admin-flag", isAdmin: body.isAdmin, ...(body.reason ? { reason: body.reason } : {}), ...(droppedFromBreakGlass ? { droppedFromBreakGlass: true } : {}) },
        x,
      );
      return row!;
    };
    if (body.isAdmin) return apply(db, target.email);
    // AER-056: a demotion re-reads the user and both counts under the sign-in
    // invariant lock, and writes and audits in the same transaction
    const out = await withSignInInvariant(db, async (tx, org) => {
      const current = await loadUser(userId, tx);
      if (!current) return { status: 404, body: { error: "unknown_user" } } as const;
      if (!current.isAdmin) return { status: 409, body: { error: "no_change" } } as const;
      if (!current.disabledAt && (await wouldOrphanAdmins(userId, tx))) {
        return {
          status: 409,
          body: {
            error: "last_active_admin",
            detail: "this is the last active admin — promote another admin before demoting them",
          },
        } as const;
      }
      // ADR-0174 (finding 5): nor the last usable break-glass admin while email
      // sign-in is break-glass only
      const glass = await breakGlassLockoutRefusal(tx, org, { kind: "user", userId });
      if (glass) return { status: 409, body: glass } as const;
      await signInInvariantChecked("user-demote");
      return { row: await apply(tx, current.email) };
    });
    if (out.status !== undefined) return reply.status(out.status).send(out.body);
    return out.row;
  });

  // Names-only directory for the /app pickers (add a project member, name an
  // approver) — the gap slices 3–4 kept hitting: non-admins cannot read the
  // admin-only GET /v1/users, so their forms had no one to offer. This
  // exposes ids, display names, and team names ONLY — no emails, no roles,
  // no admin flags, no keys, no grants.
  app.get("/v1/users/directory", async () => {
    const [userRows, memberRows] = await Promise.all([
      db.select({ id: users.id, displayName: users.displayName }).from(users),
      db
        .select({ userId: teamMembers.userId, teamId: teamMembers.teamId, teamName: teams.name })
        .from(teamMembers)
        .innerJoin(teams, eq(teams.id, teamMembers.teamId)),
    ]);
    const teamsByUser = new Map<string, Array<{ id: string; name: string }>>();
    for (const m of memberRows) {
      const list = teamsByUser.get(m.userId) ?? [];
      list.push({ id: m.teamId, name: m.teamName });
      teamsByUser.set(m.userId, list);
    }
    return {
      users: userRows.map((u) => ({
        id: u.id,
        name: u.displayName,
        teams: teamsByUser.get(u.id) ?? [],
      })),
    };
  });

  app.post("/v1/users/:userId/keys", async (req, reply) => {
    const { userId } = z.object({ userId: z.string().uuid() }).parse(req.params);
    const body = createApiKeySchema.parse(req.body);
    // ADR-0022: a deactivated user cannot be handed a fresh credential — the
    // key would 401 anyway; refuse loudly instead of minting a dead secret.
    const [keyTarget] = await db
      .select({ disabledAt: users.disabledAt, isAdmin: users.isAdmin, totpEnabled: users.totpEnabled })
      .from(users)
      .where(eq(users.id, userId));
    if (keyTarget?.disabledAt) {
      return reply.status(409).send({
        error: "user_disabled",
        detail: "this account is deactivated — reactivate it before issuing keys",
      });
    }
    // ADR-0167 amendment (S-02): a key for SOMEONE ELSE is a credential that
    // acts as them, so issuing one is identity administration and needs an
    // `identity_manage` step-up. Before this, an admin session (or the
    // bootstrap token) could mint a working key for any user, a TOTP-enrolled
    // admin included, with no fresh proof of who was asking. A key for
    // yourself is not gated here. The bootstrap credential passes only while
    // no admin has a way to step up (first-admin setup, step-up.ts B4S-06).
    // Under REGULAIT_BOOTSTRAP_AFTER_ADMIN=1 (the relaxation the test suite,
    // the e2e harness and the in-process demo tools set) the bootstrap
    // credential keeps its pre-S-02 power here too; that is part of what the
    // relaxation relaxes, and the boot log and the boot audit row (rule bootstrap-after-admin-relaxed) say so.
    if (req.authCtx.userId !== userId && !(req.authCtx.via === "bootstrap" && bootstrapAfterAdmin)) {
      const stepUp = await requireStepUp(db, req, reply, {
        kind: "identity_manage",
        facts: { action: "api_key_issue", targetUserId: userId, name: body.name },
      });
      if (!stepUp.ok) return reply;
    }
    // ADR-0098 — THE LIFETIME. Three inputs with three meanings (absent = "you
    // decide", a timestamp = an explicit request, explicit null = "never
    // expires"), adjudicated against the org's default and ceiling in one
    // place. A request over the ceiling — including the `null` one — is
    // REFUSED BY NAME rather than clamped: a clamp hands back a credential
    // with a lifetime nobody asked for and nobody was told about.
    const org = await loadOrgSettings(db);
    // ADR-0181 (FX2, review finding 3): a key for someone the org MFA
    // requirement covers, who has not enrolled TOTP, would be refused on its
    // first use — refuse to mint it at all, by name and audited, rather than
    // hand out a credential that is dead on arrival.
    if (
      keyTarget &&
      apiKeyMfaEnrollmentRequired(org, { userId, isAdmin: keyTarget.isAdmin, via: "api-key", totpEnabled: keyTarget.totpEnabled })
    ) {
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
        objectType: "api_key",
        objectId: null,
        detail: {
          phase: "issue-refused",
          targetUserId: userId,
          name: body.name,
          mfaRequired: org.mfaRequired,
          error: API_KEY_MFA_REFUSAL.error,
        },
        effect: "deny",
        ruleId: API_KEY_MFA_REFUSAL.error,
        ruleChain: [],
        reason: `API key not issued: the org requires MFA (mfaRequired='${org.mfaRequired}') for this user, who has not enrolled TOTP`,
      });
      return reply.status(409).send({
        error: API_KEY_MFA_REFUSAL.error,
        detail:
          "this user must enroll TOTP before an API key can be issued to them: the organization requires MFA for this " +
          "account, and a key would otherwise bypass it. An admin may relax mfaRequired (audited).",
      });
    }
    const resolved = resolveIssuedExpiry(
      body.expiresAt === undefined ? undefined : body.expiresAt === null ? null : new Date(body.expiresAt),
      { defaultTtlDays: org.apiKeyDefaultTtlDays, maxTtlDays: org.apiKeyMaxTtlDays },
    );
    if (!resolved.ok) {
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
        objectType: "api_key",
        objectId: null,
        detail: {
          phase: "issue-refused",
          targetUserId: userId,
          name: body.name,
          requestedExpiresAt: body.expiresAt ?? null,
          requestedNeverExpires: body.expiresAt === null,
          maxTtlDays: org.apiKeyMaxTtlDays,
          error: resolved.refusal.error,
        },
        effect: "deny",
        ruleId: resolved.refusal.error,
        ruleChain: [],
        reason: resolved.refusal.detail,
      });
      return reply.status(resolved.refusal.status).send({
        error: resolved.refusal.error,
        detail: resolved.refusal.detail,
      });
    }
    const { token, tokenHash } = generateToken();
    const [row] = await db
      .insert(apiKeys)
      .values({ userId, name: body.name, tokenHash, expiresAt: resolved.expiresAt })
      .returning({
        id: apiKeys.id,
        name: apiKeys.name,
        createdAt: apiKeys.createdAt,
        expiresAt: apiKeys.expiresAt,
      });
    // ADR-0181 (FX2, review finding 4): issuing a credential is audited — who
    // issued which key to whom, and the lifetime it got. NEVER the token.
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "api_key",
      objectId: row!.id,
      detail: {
        phase: "api-key-issued",
        actor: req.authCtx.userId ?? null,
        actorVia: req.authCtx.via,
        targetUserId: userId,
        keyId: row!.id,
        name: row!.name,
        expiresAt: row!.expiresAt ? row!.expiresAt.toISOString() : null,
        expirySource: resolved.source,
      },
      effect: "allow",
      ruleId: "api-key-issued",
      ruleChain: [],
      reason: `API key '${row!.name}' issued to user ${userId} (${row!.expiresAt ? `expires ${row!.expiresAt.toISOString()}` : "never expires"}; ${resolved.source})`,
    });
    // The plaintext token is returned exactly once and never stored. The
    // EXPIRY is returned with it, always — including the null that means
    // "never", so a caller never has to infer what it was given.
    return reply.status(201).send({ ...row, expirySource: resolved.source, token });
  });

  // ADR-0226: with any of sort/dir/cursor/offset/count, the shared list contract (holder's email joined, state
  // filter and sort); with none of them, exactly the response below. Never the token, its hash or a prefix.
  app.get("/v1/keys/export.xlsx", async (req, reply) =>
    answerListExport(db, req, reply, API_KEYS_LIST, apiKeysReader(db), apiKeysFilterQuery, apiKeysWhere),
  );
  app.get("/v1/keys", async (req, reply) => {
    if (wantsListContract(req.query)) {
      return answerListPage(db, req, reply, API_KEYS_LIST, apiKeysReader(db), apiKeysFilterQuery, apiKeysWhere);
    }
    const { userId } = z.object({ userId: z.string().uuid().optional() }).parse(req.query);
    const rows = await db
      .select({
        id: apiKeys.id,
        userId: apiKeys.userId,
        name: apiKeys.name,
        createdAt: apiKeys.createdAt,
        lastUsedAt: apiKeys.lastUsedAt,
        revokedAt: apiKeys.revokedAt,
        expiresAt: apiKeys.expiresAt,
      })
      .from(apiKeys)
      .where(userId ? eq(apiKeys.userId, userId) : undefined);
    // ADR-0098 — THE LIFECYCLE READ. `state` is derived here rather than left
    // to every caller to re-implement: active / expiring / expired / revoked,
    // with REVOKED winning over expired (a key somebody killed is revoked
    // whatever its clock says). An admin looking at this list can see what is
    // about to break BEFORE it breaks, which is the whole point of shipping a
    // lifetime rather than just an enforcement.
    const now = new Date();
    return { keys: rows.map((k) => ({ ...k, state: apiKeyState(k, now) })) };
  });

  app.post("/v1/keys/:keyId/revoke", async (req, reply) => {
    const { keyId } = z.object({ keyId: z.string().uuid() }).parse(req.params);
    const [row] = await db
      .update(apiKeys)
      .set({ revokedAt: new Date() })
      .where(and(eq(apiKeys.id, keyId), isNull(apiKeys.revokedAt)))
      .returning({ id: apiKeys.id, revokedAt: apiKeys.revokedAt, userId: apiKeys.userId, name: apiKeys.name });
    if (!row) return reply.status(404).send({ error: "unknown_or_already_revoked" });
    // ADR-0181 (FX2, review finding 4): killing a credential is audited too
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "api_key",
      objectId: row.id,
      detail: {
        phase: "api-key-revoked",
        actor: req.authCtx.userId ?? null,
        actorVia: req.authCtx.via,
        targetUserId: row.userId,
        keyId: row.id,
        name: row.name,
        revokedAt: row.revokedAt ? row.revokedAt.toISOString() : null,
      },
      effect: "allow",
      ruleId: "api-key-revoked",
      ruleChain: [],
      reason: `API key '${row.name}' of user ${row.userId} revoked`,
    });
    return { id: row.id, revokedAt: row.revokedAt };
  });

  /**
   * ADR-0185 G4 — a server row as the API shows it: every column, plus
   * `stdio: {command, args}` for a stdio server (null otherwise), so the UI
   * edits argv as a list of separate strings and never as one shell line.
   */
  const mcpServerView = (row: typeof mcpServers.$inferSelect) => ({
    ...row,
    // ADR-0190 I4: `image` is the closure image's digest (stored in stdio_command_digest)
    stdio: row.transport === "stdio" ? { image: row.stdioCommandDigest, command: row.stdioCommand, args: row.stdioArgs ?? [] } : null,
  });

  app.post("/v1/servers", async (req, reply) => {
    const parsed = createServerSchema.parse(req.body);
    const transport = parsed.transport ?? "streamable_http";
    const label = `MCP server '${parsed.name}'`;
    // ADR-0185 G4 — THE TRANSPORT RULES, before anything else is decided: the
    // org must have enabled the transport (422 mcp_transport_disabled); a
    // stdio server (ADR-0190 I4) needs a closure image pinned by digest (400
    // mcp_stdio_image_unpinned) and an entry point and argv that pass the
    // closure rules (400 mcp_stdio_command_refused + code). Audited; nothing
    // is saved.
    const transportCheck = await checkMcpTransportWrite(db, {
      transport,
      stdio: parsed.transport === "stdio" ? parsed.stdio : undefined,
      userId: req.authCtx.userId ?? null,
      phase: "registration",
      label,
    });
    if (!transportCheck.ok) return reply.status(transportCheck.status).send(transportCheck.body);
    // ADR-0052 — THE EXPANSION GATE (inventory: `mcp_server.create`, "a new
    // tool surface is a wider footprint"). Refused once the license has
    // lapsed past its grace window; permitted in every other state including
    // absent (no tier flag in the §4 matrix covers MCP servers — recorded in
    // the ADR amendment rather than invented). Calling tools on a server that
    // already exists is governance-class and stays open.
    const licenseRefusal = await refuseIfExpansionBlocked(db, {
      actorUserId: req.authCtx.userId ?? null,
      objectType: "mcp_server",
      what: `registering MCP server '${parsed.name}'`,
    });
    if (licenseRefusal) return reply.status(licenseRefusal.status).send(licenseRefusal.body);
    // ADR-0185 I9 — the owner defaults to the registering admin (the bootstrap
    // token registers it unowned); a named owner must be an existing, active
    // user (422 unknown_owner / owner_inactive, nothing saved)
    const owner = await resolveRegistrationOwner(db, { actorUserId: req.authCtx.userId, requested: parsed.ownerUserId });
    if (!owner.ok) return reply.status(owner.status).send(owner.body);
    let values: typeof mcpServers.$inferInsert;
    if (parsed.transport === "stdio") {
      // the row's url is the `stdio:<name>` sentinel (DB CHECK), which no
      // fetch can reach; the closure image's digest is pinned here and is the
      // image every sandbox runs (ADR-0190 I4)
      const stdio = transportCheck.stdio!;
      values = {
        name: parsed.name,
        url: mcpStdioSentinelUrl(parsed.name),
        transport: "stdio",
        stdioCommand: stdio.command,
        stdioArgs: stdio.args,
        stdioCommandDigest: stdio.digest,
        ownerUserId: owner.ownerUserId,
      };
    } else {
      // ADR-0043: WRITE-TIME egress check — a bad destination is an honest 400
      // at the moment somebody types it, audited, not a surprise at first tool
      // call. (Write-time is not sufficient — connectUpstream re-checks every
      // time — but it is the earliest honest failure.) SSE takes the same one.
      const refusal = await refuseMcpServerWrite(db, {
        url: parsed.url,
        allowPrivateRanges: parsed.allowPrivateRanges ?? null,
        userId: req.authCtx.userId ?? null,
        phase: "registration",
        label: `${label} url`,
      });
      if (refusal) return reply.status(400).send(refusal);
      values = {
        name: parsed.name,
        url: parsed.url,
        transport,
        ...(parsed.allowPrivateRanges !== undefined ? { allowPrivateRanges: parsed.allowPrivateRanges } : {}),
        ownerUserId: owner.ownerUserId,
      };
    }
    // ADR-0180/0186 A: a server registers inheriting the org's private-range default (the strict value);
    // explicitly allowing private ranges is a relaxation — a settings_relax step-up bound to this server's name,
    // url and the value, asked after every refusal above so a refused registration never spends the grant
    let rangesStepUp: string | null = null;
    const rangesRelaxed = parsed.transport !== "stdio" && parsed.allowPrivateRanges === true;
    if (rangesRelaxed) {
      // the name is checked BEFORE the grant is spent, so a duplicate (409, as the unique index would answer) never burns it
      const [taken] = await db.select({ id: mcpServers.id }).from(mcpServers).where(eq(mcpServers.name, parsed.name));
      if (taken) return reply.status(409).send({ error: "conflict", detail: `an MCP server named '${parsed.name}' already exists` });
      const su = await requireStepUp(db, req, reply, {
        kind: "settings_relax",
        facts: { op: "mcp_server_create", name: parsed.name, url: values.url, values: { allowPrivateRanges: true } },
      });
      if (!su.ok) return reply;
      rangesStepUp = su.method;
    }
    // ADR-0097: the registration path sets the admission state EXPLICITLY
    // rather than inheriting migration 0103's DEFAULT. The default exists for
    // rows that predate the scanner ('grandfathered' — trusted because they
    // already were, scanned on their next manifest sync); a row this code
    // creates says what it means, and 'unscanned' is a different fact the
    // review queue shows separately.
    // PR #181 review: EVERY registration is on the trail, in the same
    // transaction as the row — not only stdio. A stdio upstream keeps its own
    // rule id (the command and its pinned digest); a network upstream records
    // its url and private-range posture.
    const row = await db.transaction(async (tx) => {
      const [inserted] = await tx
        .insert(mcpServers)
        .values({ ...values, admissionState: REGISTRATION_ADMISSION_STATE })
        .returning();
      const created = inserted!;
      const actor = req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000";
      if (created.transport === "stdio") {
        // a host command the gateway will start is the widest thing an admin can
        // register: the fact, the command and its pinned digest are on the trail
        await tx.insert(auditLog).values({
          userId: actor,
          serverId: created.id,
          objectType: "mcp_server",
          objectId: created.id,
          detail: {
            phase: "registration",
            transport: "stdio",
            command: created.stdioCommand,
            args: created.stdioArgs,
            digest: created.stdioCommandDigest,
            ownerUserId: created.ownerUserId,
          },
          effect: "allow",
          ruleId: "mcp-stdio-server-registered",
          ruleChain: [],
          reason: `${label} registered as a stdio upstream: ${created.stdioCommand} in closure image ${created.stdioCommandDigest} (pinned; it runs only in a sandbox, ADR-0190 I4)`,
        });
      } else {
        await tx.insert(auditLog).values({
          userId: actor,
          serverId: created.id,
          objectType: "mcp_server",
          objectId: created.id,
          detail: {
            phase: "registration",
            transport: created.transport,
            url: created.url,
            allowPrivateRanges: created.allowPrivateRanges,
            ownerUserId: created.ownerUserId,
            relaxation: rangesRelaxed,
            ...(rangesRelaxed ? { relaxed: { allowPrivateRanges: true }, stepUp: rangesStepUp } : {}),
          },
          effect: "allow",
          ruleId: "mcp-server-registered",
          ruleChain: [],
          reason:
            `${label} registered as a ${created.transport} upstream at ${created.url}` +
            (rangesRelaxed ? " — relaxed from the strict default: private ranges allowed" : ""),
        });
      }
      return created;
    });
    // ADR-0230 (security review #798): a server whose name or URL looks like SAP is told it is not marked SAP business
    const sapHint = sapBusinessHint({ name: row.name, url: row.url, systemClass: row.systemClass ?? null });
    return reply.status(201).send({ ...mcpServerView(row), ...(sapHint ? { sapBusinessHint: sapHint } : {}) });
  });

  /** ADR-0043: update an MCP server's destination / private-range posture.
   * Changing either re-runs the write-time egress check against the NEXT
   * values (null allowPrivateRanges restores inheritance of the org default).
   * ADR-0185 G4: the transport is fixed; a stdio server's command/argv may be
   * replaced (re-checked, re-pinned, admission back to `unscanned`).
   * Admin-only via the default gate, like the registry POST above. */
  app.patch("/v1/servers/:serverId", async (req, reply) => {
    const { serverId } = uuidParam.parse(req.params);
    const body = updateServerSchema.parse(req.body);
    const [before] = await db.select().from(mcpServers).where(eq(mcpServers.id, serverId));
    if (!before) return reply.status(404).send({ error: "unknown_server" });
    // ADR-0207 (G4): a disabled server is read-only; enable it (a stepped-up relaxation) before changing its settings
    if (before.disabledAt) {
      return reply.status(409).send({ error: "mcp_server_disabled", detail: "enable the MCP server before editing it" });
    }
    const isStdio = before.transport === "stdio";
    // ADR-0353: an openapi server's destination is its imported source's base URL, not a url on this row
    if (before.transport === "openapi" && (body.url !== undefined || body.allowPrivateRanges !== undefined || body.transport !== undefined)) {
      return reply.status(409).send({
        error: "mcp_transport_immutable",
        detail: "this server serves an imported OpenAPI source: its base URL and private-range posture are set at import. Nothing was saved.",
      });
    }
    // ADR-0185 G4 — a server's transport is fixed at registration; a stdio
    // block applies to a stdio server only, and a stdio server has no url or
    // private-range posture to change (`ownerUserId` is applied below, after
    // every refusal, through I9's audited owner change)
    if (
      (body.transport !== undefined && body.transport !== before.transport) ||
      (body.stdio !== undefined && !isStdio) ||
      (isStdio && (body.url !== undefined || body.allowPrivateRanges !== undefined))
    ) {
      return reply.status(409).send({
        error: "mcp_transport_immutable",
        detail: isStdio && body.transport === undefined && body.stdio === undefined
          ? `this server is a stdio upstream: it has no url or private-range posture. Nothing was saved.`
          : `this server's transport is '${before.transport}'; register a new server to use another. Nothing was saved.`,
      });
    }
    // ADR-0188 S8: a stdio server cannot carry an identity assertion, nor the agent IDs inside one (409, nothing saved)
    const identityRefusal = refuseIdentityPropagationOnStdio(isStdio, body.identityPropagation, body.discloseAgentWorkloadIds, body.identityAssertionProfile);
    if (identityRefusal) return reply.status(identityRefusal.status).send(identityRefusal.body);
    const label = `MCP server '${before.name}'`;
    const nextUrl = body.url ?? before.url;
    const nextFlag =
      body.allowPrivateRanges !== undefined ? body.allowPrivateRanges : before.allowPrivateRanges;
    if (body.url !== undefined || body.allowPrivateRanges !== undefined) {
      const refusal = await refuseMcpServerWrite(db, {
        url: nextUrl,
        allowPrivateRanges: nextFlag,
        userId: req.authCtx.userId ?? null,
        serverId,
        phase: "update",
        label: `${label} url`,
      });
      if (refusal) return reply.status(400).send(refusal);
    }
    let stdioPatch: Partial<typeof mcpServers.$inferInsert> = {};
    let stdioChange: Record<string, { from: unknown; to: unknown }> | null = null;
    if (body.stdio !== undefined) {
      const check = await checkMcpTransportWrite(db, {
        transport: "stdio",
        stdio: body.stdio,
        userId: req.authCtx.userId ?? null,
        serverId,
        phase: "update",
        label,
      });
      if (!check.ok) return reply.status(check.status).send(check.body);
      const next = check.stdio!;
      const changed =
        next.command !== before.stdioCommand ||
        JSON.stringify(next.args) !== JSON.stringify(before.stdioArgs) ||
        next.digest !== before.stdioCommandDigest;
      if (changed) {
        // A DIFFERENT PROGRAM IS A DIFFERENT SERVER as far as admission is
        // concerned: whatever was scanned, held or cleared was about the old
        // one, so the verdict and any clearance go, and the next connect's
        // manifest is adjudicated from scratch.
        stdioChange = {
          command: { from: before.stdioCommand, to: next.command },
          args: { from: before.stdioArgs, to: next.args },
          digest: { from: before.stdioCommandDigest, to: next.digest },
          admissionState: { from: before.admissionState, to: "unscanned" },
        };
        stdioPatch = {
          stdioCommand: next.command,
          stdioArgs: next.args,
          stdioCommandDigest: next.digest,
          admissionState: "unscanned",
          admissionScannedAt: null,
          admissionFindings: null,
          admissionSeverity: null,
          admissionScannerVersion: null,
          admissionManifestDigest: null,
          admissionClearedBy: null,
          admissionClearedAt: null,
          admissionClearReason: null,
        };
      }
    }
    // ADR-0180/0186 A: opening this server's private ranges (or moving an explicit deny back to inherit while
    // the org default is open) is a relaxation — a settings_relax step-up bound to this server, the value and (when
    // this request also moves it) the url the ranges would apply to.
    const rangesRelaxed = privateRangesRelaxation(
      before.allowPrivateRanges,
      body.allowPrivateRanges,
      (await loadOrgSettings(db)).mcpPrivateRangesDefault,
    );
    // ADR-0188 S8: sending the caller's identity to this upstream is a relaxation too, bound to the url it goes to;
    // a url move without it turns the opt-in off (it never follows the url to a new destination)
    const identity = identityPropagationUpdate(before, body);
    // ADR-0188 S8 follow-up: naming agents by their global workload IDs (not pairwise ids) is a further relaxation,
    // only while an assertion is sent (else 409, before any step-up); a url move or propagation turning off resets it
    const disclosure = agentIdDisclosureUpdate(before, body, identity);
    const disclosureRefusal = refuseAgentIdDisclosureWithoutAssertion(disclosure);
    if (disclosureRefusal) return reply.status(disclosureRefusal.status).send(disclosureRefusal.body);
    // ADR-0210: the OIDC profile (an ES256 assertion as the Bearer token, with an admin-set scope) is a further
    // relaxation, only while an assertion is sent and only with a valid scope (else refused before any step-up); a url
    // move or propagation turning off returns it to the default. Never beside an ADR-0204 Bearer credential.
    const profile = assertionProfileUpdate(before, body, identity);
    const profileRefusal = refuseAssertionProfile(profile);
    if (profileRefusal) return reply.status(profileRefusal.status).send(profileRefusal.body);
    if (profile.relaxed) {
      const conflict = await refuseBearerConflict(db, serverId);
      if (conflict) return reply.status(conflict.status).send(conflict.body);
    }
    const relaxedValues =
      rangesRelaxed || identity.relaxed || disclosure.relaxed || profile.relaxed
        ? { ...rangesRelaxed, ...identity.relaxed, ...disclosure.relaxed, ...profile.relaxed }
        : null;
    const rangesStepUpArgs = relaxedValues
      ? {
          kind: "settings_relax" as const,
          facts: {
            op: "mcp_server_update",
            serverId,
            ...(body.url !== undefined || identity.relaxed || disclosure.relaxed || profile.relaxed ? { url: nextUrl } : {}),
            values: relaxedValues,
          },
        }
      : null;
    // ADR-0188 S8: two opted-in servers never share an audience (asked before any step-up; re-checked under a lock below)
    if (identity.relaxed) {
      const shared = await refuseSharedIdentityAudience(db, serverId, nextUrl);
      if (shared) return reply.status(shared.status).send(shared.body);
    }
    // ADR-0185 I9 — an owner named on PATCH is the same audited change as PUT …/owner (the same step-up and audit
    // row). A refused request changes NOTHING: the owner target is validated (its refusal audited by the one owner
    // writer) and both step-ups are looked at (not spent) before anything is written; then the columns AND the owner
    // are written in ONE conditional update (a compare-and-set on the posture and the owner the step-ups were decided
    // on), and both grants are spent in that transaction, on its connection, after the write.
    // The comparison, the step-up look and the claim all use the owner id as the database returns it (`ownerTarget`,
    // lowercased by Postgres): an uppercase spelling of the current owner is no change, and the look's facts match
    // the claim's.
    let ownerChanges = false;
    let ownerTarget: string | null = null;
    if (body.ownerUserId !== undefined && body.ownerUserId !== before.ownerUserId) {
      const target = await checkOwnerTarget(db, body.ownerUserId ?? null);
      if (target.ok) {
        ownerTarget = target.ownerUserId;
        ownerChanges = ownerTarget !== before.ownerUserId;
      } else {
        const refused = await changeOwner(db, {
          kind: "mcp_server",
          id: serverId,
          ownerUserId: body.ownerUserId ?? null,
          actorUserId: req.authCtx.userId,
          gate: ownerChangeGate(db, req, "mcp_server", serverId),
        });
        if (!refused.ok) return reply.status(refused.status).send(refused.body);
        return reply.status(target.status).send(target.body);
      }
    }
    if (rangesStepUpArgs) {
      const look = await checkStepUp(db, req, rangesStepUpArgs, { spend: false });
      if (!look.ok) return reply.status(look.status).send(look.body);
    }
    if (ownerChanges) {
      const look = await checkStepUp(db, req, ownerChangeStepUpArgs("mcp_server", serverId, ownerTarget), { spend: false });
      if (!look.ok) return reply.status(look.status).send(look.body);
    }
    const ownerStepUpArgs = ownerChanges ? ownerChangeStepUpArgs("mcp_server", serverId, ownerTarget) : null;
    const fromOwnership = ownerChanges ? await ownershipStateOf(db, before.ownerUserId) : null;
    const patch: Partial<typeof mcpServers.$inferInsert> = {
      ...(body.name !== undefined ? { name: body.name } : {}),
      // a stdio row's url IS its name (`stdio:<name>`, a DB CHECK): a rename
      // rewrites both in one statement
      ...(body.name !== undefined && isStdio ? { url: mcpStdioSentinelUrl(body.name) } : {}),
      ...(body.url !== undefined ? { url: body.url } : {}),
      ...(body.allowPrivateRanges !== undefined
        ? { allowPrivateRanges: body.allowPrivateRanges }
        : {}),
      ...(identity.write !== null ? { identityPropagation: identity.write } : {}),
      ...(disclosure.write !== null ? { discloseAgentWorkloadIds: disclosure.write } : {}),
      ...(profile.write !== null ? profile.write : {}),
      ...stdioPatch,
      ...(ownerChanges ? { ownerUserId: ownerTarget } : {}),
    };
    let row: typeof mcpServers.$inferSelect = before;
    // ADR-0185: a body that only restates the transport (or only changes the
    // owner, below) changes no column here — no empty UPDATE is issued
    if (Object.keys(patch).length > 0) {
      let rangesStepUp: string | null = null;
      // Class A, for EVERY write that touches the egress posture (relaxing or not): it applies only if the private
      // ranges AND the url it was decided on are unchanged, so a concurrent change (another admin closing the ranges,
      // or moving the url) is never overwritten by a write decided against the old values; an owner change applies
      // only if the owner is still the one its step-up was decided on, in the SAME statement, so a concurrent change
      // can never leave these columns written without the owner change (or the reverse). The grants are spent inside
      // the same transaction, on its connection, AFTER that compare-and-set, so a 409 never burns them; a refused
      // claim throws and rolls the write back.
      const touchesPosture =
        body.allowPrivateRanges !== undefined ||
        body.url !== undefined ||
        identity.write !== null ||
        disclosure.write !== null ||
        profile.write !== null;
      type Patched = { row: typeof mcpServers.$inferSelect } | { refused: { status: number; body: Record<string, unknown> } };
      const out = await db.transaction(async (tx): Promise<Patched> => {
        if (identity.relaxed) {
          await lockIdentityAudiences(tx);
          const shared = await refuseSharedIdentityAudience(tx, serverId, nextUrl);
          if (shared) return { refused: { status: shared.status, body: shared.body } };
        }
        if (profile.relaxed) {
          // ADR-0210: re-checked under the server row's lock, which the credential's writers take too
          await tx.select({ id: mcpServers.id }).from(mcpServers).where(eq(mcpServers.id, serverId)).for("update");
          const conflict = await refuseBearerConflict(tx, serverId);
          if (conflict) return { refused: { status: conflict.status, body: conflict.body } };
        }
        const [written] = await tx
          .update(mcpServers)
          .set(patch)
          .where(
            and(
              eq(mcpServers.id, serverId),
              ...(touchesPosture
                ? [
                    before.allowPrivateRanges === null
                      ? isNull(mcpServers.allowPrivateRanges)
                      : eq(mcpServers.allowPrivateRanges, before.allowPrivateRanges),
                    eq(mcpServers.url, before.url),
                    eq(mcpServers.identityPropagation, before.identityPropagation),
                    eq(mcpServers.discloseAgentWorkloadIds, before.discloseAgentWorkloadIds),
                    eq(mcpServers.identityAssertionProfile, before.identityAssertionProfile),
                    sql`${mcpServers.identityAssertionScope} IS NOT DISTINCT FROM ${before.identityAssertionScope}`,
                  ]
                : []),
              ...(ownerChanges ? [sql`${mcpServers.ownerUserId} IS NOT DISTINCT FROM ${before.ownerUserId}`] : []),
            ),
          )
          .returning();
        if (!written) {
          return touchesPosture || ownerChanges
            ? { refused: { status: CHANGED_CONCURRENTLY.status, body: { ...CHANGED_CONCURRENTLY.body } } }
            : { refused: { status: 404, body: { error: "unknown_server" } } };
        }
        // claimed on THIS transaction's connection (never a second pooled one while the row lock is held); a
        // refusal throws, rolling back the write and every claim made before it
        const t = tx as unknown as Db;
        if (rangesStepUpArgs) {
          const su = await checkStepUp(t, req, rangesStepUpArgs);
          if (!su.ok) throw new StepUpRefusedInTx(su.status, su.body, rangesStepUpArgs);
          rangesStepUp = su.method;
        }
        if (ownerStepUpArgs) {
          const su = await checkStepUp(t, req, ownerStepUpArgs);
          if (!su.ok) throw new StepUpRefusedInTx(su.status, su.body, ownerStepUpArgs);
          await auditOwnerChanged(t, {
            kind: "mcp_server",
            id: serverId,
            name: before.name,
            from: before.ownerUserId,
            to: written.ownerUserId,
            fromOwnership: fromOwnership!,
            actorUserId: req.authCtx.userId,
          });
        }
        // every change is on the trail IN the write's transaction: an audit row that cannot be written rolls the
        // change back with the grants claimed above, so no posture change is ever left unaudited
        // the private-range posture decides which network space this server's url may reach: every change of it is
        // on the trail with both values, and an opening one as a relaxation with its step-up
        if (body.allowPrivateRanges !== undefined && (body.allowPrivateRanges ?? null) !== before.allowPrivateRanges) {
          await tx.insert(auditLog).values({
            userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
            serverId,
            objectType: "mcp_server",
            objectId: serverId,
            detail: {
              phase: "update",
              from: { allowPrivateRanges: before.allowPrivateRanges },
              to: { allowPrivateRanges: written.allowPrivateRanges },
              url: written.url,
              relaxation: rangesRelaxed !== null,
              ...(rangesRelaxed ? { relaxed: rangesRelaxed, stepUp: rangesStepUp } : {}),
            },
            effect: "allow",
            ruleId: "mcp-server-private-ranges-changed",
            ruleChain: [],
            reason:
              `${label}: private ranges ${String(before.allowPrivateRanges ?? "inherit")} → ${String(written.allowPrivateRanges ?? "inherit")}` +
              (rangesRelaxed ? " — a relaxation of the strict default" : ""),
          });
        }
        // ADR-0207 (G4): a rename or a url move is on the trail with both values, in this transaction
        if (written.name !== before.name || written.url !== before.url) {
          await tx.insert(auditLog).values({
            userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
            serverId,
            objectType: "mcp_server",
            objectId: serverId,
            detail: { phase: "update", from: { name: before.name, url: before.url }, to: { name: written.name, url: written.url }, receiptClass: "configuration" },
            effect: "allow",
            ruleId: "mcp-server-updated",
            ruleChain: [],
            reason:
              `MCP server '${before.name}' updated` +
              (written.name !== before.name ? `: renamed to '${written.name}'` : "") +
              (written.url !== before.url ? `${written.name !== before.name ? ";" : ":"} url ${before.url} → ${written.url}` : ""),
          });
        }
        // ADR-0204: a url move clears the server's upstream credential (audited here), after the row update above, so
        // the row lock orders it against a concurrent set: the secret never follows the url to a new destination
        if (body.url !== undefined && written.url !== before.url) {
          await clearUpstreamCredentialOnUrlMove(tx as unknown as Db, {
            serverId,
            label,
            fromUrl: before.url,
            toUrl: written.url,
            userId: req.authCtx.userId ?? null,
          });
          // ADR-0238: and turns its token exchange off (a token audienced to the old upstream never follows the url)
          await disableUpstreamExchangeOnUrlMove(tx as unknown as Db, {
            serverId,
            label,
            fromUrl: before.url,
            toUrl: written.url,
            userId: req.authCtx.userId ?? null,
          });
        }
        // a url move that keeps it on writes no identity column, and is still a relaxation on the trail
        if (identity.write !== null || identity.relaxed) {
          await auditIdentityPropagationChange(tx, {
            userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
            serverId,
            label,
            from: before.identityPropagation,
            to: written.identityPropagation,
            url: written.url,
            update: identity,
            stepUp: identity.relaxed ? rangesStepUp : null,
          });
        }
        // ADR-0188 S8 follow-up: every change of the agent-ID disclosure, and a url move that keeps it on, on the trail
        if (disclosure.write !== null || disclosure.relaxed) {
          await auditAgentIdDisclosureChange(tx, {
            userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
            serverId,
            label,
            from: before.discloseAgentWorkloadIds,
            to: written.discloseAgentWorkloadIds,
            url: written.url,
            update: disclosure,
            stepUp: disclosure.relaxed ? rangesStepUp : null,
          });
        }
        // ADR-0210: every change of the assertion profile or scope, and a url move that keeps it on, on the trail
        if (profile.write !== null || profile.relaxed) {
          await auditAssertionProfileChange(tx, {
            userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
            serverId,
            label,
            from: { identityAssertionProfile: before.identityAssertionProfile, identityAssertionScope: before.identityAssertionScope },
            to: { identityAssertionProfile: written.identityAssertionProfile, identityAssertionScope: written.identityAssertionScope },
            url: written.url,
            update: profile,
            stepUp: profile.relaxed ? rangesStepUp : null,
          });
        }
        if (stdioChange) {
          await tx.insert(auditLog).values({
            userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
            serverId,
            objectType: "mcp_server",
            objectId: serverId,
            detail: { phase: "update", transport: "stdio", transitions: stdioChange },
            effect: "allow",
            ruleId: "mcp-stdio-command-changed",
            ruleChain: [],
            reason:
              `${label}: stdio command changed to ${written.stdioCommand} in closure image ${written.stdioCommandDigest} (pinned); ` +
              `admission reset to 'unscanned' — the next manifest is adjudicated from scratch`,
          });
          // ADR-0190 owner decision C: an L2 relaxation for a person's own calls was about the old program; it does not
          // follow the change (cleared and audited in this transaction, like an S8 opt-in on a url move)
          await clearServerRelaxationOnProgramChange(tx as unknown as Db, { serverId, actorUserId: req.authCtx.userId ?? null, label });
        }
        return { row: written };
      }).catch(async (err: unknown) => {
        if (!(err instanceof StepUpRefusedInTx)) throw err;
        // the claim's own `step-up-grant-refused` row rolled back with the write: a look records it again, spending nothing
        if (err.args) await checkStepUp(db, req, err.args, { spend: false });
        return { refused: { status: err.status, body: err.body } } as Patched;
      });
      if ("refused" in out) return reply.status(out.refused.status).send(out.refused.body);
      row = out.row;
    }
    // an owner named but unchanged: the one owner writer records the re-statement, as PUT …/owner does
    if (body.ownerUserId !== undefined && !ownerChanges) {
      const owned = await changeOwner(db, {
        kind: "mcp_server",
        id: serverId,
        // the current owner, as stored (the body may spell it in another case)
        ownerUserId: before.ownerUserId,
        actorUserId: req.authCtx.userId,
        gate: ownerChangeGate(db, req, "mcp_server", serverId), // ADR-0186 A: owner_change step-up
      });
      if (!owned.ok) return reply.status(owned.status).send(owned.body);
      row = { ...row, ownerUserId: owned.body.ownerUserId };
    }
    return reply.send(mcpServerView(row));
  });

  app.get("/v1/servers", async () => ({
    servers: (await withLifecycle(db, await withOwnership(db, await db.select().from(mcpServers)))).map(mcpServerView),
  }));

  app.get("/v1/servers/:serverId/tools", async (req) => {
    const { serverId } = uuidParam.parse(req.params);
    // ADR-0097: a HELD server contributes NOTHING to discovery under enforce.
    // This route reads the stored inventory and never connects, so the
    // connect-time gate cannot cover it — without this, a manifest synced
    // before the server was held would still be readable here.
    if (await admissionHidesTools(db, serverId)) return { tools: [] };
    return { tools: await db.select().from(mcpTools).where(eq(mcpTools.serverId, serverId)) };
  });

  /** MCP add flow (owner 2026-10-30): a write that names a server which does not exist is refused by name (404
   * `unknown_server`, nothing saved) rather than by the foreign key's bare 400 `invalid_reference` */
  const refuseUnknownServer = async (serverId: string, reply: FastifyReply) => {
    const [found] = await db.select({ id: mcpServers.id }).from(mcpServers).where(eq(mcpServers.id, serverId));
    if (found) return false;
    await reply.status(404).send({ error: "unknown_server", detail: `no MCP server has id ${serverId}. Nothing was saved.` });
    return true;
  };

  app.post("/v1/servers/:serverId/tools", async (req, reply) => {
    const { serverId } = uuidParam.parse(req.params);
    const body = createToolSchema.parse(req.body);
    if (await refuseUnknownServer(serverId, reply)) return reply;
    const [row] = await db
      .insert(mcpTools)
      // security review #798: a tool on an SAP business server is stored as a write whatever kind is posted
      .values({ serverId, name: body.name, kind: sapStoredToolKind(await serverSystemClass(db, serverId), body.kind), description: body.description ?? null })
      .returning();
    return reply.status(201).send(row);
  });

  app.post("/v1/grants/tools", async (req, reply) => {
    const body = createToolGrantSchema.parse(req.body);
    if (await refuseUnknownServer(body.serverId, reply)) return reply;
    // ADR-0091: the SoD mint gate — refused 409 by name, audited, no row
    const sod = await refuseSodMint(
      db,
      { kind: "tool", userId: body.userId, serverId: body.serverId, toolName: body.toolName },
      req.authCtx.userId,
    );
    if (sod) return reply.status(409).send(sod);
    // ADR-0250 (review S-04): minting widens default deny — a fresh step-up bound to exactly this grant
    const toolMint = grantMintStepUp({ kind: "tool", userId: body.userId, serverId: body.serverId, toolName: body.toolName });
    if (!(await requireStepUp(db, req, reply, toolMint)).ok) return reply;
    // PR #181 review: a minted grant relaxes this person's default deny, so the
    // success is on the trail (actor, grantee, server, grant name) in the same
    // transaction as the row — not only the refused SoD mints
    const row = await db.transaction(async (tx) => {
      const [inserted] = await tx.insert(toolGrants).values(body).returning();
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
        serverId: body.serverId,
        objectType: "user",
        objectId: body.userId,
        detail: { grantId: inserted!.id, granteeUserId: body.userId, serverId: body.serverId, toolName: body.toolName },
        effect: "allow",
        ruleId: "mcp-tool-grant-created",
        ruleChain: [],
        reason: `direct grant of '${body.toolName}' on MCP server ${body.serverId} to user ${body.userId}`,
      });
      return inserted!;
    });
    return reply.status(201).send(row);
  });

  app.post("/v1/grants/servers", async (req, reply) => {
    const body = createServerGrantSchema.parse(req.body);
    if (!body.readOnlyAll) return reply.status(400).send(INERT_SERVER_GRANT);
    if (await refuseUnknownServer(body.serverId, reply)) return reply;
    // ADR-0091: the SoD mint gate
    const sod = await refuseSodMint(
      db,
      { kind: "server", userId: body.userId, serverId: body.serverId },
      req.authCtx.userId,
    );
    if (sod) return reply.status(409).send(sod);
    // ADR-0250 (review S-04): minting widens default deny — a fresh step-up bound to exactly this grant
    const serverMint = grantMintStepUp({ kind: "server", userId: body.userId, serverId: body.serverId, readOnlyAll: body.readOnlyAll });
    if (!(await requireStepUp(db, req, reply, serverMint)).ok) return reply;
    // a server read-only grant relaxes this person's default deny on every read tool, present and future, so it is
    // on the trail in the same transaction as the row, exactly like a tool grant (PR #181 review)
    const row = await db.transaction(async (tx) => {
      const [inserted] = await tx.insert(serverGrants).values(body).returning();
      await tx.insert(auditLog).values({
        userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
        serverId: body.serverId,
        objectType: "user",
        objectId: body.userId,
        detail: { grantId: inserted!.id, granteeUserId: body.userId, serverId: body.serverId, readOnlyAll: true },
        effect: "allow",
        ruleId: "mcp-server-grant-created",
        ruleChain: [],
        reason: `direct grant of every read tool on MCP server ${body.serverId} to user ${body.userId}`,
      });
      return inserted!;
    });
    return reply.status(201).send(row);
  });

  app.get("/v1/users/:userId/servers/:serverId/tools", async (req, reply) => {
    const { userId, serverId } = visibleToolsParams.parse(req.params);
    // Non-admins may only view their own visible tools.
    if (!req.authCtx.isAdmin && req.authCtx.userId !== userId) {
      return reply.status(403).send({ error: "forbidden" });
    }
    // ADR-0097: the same hold, on the visibleTools preview — "must not appear
    // in tool discovery for ANYONE" includes the admin looking at somebody
    // else's entitlements.
    if (await admissionHidesTools(db, serverId)) return { tools: [] };
    const [tools, entitlements] = await Promise.all([
      db.select().from(mcpTools).where(eq(mcpTools.serverId, serverId)),
      loadEntitlements(db, userId, serverId),
    ]);
    const refs: ToolRef[] = tools.map((t) => ({ serverId: t.serverId, name: t.name, kind: t.kind }));
    return { tools: visibleTools(userId, serverId, refs, entitlements) };
  });

  // §5 roles: named entitlement bundles, admin-assignable as a user's baseline.
  app.post("/v1/roles", async (req, reply) => {
    const body = createRoleSchema.parse(req.body);
    const [row] = await db
      .insert(roles)
      .values({ name: body.name, description: body.description ?? null })
      .returning();
    return reply.status(201).send(row);
  });

  app.get("/v1/roles", async () => {
    return { roles: await db.select().from(roles) };
  });

  app.post("/v1/roles/:roleId/grants/tools", async (req, reply) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    const body = createRoleToolGrantSchema.parse(req.body);
    // ADR-0091: granting to a role confers on EVERY current assignee — the
    // SoD gate checks each of them (a role with no assignees confers
    // nothing yet; the assignment gate below catches it then)
    const sod = await refuseSodMint(
      db,
      { kind: "role_tool", roleId, serverId: body.serverId, toolName: body.toolName },
      req.authCtx.userId,
    );
    if (sod) return reply.status(409).send(sod);
    // ADR-0250 (review S-04): a role grant widens default deny for every holder — a fresh step-up bound to it
    if (!(await requireStepUp(db, req, reply, grantMintStepUp({ kind: "role_tool", roleId, serverId: body.serverId, toolName: body.toolName }))).ok) return reply;
    // PR #339 review: the role's row FOR NO KEY UPDATE first, serialized with the workload-identity steward check
    // review follow-up: a missing role is refused by name (404, audited), not by the foreign key
    const rows = await insertRoleGrantLocked(db, roleId, { actorUserId: req.authCtx.userId, via: "POST /v1/roles/:roleId/grants/tools" }, (tx) =>
      tx.insert(roleToolGrants).values({ roleId, serverId: body.serverId, toolName: body.toolName }).returning(),
    );
    if (!rows) return reply.status(404).send(roleNotFoundBody(roleId));
    return reply.status(201).send(rows[0]);
  });

  app.post("/v1/roles/:roleId/grants/servers", async (req, reply) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    const body = createRoleServerGrantSchema.parse(req.body);
    if (!body.readOnlyAll) return reply.status(400).send(INERT_SERVER_GRANT);
    // ADR-0091: the SoD mint gate, per current assignee
    const sod = await refuseSodMint(
      db,
      { kind: "role_server", roleId, serverId: body.serverId },
      req.authCtx.userId,
    );
    if (sod) return reply.status(409).send(sod);
    // ADR-0250 (review S-04): a role grant widens default deny for every holder — a fresh step-up bound to it
    if (!(await requireStepUp(db, req, reply, grantMintStepUp({ kind: "role_server", roleId, serverId: body.serverId, readOnlyAll: body.readOnlyAll }))).ok) return reply;
    // PR #339 review: the role's row FOR NO KEY UPDATE first, serialized with the workload-identity steward check
    // review follow-up: a missing role is refused by name (404, audited), not by the foreign key
    const rows = await insertRoleGrantLocked(db, roleId, { actorUserId: req.authCtx.userId, via: "POST /v1/roles/:roleId/grants/servers" }, (tx) =>
      tx.insert(roleServerGrants).values({ roleId, serverId: body.serverId, readOnlyAll: body.readOnlyAll }).returning(),
    );
    if (!rows) return reply.status(404).send(roleNotFoundBody(roleId));
    return reply.status(201).send(rows[0]);
  });

  // §5 role-bundled AGENT/CONNECTOR grants (ADR-0014) — the agent/connector
  // twins of the MCP role-grant POSTs above. Admin-only via the default gate.
  app.post("/v1/roles/:roleId/grants/agents", async (req, reply) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    const body = createRoleAgentGrantSchema.parse(req.body);
    // ADR-0091: the SoD mint gate, per current assignee
    const sod = await refuseSodMint(
      db,
      { kind: "role_agent", roleId, agentId: body.agentId },
      req.authCtx.userId,
    );
    if (sod) return reply.status(409).send(sod);
    // ADR-0250 (review S-04): a role grant widens default deny for every holder — a fresh step-up bound to it
    if (!(await requireStepUp(db, req, reply, grantMintStepUp({ kind: "role_agent", roleId, agentId: body.agentId, allowedModes: body.allowedModes ?? null }))).ok) return reply;
    // PR #339 review: the role's row FOR NO KEY UPDATE first, serialized with the workload-identity steward check
    // review follow-up: a missing role is refused by name (404, audited), not by the foreign key
    const rows = await insertRoleGrantLocked(db, roleId, { actorUserId: req.authCtx.userId, via: "POST /v1/roles/:roleId/grants/agents" }, (tx) =>
      tx.insert(roleAgentGrants).values({ roleId, agentId: body.agentId, allowedModes: body.allowedModes ?? null }).returning(),
    );
    if (!rows) return reply.status(404).send(roleNotFoundBody(roleId));
    return reply.status(201).send(rows[0]);
  });

  app.post("/v1/roles/:roleId/grants/connectors", async (req, reply) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    const body = createRoleConnectorGrantSchema.parse(req.body);
    // ADR-0091: the SoD mint gate, per current assignee
    const sod = await refuseSodMint(
      db,
      { kind: "role_connector", roleId, connectorId: body.connectorId, mode: body.mode },
      req.authCtx.userId,
    );
    if (sod) return reply.status(409).send(sod);
    // ADR-0250 (review S-04): a role grant widens default deny for every holder — a fresh step-up bound to it
    if (!(await requireStepUp(db, req, reply, grantMintStepUp({ kind: "role_connector", roleId, connectorId: body.connectorId, mode: body.mode, allowedObjects: body.allowedObjects ?? null }))).ok) return reply;
    // PR #339 review: the role's row FOR NO KEY UPDATE first, serialized with the workload-identity steward check
    // review follow-up: a missing role is refused by name (404, audited), not by the foreign key
    const rows = await insertRoleGrantLocked(db, roleId, { actorUserId: req.authCtx.userId, via: "POST /v1/roles/:roleId/grants/connectors" }, (tx) =>
      tx
        .insert(roleConnectorGrants)
        .values({ roleId, connectorId: body.connectorId, mode: body.mode, allowedObjects: body.allowedObjects ?? null })
        .returning(),
    );
    if (!rows) return reply.status(404).send(roleNotFoundBody(roleId));
    return reply.status(201).send(rows[0]);
  });

  // §5 admin read-back: every grant this role bundles, across all four object
  // types, joined to names where useful (the role builder / access preview).
  app.get("/v1/roles/:roleId/grants", async (req) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    const [tools, servers, roleAgents, roleConnectors] = await Promise.all([
      db
        .select({
          grantId: roleToolGrants.id,
          serverId: roleToolGrants.serverId,
          serverName: mcpServers.name,
          toolName: roleToolGrants.toolName,
        })
        .from(roleToolGrants)
        .leftJoin(mcpServers, eq(roleToolGrants.serverId, mcpServers.id))
        .where(eq(roleToolGrants.roleId, roleId)),
      db
        .select({
          grantId: roleServerGrants.id,
          serverId: roleServerGrants.serverId,
          serverName: mcpServers.name,
          readOnlyAll: roleServerGrants.readOnlyAll,
        })
        .from(roleServerGrants)
        .leftJoin(mcpServers, eq(roleServerGrants.serverId, mcpServers.id))
        .where(eq(roleServerGrants.roleId, roleId)),
      db
        .select({
          grantId: roleAgentGrants.id,
          agentId: roleAgentGrants.agentId,
          agentName: agents.name,
          allowedModes: roleAgentGrants.allowedModes,
        })
        .from(roleAgentGrants)
        .leftJoin(agents, eq(roleAgentGrants.agentId, agents.id))
        .where(eq(roleAgentGrants.roleId, roleId)),
      db
        .select({
          grantId: roleConnectorGrants.id,
          connectorId: roleConnectorGrants.connectorId,
          connectorName: connectors.name,
          mode: roleConnectorGrants.mode,
          allowedObjects: roleConnectorGrants.allowedObjects,
        })
        .from(roleConnectorGrants)
        .leftJoin(connectors, eq(roleConnectorGrants.connectorId, connectors.id))
        .where(eq(roleConnectorGrants.roleId, roleId)),
    ]);
    return { tools, servers, agents: roleAgents, connectors: roleConnectors };
  });

  // ADR-0090: the removal itself lives in grant-revocation.ts — ONE
  // implementation per grant kind, shared with a certification campaign's
  // revoke decision so the campaign can never grow a parallel delete.
  app.delete("/v1/roles/:roleId/grants/agents/:grantId", async (req, reply) => {
    const { roleId, grantId } = z
      .object({ roleId: z.string().uuid(), grantId: z.string().uuid() })
      .parse(req.params);
    if (!(await deleteRoleAgentGrantById(db, grantId, roleId))) {
      return reply.status(404).send({ error: "unknown_grant" });
    }
    return { removed: true };
  });

  app.delete("/v1/roles/:roleId/grants/connectors/:grantId", async (req, reply) => {
    const { roleId, grantId } = z
      .object({ roleId: z.string().uuid(), grantId: z.string().uuid() })
      .parse(req.params);
    if (!(await deleteRoleConnectorGrantById(db, grantId, roleId))) {
      return reply.status(404).send({ error: "unknown_grant" });
    }
    return { removed: true };
  });

  // ADR-0038: an admin assignment is always `origin='direct'` — the origin an
  // IdP reconciliation can never touch. If a group mapping also implies this
  // role the user simply holds two rows (migration 0053's UNIQUE includes
  // origin); the direct one outlives any directory change.
  app.post("/v1/users/:userId/roles", async (req, reply) => {
    const { userId } = z.object({ userId: z.string().uuid() }).parse(req.params);
    const body = assignRoleSchema.parse(req.body);
    // ADR-0091: assigning a role confers its WHOLE bundle — the SoD gate
    // checks the bundle against the assignee's effective holdings AND for
    // bundle-internal toxic pairs. (IdP-driven group assignments do NOT pass
    // through here — a stated ADR-0091 limit: they surface as violations,
    // never as a broken directory sync.)
    const sod = await refuseSodMint(
      db,
      { kind: "role_assignment", userId, roleId: body.roleId },
      req.authCtx.userId,
    );
    if (sod) return reply.status(409).send(sod);
    // B4S-02 (owner principle): a role an approval rule names as its approver
    // role is an approver pool — adding someone to it needs a settings_relax
    // step-up bound to the user and the role
    const approverRole = await isApproverRole(db, body.roleId);
    // issue #668 (ADR-0229): joining a role makes its approval rules match the user's calls — when one outranks a
    // rule with a narrower pool, who signs moves to a wider pool: the same step-up, bound to the takeover facts
    const shift: ApproverPoolShift = { change: "member-add", objectType: "role", objectId: body.roleId, userId };
    const takeover = await approverPoolShiftFacts(db, shift);
    // ADR-0250 (PR #720 review): a role that holds grants confers them, which widens default deny like minting them
    const confersGrants = (await rolesHoldingGrants(db, [body.roleId])).has(body.roleId);
    const stepUps: StepUpCheckArgs[] = [
      ...(approverRole ? [{ kind: "settings_relax" as const, facts: { userId, values: { approverRoleId: body.roleId } } }] : []),
      ...(takeover ? [{ kind: "settings_relax" as const, facts: takeover }] : []),
      ...(confersGrants ? [grantMintStepUp({ kind: "role_assignment", userId, roleId: body.roleId })] : []),
    ];
    if (stepUps.length > 0 && !(await requireStepUps(db, req, reply, stepUps))) return reply;
    // ADR-0186 A (Class A): decided again under the approver-role lock — a role that
    // became an approver role since is refused, never joined without the step-up;
    // the takeover facts likewise, under the routing lock (role lock first, then routing)
    const row = await db.transaction(async (tx) => {
      const nowApprover = (await lockApproverRoles(tx as unknown as Db, [body.roleId])).has(body.roleId);
      if (nowApprover && !approverRole) return null;
      if (!sameApproverPoolShift(await approverPoolShiftFacts(tx as unknown as Db, shift), takeover)) return null;
      const [inserted] = await tx.insert(roleAssignments).values({ userId, roleId: body.roleId, origin: "direct" }).returning();
      // #675 review finding 4: the shift audit commits with the assignment
      if (takeover) await auditApproverPoolShift(req.authCtx.userId ?? userId, "role", body.roleId, takeover, tx as unknown as Db);
      return inserted;
    });
    if (!row) return reply.status(CHANGED_CONCURRENTLY.status).send(CHANGED_CONCURRENTLY.body);
    return reply.status(201).send(row);
  });

  /** issue #668: the audit row for an approved change that moved who signs for some calls to a wider pool */
  const auditApproverPoolShift = (actor: string, objectType: "role", objectId: string, facts: Record<string, unknown>, tx: Db = db) =>
    tx.insert(auditLog).values({
      userId: actor,
      objectType,
      objectId,
      detail: { phase: "approver-pool-shift", ...facts },
      effect: "allow",
      ruleId: "approver-pool-shift",
      ruleChain: [],
      reason: `a ${String(facts.change)} on ${objectType} moved who signs for some calls to a wider approver pool (ADR-0229), approved with a settings_relax step-up`,
    });

  app.delete("/v1/users/:userId/roles/:roleId", async (req, reply) => {
    const params = z
      .object({ userId: z.string().uuid(), roleId: z.string().uuid() })
      .parse(req.params);
    // issue #668 (ADR-0229): leaving a role hands the calls its approval rules named the signer for to the next
    // overlapping rule; when that rule's pool is wider, the same step-up, bound to the takeover facts. Decided only
    // when a DIRECT assignment exists to remove (a group-held role stays held, so nothing moves)
    const shift: ApproverPoolShift = { change: "member-remove", objectType: "role", objectId: params.roleId, userId: params.userId };
    /** does removing the direct row leave the user without the role (so the check applies), read on `q` */
    const decidesOn = async (q: Db) => {
      const held = await q
        .select({ origin: roleAssignments.origin })
        .from(roleAssignments)
        .where(and(eq(roleAssignments.userId, params.userId), eq(roleAssignments.roleId, params.roleId)));
      return held.some((h) => h.origin === "direct") && !held.some((h) => h.origin === "group");
    };
    const decides = await decidesOn(db);
    const takeover = decides ? await approverPoolShiftFacts(db, shift) : null;
    if (takeover && !(await requireStepUp(db, req, reply, { kind: "settings_relax", facts: takeover })).ok) return reply;
    // ADR-0038: unassign removes the ADMIN-DIRECT assignment only. A
    // group-derived one is owned by the reconciler — deleting it here would be
    // undone by the holder's very next login/sync, so the honest answer is to
    // say so and point at the two things that actually work (remove the
    // mapping, or an ADR-0019 per-user revocation, which beats a role a
    // mapping keeps re-adding).
    const outcome = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      // #675 review finding 1 (TOCTOU): ALWAYS take the role row lock, then the routing lock, and re-decide both
      // whether the check applies and its facts under them. The IdP reconciler removes a group row under the routing
      // lock, so a group hold dropped since the early read shows up here (decides flips) and fails closed.
      await lockApproverRoles(tx, [params.roleId]);
      await lockApprovalRuleRouting(tx);
      const decidesNow = await decidesOn(tx);
      const factsNow = decidesNow ? await approverPoolShiftFacts(tx, shift) : null;
      if (decidesNow !== decides || !sameApproverPoolShift(factsNow, takeover)) return null;
      const rows = await tx
        .delete(roleAssignments)
        .where(
          and(
            eq(roleAssignments.userId, params.userId),
            eq(roleAssignments.roleId, params.roleId),
            eq(roleAssignments.origin, "direct"),
          ),
        )
        .returning({ id: roleAssignments.id });
      if (rows.length > 0 && takeover) await auditApproverPoolShift(req.authCtx.userId ?? params.userId, "role", params.roleId, takeover, tx);
      return rows;
    });
    if (!outcome) return reply.status(CHANGED_CONCURRENTLY.status).send(CHANGED_CONCURRENTLY.body);
    const deleted = outcome;
    const groupHeld = await db
      .select({ id: roleAssignments.id })
      .from(roleAssignments)
      .where(
        and(
          eq(roleAssignments.userId, params.userId),
          eq(roleAssignments.roleId, params.roleId),
          eq(roleAssignments.origin, "group"),
        ),
      );
    if (deleted.length === 0) {
      if (groupHeld.length > 0) {
        return reply.status(409).send({
          error: "role_group_derived",
          detail:
            "this role is held via an IdP group mapping, not an admin assignment — delete the group→role mapping, or add a per-user revocation (ADR-0019), which beats a group-implied role",
        });
      }
      return reply.status(404).send({ error: "not_assigned" });
    }
    return { removed: true, ...(groupHeld.length > 0 ? { stillHeldViaGroup: true } : {}) };
  });

  // ADR-0022: who holds a role — the missing read that makes assignments
  // manageable (unassign is the DELETE above; this names the holders).
  // ADR-0226: the shared list contract with any of sort/dir/cursor/offset/count (rows carry the assignment id);
  // with none of them, exactly the response below.
  app.get("/v1/roles/:roleId/assignments/export.xlsx", async (req, reply) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    return answerListExport(db, req, reply, ROLE_HOLDERS_LIST, roleHoldersReader(db), roleHoldersFilterQuery, (f) => roleHoldersWhere(roleId, f), { roleId });
  });
  app.get("/v1/roles/:roleId/assignments", async (req, reply) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    if (wantsListContract(req.query)) {
      return answerListPage(db, req, reply, ROLE_HOLDERS_LIST, roleHoldersReader(db), roleHoldersFilterQuery, (f) => roleHoldersWhere(roleId, f));
    }
    const rows = await db
      .select({
        userId: roleAssignments.userId,
        displayName: users.displayName,
        email: users.email,
        disabledAt: users.disabledAt,
        assignedAt: roleAssignments.createdAt,
        // ADR-0038: WHY they hold it — an admin action, or an IdP group a
        // mapping names. A holder listed twice holds it both ways.
        origin: roleAssignments.origin,
      })
      .from(roleAssignments)
      .innerJoin(users, eq(users.id, roleAssignments.userId))
      .where(eq(roleAssignments.roleId, roleId));
    return { assignments: rows };
  });

  // ADR-0022: delete an unused role. A role still HELD by users is refused
  // (409 naming the holders) unless force+reason — then the deletion cascades
  // the assignments and its bundled grants, and the audit row records who
  // held it and why it went anyway.
  app.delete("/v1/roles/:roleId", async (req, reply) => {
    const { roleId } = z.object({ roleId: z.string().uuid() }).parse(req.params);
    const body = deleteRoleSchema.parse(req.body ?? {});
    const [role] = await db.select().from(roles).where(eq(roles.id, roleId));
    if (!role) return reply.status(404).send({ error: "unknown_role" });
    const holderRows = await db
      .select({ userId: roleAssignments.userId, email: users.email })
      .from(roleAssignments)
      .innerJoin(users, eq(users.id, roleAssignments.userId))
      .where(eq(roleAssignments.roleId, roleId));
    // ADR-0038: a user holding the role BOTH directly and via a group mapping
    // has two assignment rows — they are one holder, counted once.
    const holders = [...new Map(holderRows.map((h) => [h.userId, h])).values()];
    if (holders.length > 0 && !body.force) {
      return reply.status(409).send({
        error: "role_held",
        holders: holders.map((h) => h.email),
        detail: `role '${role.name}' is held by ${holders.length} user(s) — unassign them, or force-delete with a recorded reason`,
      });
    }
    if (holders.length > 0 && !body.reason?.trim()) {
      return reply.status(422).send({
        error: "force_reason_required",
        detail: "force-deleting a held role requires a recorded reason",
      });
    }
    // issue #668 (ADR-0229): the delete cascades the approval rules scoped to the role, so the calls they named the
    // signer for fall to the next overlapping rule; when its pool is wider, the settings_relax step-up, bound to the
    // takeover facts, decided again under the routing lock before anything is deleted (fail closed on a move)
    const shift: ApproverPoolShift = { change: "delete", objectType: "role", objectId: roleId };
    const takeover = await approverPoolShiftFacts(db, shift);
    if (takeover && !(await requireStepUp(db, req, reply, { kind: "settings_relax", facts: takeover })).ok) return reply;
    const audit = {
      userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "role" as const,
      objectId: roleId,
      detail: {
        phase: "role-deleted",
        name: role.name,
        holders: holders.map((h) => h.email),
        ...(body.force ? { force: true } : {}),
        ...(body.reason ? { reason: body.reason } : {}),
        ...(takeover ? { approverPoolShift: takeover } : {}),
      },
      effect: "allow" as const,
      ruleId: "role-deleted",
      ruleChain: [],
      reason:
        holders.length > 0
          ? `role '${role.name}' force-deleted while held by ${holders.length} user(s): ${body.reason}`
          : `unused role '${role.name}' deleted`,
    };
    const done = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      // #675 review finding 3: the role row lock first, then the routing lock (the order every other path takes)
      await lockApproverRoles(tx, [roleId]);
      if (!sameApproverPoolShift(await approverPoolShiftFacts(tx, shift), takeover)) return false;
      await tx.delete(roles).where(eq(roles.id, roleId));
      await tx.insert(auditLog).values(audit);
      return true;
    });
    if (!done) return reply.status(CHANGED_CONCURRENTLY.status).send(CHANGED_CONCURRENTLY.body);
    return { removed: true, unassigned: holders.length };
  });

  // ADR-0022: the MCP twins of the agent/connector role-grant DELETEs below —
  // every role grant is now removable, all four object types.
  app.delete("/v1/roles/:roleId/grants/tools/:grantId", async (req, reply) => {
    const { roleId, grantId } = z
      .object({ roleId: z.string().uuid(), grantId: z.string().uuid() })
      .parse(req.params);
    if (!(await deleteRoleToolGrantById(db, grantId, roleId))) {
      return reply.status(404).send({ error: "unknown_grant" });
    }
    return { removed: true };
  });

  app.delete("/v1/roles/:roleId/grants/servers/:grantId", async (req, reply) => {
    const { roleId, grantId } = z
      .object({ roleId: z.string().uuid(), grantId: z.string().uuid() })
      .parse(req.params);
    if (!(await deleteRoleServerGrantById(db, grantId, roleId))) {
      return reply.status(404).send({ error: "unknown_grant" });
    }
    return { removed: true };
  });

  // ADR-0090: the direct MCP tool/server grant deletes that never existed —
  // every other grant kind was removable through an admin endpoint, these two
  // were not (and an ADR-0019 revocation row deliberately does NOT beat a
  // direct grant in the kernel, so there was genuinely no removal path). A
  // certification campaign's revoke decision needs one, and it must be THE
  // path rather than a campaign-private delete — so the endpoints exist too,
  // sharing the one implementation in grant-revocation.ts.
  app.delete("/v1/grants/tools/:grantId", async (req, reply) => {
    const { grantId } = z.object({ grantId: z.string().uuid() }).parse(req.params);
    if (!(await deleteToolGrantById(db, grantId))) {
      return reply.status(404).send({ error: "unknown_grant" });
    }
    return { removed: true };
  });

  app.delete("/v1/grants/servers/:grantId", async (req, reply) => {
    const { grantId } = z.object({ grantId: z.string().uuid() }).parse(req.params);
    if (!(await deleteServerGrantById(db, grantId))) {
      return reply.status(404).send({ error: "unknown_grant" });
    }
    return { removed: true };
  });

  // §5 subtractive override: revoke a role-derived entitlement for one user.
  // Deleting the revocation reverses it — overrides are independently reversible.
  app.post("/v1/revocations", async (req, reply) => {
    const body = createRevocationSchema.parse(req.body);
    // ADR-0188 S4+S5 follow-up (review L5): serialized with the workload-identity steward check on the person's row
    const [row] = await db.transaction(async (tx) => {
      await lockPersonForRevocation(tx as unknown as Db, body.userId);
      return tx
        .insert(revocations)
        .values({ userId: body.userId, serverId: body.serverId, toolName: body.toolName ?? null })
        .returning();
    });
    return reply.status(201).send(row);
  });

  app.delete("/v1/revocations/:revocationId", async (req, reply) => {
    const { revocationId } = z.object({ revocationId: z.string().uuid() }).parse(req.params);
    const [existing] = await db.select({ id: revocations.id }).from(revocations).where(eq(revocations.id, revocationId));
    if (!existing) return reply.status(404).send({ error: "unknown_revocation" });
    // B4S-05: lifting a revocation gives an entitlement back — settings_relax
    if (!(await requireStepUp(db, req, reply, revocationLiftStepUp("mcp", revocationId))).ok) return reply;
    const deleted = await db
      .delete(revocations)
      .where(eq(revocations.id, revocationId))
      .returning({ id: revocations.id });
    if (deleted.length === 0) return reply.status(404).send({ error: "unknown_revocation" });
    return { removed: true };
  });

  // --- ADR-0019: per-user AGENT / CONNECTOR revocations -------------------
  // Pillar 1 promises "role builder + per-user override". Role-bundled agent
  // and connector grants (ADR-0014) composed additively with no way to subtract
  // one object from one user — an admin could only unassign the whole role.
  // These four writes close that hole. Admin-only (deliberately NOT in
  // NON_ADMIN_ROUTES): a subtractive override on someone else's entitlement is
  // an administrative act. Deleting the row reverses it, exactly like the MCP
  // revocation routes above. The kernel consults revocations on the allow path
  // ONLY, so creating one can never grant anything.

  const revocationUserParam = z.object({ userId: z.string().uuid() });
  const revocationIdParams = z.object({
    userId: z.string().uuid(),
    revocationId: z.string().uuid(),
  });

  app.post("/v1/users/:userId/revocations/agents", async (req, reply) => {
    const { userId } = revocationUserParam.parse(req.params);
    const body = createAgentRevocationSchema.parse(req.body);
    // ADR-0188 S4+S5 follow-up (review L5): serialized with the workload-identity steward check on the person's row
    const [row] = await db.transaction(async (tx) => {
      await lockPersonForRevocation(tx as unknown as Db, userId);
      return tx
        .insert(agentRevocations)
        .values({ userId, agentId: body.agentId, reason: body.reason ?? null })
        .returning();
    });
    return reply.status(201).send(row);
  });

  // ADR-0226: the shared list contract with any of sort/dir/cursor/offset/count; with none, the response below
  app.get("/v1/users/:userId/revocations/agents/export.xlsx", async (req, reply) => {
    const { userId } = revocationUserParam.parse(req.params);
    return answerListExport(db, req, reply, AGENT_REVOCATIONS_LIST, agentRevocationsReader(db), noListFilters, () => agentRevocationsWhere(userId), { userId });
  });
  app.get("/v1/users/:userId/revocations/agents", async (req, reply) => {
    const { userId } = revocationUserParam.parse(req.params);
    if (wantsListContract(req.query)) {
      return answerListPage(db, req, reply, AGENT_REVOCATIONS_LIST, agentRevocationsReader(db), noListFilters, () => agentRevocationsWhere(userId));
    }
    const rows = await db
      .select({
        id: agentRevocations.id,
        userId: agentRevocations.userId,
        agentId: agentRevocations.agentId,
        agentName: agents.name,
        reason: agentRevocations.reason,
        createdAt: agentRevocations.createdAt,
      })
      .from(agentRevocations)
      .innerJoin(agents, eq(agentRevocations.agentId, agents.id))
      .where(eq(agentRevocations.userId, userId));
    return { revocations: rows };
  });

  app.delete("/v1/users/:userId/revocations/agents/:revocationId", async (req, reply) => {
    const { userId, revocationId } = revocationIdParams.parse(req.params);
    const [existing] = await db
      .select({ id: agentRevocations.id })
      .from(agentRevocations)
      .where(and(eq(agentRevocations.id, revocationId), eq(agentRevocations.userId, userId)));
    if (!existing) return reply.status(404).send({ error: "unknown_revocation" });
    // B4S-05: lifting a revocation gives an entitlement back — settings_relax
    if (!(await requireStepUp(db, req, reply, revocationLiftStepUp("agent", revocationId, userId))).ok) return reply;
    const deleted = await db
      .delete(agentRevocations)
      .where(and(eq(agentRevocations.id, revocationId), eq(agentRevocations.userId, userId)))
      .returning({ id: agentRevocations.id });
    if (deleted.length === 0) return reply.status(404).send({ error: "unknown_revocation" });
    return { removed: true };
  });

  app.post("/v1/users/:userId/revocations/connectors", async (req, reply) => {
    const { userId } = revocationUserParam.parse(req.params);
    const body = createConnectorRevocationSchema.parse(req.body);
    // ADR-0188 S4+S5 follow-up (review L5): serialized with the workload-identity steward check on the person's row
    const [row] = await db.transaction(async (tx) => {
      await lockPersonForRevocation(tx as unknown as Db, userId);
      return tx
        .insert(connectorRevocations)
        .values({ userId, connectorId: body.connectorId, reason: body.reason ?? null })
        .returning();
    });
    return reply.status(201).send(row);
  });

  // ADR-0226: the shared list contract with any of sort/dir/cursor/offset/count; with none, the response below
  app.get("/v1/users/:userId/revocations/connectors/export.xlsx", async (req, reply) => {
    const { userId } = revocationUserParam.parse(req.params);
    return answerListExport(db, req, reply, CONNECTOR_REVOCATIONS_LIST, connectorRevocationsReader(db), noListFilters, () => connectorRevocationsWhere(userId), { userId });
  });
  app.get("/v1/users/:userId/revocations/connectors", async (req, reply) => {
    const { userId } = revocationUserParam.parse(req.params);
    if (wantsListContract(req.query)) {
      return answerListPage(db, req, reply, CONNECTOR_REVOCATIONS_LIST, connectorRevocationsReader(db), noListFilters, () => connectorRevocationsWhere(userId));
    }
    const rows = await db
      .select({
        id: connectorRevocations.id,
        userId: connectorRevocations.userId,
        connectorId: connectorRevocations.connectorId,
        connectorName: connectors.name,
        reason: connectorRevocations.reason,
        // O9 (ADR-0027): the current scope, so a UI can SHOW what it is about
        // to narrow/restore rather than editing blind. Additive projection —
        // 'full' is the column default, so every pre-0045 row reads as full.
        scope: connectorRevocations.scope,
        createdAt: connectorRevocations.createdAt,
      })
      .from(connectorRevocations)
      .innerJoin(connectors, eq(connectorRevocations.connectorId, connectors.id))
      .where(eq(connectorRevocations.userId, userId));
    return { revocations: rows };
  });

  app.delete("/v1/users/:userId/revocations/connectors/:revocationId", async (req, reply) => {
    const { userId, revocationId } = revocationIdParams.parse(req.params);
    const [existing] = await db
      .select({ id: connectorRevocations.id })
      .from(connectorRevocations)
      .where(and(eq(connectorRevocations.id, revocationId), eq(connectorRevocations.userId, userId)));
    if (!existing) return reply.status(404).send({ error: "unknown_revocation" });
    // B4S-05: lifting a revocation gives an entitlement back — settings_relax
    if (!(await requireStepUp(db, req, reply, revocationLiftStepUp("connector", revocationId, userId))).ok) return reply;
    const deleted = await db
      .delete(connectorRevocations)
      .where(
        and(eq(connectorRevocations.id, revocationId), eq(connectorRevocations.userId, userId)),
      )
      .returning({ id: connectorRevocations.id });
    if (deleted.length === 0) return reply.status(404).send({ error: "unknown_revocation" });
    return { removed: true };
  });

  // §5 override-visibility view: every entitlement with its source (direct
  // vs role) and any revocation flagged — deviations from role defaults are
  // visible, not silent.
  app.get("/v1/users/:userId/servers/:serverId/entitlements", async (req) => {
    const { userId, serverId } = visibleToolsParams.parse(req.params);
    const [entitlements, roleRows, serverTools] = await Promise.all([
      loadEntitlements(db, userId, serverId),
      db.select().from(roles),
      db.select().from(mcpTools).where(eq(mcpTools.serverId, serverId)),
    ]);
    const toolKindByName = new Map(serverTools.map((t) => [t.name, t.kind]));
    const roleName = (roleId: string) => roleRows.find((r) => r.id === roleId)?.name ?? roleId;
    const revocationFor = (toolName: string | null) =>
      entitlements.revocations?.find((r) => r.toolName === null || r.toolName === toolName);

    const entries = [
      ...entitlements.toolGrants.map((g) => ({
        kind: "tool" as const,
        toolName: g.toolName,
        source: "direct" as const,
        grantId: g.id,
      })),
      ...entitlements.serverGrants
        .filter((g) => g.readOnlyAll)
        .map((g) => ({
          kind: "server-read-only" as const,
          toolName: null,
          source: "direct" as const,
          grantId: g.id,
        })),
      ...(entitlements.roleToolGrants ?? []).map((g) => {
        const rev = revocationFor(g.toolName);
        return {
          kind: "tool" as const,
          toolName: g.toolName,
          source: "role" as const,
          role: roleName(g.roleId),
          roleId: g.roleId,
          grantId: g.id,
          revoked: Boolean(rev),
          ...(rev ? { revocationId: rev.id } : {}),
        };
      }),
      ...(entitlements.roleServerGrants ?? [])
        .filter((g) => g.readOnlyAll)
        .map((g) => {
          const rev = revocationFor(null);
          // Tool-scoped revocations also carve tools out of a role
          // read-only-all grant (the kernel enforces this); flag them here so
          // the deviation is visible, not silent (§5).
          const roleToolNames = new Set(
            (entitlements.roleToolGrants ?? []).map((g) => g.toolName),
          );
          // Only read-kind tools that exist on the server were ever conferred
          // by read-only-all, so only those are genuine carve-outs of it.
          const carveOuts = (entitlements.revocations ?? [])
            .filter(
              (r) =>
                r.toolName !== null &&
                !roleToolNames.has(r.toolName) &&
                toolKindByName.get(r.toolName) === "read",
            )
            .map((r) => ({ toolName: r.toolName, revocationId: r.id }));
          return {
            kind: "server-read-only" as const,
            toolName: null,
            source: "role" as const,
            role: roleName(g.roleId),
            roleId: g.roleId,
            grantId: g.id,
            revoked: Boolean(rev),
            ...(rev ? { revocationId: rev.id } : {}),
            ...(carveOuts.length > 0 ? { revokedTools: carveOuts } : {}),
          };
        }),
      // ADR-0236: tools held through a governed MCP bundle, at the role tier (a revocation subtracts from them)
      ...(entitlements.bundleToolGrants ?? []).map((g) => {
        const rev = revocationFor(g.toolName);
        return {
          kind: "tool" as const,
          toolName: g.toolName,
          source: "bundle" as const,
          bundle: g.bundleName ?? g.bundleId,
          bundleId: g.bundleId,
          bundleVersion: g.version,
          via: g.via,
          toolTier: g.toolTier ?? "read",
          maxTier: g.maxTier ?? "read",
          grantId: g.id,
          revoked: Boolean(rev),
          ...(rev ? { revocationId: rev.id } : {}),
        };
      }),
    ];
    // Every active revocation, so overrides are discoverable and reversible
    // via DELETE /v1/revocations/:id even when no grant currently matches.
    return { entitlements: entries, revocations: entitlements.revocations ?? [] };
  });

  // ADR-0226: the shared list contract with any of sort/dir/cursor/offset/count (the server's name joined);
  // with none of them, exactly the response below.
  app.get("/v1/revocations/export.xlsx", async (req, reply) =>
    answerListExport(db, req, reply, MCP_REVOCATIONS_LIST, mcpRevocationsReader(db), mcpRevocationsFilterQuery, mcpRevocationsWhere),
  );
  app.get("/v1/revocations", async (req, reply) => {
    if (wantsListContract(req.query)) {
      return answerListPage(db, req, reply, MCP_REVOCATIONS_LIST, mcpRevocationsReader(db), mcpRevocationsFilterQuery, mcpRevocationsWhere);
    }
    const query = z
      .object({ userId: z.string().uuid().optional(), serverId: z.string().uuid().optional() })
      .parse(req.query);
    const conditions = [
      query.userId ? eq(revocations.userId, query.userId) : undefined,
      query.serverId ? eq(revocations.serverId, query.serverId) : undefined,
    ].filter((c) => c !== undefined);
    const rows = await db
      .select()
      .from(revocations)
      .where(conditions.length > 0 ? and(...conditions) : undefined);
    return { revocations: rows };
  });

  /**
   * ADR-0127 / ROADMAP G9 — the authorization callout.
   *
   * WHY THIS IS NOT JUST `/v1/evaluate`. The roadmap said "an Envoy ext_authz
   * and Kong adapter over POST /v1/evaluate", and pointing a proxy at that
   * route would have been wrong in a way worth writing down:
   *
   *   - it answers with the kernel `Decision`, whose `reason` and `ruleChain`
   *     carry rule ids, grant ids, role names and approver display names and
   *     emails. A data-plane proxy may log, forward or render whatever it
   *     receives, and none of that is under this product's control;
   *   - it has no code for `require_approval` that a proxy can route on;
   *   - it is shaped for a human previewing one decision, not for something on
   *     the p99 of every request a customer serves.
   *
   * Same kernel, same governance, deliberately narrower contract: a closed set
   * of codes and nothing else. The full chain stays in the ledger, where
   * entitlement to read it is enforced.
   *
   * IT IS STILL ADVISORY (ADR-0127 §1). Nothing is executed and nothing is
   * queued, so the audit row is marked and does not count against the
   * subject's rate limit — otherwise a proxy asking on every request would
   * have burned the budget of traffic that had not happened yet.
   *
   * WHAT THIS ENDPOINT CANNOT DO, stated because the topology depends on it:
   * it returns a decision; it does not enforce one. A caller that ignores the
   * answer proceeds. That is true of every PDP and is why the deployment doc
   * calls this "behind your gateway", not "instead of governance".
   */
  app.post("/v1/authz/check", async (req, reply) => {
    const body = authzCheckRequestSchema.parse(req.body);

    const [tool] = await db
      .select()
      .from(mcpTools)
      .where(and(eq(mcpTools.serverId, body.serverId), eq(mcpTools.name, body.toolName)));
    if (!tool) {
      // An unknown tool is a DENY, not a 404. A proxy asking "may this run"
      // needs an answer it can route on, and "the thing you named does not
      // exist here" is a refusal — answering 404 would invite a fail-open
      // `catch` in somebody's Lua.
      return reply.status(200).send({
        decision: "deny" satisfies AuthzDecision,
        reason: "unknown_tool",
      });
    }

    // AER-026 — WHO ASKED, AND WHO THE PROXY SAYS THIS IS. Every row this
    // route writes carries the same provenance, including the refusal below,
    // so a deactivated subject's attempted access is attributable to the Kong
    // consumer that presented it. `proxyConsumer` is the identity the proxy
    // mapped FROM; `userId` on the row is what it mapped TO. Both, always:
    // "which consumer was this?" is the first question asked when a mapping
    // turns out to be wrong, and the row is the only place it can be answered.
    const calloutProvenance = {
      askedByUserId: req.authCtx.userId ?? null,
      via: "authz_check",
      // AER-027: which credential asked. A pdp virtual key is a distinct
      // audit principal from an administrator doing the same thing by hand,
      // and the ledger should not blur them.
      credential: req.authCtx.via,
      ...(req.authCtx.virtualKeyId ? { virtualKeyId: req.authCtx.virtualKeyId } : {}),
      // ADR-0188 S7: a PDP client is a workload identity (the pdp virtual key is retired)
      ...(req.authCtx.workloadIdentityId ? { workloadIdentityId: req.authCtx.workloadIdentityId } : {}),
      ...(body.proxyConsumer
        ? { proxyConsumer: { id: body.proxyConsumer.id, username: body.proxyConsumer.username ?? null } }
        : {}),
    };

    // AER-026 — THE SUBJECT MUST EXIST AND BE ACTIVE.
    //
    // The kernel decides from grants, roles and rules; it does not ask whether
    // the user is still a user. On the dispatch path that question is answered
    // before the kernel runs, at authentication: a deactivated user gets 401
    // `user_disabled` and never reaches it. On THIS route the subject arrives
    // in the body and is believed (ADR-0127 §3), so nothing had asked — and a
    // deactivated user whose grants survive (ADR-0022: deactivate is not
    // delete, every grant stays) was still `allow` to a proxy. Offboarding
    // that stops sign-in but not the gateway in front of the tools is not
    // offboarding. Same shape for a subject nobody has: an unknown tool is a
    // deny rather than a 404 so a proxy has an answer it can route on, and an
    // unknown subject is the same deny for the same reason.
    const [subject] = await db
      .select({ id: users.id, disabledAt: users.disabledAt })
      .from(users)
      .where(eq(users.id, body.userId));
    if (!subject) {
      // ON THE LEDGER, like the deactivated case below. A consumer left
      // pointing at a UUID nobody has is a mapping error the operator has to
      // find, and the row is the only place that names the Kong consumer
      // which presented it. `user_id` carries no foreign key, so the row
      // records the subject exactly as it was asserted.
      await db.insert(auditLog).values({
        userId: body.userId,
        serverId: body.serverId,
        toolName: body.toolName,
        effect: "deny",
        ruleId: "unknown_subject",
        ruleChain: [],
        reason: "no user has this id: the callout refuses a subject it cannot name",
        detail: { ...(advisoryDetail({ ...calloutProvenance, contextApplied: [] })), receiptClass: "decision" },
      });
      return reply.status(200).send({
        decision: "deny" satisfies AuthzDecision,
        reason: "unknown_subject",
      });
    }
    if (subject.disabledAt) {
      await db.insert(auditLog).values({
        userId: body.userId,
        serverId: body.serverId,
        toolName: body.toolName,
        effect: "deny",
        ruleId: "subject_disabled",
        ruleChain: [],
        reason: `subject deactivated at ${subject.disabledAt.toISOString()}: the callout refuses what sign-in refuses`,
        detail: { ...(advisoryDetail({ ...calloutProvenance, contextApplied: [] })), receiptClass: "decision" },
      });
      return reply.status(200).send({
        decision: "deny" satisfies AuthzDecision,
        reason: "subject_disabled",
      });
    }

    // AER-028 — THE SAME QUESTION THE DISPATCH WOULD ASK.
    //
    // These four were `undefined, null, null, undefined`, and the consequence
    // was not that rules were skipped: the kernel FAILS CLOSED on a data-scope
    // rule whose argument is missing, so any deployment with one got `deny`
    // from the PDP for calls that would really have been allowed. Safe
    // direction, wrong answer, and wrong in the way that gets a PDP switched
    // off. `ceilingTools` stays null because a Team-Lead ceiling is a property
    // of a RUN, and a proxy request is not inside one.
    const { decision } = await governedEvaluate(
      db,
      body.userId,
      body.serverId,
      { serverId: tool.serverId, name: tool.name, kind: tool.kind },
      body.args,
      null,
      body.projectId ?? null,
      // AER-036 / schema v2: NOTE WHAT IS DELIBERATELY ABSENT. There is no
      // `clientIp` here and `authzCheckRequestSchema` does not accept one,
      // because on this route `req.ip` is the PROXY's address and the proxy is
      // asking about a subject somewhere else entirely. Forwarding either value
      // would be the AER-036 mistake in a new field: an attribute that reads as
      // the subject's network location and is actually somebody else's. Absent
      // is correct, and a v2 policy's `context has clientIp` guard is what
      // decides what to do about it.
      body.principal
        ? {
            sessionOrigin: body.principal.sessionOrigin ?? null,
            mfaCompleted: body.principal.mfaCompleted ?? null,
          }
        : undefined,
      undefined,
      undefined,
      undefined,
      { actor: null }, // ADR-0188 S4: the person's own decision; agent paths decide with their delegation grant in the governed core
    );

    // What the decision was actually computed ON. A proxy that believes it is
    // sending arguments and is not would otherwise see only a stream of denies
    // with no way to tell a policy refusal from its own misconfiguration —
    // which is the single most likely way this integration gets misdeployed.
    // Names only, never values: this response crosses into a data plane.
    // AER-036: `principal` used to appear here whenever the KEY existed, so a
    // caller that sent `principal: {}` — or `{ sessionOrigin: null }` — was told
    // its principal context had been applied when the kernel had received
    // nothing but defaults. On the one field a proxy is most likely to get wrong,
    // that is a green light for a misconfiguration.
    //
    // It now appears only when a value actually arrived AND was accepted by the
    // closed vocabulary, and it is joined by `principal.asserted`: on THIS route
    // the origin is always the caller's claim rather than something this gateway
    // observed, and a response that does not distinguish the two invites a reader
    // to treat a proxy's configuration as evidence. The subject is believed here
    // for the same reason (ADR-0127 §3) — the difference is that the subject's
    // status is documented and this one was not.
    const principalApplied =
      body.principal !== undefined &&
      (body.principal.sessionOrigin != null || body.principal.mfaCompleted != null);
    const contextApplied = [
      body.args !== undefined ? "args" : null,
      body.projectId ? "projectId" : null,
      principalApplied ? "principal" : null,
      principalApplied ? "principal.asserted" : null,
    ].filter((x): x is string => x !== null);

    const mapped: AuthzDecision =
      decision.effect === "allow"
        ? "allow"
        : decision.effect === "require_approval"
          ? "approval_required"
          : "deny";

    await db.insert(auditLog).values({
      userId: body.userId,
      serverId: body.serverId,
      toolName: body.toolName,
      effect: decision.effect,
      ruleId: decision.ruleId,
      ruleChain: decision.ruleChain,
      reason: decision.reason,
      detail: { ...(advisoryDetail({
        ...calloutProvenance,
        contextApplied,
        // AER-036: the VALUE the decision ran on, not just that a field was
        // present. `contextApplied` is what crosses into a data plane and stays
        // names-only; the ledger is internal, and "which origin was this decided
        // under" is unanswerable afterwards without it — which is exactly the
        // question asked when a callout and a dispatch disagree.
        ...(principalApplied
          ? {
              assertedPrincipal: {
                sessionOrigin: body.principal?.sessionOrigin ?? null,
                mfaCompleted: body.principal?.mfaCompleted ?? null,
              },
            }
          : {}),
      })), receiptClass: "decision" },
    });

    // `reason` here is the RULE ID, not the prose. It is stable, it is enough
    // for a proxy to correlate with the ledger, and it names no person.
    return reply.status(200).send({ decision: mapped, reason: decision.ruleId, contextApplied });
  });

  app.post("/v1/evaluate", async (req, reply) => {
    const body = evaluateRequestSchema.parse(req.body);

    const [tool] = await db
      .select()
      .from(mcpTools)
      .where(and(eq(mcpTools.serverId, body.serverId), eq(mcpTools.name, body.toolName)));
    if (!tool) {
      return reply.status(404).send({ error: "unknown_tool" });
    }

    // Full governed evaluation, but decision-only: unlike the proxy path this
    // endpoint never creates queue entries or consumes approvals.
    const { decision: evaluated, matchedApprovalRuleIds } = await governedEvaluate(
      db,
      body.userId,
      body.serverId,
      { serverId: tool.serverId, name: tool.name, kind: tool.kind },
      undefined,
      null,
      // ADR-0019 A4 attribution: this preview endpoint names no project.
      null,
      // ADR-0040: the ADMIN's own session facts are NOT the subject's — this
      // endpoint previews a decision for `body.userId`, who may not be the
      // caller, so the principal's session attributes are honestly unknown
      // here. /v1/abac/simulate is where a hypothetical session can be named.
      undefined,
      undefined,
      undefined,
      undefined,
      { actor: null }, // ADR-0188 S4: the person's own decision; agent paths decide with their delegation grant in the governed core
    );
    // ADR-0186 A — the queue-time quorum and signature-mode check, run read-only:
    // a `require_approval` the queue would refuse (no pool can ever sign it)
    // previews as that same deny, so the preview and the gateway agree.
    const decision = await previewToolApprovalQueue(db, {
      callerUserId: body.userId,
      decision: evaluated,
      matchedApprovalRuleIds: matchedApprovalRuleIds ?? [],
      projectId: null,
      toolName: body.toolName,
    });

    // ADR-0127 — MARKED ADVISORY. This route answers "what would you decide"
    // and executes nothing, but it wrote an `allow` row indistinguishable from
    // a real one, and the kernel's rate limits are a count over exactly those
    // rows. So a preview spent the subject's budget on traffic that never ran,
    // and a preview followed by the real call counted twice. The row is still
    // written in full — a question asked about someone's entitlements is worth
    // recording — it is simply no longer counted as a thing that happened.
    await db.insert(auditLog).values({
      userId: body.userId,
      serverId: body.serverId,
      toolName: body.toolName,
      effect: decision.effect,
      ruleId: decision.ruleId,
      ruleChain: decision.ruleChain,
      reason: decision.reason,
      detail: { ...(advisoryDetail({ askedByUserId: req.authCtx.userId ?? null, via: "evaluate" })), receiptClass: "excluded" },
    });

    return decision;
  });

  app.get("/v1/rules/approvals", async () => ({
    rules: await db.select().from(approvalRules),
  }));
  app.get("/v1/rules/data-scopes", async () => ({
    rules: await db.select().from(dataScopeRules),
  }));
  app.get("/v1/rules/rate-limits", async () => ({
    rules: await db.select().from(rateLimits),
  }));

  // PILLAR 1 rule scoping: the discriminant is already validated by the shared
  // superRefine (mirrors the DB CHECK). `scopedRuleColumns` (rule-creates.ts)
  // nulls out every off-scope subject/server field so the row is clean and the
  // DB CHECK always passes. B8c: the approvals create itself moved to
  // `createApprovalRuleRow` so the copilot's `rule_to_approval` applier rides
  // the exact create this route performs — never a parallel insert.
  // ADR-0186 A: `quorum` (1–5) and `approverRoleId` ride beside the rule; a
  // pool that can never reach the quorum is 422 `quorum_unsatisfiable`.
  app.post("/v1/rules/approvals", async (req, reply) => {
    // ADR-0186 A: quorum and approverRoleId are part of the shared create schema
    const body = createApprovalRuleSchema.parse(req.body);
    // the satisfiability guard runs inside createApprovalRuleRow (every create)
    const row = await createApprovalRuleRow(db, body, { stepUp: approvalRuleStepUp(db, req) });
    return reply.status(201).send(row);
  });

  app.post("/v1/rules/data-scopes", async (req, reply) => {
    const body = createDataScopeRuleSchema.parse(req.body);
    const [row] = await db
      .insert(dataScopeRules)
      .values({
        ...scopedRuleColumns(body),
        toolName: body.toolName ?? null,
        argPath: body.argPath,
        allowedValues: body.allowedValues,
      })
      .returning();
    return reply.status(201).send(row);
  });

  app.post("/v1/rules/rate-limits", async (req, reply) => {
    const body = createRateLimitSchema.parse(req.body);
    const [row] = await db
      .insert(rateLimits)
      .values({
        ...scopedRuleColumns(body),
        toolName: body.toolName ?? null,
        maxCalls: body.maxCalls,
        windowSeconds: body.windowSeconds,
      })
      .returning();
    return reply.status(201).send(row);
  });

  // -------------------------------------------------------------------------
  // Batch B1 (ADR-0073 residual, ADR-0074's pattern) — the ordinary CRUD
  // UPDATE/DELETE surface for the three restriction-rule kinds. Until now the
  // surface was create + list only, plus the field-specific deploy-mode PATCH;
  // an admin could not edit a rule body or remove a rule through the API at
  // all (a rule only vanished when its subject cascaded away). Both routes are
  // honest about versioning from their first day:
  //
  //   PATCH  goes through `applyRuleEdit`, ADR-0074's one choke point — a
  //          versioned rule's enforcing edit MINTS + ACTIVATES a version in
  //          one transaction (so the 200 tells the truth about enforcement),
  //          an unversioned rule keeps the plain row write byte-identical to
  //          pre-ADR-0073 behaviour, an unresolvable artifact refuses with the
  //          remedy named, and a no-op mints nothing.
  //   DELETE goes through `deleteRuleArtifact` — the row is deleted, the
  //          version HISTORY is kept, and the active/canary pointers are
  //          demoted to 'retired' with an 'artifact_deleted' ledger entry, so
  //          no version is left claiming to enforce for an artifact that no
  //          longer exists (the tombstone ADR-0074 §5 scoped).
  // -------------------------------------------------------------------------
  const RULE_CRUD = {
    approvals: { artifactType: "approval_rule", schema: updateApprovalRuleSchema },
    "rate-limits": { artifactType: "rate_limit", schema: updateRateLimitSchema },
    "data-scopes": { artifactType: "data_scope_rule", schema: updateDataScopeRuleSchema },
  } as const;

  app.patch("/v1/rules/:kind/:ruleId", async (req, reply) => {
    const { kind, ruleId } = z
      .object({ kind: ruleKindParamSchema, ruleId: z.string().uuid() })
      .parse(req.params);
    const crud = RULE_CRUD[kind];
    // ADR-0073 §2's scope line, refused with the reason NAMED rather than as a
    // generic strict-parse error: the selection columns decide WHICH callers a
    // rule is loaded for, and rebinding a rule to a different subject is a NEW
    // rule, never an edit of an old one.
    const offending = Object.keys((req.body ?? {}) as Record<string, unknown>).filter(
      (k) => RULE_SELECTION_FIELDS.includes(k) || RULE_IDENTITY_FIELDS.includes(k),
    );
    if (offending.length > 0) {
      return reply.status(422).send({
        error: "selection_field_not_editable",
        detail:
          `'${offending.join("', '")}' selects WHICH callers this rule is loaded for (or is its identity); ` +
          `it is not part of what the rule does and cannot be edited. Create a new rule bound to the new ` +
          `subject (POST /v1/rules/${kind}) and delete this one instead.`,
      });
    }
    const patch = crud.schema.parse(req.body ?? {});
    // ADR-0186 A: an approval rule's edit is guarded inside applyRuleEdit (the
    // satisfiability check every approval-rule write runs); ADR-0180: an edit
    // that loosens dual control (a lower quorum, a wider pool) needs the
    // settings_relax step-up, asked inside the writer's lock
    const res = await applyRuleEdit(db, {
      stepUp: approvalRuleStepUp(db, req),
      artifactType: crud.artifactType,
      artifactId: ruleId,
      patch,
      actorUserId: req.authCtx.userId ?? null,
      label: `edited via PATCH /v1/rules/${kind}/:ruleId`,
      auditObjectType: "restriction_rule",
      auditRuleId: "rule-crud-edited",
      auditDetail: { phase: "rule-crud-edit", ruleKind: kind, patch },
    });
    if (isRuleEditRefusal(res)) {
      return reply.status(res.status).send({ error: res.error, detail: res.detail });
    }
    return reply.send({ ...res.row, versionMinted: res.mintedVersion, note: res.note });
  });

  app.delete("/v1/rules/:kind/:ruleId", async (req, reply) => {
    const { kind, ruleId } = z
      .object({ kind: ruleKindParamSchema, ruleId: z.string().uuid() })
      .parse(req.params);
    const res = await deleteRuleArtifact(db, {
      artifactType: RULE_CRUD[kind].artifactType,
      artifactId: ruleId,
      actorUserId: req.authCtx.userId ?? null,
      routeLabel: `DELETE /v1/rules/${kind}/:ruleId`,
      // ADR-0180 / B4S-05: removing any governance rule removes a restriction
      // (an approval requirement, a rate limit, a data scope): settings_relax
      stepUp: approvalRuleStepUp(db, req),
    });
    if (!res.ok) return reply.status(res.status).send({ error: res.error, detail: res.detail });
    return reply.send({
      deleted: true,
      versionsRetired: res.versionsRetired,
      versionCount: res.versionCount,
      note: res.note,
    });
  });

  // --- ADR-0022 approver delegation (admin-managed) -------------------------
  // A delegation is a WINDOW: while active, every PENDING approval naming
  // from_user ALSO appears in to_user's inbox and to_user may decide it — the
  // decision records the real decider plus an on-behalf-of audit row. The org
  // master switch (org_settings.approval_delegation_enabled) turns the whole
  // mechanism off for strict separation-of-duties orgs.

  app.post("/v1/delegations", async (req, reply) => {
    const body = createDelegationSchema.parse(req.body);
    const org = await loadOrgSettings(db);
    if (!org.approvalDelegationEnabled) {
      return reply.status(409).send({
        error: "delegation_disabled",
        detail: "approver delegation is disabled for this organization (org settings)",
      });
    }
    const named = await db
      .select({ id: users.id, disabledAt: users.disabledAt })
      .from(users)
      .where(inArray(users.id, [body.fromUserId, body.toUserId]));
    if (named.length !== 2) return reply.status(422).send({ error: "unknown_user" });
    // delegating TO a deactivated user creates an inbox no one can open
    const to = named.find((u) => u.id === body.toUserId);
    if (to?.disabledAt) {
      return reply.status(422).send({ error: "delegate_disabled", detail: "the delegate account is deactivated" });
    }
    // B4S-02 (owner principle): a delegation lets someone decide for an
    // approver — it needs a settings_relax step-up bound to who, for whom, when
    const delegationFacts = {
      values: {
        delegation: {
          fromUserId: body.fromUserId,
          toUserId: body.toUserId,
          startsAt: body.startsAt.toISOString(),
          endsAt: body.endsAt.toISOString(),
        },
      },
    };
    if (!(await requireStepUp(db, req, reply, { kind: "settings_relax", facts: delegationFacts })).ok) return reply;
    // ADR-0186 decision 26 (finding 37): the switch is re-read with the org row held
    // FOR SHARE while the link is inserted, so turning delegation off (which locks
    // that row FOR UPDATE and asks whether a link is live) and creating a link
    // serialise — neither decides on a state the other is about to change
    const row = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      const [orgNow] = await tx
        .select({ enabled: orgSettings.approvalDelegationEnabled })
        .from(orgSettings)
        .where(eq(orgSettings.id, ORG_SETTINGS_ID))
        .for("share");
      if (!orgNow?.enabled) return null;
      const [inserted] = await tx
        .insert(approvalDelegations)
        .values({
          fromUserId: body.fromUserId,
          toUserId: body.toUserId,
          startsAt: body.startsAt,
          endsAt: body.endsAt,
          reason: body.reason ?? null,
          createdBy: req.authCtx.userId,
        })
        .returning();
      return inserted ?? null;
    });
    if (!row) {
      return reply.status(409).send({
        error: "delegation_disabled",
        detail: "approver delegation is disabled for this organization (org settings)",
      });
    }
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "approval_delegation",
      objectId: row!.id,
      detail: {
        phase: "delegation-created",
        fromUserId: body.fromUserId,
        toUserId: body.toUserId,
        startsAt: body.startsAt,
        endsAt: body.endsAt,
        ...(body.reason ? { reason: body.reason } : {}),
      },
      effect: "allow",
      ruleId: "approval-delegation-created",
      ruleChain: [],
      reason: `approval delegation created (${body.startsAt.toISOString()} → ${body.endsAt.toISOString()})${body.reason ? `: ${body.reason}` : ""}`,
    });
    return reply.status(201).send(row);
  });

  // ADR-0226: with any of sort/dir/cursor/offset/count it answers the shared
  // list contract (delegations-list.ts) with a status filter; with none of
  // them, exactly the response below. Admin only, like the export.
  app.get("/v1/delegations/export.xlsx", async (req, reply) => {
    try {
      const q = req.query as Record<string, unknown>;
      const filters = delegationsFilterQuery.parse(filterParams(q));
      const ex = parseListExport(DELEGATIONS_LIST, q);
      await sendListExport(db, req, reply, DELEGATIONS_LIST, delegationsReader(db), delegationsWhere(filters), ex, filters);
      return reply;
    } catch (e) {
      return sendListError(reply, e);
    }
  });
  app.get("/v1/delegations", async (req, reply) => {
    if (wantsListContract(req.query)) {
      try {
        const q = req.query as Record<string, unknown>;
        const filters = delegationsFilterQuery.parse(filterParams(q));
        const page = parseListPage(DELEGATIONS_LIST, q);
        return await runListPage(db, DELEGATIONS_LIST, delegationsReader(db), delegationsWhere(filters), page);
      } catch (e) {
        return sendListError(reply, e);
      }
    }
    const rows = await db.select().from(approvalDelegations);
    const ids = [...new Set(rows.flatMap((r) => [r.fromUserId, r.toUserId]))];
    const userRows = ids.length
      ? await db
          .select({ id: users.id, displayName: users.displayName, email: users.email })
          .from(users)
          .where(inArray(users.id, ids))
      : [];
    const nameOf = new Map(userRows.map((u) => [u.id, u.displayName || u.email]));
    const now = Date.now();
    return {
      delegations: rows.map((r) => ({
        ...r,
        fromName: nameOf.get(r.fromUserId) ?? null,
        toName: nameOf.get(r.toUserId) ?? null,
        active: r.startsAt.getTime() <= now && now < r.endsAt.getTime(),
      })),
    };
  });

  app.delete("/v1/delegations/:delegationId", async (req, reply) => {
    const { delegationId } = z.object({ delegationId: z.string().uuid() }).parse(req.params);
    // ADR-0186 A (PR #198 round 5): ending a LIVE link can split one principal into two (a
    // higher distinct-approver count) — a settings_relax step-up bound to the link, decided
    // on the locked delegation row
    const out = await db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as Db;
      const [link] = await tx.select().from(approvalDelegations).where(eq(approvalDelegations.id, delegationId)).for("update");
      if (!link) return { status: 404, body: { error: "unknown_delegation" } } as const;
      const now = Date.now();
      if (link.startsAt.getTime() <= now && link.endsAt.getTime() > now) {
        const su = await checkStepUp(db, req, { kind: "settings_relax", facts: { values: { delegationEnded: delegationId } } });
        if (!su.ok) return { status: su.status, body: su.body } as const;
      }
      const rows = await tx.delete(approvalDelegations).where(eq(approvalDelegations.id, delegationId)).returning();
      return { rows } as const;
    });
    if (!out.rows) return reply.status(out.status!).send(out.body);
    const deleted = out.rows;
    if (deleted.length === 0) return reply.status(404).send({ error: "unknown_delegation" });
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "approval_delegation",
      objectId: delegationId,
      detail: { phase: "delegation-ended", fromUserId: deleted[0]!.fromUserId, toUserId: deleted[0]!.toUserId },
      effect: "allow",
      ruleId: "approval-delegation-ended",
      ruleChain: [],
      reason: "approval delegation ended by an admin",
    });
    return { removed: true };
  });

  // §6 Approvals Queue — one inbox for every paused call. Admins see all;
  // a non-admin sees exactly the approvals naming them as approver — PLUS,
  // while a delegation window to them is active (ADR-0022), the pending
  // approvals of their delegator(s), marked delegatedFrom.
  // §6 Approvals Queue — the visibility of one read, shared by the page, its
  // count and the Excel export (ADR-0226), so the three cannot disagree.
  const approvalsScope = async (
    req: FastifyRequest,
    { status, objectType, approverUserId, priority }: Omit<z.infer<typeof approvalsListQuery>, "order">,
  ) => {
    // B9b — THREE server-side filters, not one.
    //
    // The queue is fleet-wide and capped at 100 rows, which is what makes this
    // a correctness matter rather than a convenience: with one dimension, the
    // only way to find "the copilot proposals waiting on me" is to page through
    // everything, and the cap means the rows you want may not be in the
    // response at all. Every filter here narrows IN THE ENDPOINT, for the same
    // reason `status` does — the queue's materialization and visibility rules
    // (ADR-0022 delegation widening, ADR-0046 routing) run inside this handler,
    // so a client-side filter would be filtering a list the server already
    // decided you could see, one capped page at a time.
    //
    // `approverUserId` is a DISPLAY filter, never a widening: it is intersected
    // with `scopeCondition` below, so a non-admin filtering by somebody else's
    // id sees only the rows they could already see.
    //
    // `status` takes one status or a comma-separated list (`approved,denied`),
    // so the inbox's "Recently decided" card is its own server-filtered query
    // and never shares a capped page with the pending queue. `order` defaults to
    // newest first (the long-standing behaviour); the pending queue asks for
    // `asc`, because the oldest waiting decision is the one that matters most.
    // `total` and `hasMore` say how many rows the SAME filters and scope match,
    // so a capped page is never mistaken for the whole queue.
    // ADR-0022 delegation widening: a non-admin sees their own rows PLUS the
    // PENDING rows of anyone actively delegating to them (pending only — a
    // delegate covers live decisions, they don't inherit the archive).
    const me = req.authCtx.userId ?? "";
    const delegators = !req.authCtx.isAdmin && me ? await activeDelegatorsFor(db, me) : [];

    // ADR-0046 — THE LAZY HALF OF THE WORKBENCH, and the reason this queue does
    // not need a scheduler it does not have.
    //
    // Before the visibility query runs, every PENDING approval is materialized
    // against the routing rules and its SLA is evaluated. Two consequences:
    //   - a role/team-routed approval acquires its assignment, which is what
    //     makes it visible to that role's members below (a routed approval that
    //     only becomes visible after someone already saw it would be useless);
    //   - a breach that came due while nobody was looking is detected and
    //     escalated NOW, at the first read, with the deadlines recomputed from
    //     `requested_at` so the result is what a timer would have produced.
    //
    // Guarded by `routingActive`: with no enabled rule — the shipped state —
    // this whole block is one COUNT and the queue behaves exactly as it did
    // before migration 0058, writing nothing.
    //
    // REL-09: bounded to the rows a read could change (unassigned, or past a
    // warn/due mark their state does not yet reflect), oldest first, capped —
    // never the whole fleet's pending set per reader. See
    // pendingApprovalsNeedingAttention.
    const workbenchOn = await routingActive(db);
    if (workbenchOn) {
      // ADR-0234 batch 2: this is the SLA and routing sweep run on read (a deployment with no cron relies on it),
      // so it walks EVERY pending row, not the reader's: it runs under approval_maintenance as the principal. The
      // listing below is read back under the principal alone, so what the reader SEES is still RLS-bounded.
      const sweep = async () => {
        const needing = await pendingApprovalsNeedingAttention(db);
        await materializeAndEvaluate(db, needing, me || null);
      };
      const scope = currentRlsScope();
      await (scope?.kind === "principal"
        ? runWithRlsPrincipalStep({ userId: scope.userId }, "approval_maintenance", "approvals.lazy-sla-sweep", sweep)
        : sweep());
    }
    // ADR-0046 §1: routing decides WHOSE QUEUE a row shows in. A non-admin
    // therefore also sees the rows assigned (or escalated) to a role or team
    // they belong to — still not a widening of who may DECIDE, which the decide
    // path re-checks against `approverUserId` independently.
    const assignedIds = workbenchOn && !req.authCtx.isAdmin && me ? await assignedApprovalIdsFor(db, me) : [];
    // ADR-0168 amendment: a review-role row is in the queue of EVERY member of
    // the role (any of them may decide it) — never the proposer's — and stays
    // visible to whoever decided it.
    const myReviewRoles = !req.authCtx.isAdmin && me ? reviewRoleIdsFor(await loadReviewPolicy(db), me) : [];
    // ADR-0186 A: a tool-call approval is in the queue of every member of the
    // APPROVER ROLE snapshotted when it was queued, and (while pending) of their
    // active delegates — the people eligibilityOf lets decide it; never the
    // caller's own. It stays visible to whoever recorded a decision on it.
    const poolVisible = !req.authCtx.isAdmin && me ? await poolVisibilityCondition(db, me, delegators) : null;
    // decision 26 (finding 38): a correlated EXISTS in the capped query, never an id list
    const decidedByMe = !req.authCtx.isAdmin && me ? decidedByViewerCondition(me) : null;
    const scopeCondition = req.authCtx.isAdmin
      ? undefined
      : or(
          ...[
            eq(approvals.approverUserId, me),
            ...(delegators.length
              ? [and(inArray(approvals.approverUserId, delegators), eq(approvals.status, "pending"))]
              : []),
            ...(assignedIds.length ? [inArray(approvals.id, assignedIds)] : []),
            ...(myReviewRoles.length
              ? [and(inArray(approvals.reviewRoleId, myReviewRoles), sql`${approvals.userId} <> ${me}`)]
              : []),
            ...(me ? [and(sql`${approvals.reviewRoleId} IS NOT NULL`, eq(approvals.decidedBy, me))] : []),
            ...(poolVisible ? [poolVisible] : []),
            ...(decidedByMe ? [decidedByMe] : []),
          ],
        );
    const conditions = [
      status ? (status.length === 1 ? eq(approvals.status, status[0]!) : inArray(approvals.status, status)) : undefined,
      objectType ? eq(approvals.objectType, objectType) : undefined,
      // ANDed with `scopeCondition`, never substituted for it
      approverUserId ? eq(approvals.approverUserId, approverUserId) : undefined,
      // ADR-0342 slice 2: the assignment's priority, never a second copy on the approval row; a filter only narrows
      priority
        ? sql`coalesce((select aa.priority from approval_assignments aa where aa.approval_id = ${approvals.id}), 'normal') = ${priority}`
        : undefined,
      scopeCondition,
    ].filter((c) => c !== undefined);
    const listWhere = conditions.length > 0 ? and(...conditions) : undefined;
    return { listWhere, me, delegators };
  };
  /** each queue row with its names, labels, decisions and routing sidecar, as the queue shows it */
  const enrichApprovals = async (rows: Array<typeof approvals.$inferSelect>, me: string, delegators: string[]) => {
    // ADR-0186 A/B: each tool-call row's per-principal decisions (never the assertion)
    const toolCallRowIds = rows.filter((r) => isToolCallApproval(r)).map((r) => r.id);
    const decisionRows = toolCallRowIds.length
      ? await db
          .select()
          .from(approvalDecisions)
          .where(inArray(approvalDecisions.approvalId, toolCallRowIds))
          .orderBy(asc(approvalDecisions.decidedAt))
      : [];
    const decisionsByApproval = new Map<string, typeof decisionRows>();
    for (const d of decisionRows) {
      if (!d.approvalId) continue;
      decisionsByApproval.set(d.approvalId, [...(decisionsByApproval.get(d.approvalId) ?? []), d]);
    }
    // ADR-0186 decision 27 (finding 40): the queue's "N of quorum" is the SAME live
    // principal count the decide path and the execution recheck use
    // (`approvingPrincipals`: delegation-linked approvers count once, links as they are now)
    const principalCountFor = new Map<string, number>();
    for (const [approvalId, ds] of decisionsByApproval) {
      principalCountFor.set(approvalId, (await approvingPrincipals(db, ds)).length);
    }
    const assignmentRows = rows.length
      ? await db
          .select()
          .from(approvalAssignments)
          .where(
            inArray(
              approvalAssignments.approvalId,
              rows.map((r) => r.id),
            ),
          )
      : [];
    const assignmentFor = new Map(assignmentRows.map((a) => [a.approvalId, a]));
    // Display enrichment — purely additive to the row shape: names for the
    // requester/approver/decider and a label for the governed object, so the
    // inbox and queue can say WHO asked and WHAT is governed without the
    // admin-only user list.
    const ids = (xs: Array<string | null>) => [...new Set(xs.filter((x): x is string => x !== null))];
    // §9 context conflicts: the arbiter decides between two TEXTS, so their
    // inbox row must carry both sides — the retained conflicting revision and
    // the currently accepted one — not just an object label.
    const CONFLICT_PREFIX = "__context_conflict__:";
    const conflictItemIds = ids(
      rows.map((r) =>
        r.stageId?.startsWith(CONFLICT_PREFIX) ? r.stageId.slice(CONFLICT_PREFIX.length) : null,
      ),
    );
    const conflictItems = conflictItemIds.length
      ? await db
          .select()
          .from(projectContextItems)
          .where(inArray(projectContextItems.id, conflictItemIds))
      : [];
    const acceptedCounterparts = conflictItems.length
      ? await db
          .select()
          .from(projectContextItems)
          .where(
            and(
              inArray(projectContextItems.projectId, ids(conflictItems.map((i) => i.projectId))),
              inArray(projectContextItems.key, [...new Set(conflictItems.map((i) => i.key))]),
              eq(projectContextItems.accepted, true),
            ),
          )
      : [];
    const currentFor = (item: (typeof conflictItems)[number]) =>
      acceptedCounterparts
        .filter((c) => c.projectId === item.projectId && c.key === item.key && c.id !== item.id)
        .reduce<(typeof acceptedCounterparts)[number] | null>(
          (m, c) => (m === null || c.revision > m.revision ? c : m),
          null,
        );
    const conflictByItemId = new Map(conflictItems.map((i) => [i.id, i]));
    const userIds = ids(
      rows
        .flatMap((r) => [r.userId, r.approverUserId, r.decidedBy])
        .concat(conflictItems.map((i) => i.contributedByUserId))
        .concat(acceptedCounterparts.map((c) => c.contributedByUserId))
        .concat(decisionRows.flatMap((d) => [d.principalUserId, d.deciderUserId])),
    );
    const instanceIds = ids(rows.map((r) => r.instanceId));
    const runIds = ids(rows.map((r) => r.runId));
    const projectIds = ids(rows.map((r) => r.projectId));
    const approvalServerIds = ids(rows.map((r) => r.serverId));
    // ADR-0168: an intake sign-off row names the use case it decides, so the
    // reviewer can open the record (null for every other approval kind)
    const workflowInstanceIds = ids(rows.map((r) => (r.objectType === "workflow" ? r.instanceId : null)));
    const intakeUseCaseRows = workflowInstanceIds.length
      ? await db
          .select({ id: aiUseCases.id, instanceId: aiUseCases.workflowInstanceId })
          .from(aiUseCases)
          .where(inArray(aiUseCases.workflowInstanceId, workflowInstanceIds))
      : [];
    const useCaseForInstance = new Map(intakeUseCaseRows.map((u) => [u.instanceId, u.id]));
    const [userRows, instanceRows, runRows, projectRows, approvalServerRows, boundTargetFor] = await Promise.all([
      userIds.length
        ? db
            .select({ id: users.id, displayName: users.displayName, email: users.email })
            .from(users)
            .where(inArray(users.id, userIds))
        : [],
      instanceIds.length
        ? db
            .select({ id: workflowInstances.id, change: workflowInstances.change })
            .from(workflowInstances)
            .where(inArray(workflowInstances.id, instanceIds))
        : [],
      runIds.length
        ? db
            .select({ id: orchestrationRuns.id, name: orchestrationRuns.name })
            .from(orchestrationRuns)
            .where(inArray(orchestrationRuns.id, runIds))
        : [],
      projectIds.length
        ? db
            .select({ id: projects.id, name: projects.name })
            .from(projects)
            .where(inArray(projects.id, projectIds))
        : [],
      approvalServerIds.length
        ? db.select({ id: mcpServers.id, name: mcpServers.name }).from(mcpServers).where(inArray(mcpServers.id, approvalServerIds))
        : [],
      // AER-039 (ADR-0166): the target each MCP consent is BOUND to, from its
      // queue audit row — what the approver signs, not the server's live row
      boundTargetsForApprovals(
        db,
        rows.filter((r) => r.objectType === "mcp_tool" && r.contextDigest !== null).map((r) => r.id),
      ),
    ]);
    const nameOf = new Map(userRows.map((u) => [u.id, u.displayName || u.email]));
    const instanceLabel = new Map(
      instanceRows.map((i) => [i.id, (i.change as { description?: string } | null)?.description ?? null]),
    );
    const runLabel = new Map(runRows.map((r) => [r.id, r.name]));
    const projectLabel = new Map(projectRows.map((p) => [p.id, p.name]));
    const approvalServerLabel = new Map(approvalServerRows.map((s) => [s.id, s.name]));
    // ADR-0022 UX: infra_operation rows finally say WHAT they govern. Their
    // stageId sentinel carries the finding/ledger id — resolve it to the
    // resource plus a one-line finding/action summary, same enrichment
    // discipline as the workflow/run/project labels above.
    const REMEDIATION_PREFIX = "__infra_remediation__:";
    const ACTION_PREFIX = "__infra_action__:";
    const uuidOk = (s: string) => UUID_ANY_RE.test(s);
    const findingIds = ids(
      rows.map((r) =>
        r.stageId?.startsWith(REMEDIATION_PREFIX) && uuidOk(r.stageId.slice(REMEDIATION_PREFIX.length))
          ? r.stageId.slice(REMEDIATION_PREFIX.length)
          : null,
      ),
    );
    const actionRef = (stageId: string | null) => {
      if (!stageId?.startsWith(ACTION_PREFIX)) return null;
      const rest = stageId.slice(ACTION_PREFIX.length);
      const sep = rest.indexOf(":");
      if (sep < 0) return null;
      const ref = { action: rest.slice(0, sep), id: rest.slice(sep + 1) };
      return uuidOk(ref.id) ? ref : null;
    };
    const actionRefs = rows.map((r) => actionRef(r.stageId)).filter((x): x is { action: string; id: string } => x !== null);
    const certIds = ids(actionRefs.map((a) => (a.action === "cert_rotate" ? a.id : null)));
    const patchIds = ids(actionRefs.map((a) => (a.action === "patch_apply" ? a.id : null)));
    const backupIds = ids(actionRefs.map((a) => (a.action === "backup_restore" ? a.id : null)));
    const [findingRows, certRows, patchRows, backupRows] = await Promise.all([
      findingIds.length ? db.select().from(infraFindings).where(inArray(infraFindings.id, findingIds)) : [],
      certIds.length ? db.select().from(certInventory).where(inArray(certInventory.id, certIds)) : [],
      patchIds.length ? db.select().from(patchRecords).where(inArray(patchRecords.id, patchIds)) : [],
      backupIds.length ? db.select().from(backupRuns).where(inArray(backupRuns.id, backupIds)) : [],
    ]);
    const resourceIds = ids([
      ...findingRows.map((f) => f.resourceId),
      ...certRows.map((c) => c.resourceId),
      ...patchRows.map((p) => p.resourceId),
      ...backupRows.map((b) => b.resourceId),
    ]);
    const resourceRows = resourceIds.length
      ? await db
          .select({ id: infraResources.id, name: infraResources.name })
          .from(infraResources)
          .where(inArray(infraResources.id, resourceIds))
      : [];
    const resourceName = new Map(resourceRows.map((r) => [r.id, r.name]));
    const findingById = new Map(findingRows.map((f) => [f.id, f]));
    const certById = new Map(certRows.map((c) => [c.id, c]));
    const patchById = new Map(patchRows.map((p) => [p.id, p]));
    const backupById = new Map(backupRows.map((b) => [b.id, b]));
    const infraLabelFor = (stageId: string | null): string | null => {
      if (stageId?.startsWith(REMEDIATION_PREFIX)) {
        const f = findingById.get(stageId.slice(REMEDIATION_PREFIX.length));
        if (!f) return null;
        const summary = (f.detail as { summary?: string } | null)?.summary;
        return `${resourceName.get(f.resourceId) ?? "resource"} · ${f.kind} (${f.severity})${summary ? ` — ${summary}` : ""}`;
      }
      const ref = actionRef(stageId ?? null);
      if (!ref) return null;
      if (ref.action === "cert_rotate") {
        const c = certById.get(ref.id);
        return c ? `${resourceName.get(c.resourceId) ?? "resource"} · rotate cert ${c.commonName}` : null;
      }
      if (ref.action === "patch_apply") {
        const p = patchById.get(ref.id);
        return p ? `${resourceName.get(p.resourceId) ?? "resource"} · patch ${p.cve} (${p.severity})` : null;
      }
      if (ref.action === "backup_restore") {
        const b = backupById.get(ref.id);
        return b ? `${resourceName.get(b.resourceId) ?? "resource"} · restore ${b.kind} (${b.status})` : null;
      }
      return null;
    };
    // ADR-0045: an MRM sign-off row carries its card id in the same `stageId`
    // sentinel slot the infra/conflict rows use — no new column on `approvals`,
    // because MRM riding the ONE queue is the whole point.
    const MODEL_CARD_PREFIX = "__model_card__:";
    const modelCardIds = ids(
      rows.map((r) =>
        r.stageId?.startsWith(MODEL_CARD_PREFIX) && uuidOk(r.stageId.slice(MODEL_CARD_PREFIX.length))
          ? r.stageId.slice(MODEL_CARD_PREFIX.length)
          : null,
      ),
    );
    const modelCardRows = modelCardIds.length
      ? await db.select().from(modelCards).where(inArray(modelCards.id, modelCardIds))
      : [];
    const modelCardAgentIds = ids(modelCardRows.map((c) => c.agentId));
    const modelCardAgentRows = modelCardAgentIds.length
      ? await db
          .select({ id: agents.id, name: agents.name })
          .from(agents)
          .where(inArray(agents.id, modelCardAgentIds))
      : [];
    const modelCardAgentName = new Map(modelCardAgentRows.map((a) => [a.id, a.name]));
    const modelCardById = new Map(modelCardRows.map((c) => [c.id, c]));
    const modelCardLabelFor = (stageId: string | null): string | null => {
      if (!stageId?.startsWith(MODEL_CARD_PREFIX)) return null;
      const card = modelCardById.get(stageId.slice(MODEL_CARD_PREFIX.length));
      if (!card) return null;
      const subject = card.agentId
        ? (modelCardAgentName.get(card.agentId) ?? "agent")
        : "custom provider";
      return `model risk sign-off · ${subject} · ${card.intendedUse}`;
    };
    // ADR-0090: a certification item's queue row says WHOSE grant on WHAT it
    // reviews — same stageId-sentinel enrichment as the model-card rows.
    const certItemIds = ids(
      rows.map((r) =>
        r.stageId?.startsWith(GRANT_CERT_PREFIX) && uuidOk(r.stageId.slice(GRANT_CERT_PREFIX.length))
          ? r.stageId.slice(GRANT_CERT_PREFIX.length)
          : null,
      ),
    );
    const certItems = certItemIds.length
      ? await db
          .select({
            id: grantCertificationItems.id,
            holderLabel: grantCertificationItems.holderLabel,
            objectLabel: grantCertificationItems.objectLabel,
          })
          .from(grantCertificationItems)
          .where(inArray(grantCertificationItems.id, certItemIds))
      : [];
    const certItemById = new Map(certItems.map((i) => [i.id, i]));
    const grantCertLabelFor = (stageId: string | null): string | null => {
      if (!stageId?.startsWith(GRANT_CERT_PREFIX)) return null;
      const item = certItemById.get(stageId.slice(GRANT_CERT_PREFIX.length));
      return item ? `grant certification · ${item.holderLabel} · ${item.objectLabel}` : null;
    };
    // ADR-0091: an SoD override's queue row says whose mint despite which
    // rule — the request row precomputed the label at escalation time.
    const sodOverrideIds = ids(
      rows.map((r) =>
        r.stageId?.startsWith(SOD_OVERRIDE_PREFIX) && uuidOk(r.stageId.slice(SOD_OVERRIDE_PREFIX.length))
          ? r.stageId.slice(SOD_OVERRIDE_PREFIX.length)
          : null,
      ),
    );
    const sodOverrideRows = sodOverrideIds.length
      ? await db
          .select({ id: sodOverrideRequests.id, label: sodOverrideRequests.label })
          .from(sodOverrideRequests)
          .where(inArray(sodOverrideRequests.id, sodOverrideIds))
      : [];
    const sodOverrideById = new Map(sodOverrideRows.map((r) => [r.id, r.label]));
    // ADR-0159: a governance remediation's queue row names WHAT will change
    // (the proposal's title, e.g. "Assign an owner to X") — never the raw id
    const governanceRemediationIds = ids(
      rows.map((r) =>
        r.objectType === "remediation" &&
        r.stageId?.startsWith(GOVERNANCE_REMEDIATION_PREFIX) &&
        uuidOk(r.stageId.slice(GOVERNANCE_REMEDIATION_PREFIX.length))
          ? r.stageId.slice(GOVERNANCE_REMEDIATION_PREFIX.length)
          : null,
      ),
    );
    const governanceRemediationById = new Map(
      (governanceRemediationIds.length
        ? await db
            .select({ id: remediationProposals.id, title: remediationProposals.title })
            .from(remediationProposals)
            .where(inArray(remediationProposals.id, governanceRemediationIds))
        : []
      ).map((r) => [r.id, r.title]),
    );
    const governanceRemediationLabelFor = (stageId: string | null): string | null => {
      if (!stageId?.startsWith(GOVERNANCE_REMEDIATION_PREFIX)) return null;
      const title = governanceRemediationById.get(stageId.slice(GOVERNANCE_REMEDIATION_PREFIX.length));
      return title ?? null; // the SPA's stage label already says "Governance remediation"
    };
    // ADR-0208 (G7): "compliance profile 'tag' v3" for a version review
    const complianceVersionIds = ids(
      rows.map((r) =>
        r.objectType === "compliance_profile" && r.stageId?.startsWith(COMPLIANCE_VERSION_PREFIX)
          ? r.stageId.slice(COMPLIANCE_VERSION_PREFIX.length)
          : null,
      ),
    );
    const complianceVersionById = new Map(
      (complianceVersionIds.length
        ? await db
            .select({ id: configVersions.id, version: configVersions.version, tag: complianceProfiles.tag })
            .from(configVersions)
            .innerJoin(complianceProfiles, eq(complianceProfiles.id, configVersions.artifactId))
            .where(inArray(configVersions.id, complianceVersionIds))
        : []
      ).map((v) => [v.id, `compliance profile '${v.tag}' v${v.version}`]),
    );
    const complianceVersionLabelFor = (stageId: string | null): string | null =>
      stageId?.startsWith(COMPLIANCE_VERSION_PREFIX) ? (complianceVersionById.get(stageId.slice(COMPLIANCE_VERSION_PREFIX.length)) ?? null) : null;
    // ADR-0331: what an MCP server removal from endpoints asks the approver to approve
    const endpointAddonRemovalLabel = await endpointAddonRemovalApprovalLabels(
      db,
      rows.filter((r) => r.objectType === "endpoint_addon_removal").map((r) => r.stageId),
    );
    // ADR-0338: what a vendor agent control action asks the approver to approve
    // ADR-0337 §5 slice 3b: what a SaaS entitlement finding review asks the approver to decide
    const saasFindingReviewLabel = await saasFindingReviewApprovalLabels(
      db,
      rows.filter((r) => r.objectType === "saas_finding_review").map((r) => r.stageId),
    );
    const vendorAgentControlLabel = await vendorAgentControlApprovalLabels(
      db,
      rows.filter((r) => r.objectType === "vendor_agent_control").map((r) => r.stageId),
    );
    const vendorControlDelegatedLabel = await vendorControlDelegatedApprovalLabels(
      db,
      rows.filter((r) => r.objectType === "vendor_control_delegated").map((r) => r.stageId),
    );
    // ADR-0366: what a rogue-agent containment proposal asks the approver to approve
    const containmentLabel = await containmentApprovalLabels(
      db,
      rows.filter((r) => r.objectType === "agent_containment").map((r) => r.stageId),
    );
    const sodOverrideLabelFor = (stageId: string | null): string | null => {
      if (!stageId?.startsWith(SOD_OVERRIDE_PREFIX)) return null;
      return sodOverrideById.get(stageId.slice(SOD_OVERRIDE_PREFIX.length)) ?? null;
    };
    const delegatedFor = new Set(delegators);
    const contextConflictFor = (r: (typeof rows)[number]) => {
      if (!r.stageId?.startsWith(CONFLICT_PREFIX)) return {};
      const item = conflictByItemId.get(r.stageId.slice(CONFLICT_PREFIX.length));
      if (!item) return {};
      const current = currentFor(item);
      const side = (i: NonNullable<typeof current>) => ({
        revision: i.revision,
        baseRevision: i.baseRevision,
        content: i.content,
        byName: nameOf.get(i.contributedByUserId) ?? null,
        at: i.createdAt,
      });
      return {
        contextConflict: {
          key: item.key,
          conflicting: side(item),
          current: current ? side(current) : null,
        },
      };
    };
    return rows.map((r) => ({
      ...r,
      // ADR-0186 A/B (§4.9): the dual-control and signature view of a tool-call row
      ...(isToolCallApproval(r)
        ? (() => {
            const ds = decisionsByApproval.get(r.id) ?? [];
            const mine = ds.find((d) => d.deciderUserId === me) ?? null;
            return {
              approvalsCount: principalCountFor.get(r.id) ?? 0,
              myDecision: mine ? mine.decision : null,
              decisions: ds.map((d) => ({
                ...decisionView(d),
                principalName: d.principalUserId ? (nameOf.get(d.principalUserId) ?? null) : null,
                deciderName: d.deciderUserId ? (nameOf.get(d.deciderUserId) ?? null) : null,
              })),
            };
          })()
        : {}),
      serverName: r.serverId ? approvalServerLabel.get(r.serverId) ?? null : null,
      projectName: r.projectId ? projectLabel.get(r.projectId) ?? null : null,
      useCaseId:
        r.objectType === "workflow" && r.instanceId ? (useCaseForInstance.get(r.instanceId) ?? null) : null,
      // ADR-0168 amendment: the reviewer role this row is the required review of
      reviewRole: r.reviewRoleId ? { id: r.reviewRoleId, name: r.reviewRoleName } : null,
      // AER-039: host + posture + manifest digest only — never the URL
      ...(r.objectType === "mcp_tool" ? { boundTarget: boundTargetFor.get(r.id) ?? null } : {}),
      // Finding-6 separation-of-duties surface: the person who would sign
      // IS the user who triggered the governed action — the UI badges it,
      // deciding it requires a recorded reason. Three ways that happens,
      // matching the decide-time test in `decideOneApproval`:
      //   · the template named the requester as the approver outright;
      //   · it is ALREADY decided and the requester is who signed it —
      //     historical fact, so an admin or auditor reading the row back
      //     sees the badge too, not just the person who did it;
      //   · it is still pending and reached THIS viewer, who is the
      //     requester, through a delegation from the named approver.
      // The last one is viewer-relative on purpose: the same row is an
      // ordinary arm's-length gate in everyone else's inbox.
      selfReview:
        r.userId === r.approverUserId ||
        (r.decidedBy !== null && r.decidedBy === r.userId) ||
        (r.status === "pending" && r.userId === me && delegatedFor.has(r.approverUserId)),
      requestedByName: nameOf.get(r.userId) ?? null,
      approverName: nameOf.get(r.approverUserId) ?? null,
      decidedByName: r.decidedBy ? (nameOf.get(r.decidedBy) ?? null) : null,
      objectLabel:
        (r.instanceId ? instanceLabel.get(r.instanceId) : null) ??
        (r.runId ? runLabel.get(r.runId) : null) ??
        (r.projectId ? projectLabel.get(r.projectId) : null) ??
        (r.objectType === "infra_operation" ? infraLabelFor(r.stageId) : null) ??
        (r.objectType === "model_card" ? modelCardLabelFor(r.stageId) : null) ??
        (r.objectType === "fairness_breach" && r.stageId?.startsWith(FAIRNESS_BREACH_PREFIX) ? `fairness breach on run ${r.stageId.slice(FAIRNESS_BREACH_PREFIX.length)}` : null) ??
        (r.objectType === "grant_certification" ? grantCertLabelFor(r.stageId) : null) ??
        (r.objectType === "sod_override" ? sodOverrideLabelFor(r.stageId) : null) ??
        (r.objectType === "remediation" ? governanceRemediationLabelFor(r.stageId) : null) ??
        (r.objectType === "compliance_profile" ? complianceVersionLabelFor(r.stageId) : null) ??
        (r.objectType === "endpoint_addon_removal" && r.stageId ? (endpointAddonRemovalLabel.get(r.stageId) ?? null) : null) ??
        (r.objectType === "vendor_agent_control" && r.stageId ? (vendorAgentControlLabel.get(r.stageId) ?? null) : null) ??
        (r.objectType === "vendor_control_delegated" && r.stageId ? (vendorControlDelegatedLabel.get(r.stageId) ?? null) : null) ??
        (r.objectType === "saas_finding_review" && r.stageId ? (saasFindingReviewLabel.get(r.stageId) ?? null) : null) ??
        (r.objectType === "agent_containment" && r.stageId ? (containmentLabel.get(r.stageId) ?? null) : null) ??
        r.toolName ??
        null,
      // ADR-0022: this row reached the caller via an active delegation —
      // the UI badges it and the decide endpoint records on-behalf-of.
      ...(r.approverUserId !== me && delegatedFor.has(r.approverUserId)
        ? { delegatedFrom: nameOf.get(r.approverUserId) ?? r.approverUserId }
        : {}),
      // ADR-0046: the routing + SLA sidecar, purely additive. Absent when no
      // routing rule is enabled, so a pre-0058 client sees the identical shape.
      ...(assignmentFor.has(r.id)
        ? {
            assignment: (() => {
              const a = assignmentFor.get(r.id)!;
              return {
                assigneeKind: a.assigneeKind,
                assigneeId: a.assigneeId,
                ruleId: a.ruleId,
                quorum: a.quorum,
                claimedByUserId: a.claimedByUserId,
                priority: a.priority,
                claimable:
                  a.assigneeKind !== "user" && a.claimedByUserId === null && r.status === "pending",
                slaState: a.slaState,
                warnAt: a.warnAt,
                dueAt: a.dueAt,
                breachedAt: a.breachedAt,
                escalatedAt: a.escalatedAt,
                escalationAssigneeKind: a.escalationAssigneeKind,
                escalationAssigneeId: a.escalationAssigneeId,
              };
            })(),
          }
        : {}),
      ...contextConflictFor(r),
    }));
  };
  // ADR-0226: with any of sort/dir/cursor/offset/count the queue answers the
  // shared list contract (the same visibility and filters; `order` is the
  // legacy page's own and is refused there); with none of them, exactly the
  // capped, oldest- or newest-first page below. GET /v1/approvals/export.xlsx
  // is the Inbox list control's download: the same scope, filters and audit row.
  const approvalsFilterQuery = approvalsListQuery.omit({ order: true }).strict();
  const approvalsReader = (me: string, delegators: string[]): ListReader<ApprovalListRow> => ({
    fetch: async (q) => {
      const rows = await db
        .select({ a: approvals, _cursorAt: q.cursorAt })
        .from(approvals)
        .where(q.where)
        .orderBy(...q.orderBy)
        .limit(q.limit)
        .offset(q.offset);
      const enriched = await enrichApprovals(rows.map((r) => r.a), me, delegators);
      return enriched.map((r, i) => ({ ...r, _cursorAt: rows[i]!._cursorAt }));
    },
    countable: (where) => db.select({ one: sql`1` }).from(approvals).where(where),
    idOf: (r) => r.id,
  });
  // ADR-0226: the queue as an Excel file, read through approvalsScope (the
  // visibility a non-admin's page has, never wider) and audited before the first
  // byte by sendListExport (the list-export-xlsx row every list export writes).
  app.get("/v1/approvals/task-widget", async (req, reply) => {
    try {
      const q = req.query as Record<string, unknown>;
      const filters = approvalsFilterQuery.parse(filterParams(q));
      const page = parseListPage(APPROVALS_LIST, q);
      const { listWhere, me, delegators } = await approvalsScope(req, filters);
      const result = await runListPage(db, APPROVALS_LIST, approvalsReader(me, delegators), listWhere, page);
      return {
        ...result,
        contract: "approval-task-widget.v1",
        authentication: "existing-host-authentication",
        items: result.items.map((row) => taskWidgetItem(row, req.authCtx.isAdmin)),
      };
    } catch (e) {
      return sendListError(reply, e);
    }
  });
  app.get("/v1/approvals/export.xlsx", async (req, reply) => {
    try {
      const q = req.query as Record<string, unknown>;
      const filters = approvalsFilterQuery.parse(filterParams(q));
      const ex = parseListExport(APPROVALS_LIST, q);
      const { listWhere, me, delegators } = await approvalsScope(req, filters);
      await sendListExport(db, req, reply, APPROVALS_LIST, approvalsReader(me, delegators), listWhere, ex, filters);
      return reply;
    } catch (e) {
      return sendListError(reply, e);
    }
  });
  app.get("/v1/approvals", async (req, reply) => {
    if (wantsListContract(req.query)) {
      try {
        const q = req.query as Record<string, unknown>;
        const filters = approvalsFilterQuery.parse(filterParams(q));
        const page = parseListPage(APPROVALS_LIST, q);
        const { listWhere, me, delegators } = await approvalsScope(req, filters);
        return await runListPage(db, APPROVALS_LIST, approvalsReader(me, delegators), listWhere, page);
      } catch (e) {
        return sendListError(reply, e);
      }
    }
    const { status, objectType, approverUserId, priority, order } = approvalsListQuery.parse(req.query);
    const { listWhere, me, delegators } = await approvalsScope(req, { status, objectType, approverUserId, priority });
    // `id` breaks requested_at ties so the page boundary is stable in either order
    const [rows, [counted]] = await Promise.all([
      db
        .select()
        .from(approvals)
        .where(listWhere)
        .orderBy(
          ...(order === "asc"
            ? [asc(approvals.requestedAt), asc(approvals.id)]
            : [desc(approvals.requestedAt), desc(approvals.id)]),
        )
        .limit(APPROVALS_PAGE_LIMIT),
      db.select({ n: sql<number>`count(*)::int` }).from(approvals).where(listWhere),
    ]);
    const total = counted?.n ?? rows.length;
    return {
      approvals: await enrichApprovals(rows, me, delegators),
      total,
      hasMore: total > rows.length,
      limit: APPROVALS_PAGE_LIMIT,
    };
  });

  /**
   * ADR-0173 §1 / batch 2b — a builder agent's turn paused on an MCP tool or
   * connector-write approval RESUMES after the decision is final (approved ->
   * the identical call, which the governed path matches to this approval by
   * its argument digest; denied -> the model is told who denied it and why),
   * as the thread's person and AFTER THE RESPONSE, as tracked background work.
   * A failure is audited.
   */
  async function resumeBuilderStepsFor(
    d: Db,
    updated: typeof approvals.$inferSelect,
    binaryDecision: "approved" | "denied",
    deciderUserId: string,
  ): Promise<void> {
    const waiting = await builderStepsAwaitingApproval(d, updated.id);
    if (!waiting.length) return;
    // ADR-0234 batch 7a: the paused steps are the requester's, so the resumed turn runs as the requester
    scheduleBackgroundWork(d, () => runWithRlsPrincipal({ userId: updated.userId }, async () => {
      try {
        await resumeBuilderAfterApproval(d, opts.dataKey, updated, binaryDecision, deciderUserId);
      } catch (err) {
        await d.insert(auditLog).values({
          userId: deciderUserId,
          ...(updated.objectType === "connector_call"
            ? { objectType: "connector" as const, objectId: updated.connectorId }
            : updated.objectType === "model_call"
              ? { objectType: "agent" as const, objectId: updated.agentId }
              : { objectType: "mcp_tool" as const, objectId: null, serverId: updated.serverId, toolName: updated.toolName }),
          detail: { approvalId: updated.id, phase: "builder-resume", receiptClass: "excluded" },
          effect: "deny",
          ruleId: "builder-tool-step-resume-failed",
          ruleChain: [],
          reason: `the builder turn waiting on approval ${updated.id} could not resume: ${
            errMessage(err instanceof Error && err.cause instanceof Error ? err.cause : err)
          }`
            .replace(/\s+/g, " ")
            .slice(0, 1000),
        });
      }
    }), app.log);
  }

  /**
   * THE ONE DECIDE PATH (ADR-0046).
   *
   * Extracted from the route handler so that the BULK endpoint can call the
   * exact same function rather than reimplementing "approve an approval".
   * Every guard below — bootstrap-cannot-decide, unknown, superseded,
   * not-the-named-approver, the ADR-0022 delegation widening, the admin
   * override with its required reason, the self-review reason, the single
   * transaction with its downstream workflow/run/project/infra/model-card
   * hooks, the post-commit execution and the PM mirror — therefore applies
   * IDENTICALLY to a bulk item and to a single decision.
   *
   * This is the property ADR-0046 §4 turns on: a bulk action is N recorded
   * decisions through one path, never one opaque event on a shortcut path. If
   * a future change adds a check here, bulk inherits it for free; there is no
   * second place to remember.
   */
  /**
   * ADR-0189 R25 item 6: a decision refused because its sign-off cannot take its
   * signed AI BOM snapshot (409 `bom_signing_unavailable`, or 503 for an unusable
   * key) throws `AiBomError` from inside the decision's transaction, which has
   * rolled back. Every channel gets that refusal as an ordinary `{ ok: false }`
   * outcome rather than an exception: a bulk decision keeps deciding the other
   * items, and a chat decision writes its refusal audit row.
   */
  /** ADR-0356 PR 2: after a sign-off decision, write a PM-triggered instance's progress back (post-commit; never fails
   * the decision — a failure is logged and the scheduler sweep retries it) */
  async function pmWriteBackAfterDecide(instanceId: string): Promise<void> {
    await syncPmWriteBacks(db, opts.dataKey, instanceId).catch((err: unknown) =>
      app.log.warn({ instanceId, err }, "PM write-back after a sign-off decision failed; the sweep retries it"));
  }
  async function decideOneApproval(input: Parameters<typeof decideOneApprovalUnguarded>[0]): ReturnType<typeof decideOneApprovalUnguarded> {
    // ADR-0234 batch 2: the decision is authorized by the gateway's own decision logic below (named approver,
    // approver role, ADR-0168 review role, delegation, quorum, separation of duties), and a review-role member is not
    // a participant the 0272 predicate can express (the membership lives in configuration until batch 4). So the
    // step runs as the principal AND under approval_maintenance: the principal still sees what it sees elsewhere, the
    // approval rows are open to the step, and a third user still gets the gateway's 403, not an existence-hiding 404.
    const scope = currentRlsScope();
    const run = () => decideOneApprovalUnguarded(input);
    try {
      return await (scope?.kind === "principal"
        ? runWithRlsPrincipalStep({ userId: scope.userId }, "approval_maintenance", "approvals.decide", run)
        : run());
    } catch (err) {
      if (!(err instanceof AiBomError)) throw err;
      return { ok: false as const, status: err.status, body: { ...(err.extra ?? {}), error: err.code, detail: err.message } };
    }
  }

  async function decideOneApprovalUnguarded(input: {
    approvalId: string;
    deciderUserId: string | null;
    isAdmin: boolean;
    body: z.infer<typeof decideApprovalWithMeasuredSchema>;
    /** ADR-0186 B: the passkey signature of a tool-call decision (the portal route only) */
    passkey?: { challengeId: string; response: Record<string, unknown> } | undefined;
    /** ADR-0186 A/B: the request (who signs, which session), and how the decision arrived */
    req?: FastifyRequest | undefined;
    channel?: "http" | "chat" | "bulk";
  }): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false; status: number; body: Record<string, unknown> }> {
    const fail = (status: number, payload: Record<string, unknown>) =>
      ({ ok: false as const, status, body: payload });
    // The decider is the authenticated identity — a body-supplied id would be
    // trivially spoofable. The bootstrap token has no identity and cannot decide.
    const deciderUserId = input.deciderUserId;
    if (!deciderUserId) return fail(403, { error: "bootstrap_cannot_decide" });
    const { approvalId, isAdmin } = input;
    const body = input.body;

    let [row] = await db.select().from(approvals).where(eq(approvals.id, approvalId));
    if (!row) return fail(404, { error: "unknown_approval" });
    // ADR-0168 amendment: a single-approver row on an intake sign-off whose
    // tier the review policy routes to roles is replaced by the round's role
    // rows BEFORE anyone can decide it — this closes the moment between the
    // kernel writing the template's rows and the use-case sync replacing them.
    // Without a policy routing any tier, nothing here runs a write.
    if (row.objectType === "workflow" && row.status === "pending" && row.reviewRoleId === null && row.instanceId) {
      const policy = await loadReviewPolicy(db);
      if (policy && Object.values(policy.tiers).some((t) => (t?.roleIds.length ?? 0) > 0)) {
        // ADR-0170 §8: this sync runs BEFORE the caller is authorized, so
        // what it writes is attributed to the system (null), never to a
        // caller who may yet be refused.
        // ADR-0189 R25: this sync committed on its own, so any sign-off it owes runs now
        await runAiBomSignoffs(db, [await syncUseCaseForInstance(db, row.instanceId, null)], app.log);
        [row] = await db.select().from(approvals).where(eq(approvals.id, approvalId));
        if (!row) return fail(404, { error: "unknown_approval" });
      }
    }
    // ADR-0046: the OTHER lazy evaluation point. Deciding an approval that came
    // due while nobody was looking must still record the breach — otherwise a
    // queue that is only ever touched by a decision would never register one.
    // Evaluating BEFORE the decision is deliberate: the breach is a fact about
    // the wait, and it happened whether or not the decision now clears it.
    if (row.status === "pending" && (await routingActive(db))) {
      const assignment = await ensureAssignment(db, row, deciderUserId);
      if (assignment) await evaluateAssignmentSla(db, row, assignment);
    }
    // A superseded gate is dead, not decidable: its node was reassigned or
    // retried, its run turned terminal, or a newer artifact re-opened the
    // stage. Refuse loudly instead of accepting a decision about nothing.
    if (row.status === "superseded") {
      return fail(409, {
        error: "approval_superseded",
        detail: "this approval was superseded (its node, run, or stage moved on) and can no longer be decided",
      });
    }
    // ADR-0186 A/B — a TOOL-CALL approval is decided by dual control and
    // (strict default) a passkey signature over the exact call: the eligible
    // pool (named approver + approver-role members, never the caller, a
    // delegator and their delegate once), any deny vetoes, approval at the
    // quorum under the row lock. No admin override: an admin outside the pool
    // is not an approver of someone's tool call. Intake-only outcomes are
    // refused by name exactly as below.
    if (isToolCallApproval(row)) {
      if (body.decision === "returned") {
        return fail(422, {
          error: "returned_only_on_intake_approval",
          detail: "send back for information applies to an AI use-case intake sign-off only",
        });
      }
      if ((body.conditions ?? []).length > 0) {
        return fail(422, {
          error: "conditions_only_on_intake_approval",
          detail: "conditions are imposed only by APPROVING an AI use-case intake sign-off",
        });
      }
      if (body.acceptRisks) {
        return fail(422, {
          error: "risk_acceptance_only_on_intake_approval",
          detail: "risk is accepted only by APPROVING an AI use-case intake sign-off",
        });
      }
      const decided = await decideToolCallApproval(db, {
        row,
        deciderUserId,
        decision: body.decision === "approved" ? "approved" : "denied",
        reason: body.reason?.trim() ? body.reason : null,
        passkey: input.passkey,
        req: input.req,
        channel: input.channel ?? "http",
      });
      if (!decided.ok) return fail(decided.status, decided.body);
      let pmMirror: Awaited<ReturnType<typeof mirrorApprovalDecision>> | null = null;
      if (decided.finalized) {
        const finalDecision = decided.finalized.status === "approved" ? "approved" : "denied";
        await resumeBuilderStepsFor(db, decided.finalized, finalDecision, deciderUserId);
        pmMirror = await mirrorApprovalDecision(db, opts.dataKey, decided.finalized, deciderUserId);
        if (decided.finalized.instanceId) await pmWriteBackAfterDecide(decided.finalized.instanceId);
      }
      return { ok: true as const, body: { ...decided.body, ...(pmMirror ? { pmMirror } : {}) } };
    }
    // ADR-0195 A4: a stage owed to an admin OTHER than the initiator (`admin_not_initiator`) is never decided by
    // the initiator, by any route: as a named approver, a delegate or an admin override. Keyed on the DECIDER.
    if (row.objectType === "workflow" && row.instanceId) {
      const [owner] = await db
        .select({ initiatorUserId: workflowInstances.initiatorUserId, definition: workflowInstances.definition })
        .from(workflowInstances)
        .where(eq(workflowInstances.id, row.instanceId));
      if (
        owner &&
        stageExcludesInitiator(owner.definition as WorkflowDefinition, row.stageId) &&
        (deciderUserId === owner.initiatorUserId || deciderUserId === row.userId)
      ) {
        return fail(403, {
          error: "initiator_cannot_sign_off",
          detail: "this sign-off must be decided by an admin other than the person who started the workflow",
        });
      }
    }
    // Only the rule's named approver may decide (§3) — with two sanctioned
    // widenings: (a) ADR-0022 delegation — an ACTIVE delegation window from
    // the named approver lets the delegate decide, recorded as the real
    // decider acting on-behalf-of; (b) an org ADMIN may decide in the
    // approver's place to unblock a stuck queue, but only with a recorded
    // reason, audit-marked as the override it is.
    // ADR-0168 amendment — A REVIEW ROLE ROW: any member of the role decides
    // it as its named approver (membership read live from the policy), and the
    // PROPOSER never may — not as a member, a delegate or an admin override.
    //
    // ADR-0170 §2 — on a review role row, being the row's STORED approver is
    // not a decision right: routing, claims, SLA reassignment or a member
    // later removed from the role would otherwise decide without live
    // membership. Only a live member decides; a delegation is honoured only
    // from a delegator who is a live member and not the proposer; anyone
    // else is an admin override (admin + reason) or refused.
    let roleMember = false;
    let delegation: Awaited<ReturnType<typeof activeDelegationFrom>> = null;
    let adminOverride: boolean;
    if (row.reviewRoleId !== null) {
      const reviewed = await useCaseForIntakeApproval(db, row);
      const proposerIds = new Set([row.userId, ...(reviewed ? [reviewed.ownerUserId] : [])]);
      if (proposerIds.has(deciderUserId)) {
        return fail(403, {
          error: "proposer_cannot_review",
          detail: "the proposer of a use case can never decide one of its required reviews",
        });
      }
      const reviewPolicy = await loadReviewPolicy(db);
      roleMember = isReviewRoleMember(reviewPolicy, row.reviewRoleId, deciderUserId);
      if (
        !roleMember &&
        row.approverUserId !== deciderUserId &&
        !proposerIds.has(row.approverUserId) &&
        isReviewRoleMember(reviewPolicy, row.reviewRoleId, row.approverUserId)
      ) {
        delegation = await activeDelegationFrom(db, row.approverUserId, deciderUserId);
      }
      adminOverride = !roleMember && !delegation;
    } else {
      delegation =
        row.approverUserId !== deciderUserId
          ? await activeDelegationFrom(db, row.approverUserId, deciderUserId)
          : null;
      adminOverride = row.approverUserId !== deciderUserId && !delegation;
    }
    if (adminOverride) {
      if (!isAdmin) {
        return fail(403, { error: "not_the_named_approver" });
      }
      if (!body.reason?.trim()) {
        return fail(422, {
          error: "override_reason_required",
          detail: "an admin deciding in place of the named approver must record a reason",
        });
      }
    }
    // ADR-0168 — the two new outcomes, refused BY NAME before anything is
    // written. Both exist only on an INTAKE SIGN-OFF (a workflow gate on the
    // instance that governs an AI use case): "send back for information"
    // needs a questionnaire to go back to, and a condition needs a use case
    // to bind to and a deploy gate to enforce it. A body of approved/denied
    // with no conditions never reaches the lookup — byte-identical to before.
    const conditionInputs = body.conditions ?? [];
    const acceptRisks = body.acceptRisks ?? null;
    const intakeUseCase =
      body.decision === "returned" || conditionInputs.length > 0 || acceptRisks
        ? await useCaseForIntakeApproval(db, row)
        : null;
    // ADR-0168 amendment — risk acceptance rides an APPROVING intake review,
    // by a risk acceptor, for this use case's own live risks; refused by name.
    if (acceptRisks) {
      if (body.decision !== "approved" || !intakeUseCase) {
        return fail(422, {
          error: "risk_acceptance_only_on_intake_approval",
          detail: "risk is accepted only by APPROVING an AI use-case intake sign-off",
        });
      }
      // ADR-0170 §8: accepting risk on one's own use case is not an
      // arm's-length acceptance — the owner and the intake initiator are
      // refused whatever else they are (acceptor, approver, admin).
      if (deciderUserId === intakeUseCase.ownerUserId || deciderUserId === row.userId) {
        return fail(403, {
          error: "proposer_cannot_accept_risk",
          detail: "the proposer of a use case cannot accept risks on it; another risk acceptor must",
        });
      }
      const refusal = await precheckRiskAcceptance(db, intakeUseCase, deciderUserId, acceptRisks.riskIds);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    if (body.decision === "returned") {
      if (!intakeUseCase) {
        return fail(422, {
          error: "returned_only_on_intake_approval",
          detail: "send back for information applies to an AI use-case intake sign-off only",
        });
      }
      if (!body.reason?.trim()) {
        return fail(422, {
          error: "return_reason_required",
          detail: "sending a use case back for information requires a reason saying what is needed",
        });
      }
    }
    if (conditionInputs.length > 0) {
      if (body.decision !== "approved" || !intakeUseCase) {
        return fail(422, {
          error: "conditions_only_on_intake_approval",
          detail: "conditions are imposed only by APPROVING an AI use-case intake sign-off",
        });
      }
      // ADR-0180 A2: a MEASURED condition's params must fit its metric (a
      // guardrail-mode condition names its detector, a pack condition its
      // framework and control); refused by name, before anything is written.
      const paramIssues = conditionInputs.flatMap((c, i) => {
        if (c.kind === "manual") return [];
        const checked = validateMetricParams(c.metric, c.params);
        return checked.ok ? [] : checked.issues.map((issue) => ({ ...issue, path: ["conditions", i, ...issue.path] }));
      });
      if (paramIssues.length > 0) {
        return fail(422, {
          error: "invalid_conditions",
          issues: paramIssues,
          detail: "a measured condition's params do not fit its metric",
        });
      }
      const ownerIds = [
        ...new Set(conditionInputs.map((c) => c.ownerUserId).filter((x): x is string => !!x)),
      ];
      if (ownerIds.length > 0) {
        const found = await db
          .select({ id: users.id, disabledAt: users.disabledAt })
          .from(users)
          .where(inArray(users.id, ownerIds));
        if (found.length !== ownerIds.length) {
          return fail(422, {
            error: "unknown_condition_owner",
            detail: "every condition ownerUserId must name an existing user",
          });
        }
        // ADR-0170 §8: a deactivated user can never close the condition
        const deactivated = found.filter((u) => u.disabledAt !== null).map((u) => u.id);
        if (deactivated.length > 0) {
          return fail(422, {
            error: "user_deactivated",
            field: "conditions.ownerUserId",
            userIds: deactivated,
            detail: "a condition owner must be an active user; this user has been deactivated",
          });
        }
      }
    }
    // Every kind below the intake sign-off decides approve-or-deny only;
    // `returned` was refused above for anything that is not an intake gate.
    const binaryDecision: "approved" | "denied" = body.decision === "approved" ? "approved" : "denied";
    // ADR-0090 — grant certification guards, refused BY NAME before anything
    // is written: `campaign_expired` (a past-due campaign's undecided items
    // stay undecided forever — expiry is a visible posture fact, never a
    // late decision) and `cannot_certify_own_grant` (keyed on the DECIDER,
    // so a holder cannot reach their own item through delegation or the
    // admin override above — attesting one's own access is not a review).
    // Sitting in the one decide path means bulk and ChatOps inherit both.
    if (row.objectType === "grant_certification") {
      const refusal = await precheckGrantCertificationDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0091 — SoD override guards, refused BY NAME before anything is
    // written: `cannot_approve_own_sod_override` (keyed on the DECIDER, so
    // the requester cannot reach their own escalation through delegation or
    // the admin override above — signing one's own override is not an
    // arm's-length review) and, on approve, a re-check that no OTHER enabled
    // rule now conflicts with the stored mint (this override names ONE rule;
    // a second conflict needs its own escalation). Sitting in the one decide
    // path means bulk and ChatOps inherit both.
    if (row.objectType === "sod_override") {
      const refusal = await precheckSodOverrideDecision(db, row, deciderUserId, binaryDecision);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0159 — `cannot_approve_own_remediation`, keyed on the DECIDER so the
    // proposer cannot reach their own change through delegation or override.
    if (row.objectType === "remediation") {
      const refusal = await precheckRemediationDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0331 — an MCP server removal from endpoints: never the requester, only an admin in the pool (no override),
    // the dial `normal` to approve, and an `approval_decide` step-up bound to {approvalId, decision, argumentsDigest}
    if (row.objectType === "endpoint_addon_removal") {
      const refusal = await precheckEndpointAddonRemovalDecision(db, row, deciderUserId, binaryDecision, input.req);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0338 — a vendor agent control action: never the requester, only an admin in the pool (no override), and an
    // `approval_decide` step-up bound to {approvalId, decision, argumentsDigest}
    if (row.objectType === "vendor_agent_control") {
      const refusal = await precheckVendorAgentControlDecision(db, row, deciderUserId, binaryDecision, input.req);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0338 slice 1c — a delegated vendor control credential: the same four-eyes rule (never the admin who signed
    // in, only an admin in the pool, no override, an `approval_decide` step-up bound to the digest)
    if (row.objectType === "vendor_control_delegated") {
      const refusal = await precheckVendorControlDelegatedDecision(db, row, deciderUserId, binaryDecision, input.req);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0337 §5 slice 3b — a SaaS entitlement finding review: never its requester, only an admin in the pool (no
    // override), and the approval must still bind the review as raised. Nothing executes on either decision.
    if (row.objectType === "saas_finding_review") {
      const refusal = await precheckSaasFindingReviewDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0366 — a rogue-agent containment or its release: only an active administrator decides, never the agent's
    // steward nor the release's requester, with an MFA `approval_decide` step-up (owner decision 2026-11-21)
    if (row.objectType === "agent_containment") {
      const refusal = await precheckContainmentDecision(db, row, deciderUserId, binaryDecision, input.req);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0173 batch 2b — `cannot_approve_own_prompt_commit`, keyed on the
    // DECIDER so the commit's author cannot reach its promotion through
    // delegation or the admin override above.
    if (row.objectType === "prompt_promotion") {
      const refusal = await precheckPromptPromotionDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0208 (G7) — `cannot_approve_own_compliance_profile_change`, keyed on the DECIDER so the author of a
    // profile change cannot reach its review through delegation or the admin override above.
    if (row.objectType === "compliance_profile") {
      const refusal = await precheckComplianceProfileDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0341 follow-up — `cannot_approve_own_fragment_version`, keyed on the DECIDER so a sub-process version's
    // proposer cannot reach its review through delegation or the admin override above.
    if (row.objectType === "workflow_fragment") {
      const refusal = await precheckFragmentDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0361 slice 3 — `cannot_approve_own_ai_saas_remediation` (keyed on the DECIDER, so the requester cannot reach
    // their own deletion through delegation or the admin override above) and a fresh `approval_decide` step-up on
    // every decision, so an API key, a chat tap or a bulk decide cannot decide a conversation deletion.
    if (row.objectType === "ai_saas_remediation") {
      const refusal = await precheckAiSaasRemediationDecision(db, row, deciderUserId, binaryDecision, input.req, input.channel);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0363 slice 2 — `cannot_approve_own_classifier`, keyed on the DECIDER like the profile check above.
    if (row.objectType === "custom_classifier") {
      const refusal = await precheckCustomClassifierDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0364 — `cannot_approve_own_robot_version`, keyed on the DECIDER so a robot version's author cannot reach
    // its review through delegation or the admin override above.
    if (row.objectType === "robot_version") {
      const refusal = await precheckRobotVersionDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0327 addendum — `cannot_approve_own_decision_table`, keyed on the DECIDER (same reasoning as above).
    if (row.objectType === "decision_table") {
      const refusal = await precheckDecisionTableDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0327 slice 4a — `cannot_approve_own_rule_step_switch`, keyed on the DECIDER (same reasoning as above).
    if (row.objectType === "rule_step_switch") {
      const refusal = await precheckRuleStepSwitchDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0340 slice 3 — `cannot_approve_own_workflow_migration`, keyed on the DECIDER (same reasoning as above).
    if (row.objectType === "workflow_migration") {
      const refusal = await precheckWorkflowMigrationDecision(db, row, deciderUserId);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // ADR-0346 slice 3b — accepting a fairness breach is a risk acceptance: refused BY NAME without a written reason
    if (row.objectType === "fairness_breach") {
      const refusal = precheckFairnessBreachDecision(binaryDecision, body.reason);
      if (refusal) return fail(refusal.status, refusal.body);
    }
    // Separation-of-duties guard: the person deciding IS the person who
    // triggered the governed action. Still decidable (alternate-approver
    // routing is deliberately out of scope) but never silently — a recorded
    // reason is required and the audit row is stamped selfReview.
    //
    // Both disjuncts are load-bearing. The named-approver one is the shape a
    // template writes directly (`approvers: ["requesting_user"]`). The
    // DECIDER one closes the delegation route around it: an approver who
    // delegates to the requester hands them their own gate, and comparing
    // only requester-to-named-approver reads that as an arm's-length review.
    // Separation of duties is a property of who actually signed, so this
    // asks that question of the identity that actually signed.
    const selfReview = row.userId === row.approverUserId || row.userId === deciderUserId;
    if (selfReview && !body.reason?.trim()) {
      return fail(400, {
        error: "self_review_reason_required",
        detail: "this is a self-review (the approver is the requesting user); deciding it requires a recorded reason",
      });
    }

    // ONE transaction: the decision write and the run/workflow/project event
    // it causes commit or roll back together — a downstream invalid-state 409
    // can never leave a silently persisted decision behind. Post-commit
    // execution (git stages, nested-run completion) and the PM mirror run
    // only after the decision is durable.
    const outcome = await db.transaction(async (tx) => {
      // ADR-0170 §1 — each required review in a round is decided by a
      // DIFFERENT person: one person in two roles (or an admin overriding
      // twice) must not satisfy every review alone. Checked under the
      // instance lock — the same lock the sibling hold below and the review
      // round writer take — so two decisions by one person racing on two rows
      // of the round serialize and the second sees the first. Keyed on the
      // DECIDER, so it binds members, delegates and admin overrides alike.
      if (row.reviewRoleId !== null && row.instanceId) {
        await tx
          .select({ id: workflowInstances.id })
          .from(workflowInstances)
          .where(eq(workflowInstances.id, row.instanceId))
          .for("update");
        const [already] = await tx
          .select({ id: approvals.id, reviewRoleName: approvals.reviewRoleName })
          .from(approvals)
          .where(
            and(
              eq(approvals.instanceId, row.instanceId),
              eq(approvals.reviewRound, row.reviewRound ?? 0),
              ne(approvals.id, row.id),
              eq(approvals.decidedBy, deciderUserId),
              inArray(approvals.status, ["approved", "denied", "returned", "consumed"]),
            ),
          )
          .limit(1);
        if (already) {
          return {
            updated: null,
            postCommit: [],
            aiBomSignoffs: [],
            refusal: {
              error: "reviewer_already_decided_round",
              detail: `you already decided the ${already.reviewRoleName ?? "other"} review in this round; each required review must be decided by a different person`,
            },
          };
        }
      }
      // ADR-0187 decision 100 (PR #205 review round 15): an engine run's approval is decided under the
      // lock order every engine path keeps — the run row first, then the approval — so a cancel (or a
      // switch-off) holding the run cannot deadlock with this decision
      // CXR-CMP-001: a reclassification is decided under the project lock taken BEFORE the approval row (the
      // order every classification writer keeps), and only while it is the project's one live proposal
      if (row.objectType === "project" && row.stageId === RECLASSIFICATION_STAGE) {
        const unbound = await lockReclassificationForDecisionTx(tx as unknown as Db, row);
        if (unbound) return { updated: null, postCommit: [], aiBomSignoffs: [], refusal: unbound };
      }
      if (row.objectType === "engine_run") await lockEngineRunOfApprovalTx(tx as unknown as Parameters<typeof lockEngineRunOfApprovalTx>[0], row.id);
      const [updated] = await tx
        .update(approvals)
        .set({
          status: body.decision,
          decidedBy: deciderUserId,
          decidedAt: new Date(),
          decisionReason: body.reason ?? null,
        })
        .where(and(eq(approvals.id, approvalId), eq(approvals.status, "pending")))
        .returning();
      if (!updated) return { updated: null, postCommit: [], aiBomSignoffs: [], refusal: null };
      if (adminOverride) {
        await tx.insert(auditLog).values({
          userId: deciderUserId,
          objectType: updated.objectType,
          objectId: updated.instanceId ?? updated.runId ?? updated.projectId ?? null,
          serverId: updated.serverId,
          toolName: updated.toolName,
          detail: {
            approvalId: updated.id,
            adminOverride: true,
            namedApproverUserId: row.approverUserId,
            decision: body.decision,
            stageId: updated.stageId,
            receiptClass: "decision",
          },
          effect: body.decision === "approved" ? "allow" : "deny",
          ruleId: "approval-admin-override",
          ruleChain: [],
          reason: `admin decided in place of the named approver: ${body.reason}`,
        });
      }
      if (selfReview) {
        await tx.insert(auditLog).values({
          userId: deciderUserId,
          objectType: updated.objectType,
          objectId: updated.instanceId ?? updated.runId ?? updated.projectId ?? null,
          serverId: updated.serverId,
          toolName: updated.toolName,
          detail: {
            approvalId: updated.id,
            selfReview: true,
            decision: body.decision,
            stageId: updated.stageId,
            receiptClass: "decision",
          },
          effect: body.decision === "approved" ? "allow" : "deny",
          ruleId: "approval-self-review",
          ruleChain: [],
          reason: `self-review: the approver is the requesting user; decided with recorded reason: ${body.reason}`,
        });
      }
      // ADR-0022: a delegated decision audits BOTH sides — decidedBy already
      // records the REAL decider on the approval row; this row records that
      // it was on-behalf-of the named approver, under which delegation.
      if (delegation) {
        await tx.insert(auditLog).values({
          userId: deciderUserId,
          objectType: updated.objectType,
          objectId: updated.instanceId ?? updated.runId ?? updated.projectId ?? null,
          serverId: updated.serverId,
          toolName: updated.toolName,
          detail: {
            approvalId: updated.id,
            delegated: true,
            onBehalfOfUserId: row.approverUserId,
            delegationId: delegation.id,
            decision: body.decision,
            stageId: updated.stageId,
            receiptClass: "decision",
          },
          effect: body.decision === "approved" ? "allow" : "deny",
          ruleId: "approval-delegated-decision",
          ruleChain: [],
          reason: `decided on behalf of the named approver under an active delegation${delegation.reason ? ` (${delegation.reason})` : ""}`,
        });
      }
      // Post-commit steps, IN ORDER, each run once the decision is durable. A list, so
      // one hook's step never overwrites another's (ADR-0189 R25 item 5).
      const postCommit: Array<(d: Db) => Promise<unknown>> = [];
      const addPostCommit = (step: ((d: Db) => Promise<unknown>) | null | undefined) => {
        if (step) postCommit.push(step);
      };
      // ADR-0189 R25: the AI BOM snapshots this decision's sign-offs owe, taken after commit
      const aiBomSignoffs: AiBomSignoff[] = [];
      // Workflow sign-offs advance their instance through the same one inbox (§5).
      if (updated.objectType === "workflow") {
        // ADR-0168 amendment: each role of a review round is ONE REQUIRED
        // review. While a sibling role is still pending the stage holds —
        // whatever the org's quorum dial says. Checked under the instance
        // lock so two reviewers approving at once cannot both hold.
        let holdForSiblings = false;
        if (updated.reviewRoleId !== null && body.decision === "approved" && updated.instanceId) {
          await tx
            .select({ id: workflowInstances.id })
            .from(workflowInstances)
            .where(eq(workflowInstances.id, updated.instanceId))
            .for("update");
          const siblings = await tx
            .select({ id: approvals.id })
            .from(approvals)
            .where(
              and(
                eq(approvals.instanceId, updated.instanceId),
                eq(approvals.stageId, updated.stageId ?? ""),
                eq(approvals.status, "pending"),
              ),
            );
          holdForSiblings = siblings.length > 0;
        }
        addPostCommit(holdForSiblings
          ? null
          : await applyWorkflowApprovalDecision(tx, updated, body.decision, deciderUserId, opts.dataKey));
        // ADR-0080: if this instance governs an AI use case, its terminal
        // decision flips the use case (completed -> approved, denied ->
        // rejected) HERE, inside the decision's own transaction — so
        // "approval registers the use case" commits or rolls back with the
        // decision, and inherits every separation-of-duties guard above.
        // ADR-0168: a RETURNED intake sign-off parks the use case at
        // needs_info BEFORE the sync (which then leaves it there).
        if (body.decision === "returned" && intakeUseCase) {
          await markUseCaseReturned(
            tx as unknown as Db,
            intakeUseCase.id,
            updated.id,
            body.reason ?? "",
            deciderUserId,
          );
        }
        const useCaseSignoff = await syncUseCaseForInstance(tx as unknown as Db, updated.instanceId, deciderUserId);
        if (useCaseSignoff) aiBomSignoffs.push(useCaseSignoff);
        // ADR-0168: conditions commit or roll back WITH the approval.
        // ADR-0180 A2: a measured condition carries its metric spec (stored
        // kind `metric`/`test_class`/`autonomy_floor`); with no due date it is
        // due one full window after the decision.
        if (body.decision === "approved" && intakeUseCase && conditionInputs.length > 0) {
          const decidedAt = new Date();
          await imposeUseCaseConditions(
            tx as unknown as Db,
            intakeUseCase,
            updated.id,
            conditionInputs.map((c) =>
              c.kind === "manual"
                ? {
                    text: c.text,
                    ownerUserId: c.ownerUserId,
                    dueAt: conditionDueInstant(c.dueAt),
                    blocking: c.blocking,
                  }
                : {
                    text: c.text,
                    ownerUserId: c.ownerUserId,
                    dueAt: c.dueAt
                      ? conditionDueInstant(c.dueAt)
                      : new Date(decidedAt.getTime() + c.windowDays * 86_400_000),
                    blocking: c.blocking,
                    measured: {
                      kind: c.kind,
                      metric: c.metric,
                      params: c.params,
                      operator: c.operator,
                      threshold: c.threshold,
                      windowDays: c.windowDays,
                      minSamples: c.minSamples,
                      cadence: c.cadence,
                      onBreach: c.onBreach,
                    },
                  },
            ),
            deciderUserId,
          );
        }
        // ADR-0168 amendment: accepted risks commit or roll back WITH the approval.
        if (body.decision === "approved" && intakeUseCase && acceptRisks) {
          await acceptUseCaseRisks(tx as unknown as Db, intakeUseCase, updated.id, acceptRisks, deciderUserId);
        }
        // ADR-0084: same discipline for a vendor whose ASSESSMENT this
        // instance governs — the terminal decision flips the vendor inside
        // the decision's own transaction. Approving records a sign-off on
        // the vendor's attested answers, never a verification of them.
        await syncVendorForInstance(tx as unknown as Db, updated.instanceId, deciderUserId);
      }
      // Orchestration escalations (§3): approve = another attempt, deny = abort.
      if (updated.objectType === "run") {
        addPostCommit(await applyRunApprovalDecision(tx, updated, binaryDecision, deciderUserId, opts.dataKey));
      }
      // ADR-0173 §1 / batch 2b: the builder resume after an MCP tool or
      // connector-write approval now runs in the tool-call branch above
      // (ADR-0186: those kinds are decided by dual control, never here).
      // Pillar 5 budget escalations + §9 context-conflict resolutions.
      if (updated.objectType === "project") {
        await applyProjectApprovalDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // Pillar 3 §8.2 governed remediations: approve -> provider.remediate +
      // finding 'remediated'; deny -> 'accepted_risk'. Both audited. SoD guards
      // (named-approver, admin-override-reason, self-review-reason) apply above.
      if (updated.objectType === "infra_operation") {
        await applyInfraApprovalDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0364: a reviewed robot version — approved = it becomes a tool on the first-party Robots MCP server (and
      // its definition pin is approved by this decision) only if its content still hashes to the approved digest and
      // its robot is active, else it is recorded rejected; denied = rejected.
      if (updated.objectType === "robot_version") {
        await applyRobotVersionDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0340 slice 3: an approved migration is re-planned under the instance lock and applied HERE, inside the
      // decision's transaction, or recorded stale; denied = nothing changes
      if (updated.objectType === "workflow_migration") {
        await applyWorkflowMigrationDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0208 (G7): a reviewed compliance-profile version — approved = it becomes the active version here, inside
      // the decision's transaction, only if its base version is still the active one (else recorded stale); running
      // workflow instances of the carrying projects get the additive changes only. Denied = nothing changes.
      // ADR-0341 follow-up: a sub-process version's state IS this approval row, so the decision only adds its audit
      if (updated.objectType === "workflow_fragment") {
        await applyFragmentDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0363 slice 2: a reviewed customer-classifier version is published (or rejected) inside the decision
      if (updated.objectType === "custom_classifier") {
        await applyCustomClassifierDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      if (updated.objectType === "compliance_profile") {
        await applyComplianceProfileDecision(
          tx as unknown as Db,
          updated,
          binaryDecision,
          deciderUserId,
          (d, projectId, oldRequired, by) => reapplyReclassificationToInFlight(d, projectId, [], by, oldRequired),
          requiredTemplateIdsFor,
        );
      }
      // ADR-0327 addendum: a reviewed decision-table version — approved = published, inside the decision's transaction,
      // only if the version it was proposed against is still the published one (else recorded stale). Denied = rejected.
      if (updated.objectType === "decision_table") {
        await applyDecisionTableDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0327 slice 4a: a reviewed switch of a rule-like step — approved = switched, inside the decision's transaction,
      // only while the suggestion is in shadow and its rule still matches the bound digest (else stale). Denied = rejected.
      if (updated.objectType === "rule_step_switch") {
        await applyRuleStepSwitchDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
        // slice 4d: the same queue item may switch a published decision table instead (each hook ignores the other's)
        await applyDecisionTableSwitchDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0045 MRM sign-offs: the risk acceptance is recorded on the model
      // card chain HERE, inside the one decide path, so it inherits every
      // separation-of-duties guard above (named approver, admin-override
      // reason, self-review reason, delegation) rather than inventing its own.
      // ADR-0346 slice 3b: the fairness breach review moves with its queue row, in the same transaction
      if (updated.objectType === "fairness_breach") {
        await applyFairnessBreachDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      if (updated.objectType === "model_card") {
        await applyModelCardApprovalDecision(
          tx as unknown as Db,
          updated,
          binaryDecision,
          deciderUserId,
          aiBomSignoffs,
        );
      }
      // ADR-0065 RegulAIt-LLM: an over-threshold training job. Same reasoning
      // as the MRM sign-off above — model training does not get a second
      // inbox, so the decision lands HERE, inside the one decide path, and
      // inherits every separation-of-duties guard it applies (named approver,
      // admin-override reason, self-review reason, delegation). The job's
      // actual START is the returned post-commit closure: training makes a
      // network call on a remote backend, and holding the approvals
      // transaction open across it would lock the one queue every other
      // governed action shares.
      // ADR-0187: a sensitive or over-threshold engine run waits here; approved =
      // queued for a runner, denied = not_run (a workflow-bound run then fails
      // its check, post-commit).
      if (updated.objectType === "engine_run") {
        addPostCommit(await applyEngineRunApprovalDecision(tx as unknown as Parameters<typeof applyEngineRunApprovalDecision>[0], updated, binaryDecision, deciderUserId));
      }
      if (updated.objectType === "training_job") {
        addPostCommit(await applyTrainingJobApprovalDecision(
          tx as unknown as Db,
          updated,
          binaryDecision,
          deciderUserId,
        ));
      }
      // ADR-0090 grant certification: approved = keep (attested), denied =
      // revoke — and the revoke EXECUTES the same per-kind grant removal the
      // admin delete endpoints use, HERE inside the decision's transaction,
      // so a decision can never commit as attested-but-unenforced. The last
      // decided item flips its campaign to completed in the same tx.
      if (updated.objectType === "grant_certification") {
        await applyGrantCertificationDecision(
          tx as unknown as Db,
          updated,
          binaryDecision,
          deciderUserId,
        );
      }
      // ADR-0091 SoD override: approved = the STORED refused mint executes
      // HERE, inside the decision's own transaction, with the overridden
      // rule recorded in the grant's audit detail (`sodOverride: {ruleId,
      // approvalId}`); denied = nothing minted, the request records the
      // denial. Never a second mint endpoint.
      if (updated.objectType === "sod_override") {
        await applySodOverrideDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0159 remediation: approved = the STORED kind+params execute HERE,
      // inside the decision's transaction; the monitor re-evaluates after
      // commit so a cleared condition resolves its alert straight away.
      // ADR-0331: approved = the targets are resolved again and written only if they still give the approved digest;
      // the approver's step-up is spent here, with those writes. Denied = nothing is ever sent.
      if (updated.objectType === "endpoint_addon_removal") {
        await applyEndpointAddonRemovalDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId, input.req);
      }
      // ADR-0338: approved = the action may be executed once by its requester; denied = nothing is ever sent. The
      // approver's step-up is spent here, with the move.
      if (updated.objectType === "vendor_agent_control") {
        await applyVendorAgentControlDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId, input.req);
      }
      // ADR-0338 slice 1c: approved = the held refresh token becomes the source's delegated control credential;
      // denied = the held token is destroyed. The approver's step-up is spent here, with the writes.
      if (updated.objectType === "vendor_control_delegated") {
        await applyVendorControlDelegatedDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId, input.req);
      }
      // ADR-0337 §5 slice 3b: approved = remediate in the vendor's console, denied = risk accepted; nothing is sent
      if (updated.objectType === "saas_finding_review") {
        await applySaasFindingReviewDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
      }
      // ADR-0366: a proposal approved = the agent is halted (ADR-0124's halt), denied = it keeps running; a release
      // approved = the containment's own halt is lifted, denied = it stays halted. The step-up is spent here.
      if (updated.objectType === "agent_containment") {
        await applyContainmentDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId, input.req);
      }
      // ADR-0361 slice 3 (#991 S3 [1]): the approver's digest-bound step-up is spent here, with the decision; the
      // deletion itself follows the approval when its requester next executes it
      if (updated.objectType === "ai_saas_remediation") {
        await applyAiSaasRemediationDecision(tx as unknown as Db, updated, binaryDecision, input.req);
      }
      if (updated.objectType === "remediation") {
        const applied = await applyRemediationDecision(tx as unknown as Db, updated, binaryDecision, deciderUserId);
        if (applied) {
          addPostCommit(async (d: Db) => {
            await runGovernanceMonitor(d, { actorUserId: deciderUserId });
          });
        }
      }
      // ADR-0173 batch 2b — a prompt promotion: approved = the tag moves HERE,
      // inside the decision's transaction, only if the promotion's stored
      // (prompt, tag, commit hash) binding still matches; denied = nothing
      // moves. Post-commit: the webhook deliveries it enqueued are kicked.
      if (updated.objectType === "prompt_promotion") {
        addPostCommit(await applyPromptPromotionDecision(
          tx as unknown as Db,
          updated,
          binaryDecision,
          deciderUserId,
          opts.dataKey,
          aiBomSignoffs,
        ));
      }
      return { updated, postCommit, aiBomSignoffs, refusal: null };
    }).catch((err: unknown) => {
      // review follow-up: an SoD override whose role went away after the precheck rolls the decision back
      if (err instanceof RoleNotFoundError || err instanceof SodRoleMintNeedsStepUpError) return err;
      throw err;
    });
    if (outcome instanceof RoleNotFoundError) {
      await auditRoleNotFound(db, { actorUserId: deciderUserId, roleId: outcome.roleId, via: "sod-override-decide", detail: { approvalId, ...outcome.context } });
      return fail(404, roleNotFoundBody(outcome.roleId));
    }
    // issue #668: an SoD override cannot assign an approver role or one that moves an approver pool (fail closed)
    if (outcome instanceof SodRoleMintNeedsStepUpError) {
      outcome.context = { approvalId, ...outcome.context };
      await auditSodRoleMintNeedsStepUp(db, deciderUserId, outcome);
      return fail(409, sodRoleMintNeedsStepUpBody(outcome));
    }
    if (outcome.refusal) return fail(409, outcome.refusal);
    if (!outcome.updated) {
      // raced: re-read so the refusal names what actually happened
      const [current] = await db
        .select({ status: approvals.status })
        .from(approvals)
        .where(eq(approvals.id, approvalId));
      return fail(409, 
        current?.status === "superseded"
          ? {
              error: "approval_superseded",
              detail: "this approval was superseded (its node, run, or stage moved on) and can no longer be decided",
            }
          : { error: "already_decided" },
      );
    }
    // The decision is durable from here on: an execution hiccup surfaces in
    // the response (and the execution machinery's own failure events), never
    // as a failed decide.
    let executionError: string | null = null;
    // PR #357 review 6: what a workflow step's executor and mirror report
    // (an executor refusal, a use-case sign-off refused, a failed snapshot)
    let executionWarning: Record<string, unknown> | null = null;
    for (const step of outcome.postCommit) {
      try {
        const extra = await step(db);
        const w = extra && typeof extra === "object" ? (extra as { executionWarning?: Record<string, unknown> }).executionWarning : undefined;
        if (w) executionWarning = { ...(executionWarning ?? {}), ...w };
      } catch (err) {
        executionError ??= errMessage(err);
      }
    }
    // ADR-0189 R25 items 5 and 7: the owed AI BOM snapshots, after commit; a failure
    // is audited and surfaces as a warning, never as a failed decide
    const aiBomSnapshotWarning = await runAiBomSignoffs(db, outcome.aiBomSignoffs, app.log);
    // EPIC-06 §5: sign-offs mirror to the linked work item — display only,
    // never a second decision point; a mirror failure never unwinds the
    // decision, it is surfaced in the response.
    const pmMirror = await mirrorApprovalDecision(db, opts.dataKey, outcome.updated, deciderUserId);
    if (outcome.updated.instanceId) await pmWriteBackAfterDecide(outcome.updated.instanceId);
    return {
      ok: true as const,
      body: {
      ...outcome.updated,
      ...(adminOverride ? { adminOverride: true } : {}),
      ...(delegation ? { onBehalfOf: row.approverUserId, delegationId: delegation.id } : {}),
      ...(selfReview ? { selfReview: true } : {}),
      ...(pmMirror ? { pmMirror } : {}),
      ...(executionError ? { executionError } : {}),
      ...(executionWarning ? { executionWarning } : {}),
      ...(aiBomSnapshotWarning ? { aiBomSnapshotWarning } : {}),
      },
    };
  }

  app.post("/v1/approvals/:approvalId/decide", async (req, reply) => {
    const { approvalId } = z.object({ approvalId: z.string().uuid() }).parse(req.params);
    // ADR-0168: a malformed CONDITION is a 422 naming the field, like the
    // other condition refusals; every other shape error keeps the generic
    // 400 it always had (old bodies behave byte-identically).
    const parsed = decideApprovalWithMeasuredSchema.safeParse(req.body);
    if (!parsed.success) {
      if (parsed.error.issues.every((i) => i.path[0] === "conditions")) {
        return reply.status(422).send({ error: "invalid_conditions", issues: parsed.error.issues });
      }
      // ADR-0168 amendment: a malformed risk acceptance is a 422 by name too
      if (parsed.error.issues.every((i) => i.path[0] === "acceptRisks")) {
        return reply.status(422).send({ error: "invalid_risk_acceptance", issues: parsed.error.issues });
      }
      throw parsed.error;
    }
    const body = parsed.data;
    // ADR-0186 B: the passkey signature rides beside the decision
    const { passkey } = z.object({ passkey: approvalDecidePasskeyField.optional() }).parse({
      passkey: (req.body as { passkey?: unknown } | null)?.passkey,
    });
    const outcome = await decideOneApproval({
      approvalId,
      deciderUserId: req.authCtx.userId,
      isAdmin: req.authCtx.isAdmin,
      body,
      passkey,
      req,
      channel: "http",
    });
    if (!outcome.ok) return reply.status(outcome.status).send(outcome.body);
    return outcome.body;
  });


  // ADR-0026 phase 2 — the default-surface swap: the React SPA at /ui is the
  // product surface, so the historic shell URLs redirect there. The two
  // ADR-0012 single-file template-literal shells that /legacy/app and
  // /legacy/admin served for one release are DELETED (ADR-0033), along with
  // admin-portal.ts, app-ui.ts and ui-theme.ts. /legacy/* registers no route
  // at all now — it is gone exactly like any other removed path, never a
  // shell behind a login. These two redirects stay because SSO's server-side
  // returnTo whitelist still names /app and /admin, and because bookmarks
  // outlive releases.
  //
  // ADR-0031 item 5: allow the inline script the SPA shell actually carries
  // (the theme pre-paint) by HASH rather than surrendering script-src to
  // 'unsafe-inline'. Derived from the exact bytes that will be served — read
  // from the built bundle — so a rebuilt bundle or an edited pre-paint script
  // keeps working with no hardcoded constant to drift.
  registerSpaInlineScripts(path.resolve(process.env.REGULAIT_WEB_DIST ?? defaultWebDistDir()));
  app.get("/admin", async (_req, reply) => reply.redirect("/ui", 302));
  app.get("/app", async (_req, reply) => reply.redirect("/ui", 302));

  // ADR-0026: the React SPA at /ui (built bundle from apps/web/dist —
  // assets, SPA fallback, 503 when unbuilt) — now the ONLY UI the gateway
  // serves. The API surface is never shadowed.
  registerWebServing(app);

  // The two things anything pointed at the bare origin expects to find: a
  // human landing on / gets the app (the SPA since the phase-2 swap), a load
  // balancer or uptime check gets a status. Both are auth-exempt.
  app.get("/", async (_req, reply) => reply.redirect("/ui", 302));
  // ADR-0167 (CFG-08): the probe RACES a short deadline. `select 1` goes through the same pool every request uses, so
  // with the pool exhausted it would queue behind them and the check would hang rather than answer — a probe that
  // cannot say "degraded" is not a probe. The query is left to settle on its own; it is one slot, and the answer is
  // already out.
  const probeDatabase = async (): Promise<"ok" | "unreachable" | "timeout"> => {
    const probe = db.execute(sql`select 1`).then(
      () => "ok" as const,
      () => "unreachable" as const,
    );
    let timer: NodeJS.Timeout | undefined;
    const deadline = new Promise<"timeout">((resolve) => {
      timer = setTimeout(() => resolve("timeout"), HEALTH_DB_TIMEOUT_MS);
    });
    const database = await Promise.race([probe, deadline]);
    if (timer) clearTimeout(timer);
    return database;
  };
  app.get("/health", async (_req, reply) => {
    const database = await probeDatabase();
    if (database !== "ok") {
      return reply.status(503).send({ status: "degraded", database });
    }
    return { status: "ok", database: "ok" };
  });
  // ADR-0343: readiness. 503 `draining` once a shutdown has started, so the load balancer stops routing here first.
  app.get("/ready", async (_req, reply) => {
    if (isDraining(app)) return reply.status(503).send({ status: "draining" });
    const database = await probeDatabase();
    if (database !== "ok") return reply.status(503).send({ status: "degraded", database });
    return { status: "ready", database: "ok" };
  });

  // ADR-0031 item 6: the health surface the two boot schedulers report into.
  // Admin-only via the default gate (deliberately NOT in NON_ADMIN_ROUTES) and
  // deliberately NOT part of /health — a liveness probe must not start failing
  // because a backup verification pass errored, but an admin must be able to
  // SEE that it did. In-memory on purpose: it still answers when the database
  // is the thing that broke, which is the most likely reason a tick failed.
  app.get("/v1/health/schedulers", async () => {
    const schedulers = schedulerHealth();
    return {
      schedulers,
      healthy: schedulers.every((s) => s.healthy),
      // an empty list means neither scheduler has ticked in this process yet
      // (both ship OFF by default) — absence of failures, not proof of success
      note: "in-memory, per-process, reset on restart; both schedulers are OFF by default (org_settings)",
    };
  });

  // ADR-0025: password/session/TOTP/OIDC login surface + the admin endpoints
  // for one-time passwords, MFA recovery, session revocation and SSO
  // provider CRUD.
  registerAuthRoutes(app, db, { bootstrapToken: opts.bootstrapToken, bootstrapAfterAdmin, dataKey: opts.dataKey });
  registerSamlRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0218: a person saves their own palette and mode to their account
  registerAppearanceRoutes(app, db);
  // ADR-0037 — SCIM 2.0 provisioning. TWO registrations on purpose, because
  // they live on two different trust paths: `registerScimRoutes` mounts
  // /scim/v2 inside its own encapsulated scope that authenticates ONLY on
  // `scim_tokens` (auth-exempt above precisely so the human session/api-key
  // hook cannot admit a user credential to it), while `registerScimAdminRoutes`
  // mounts ordinary admin-gated /v1 endpoints for issuing and revoking those
  // tokens. Deprovisioning through either DELETE or active:false lands on
  // ADR-0022's `disabled_at` — never a row delete.
  registerScimRoutes(app, db);
  registerScimAdminRoutes(app, db);
  // ADR-0038 — admin CRUD for IdP-group → role mappings, the "unmapped asserted
  // groups" report, and the role-provenance read. Admin-only through the
  // DEFAULT gate above (none of them appear in NON_ADMIN_ROUTES): creating a
  // mapping delegates a role's grants to whoever administers the IdP group.
  registerGroupRoleMappingRoutes(app, db);
  // ADR-0040: ABAC policy-as-code admin surface (CRUD, versions, activate/
  // rollback, the policy test runner, and the access-preview simulation hook).
  // Admin-only through app.ts's DEFAULT gate — none of these routes appear in
  // NON_ADMIN_ROUTES, because authoring a policy that can deny every governed
  // call in the org is precisely the kind of act a non-admin must not reach.
  registerAbacRoutes(app, db);
  // ADR-0059 — POLICY SIMULATION / BLAST-RADIUS PREVIEW, the consumer ADR-0040
  // promised when it shipped the single-tuple simulate hook. Dry-runs a
  // PROPOSED policy version against recorded history and reports who it would
  // newly block, by name. Strictly side-effect-free: the module cannot dispatch
  // because the dispatch core is not reachable from it. POST
  // /v1/policy-simulations is in NON_ADMIN_ROUTES and entitlement-scoped inside
  // (ADR-0047's shape) — a team lead may ask "would this break my team" and may
  // not use the same question to read another team's traffic.
  registerPolicySimulationRoutes(app, db);
  // ADR-0042 — the guardrail engine's admin surface: the detector registry
  // (with each detector's honest limits), org/agent/connector mode config, the
  // resolved-policy explainer, the tuning sandbox and the recent-violations
  // view (a query over the ONE audit log, not a second ledger). Admin-only
  // through the DEFAULT gate — none appear in NON_ADMIN_ROUTES, because
  // relaxing a content control is exactly a privileged act.
  registerGuardrailRoutes(app, db);
  // ADR-0220: trained runtime detectors — the settings routes, and the data key
  // (and test egress seams) the enforcement sites' scorer calls need
  configureTrainedDetectorRuntime({ dataKey: opts.dataKey, resolve: opts.trainedDetectorResolve, fetchImpl: opts.trainedDetectorFetch });
  registerTrainedDetectorRoutes(app, db);
  // ADR-0044 — the evaluation harness: golden dataset versions, the scorer
  // registry, runs, per-case results and the baseline comparison. Authoring a
  // dataset or moving a baseline changes what the promotion gate will accept,
  // so all of it is admin-only through the DEFAULT gate — except POST
  // /v1/evals/runs, which is in NON_ADMIN_ROUTES because its gate is the
  // caller's own agent entitlement, checked inside the runner exactly as an
  // invoke would check it.
  // ADR-0173 batch 2c: judge calibration reads human labels from annotation
  // queues (eval-result items). One reviewer's submission becomes one label
  // carrying every criterion they answered, read against the rubric version
  // they used: a score is normalised onto 0..1 by THAT rubric's bounds
  // ((v - min) / (max - min), so on a 1-5 rubric a 1 is 0 and fails), and a
  // label keeps the rubric's allowed labels. Which criterion carries the
  // verdict is calibration's decision (the one the request names, else the
  // single qualifying one, else "ambiguous"), never this adapter's.
  registerEvalRoutes(app, db, {
    dataKey: opts.dataKey,
    labelsFor: async (kind, ids) => calibrationLabelsFromAnnotations(await annotationLabelsFor(db, { kind, ids })),
  });
  // ADR-0045 — the model risk management registry: model cards, the
  // recertification chain, evidence links onto ADR-0044 eval runs, the expiry
  // sweep, and the org toggle that turns "reviewed for a stated purpose" into
  // a dispatch gate. Every route is admin-only via the global gate (none
  // appear in NON_ADMIN_ROUTES) — authoring or signing off a risk position is
  // a privileged act by definition, and the SIGN-OFF DECISION itself is not
  // here at all: it rides POST /v1/approvals/:approvalId/decide, which the
  // named approver reaches as a non-admin exactly as before.
  registerMrmRoutes(app, db);
  // ADR-0222 (P13(a)) — fairness testing for a model card: labelled datasets (encrypted, retention-bounded), group
  // metrics against thresholds, and the hold a failing run puts on the card. Off until an admin turns it on.
  registerFairnessRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0346 slice 3: saved fairness evaluations (run through the gateway as fairlearn engine runs), their schedules,
  // on-demand runs and the promotion gate's settings; admin-only via the default gate
  registerFairnessEvaluationRoutes(app, db);
  // ADR-0223 (P13b): drift and explainability for classical models, on the model register; off by default
  registerClassicalDriftRoutes(app, db);
  // ADR-0327 (lane E12): rule-like AI step detection, admin-only via the default gate
  registerRuleStepRoutes(app, db);
  registerDecisionTableRoutes(app, db);
  registerDecisionTableSwitchRoutes(app, db);
  registerRepetitiveAskRoutes(app, db);
  // ADR-0362 slice 1b-ii: the per-project content-inspection setting (GET for project viewers, PUT admin-only)
  registerContentInspectionRoutes(app, db);
  // ADR-0223 amendment 1: the per-monitor write-only ingestion credential and its one route
  registerDriftIngestCredentialRoutes(app, db);
  // ADR-0057 — CONTINUOUS RED-TEAMING. Versioned attack libraries, the shipped
  // corpus, and runs — every one of which is an ADR-0044 eval run underneath,
  // so probes take the same governed dispatch, the same metering and the same
  // audit trail as real traffic, and a regression blocks promotion through the
  // SAME automated_check gate a failed CI check uses. Authoring a library is
  // admin-only through the DEFAULT gate (it changes what the promotion gate
  // measures); POST /v1/redteam/runs is in NON_ADMIN_ROUTES because its gate is
  // the caller's own agent entitlement, checked inside the runner.
  registerRedTeamRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0046 — the review workbench: routing rules, SLA policies + the lazy
  // breach evaluation that stands in for the scheduler this codebase does not
  // have, claiming, saved views, per-reviewer workload, and BULK. Bulk is
  // handed `decideOneApproval` — the very function the single-decision route
  // calls — so a bulk item cannot take a shortcut around any guard.
  // ADR-0186: a bulk item can never be signed or stepped up (channel "bulk").
  registerWorkbenchRoutes(app, db, {
    decideOne: (i) => decideOneApproval({ ...i, channel: "bulk" }),
    pendingScope: async (req) => (await approvalsScope(req, { status: ["pending"] })).listWhere,
  });
  // ADR-0061 — CHATOPS APPROVALS. Handed the SAME `decideOneApproval` the
  // portal route and the bulk endpoint use: the chat surface is a courier over
  // the one decide path, never a second authority path. The inbound callback
  // route authenticates on the workspace's signing secret in-route (it is in
  // AUTH_EXEMPT_ROUTES / NON_ADMIN_ROUTES exactly like the PM webhook, and for
  // the same reason: Slack holds no RegulAIt credential); every other route
  // here is admin-only.
  registerChatOpsRoutes(app, db, {
    // ADR-0186: a chat tap can never sign or step up (channel "chat")
    decideOne: (i) => decideOneApproval({ ...i, channel: "chat" }),
    ...(opts.dataKey ? { dataKey: opts.dataKey } : {}),
  });
  // ADR-0047 — executive & compliance reporting: report definitions, schedule
  // DEFINITIONS (nothing fires on a timer here — an operator drives
  // POST /v1/reports/schedules/run-due), the immutable run ledger, and the
  // CSV/JSON export. Authoring a definition or a schedule is admin-only through
  // the DEFAULT gate; GENERATING and READING are reachable by a non-admin
  // (NON_ADMIN_ROUTES below) because a team lead running their own team's
  // scorecard is the point — and every one of those paths resolves the caller's
  // entitlement to a CONCRETE project-id set and builds its ledger queries FROM
  // that set, so a report can never show spend or audit data the caller could
  // not see directly.
  registerReportingRoutes(app, db);
  // ADR-0082 — the boardroom posture one-pager beside the reports it rides on:
  // one org-wide JSON document (packs %, risks, ASR, spend vs budget,
  // governance activity, anchoring, use-case pipeline), every number a SELECT
  // over the real ledgers at request time — no rollup, no snapshot. Admin-only
  // through the default gate, the ADR-0047 position for an org-scoped report.
  // The anchor sink rides in so tamper resistance is OBSERVED, never config.
  // ADR-0060 / AER-012: ONE anchor sink per app. The three readers below
  // (posture, chain verification, the posture preset) used to resolve a sink
  // each — three S3 clients, three observation caches, a bucket flip seen at
  // three different times. Resolved once here; the boot path passes the same
  // instance it anchors WITH, so the readers grade the medium the writer uses.
  const anchorSink: AnchorSink | null = opts.auditAnchorSink !== undefined ? opts.auditAnchorSink : resolveAnchorSink();
  registerPostureRoutes(app, db, { sink: anchorSink });
  registerAssetScoreRoutes(app, db);
  // ADR-0339 (lane E20) — the agent risk score, recomputed on every change
  registerAgentRiskRoutes(app, db);
  // ADR-0339 slice 2 — author vs runner, non-human identity links, ownership findings
  registerAgentIdentityRoutes(app, db);
  // ADR-0148 — the six-dimension trust dashboard (demo task C1)
  registerTrustDashboardRoutes(app, db);
  // ADR-0082 — the standing agent dependency inventory: per registered agent,
  // GRANTED (what the entitlement rows allow) vs OBSERVED (what run/usage/
  // trace history recorded), never blended — an aggregation over existing
  // ledgers, no new collection. Admin-only via the default gate: it names
  // users, grants, and org-wide run history, the audit log's record class.
  registerInventoryRoutes(app, db);
  // ADR-0185 I9 — PUT /v1/servers/:serverId/owner and
  // PUT /v1/connectors/:connectorId/owner (admin-only via the default gate)
  registerOwnershipRoutes(app, db);
  // ADR-0090 — grant certification campaigns (campaign CRUD only; the
  // keep/revoke decisions ride the one approvals decide path above).
  registerGrantCertificationRoutes(app, db);
  // ADR-0092 — access recommendations, the deterministic half: every
  // recommendation a stated, versioned rule over the ledgers, computed at
  // read time with evidence attached. READ-ONLY — nothing executes; the
  // action path is a from_recommendations certification campaign (above) or
  // the ordinary revocation endpoints. Admin-only via the default gate: the
  // payload names users, grants and org-wide usage, the inventory's record
  // class. The model-judged half stays credential-blocked (L6), not
  // approximated.
  registerAccessRecommendationRoutes(app, db, {
    dataKey: opts.dataKey,
    // L6c: absent = the org-configured, credential-checked governed judge
    judge: opts.recommendationJudge ?? null,
  });
  // ADR-0091 — toxic-combination SoD rules + override escalations. Admin-only
  // through the DEFAULT gate: declaring two capabilities toxic (and lifting
  // that with an override) is org-wide entitlement policy, the same class of
  // record as the rules engine. Enforcement itself is not a route — it is the
  // `refuseSodMint` gate inside every grant-creating endpoint above, and
  // override DECISIONS ride the one approvals decide path.
  registerSodRoutes(app, db);
  // ADR-0048 — immutable versioning, canary rollout and one-click rollback for
  // the governance artifacts the gateway reads. Following ADR-0040's precedent:
  // immutable version rows plus an active pointer, activation is a pointer
  // move, rollback is selecting an older row. ALL of it is admin-only through
  // the DEFAULT gate (none of these appear in NON_ADMIN_ROUTES) — minting a
  // prompt version, ramping a canary, promoting past the eval gate or rolling
  // back changes what every subsequent dispatch in the org is governed by,
  // which is privileged by definition. The dispatch-time RESOLUTION is not a
  // route at all: it lives inside executeGovernedDispatch, so every caller
  // inherits it, and the resolved version is stamped onto the usage_events row.
  registerConfigVersionRoutes(app, db);
  // ADR-0049 — cost forecasting and spend-anomaly detection over the MEASURED
  // usage ledger. Two things about the wiring are load-bearing. First, the
  // entitlement decision is ADR-0047's `evaluateReportAccess` CALLED, not
  // re-implemented: a forecast and an anomaly alert are derived numbers, and a
  // derived number is exactly the shape in which one team's spend leaks to
  // another, so there is one copy of the rules. Second, enforcement escalates
  // into the EXISTING approvals queue with a `__spend_anomaly__` stage
  // sentinel — the same table, the same decide path, no second inbox. Reading
  // a forecast/anomaly is non-admin-reachable (scoped inside the handler);
  // authoring policies, recording scheduled changes and driving the evaluator
  // stay admin.
  registerSpendMonitorRoutes(app, db);
  // ADR-0050 — the data-lineage / provenance graph. SUPPLIED-INPUTS provenance:
  // which inputs the gateway handed to a dispatch and what it handed back,
  // chained across runs through pillar 4's already-versioned context items. It
  // does NOT claim which of those inputs influenced the output — intra-model
  // attribution is not observable from outside a model — and every response
  // carries that sentence rather than leaving it in an ADR. Capture rides the
  // interception points that already exist (the context-write path and the
  // orchestration dispatch path), so there is no second instrumentation pass.
  // The three READ routes are non-admin-reachable and narrow to the caller's
  // own project memberships at query construction; a node the caller cannot see
  // 404s exactly as a nonexistent one does, because for a provenance graph
  // confirming that something exists IS the disclosure.
  registerLineageRoutes(app, db);
  // ADR-0051 — metering & billing. Nothing here meters: `usage_events` and
  // `cost_events` have been written unconditionally at the point of every
  // governed call since ADR-0019/0024, and this is a READ-SIDE consumer of that
  // one ledger, so no billing number can drift from the cost dashboard. Three
  // things about the wiring are load-bearing. First, an issued statement is
  // IMMUTABLE: rate cards are append-only versions, every statement freezes the
  // pricing snapshot it was rated against, and re-cutting a period appends a
  // version rather than editing one. Second, the entitlement decision is again
  // ADR-0047's `evaluateReportAccess` CALLED (through ADR-0049's adapter), not
  // a third copy — an invoice is exactly the shape in which one team's spend
  // leaks. Third, there is no payment processor: `NoopBilling` (export-only, no
  // network) is the only backend, which is ADR-0051 §6's air-gapped default.
  registerBillingRoutes(app, db);
  // ADR-0052 — licensing & seats. The load-bearing piece is that verification
  // is OFFLINE: ADR-0041 makes air-gapped the primary motion, so there is no
  // home to phone, and the license is a signed artifact checked locally against
  // a pinned Ed25519 keyring — the same crypto posture as ADR-0041's update
  // bundles, not a second scheme. Three postures are deliberate rather than
  // defaulted: a FORGED or tampered artifact is refused outright and never
  // displaces the installed one (fail closed); a MISSING license is not an
  // error — the deployment runs UNLICENSED, fully governed, tier features
  // closed, no seat cap enforced (fail open, because bricking a fresh install
  // would make governance depend on commerce and leave no way to install the
  // license); and on EXPIRY the split is by action class — governance, audit
  // and approvals keep running while commercial expansion freezes. Every route
  // is admin-only via the DEFAULT gate: installing a license changes the
  // commercial ceiling for the whole deployment.
  registerLicensingRoutes(app, db);

  // ADR-0060 — the tamper-evident audit chain's operator surface. The CHAIN
  // itself is not registered here: it is computed at the storage boundary in
  // `@regulait/db`'s `createDb`, so every one of the 158 `insert(auditLog)`
  // call sites in this app — and the next one written — is chained without
  // knowing it. What lives here is verification and anchoring, both admin-only
  // via the DEFAULT gate: `GET /v1/audit/verify` reports the whole trail's
  // shape, and taking an anchor is a governed act that itself lands in the
  // trail.
  registerAuditChainRoutes(app, db, { sink: anchorSink });

  registerAgentConnectorRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0034 — admin-registered custom LLM providers + the egress allow-list
  // that makes their admin-suppliable baseUrl safe to have. Every route is
  // admin-only via the global gate (none appear in NON_ADMIN_ROUTES).
  registerCustomProviderRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0088 — registered EXTERNAL EVAL SCORERS (the L14 adapter). Registered
  // beside custom providers because it is the same shape of decision — an
  // admin-typed outbound endpoint under the same egress guard and the same
  // register → test → enable lifecycle — applied to a measuring instrument
  // instead of a model. Admin-only via the global gate.
  registerExternalScorerRoutes(app, db, {
    dataKey: opts.dataKey,
    // test seams only (the same ones the trained-detector runtime takes); production passes neither
    ...(opts.trainedDetectorResolve ? { resolve: opts.trainedDetectorResolve } : {}),
    ...(opts.trainedDetectorFetch ? { fetchImpl: opts.trainedDetectorFetch } : {}),
  });
  // ADR-0065 — REGULAIT-LLM. Registered next to the custom-provider surface
  // because it answers the adjacent question: that one is "which model that we
  // do not own may our people reach?", this one is "which model may our people
  // BUILD, from what data, and under whose sign-off?". Everything except
  // POST /v1/llm/jobs is admin-only through the default gate; that one route is
  // in NON_ADMIN_ROUTES because its gate is the caller's own entitlement to the
  // base agent, checked inside the handler exactly as an invoke would check it.
  registerRegulAItLlmRoutes(app, db, { dataKey: opts.dataKey });
  registerConversationRoutes(app, db);
  registerProjectRoutes(app, db);
  registerAgentMemoryQuarantineRoutes(app, db); // ADR-0347 slice 2: after the project routes, whose context writer it releases through
  // ADR-0208 (G7): reviewed compliance-profile versions and retire
  registerComplianceProfileLifecycleRoutes(app, db);
  // ADR-0363 slice 2: customer classifiers (admin API; the UI is a #453 gap)
  registerCustomClassifierRoutes(app, db, { dataKey: opts.dataKey });
  registerInfraRoutes(app, db, opts.dataKey);
  registerOptimizationRoutes(app, db);
  registerOrchestrationRoutes(app, db, { dataKey: opts.dataKey });
  registerDecomposeRoutes(app, db, { dataKey: opts.dataKey });
  registerPmRoutes(app, db, {
    dataKey: opts.dataKey,
    // ADR-0356: work handed to RegulAIt from the PM tool (no data key, no triggers: nothing can be decrypted anyway)
    ...(opts.dataKey ? { triggers: (conn, delivery) => handlePmTriggers(db, opts.dataKey!, conn, delivery) } : {}),
  });
  registerPmTriggerRoutes(app, db);
  registerPmAuditIngestRoutes(app, db, { dataKey: opts.dataKey });

  registerWorkflowRoutes(app, db, {
    dataKey: opts.dataKey,
    // ADR-0080/0084: artifact submit / advance / abort can move an instance
    // that governs an AI use case or an AI vendor assessment (e.g.
    // questionnaire submitted -> under review/assessment, aborted ->
    // rejected); mirror both. The decide path is handled inside the one
    // approvals transaction above.
    // ADR-0189 R25: the one mirror (use-cases.ts), shared with the executor runs
    // no route mirrors; a use-case approval refused there is reported, not thrown
    onInstanceTransition: async (d, instanceId, actorUserId) => {
      const extra = await mirrorInstanceTransition(d, instanceId, actorUserId, app.log);
      // ADR-0356 PR 2: a PM-triggered instance's progress, written back to its item (post-commit; never fails the move)
      await syncPmWriteBacks(d, opts.dataKey, instanceId).catch((err: unknown) =>
        app.log.warn({ instanceId, err }, "PM write-back after a workflow transition failed; the sweep retries it"));
      return extra;
    },
    // ADR-0189 R25 item 6: a submission or advance that would approve a use case
    // whose snapshot cannot be signed is refused 409 before anything commits.
    // Item 13 prevention: the executors call it too, with the status a stage
    // would complete the instance to, before any external effect.
    assertTransitionAllowed: (tx, instanceId, prospectiveStatus) =>
      assertUseCaseSignoffPossibleForInstance(tx as unknown as Db, instanceId, prospectiveStatus),
    // ADR-0171 / AER-053: an intake questionnaire with an inconsistent
    // "Not sure" answer is refused before it is stored
    validateArtifact: useCaseArtifactRefusal,
  });
  // ADR-0077 — the cascade-annotated template gallery (admin-gated by default)
  registerTemplateGalleryRoutes(app, db);
  // ADR-0341 — the visual pipeline builder: drafts, versions, diff and publish of workflow templates (admin)
  registerWorkflowBuilderRoutes(app, db);
  registerWorkflowFragmentRoutes(app, db);
  registerWorkflowTemplateVersionRoutes(app, db);
  registerWorkflowMigrationRoutes(app, db);
  // ADR-0349 slice 4: workflow schedules (admin-only)
  registerWorkflowScheduleRoutes(app, db, { dataKey: opts.dataKey });
  registerUseCaseRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0171 / AER-050 — the intake wizard's server-side drafts
  registerUseCaseDraftRoutes(app, db);
  // ADR-0168 amendment — the review policy and the recertification sweep
  registerReviewPolicyRoutes(app, db);
  // demo task C3 — the use-case 360 read
  registerUseCaseOverviewRoutes(app, db);
  // demo task C5 — the agent card
  registerAgentCardRoutes(app, db);
  // ADR-0205 — the agent setup assistant (admin, off by default, suggestion-only)
  registerAgentSetupAssistRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0156 — the AI-system dependency graph with propagated declared risk
  registerDependencyGraphRoutes(app, db);
  // ADR-0173 batch 2b — the read-only run graph (builder turn, orchestration run, use case)
  registerRunGraphRoutes(app, db);
  // ADR-0157 — governance monitor alerts (Monitor & Respond)
  registerGovernanceMonitorRoutes(app, db);
  // ADR-0175 A7 — the non-human credential inventory (admin, read-only)
  registerCredentialInventoryRoutes(app, db);
  // ADR-0233 (S6): report existing credential-shaped content; never rewrite it
  registerContentGuardRoutes(app, db);
  // ADR-0175 A15 — energy factors and the energy/emissions estimate (admin)
  registerEnergyRoutes(app, db);
  // ADR-0158 — regulatory intelligence joined to our packs and use cases
  registerRegulatoryIntelRoutes(app, db);
  // ADR-0215 (P5): vendored framework-content and feed imports, proposed and accepted by an admin
  registerFrameworkImportRoutes(app, db);
  // ADR-0159 — remediation proposals for monitor alerts
  registerRemediationRoutes(app, db);
  // ADR-0160 — continuous trace evaluation
  registerTraceEvaluationRoutes(app, db);
  // ADR-0161 — the CI/CD deploy gate
  registerDeployGateRoutes(app, db);
  // ADR-0084 — the AI vendor registry beside the use-case registry whose
  // rails it copies. Propose/list/detail/edit/attest are non-admin
  // (owner-or-admin in-handler); RETIRE stays admin through the default gate.
  registerVendorRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0221 (P4) — the supplier portal beside the vendor registry it answers. Admin routes go through the default
  // gate; the supplier routes are exempt and authenticate in-route (route-classes.ts).
  registerSupplierPortalRoutes(app, db, { dataKey: opts.dataKey, fileScanner: opts.supplierFileScanner });
  // ADR-0081 — the AI risk register beside the use-case registry it can
  // reference. Register/list/detail/edit/transition are non-admin
  // (owner-or-admin in-handler, exactly the use-case scoping); ACCEPTANCE is
  // admin-only through the default gate, because signing off residual risk on
  // the org's behalf is precisely the act a non-admin must not reach.
  registerRiskRoutes(app, db);

  registerMcpProxy(app, db, { dataKey: opts.dataKey });
  // ADR-0204 — a server's static upstream credential: set, rotate, clear (admin-only through the default gate, each a
  // settings_relax step-up, audited); reads show only whether one is set, its header and last four characters
  registerMcpUpstreamCredentialRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0207: disable, enable and delete connectors and MCP servers; delete MCP registries
  registerIntegrationLifecycleRoutes(app, db);
  // ADR-0238: RFC 8693 token exchange for down-scoped upstream credentials (admin, settings_relax step-up)
  registerUpstreamTokenExchangeRoutes(app, db, { dataKey: opts.dataKey });
  registerA2aRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0231 B3: agent gateway connections and the ARD import
  registerA2aGatewayRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0236 (P11) — governed MCP bundles: admin-only through the default gate, default-off, audited; enforcement is
  // the kernel's bundle-tool-allow-list rule, fed by loadEntitlements at the existing MCP interception point
  registerMcpBundleRoutes(app, db);
  // ADR-0357 (lane E38): governance configuration as code (schema, export, dry-run plan)
  registerGovernanceConfigRoutes(app, db);
  // ADR-0357 §4: business units, tighten-only policy layers and the effective-policy view
  registerGovernancePolicyRoutes(app, db);
  registerGovernanceConfigApplyRoute(app, db);
  // ADR-0097 part A — the admission review queue and the reason-required,
  // audited clear. Admin-only through the default gate, like the MCP registry
  // writes it sits beside.
  registerMcpAdmissionRoutes(app, db);
  // #609 follow-up: an admin's on-demand manifest sync for one server — admin-only through the default gate, rate
  // limited per server, a settings_relax step-up, and the live path's admission, egress, transport and scan gates
  registerMcpToolSyncRoutes(app, db);
  // ADR-0246: definition pinning (rug-pull detection) — the changed-since-approval queue, the diff, the re-approval
  registerMcpDefinitionPinRoutes(app, db);
  // ADR-0353 (lane E34): governed MCP tools imported from an OpenAPI document or REST endpoint list
  registerOpenApiToolRoutes(app, db);
  registerAgentRiskProofRoutes(app, db);
  // ADR-0246 addendum: offensive MCP servers as high-risk — the policy template and the authorised-targets list
  registerMcpHighRiskRoutes(app, db);
  registerMcpSapBusinessRoutes(app, db);
  // ADR-0101 — configure an upstream MCP registry, pull its catalogue, and
  // import ONE entry as a federated `mcp_servers` row that is `unscanned`,
  // ungranted and subject to the same ADR-0097 admission and ADR-0043 egress
  // gates as any hand-registered server.
  registerMcpRegistryRoutes(app, db);
  // ADR-0256 — seed the catalogue from a preset (official MCP Registry, awesome-mcp-servers), import a signed offline
  // bundle, and read the deduped catalogue. Every entry is available, not admitted; nothing here creates a server.
  registerMcpCatalogueRoutes(app, db);
  // ADR-0097 part B — RFC 9728. Both routes are AUTH_EXEMPT by design: a
  // client with no credential is exactly the one that needs to read them.
  registerMcpAuthMetadata(app);

  // ADR-0020 (Batch H) — IDE / existing-agent interception. The two
  // provider-shaped shims are OFF by default and gated by the onRequest hook
  // above; the settings routes that flip them are admin-only.
  registerInterceptionRoutes(app, db);

  // ADR-0021 — org-wide functional defaults (org_settings singleton). The
  // GET/PUT routes are admin-only (deliberately NOT in NON_ADMIN_ROUTES); the
  // audit auto-prune scheduler is OFF by default and unref'd, stopped on close.
  registerOrgSettingsRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0212 (P12 b/c): model rate limits, their org opt-in, and per-modality agent prices
  registerModelRateLimitRoutes(app, db);
  // ADR-0251 (P-01): admin routes for the governed core's resource approval rules and rate limits
  registerResourceRuleRoutes(app, db);
  // ADR-0241 (P21): admin usage mappings (versioned, sample-tested, step-up to activate; off by default)
  registerUsageExtractorRoutes(app, db);
  // ADR-0202 decision 4 — the demo beats' simulated fallback; admin-only (not in NON_ADMIN_ROUTES), audited
  registerDemoBeatRoutes(app, db);
  // ADR-0206: G1 project archive and G10 rename roles and teams (admin-only)
  registerProjectArchiveRoutes(app, db);
  registerRoleTeamRenameRoutes(app, db);
  // ADR-0255 (P31) — the governed connector catalogue; admin-only (not in NON_ADMIN_ROUTES), enablement audited
  registerConnectorCatalogueRoutes(app, db);
  registerPosturePresetRoutes(app, db, {
    sink: anchorSink,
    bootstrapConfigured: Boolean(opts.bootstrapToken),
    // S-02: the posture page says when the token is retired (no audit row: a posture read is not a presentation)
    bootstrapRetired: async () => !bootstrapAfterAdmin && (await activeAdminExists(db)),
  });
  // ADR-0124 — the kill switch and safe modes
  registerExecutionControlRoutes(app, db);

  // Getting-started journey (admin-only via the default gate): one read-only
  // aggregation of real readiness signals the /admin checklist card renders.
  registerSetupStatusRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0063 — REGULAIT_DATA_KEY custody. Admin-only through the default gate.
  // The fingerprint itself is not secret (that is the whole design), but "which
  // key does this deployment's ciphertext belong to, and has any human said
  // they hold it" is org-wide custody posture, not member-visible. The BOOT
  // gate that refuses a mismatched key lives on the boot path (boot.ts), not
  // here: constructing an app is not the act of putting a deployment in
  // service, and a control that fired on construction is one every fixture
  // would have to work around.
  registerDataKeyRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0063 §4 follow-up (batch B4): STATUS ONLY. The walk itself runs as a
  // CLI (`pnpm --filter @regulait/gateway reencrypt`) — a full-table
  // re-encryption inside an HTTP request invites a proxy timeout mid-walk and
  // an operator retry racing the first attempt, so HTTP gets the read, never
  // the drive.
  registerDataKeyReencryptionRoutes(app, db);
  // ADR-0054 — the IN-PRODUCT first-run experience (the installer, ADR-0041,
  // owns deployment bring-up; nothing here duplicates it) plus the
  // migration/import tooling. Admin-only through the DEFAULT gate: every route
  // here provisions users, seeds roles or classifies a project, which is
  // exactly the authority a non-admin must not reach. None appear in
  // NON_ADMIN_ROUTES.
  registerOnboardingRoutes(app, db, { dataKey: opts.dataKey });
  registerPmImportRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0055 — SHADOW-AI DISCOVERY. Admin-only by default (nothing here is in
  // NON_ADMIN_ROUTES): uploading a customer's proxy export, editing the
  // detection catalogue and dispositioning findings are all operator authority.
  // The subsystem makes NO outbound request and can write only its own three
  // tables — an evidence file cannot mint a user, role, grant or approval.
  registerShadowAiRoutes(app, db);
  // ADR-0195 SD0 — shadow-AI ACTIVE discovery: sources (off until enabled with a step-up), scanner credentials
  // (never returned), scan runs and settings. Admin-only by default (none of these routes is in NON_ADMIN_ROUTES).
  registerDiscoveryRoutes(app, db, {
    dataKey: opts.dataKey,
    ...(opts.discoveryScanners === undefined ? {} : { registry: opts.discoveryScanners }),
  });
  // ADR-0337 §6 — the entitlement graph's apps and their agent links (auto on an exact identifier match, audited;
  // an admin links a partial match or unlinks). Admin-only by default (none is in NON_ADMIN_ROUTES); no vendor call.
  registerSaasEntitlementRoutes(app, db);
  registerSaasFindingReviewRoutes(app, db);
  registerContextGraphRoutes(app, db);
  // ADR-0314 (G6) — agents staged from vendor agent registries (Entra Agent ID / Agent 365, Gemini Enterprise,
  // Bedrock AgentCore) and their step-up import into the inventory (disabled, proposed, no grants). Admin-only.
  registerAgentRegistryRoutes(app, db);
  // ADR-0193 (I4) P1 — content source trust tiers, the write floor (both step-up, audited) and the P0 provenance
  // evidence view. Admin-only by default (none of these routes is in NON_ADMIN_ROUTES).
  registerContentTrustRoutes(app, db);
  // ADR-0195 SD2b — the cloud federation issuer: its public OIDC discovery document and RS256 JWKS (the clouds
  // fetch them), and the admin key lifecycle (off by default; on is a `settings_relax` step-up, rotate and revoke
  // are `key_management` step-ups). The admin routes are admin-only by default (none is in NON_ADMIN_ROUTES).
  registerFederationRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0210: the OIDC-profile identity assertion issuer's public discovery document and ES256 JWKS
  registerMcpIdentityOidcRoutes(app, db);
  // ADR-0315 (G7) — the agent credential issuer's public metadata and JWKS, and the admin registry of audiences
  registerAgentCredentialRoutes(app, db);
  // ADR-0195 SD3 — no-agent endpoint evidence (osquery results, MDM/EDR inventory) imported into an endpoint source,
  // and the endpoint signature seed. Admin-only by default.
  registerEndpointImportRoutes(app, db, {
    dataKey: opts.dataKey,
    ...(opts.discoveryScanners === undefined ? {} : { registry: opts.discoveryScanners }),
  });
  // ADR-0261 (P37) — third-party security telemetry ingest (Cisco DefenseClaw's HTTP JSONL export): the admin source
  // lifecycle (admin-only by default; enabling and issuing the write-only credential are step-ups, audited) and the
  // exporter's route, authenticated in-route by the source's `rgti_` token. Records are attributed third-party evidence.
  registerThirdPartyIngestRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0334 (lane E16): the managed browser extension (in-route enrolment token or device proof) and its admin routes;
  // off until an admin turns it on (a step-up, audited)
  registerBrowserGovernanceRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0303: SIEM delivery of the audit chain (admin-only through the default gate)
  registerSiemDeliveryRoutes(app, db, { dataKey: opts.dataKey });
  registerBehaviourRoutes(app, db); // ADR-0359 (E40): behaviour baselines, shadow mode (admin-only through the default gate)
  registerDetectionRoutes(app, db); // ADR-0333 (E15): agent behaviour detection
  // ADR-0312: cost per outcome (the list is self-scoped and in NON_ADMIN_ROUTES; the roll-up and refresh are admin-only)
  registerCostOutcomeRoutes(app, db);
  // ADR-0312 (pilot addendum): a person's spend budget (admin; the self read is in NON_ADMIN_ROUTES)
  registerBudgetAlertRoutes(app, db);
  // ADR-0313: paid-call prices and holds (admin-only through the default gate; deleting a price is a step-up)
  registerPaidCallRoutes(app, db);
  // ADR-0195 SD4b — the RegulAIt endpoint agent: ticket redemption and registration (authenticated in-route by the
  // bulk token or the device ticket), the agent's own routes (its DPoP-bound self token only), and the admin's
  // enrolment-token and device routes (admin-only by default). Nothing works until an endpoint agent source is enabled.
  registerEndpointAgentRoutes(app, db, {
    dataKey: opts.dataKey,
    ...(opts.discoveryScanners === undefined ? {} : { registry: opts.discoveryScanners }),
    directiveSigner: opts.directiveSigner,
  });
  // ADR-0259 (P35) — the MCP servers enrolled devices' host configs name, with the registry diff, and the admin's
  // links to approved servers. Admin-only by default; reads what the agent reports, contacts nothing.
  registerEndpointMcpConfigRoutes(app, db);
  // ADR-0331 — the governed removal of flagged MCP servers from endpoints: create (an `endpoint_remediation` step-up,
  // off until the org switch is on), list, read and cancel. Admin-only by default (none is in NON_ADMIN_ROUTES).
  registerEndpointAddonRemovalRoutes(app, db, { signer: opts.directiveSigner });
  // ADR-0338: governed vendor agent control (Copilot Studio quarantine since slice 1b); the control credential is the
  // source's `platform_write` row. The data key comes from buildApp's own option, never from the test seam
  registerVendorAgentControlRoutes(app, db, { ...(opts.vendorAgentControl ?? {}), ...(opts.dataKey ? { dataKey: opts.dataKey } : {}) });
  // ADR-0366 — rogue-agent containment: list, read and release (admin-only by default; release takes a step-up)
  registerContainmentRoutes(app, db);
  // ADR-0360 (lane E41): device groups, the self-update setting (off unless relaxed with a step-up), staged update
  // rollouts and one-line enrolment tokens. Admin-only by default; every write audited.
  registerEndpointFleetRoutes(app, db);
  // ADR-0360 slice 2 (lane E41): EDR connections (read-only by default), device signals, the verified vendor webhook
  // (auth-exempt, verified in-route) and two-person, stepped-up isolation requests
  registerEdrRoutes(app, db, { dataKey: opts.dataKey, ...(opts.edrEgress ? { egress: opts.edrEgress } : {}) });
  registerManagedSettingsRoutes(app, db);
  // ADR-0310 addendum (lane E1): the permission-bypass session view and the managed-file tamper view (admin)
  registerEndpointDecisionRoutes(app, db);
  // ADR-0332 (lane E14): the endpoint AI add-on inventory (admin-only, RLS: admins and system_task)
  registerEndpointAddonInventoryRoutes(app, db);
  registerEndpointCredentialReuseRoutes(app, db);
  // ADR-0348: the declared lifecycles, read-only, for agents and MCP tools (no record is read)
  registerStateMachineRoutes(app);
  registerEndpointCommandExceptionRoutes(app, db);
  // ADR-0342 (lane E23): process analytics over the workflow history (reads scoped by the ADR-0047 decision; refresh admin)
  registerProcessAnalyticsRoutes(app, db);
  // ADR-0364 (lane E45 S2): governed RPA robots — versions, review, secrets (the Robots MCP server is first-party)
  registerRobotRoutes(app, db, { dataKey: opts.dataKey, ...(opts.artifactStore === undefined ? {} : { artifactStore: opts.artifactStore }) });
  // ADR-0232 (lane E49 slice 1): the step catalogue and governed pipeline runs over published template versions
  registerPipelineRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0358 (lane E39): AI adoption analytics, admin-only aggregates
  registerAdoptionAnalyticsRoutes(app, db);
  // ADR-0358 (lane E39) part 2: CMDB sync of the AI asset inventory, admin-only
  registerCmdbSyncRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0069 — CROSS-VENDOR COST CONSOLIDATION. Admin-only by default: the ONLY
  // route here in NON_ADMIN_ROUTES is `GET /v1/users/:userId/cost-consolidated`,
  // which refuses in-handler unless the caller IS that user. Uploading a file
  // that restates a named colleague's spend, asserting that a vendor account is
  // a particular human, and reading fleet-wide spend are all operator authority.
  // The subsystem makes NO outbound request and can write only its own four
  // tables plus `users.cost_center`; imported money lives in a separate table
  // under a CHECK that pins `basis = 'imported'`, so nothing it writes can ever
  // be read back as metered.
  registerCostImportRoutes(app, db);
  // ADR-0322 — opt-in vendor usage/cost pull (off by default, refused when air-gapped). Admin-only by default (none of
  // these routes is in NON_ADMIN_ROUTES); credentials are never returned.
  registerVendorUsagePullRoutes(app, db, {
    dataKey: opts.dataKey,
    deps: {
      ...(opts.vendorUsageFetch ? { fetchImpl: opts.vendorUsageFetch } : {}),
      ...(opts.vendorUsageResolve ? { resolve: opts.vendorUsageResolve } : {}),
    },
  });
  // ADR-0361 — read-only monitoring of sanctioned AI SaaS through vendor compliance APIs (off by default, refused when
  // air-gapped). Admin-only by default (none of these routes is in NON_ADMIN_ROUTES); credentials are never returned.
  registerAiSaasMonitorRoutes(app, db, {
    dataKey: opts.dataKey,
    deps: {
      ...(opts.aiSaasMonitorFetch ? { fetchImpl: opts.aiSaasMonitorFetch, minSpacingMs: 0 } : {}),
      ...(opts.aiSaasMonitorResolve ? { resolve: opts.aiSaasMonitorResolve } : {}),
      ...(opts.aiSaasMonitorConnectors ? { connectors: opts.aiSaasMonitorConnectors } : {}),
    },
  });
  registerAiSaasRemediationRoutes(app, db, {
    dataKey: opts.dataKey,
    deps: {
      ...(opts.aiSaasMonitorFetch ? { fetchImpl: opts.aiSaasMonitorFetch, minSpacingMs: 0 } : {}),
      ...(opts.aiSaasMonitorResolve ? { resolve: opts.aiSaasMonitorResolve } : {}),
      ...(opts.aiSaasMonitorConnectors ? { connectors: opts.aiSaasMonitorConnectors } : {}),
    },
  });
  // ADR-0076 — COST RECONCILIATION. Admin-only through the default gate: the
  // "run now" endpoint and the health/report read. Marks (never deletes)
  // cross-batch duplicate imported lines so a consolidated read cannot count
  // the same vendor fact twice; the scheduled pass (scheduler-jobs.ts) runs
  // the identical function.
  registerCostReconciliationRoutes(app, db);
  // ADR-0070 — TRACE / SPAN OBSERVABILITY. The read surface for the trees the
  // dispatch core, the MCP tool path and the orchestration path record, plus
  // the opt-in OTLP exporter. Listing and reading traces is default-deny with a
  // SELF exception applied in-handler (`NON_ADMIN_ROUTES` above); configuring
  // and firing the exporter is admin-only through the default gate. No trace
  // route can change anything a governance decision depends on — it is a read
  // surface over rows other subsystems already wrote.
  registerTracingRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0058 — REGULATORY COMPLIANCE PACKS. Authoring/activating a pack and
  // recording an attestation are admin (not in NON_ADMIN_ROUTES); EVALUATING a
  // pack is reachable by a non-admin and runs ADR-0047's own
  // `evaluateReportAccess`, so a scorecard never exceeds the caller's own
  // visibility. Nothing here enforces anything: a pack drives the EXISTING
  // §8.3 cascade via its tag, and every control's status is computed from a
  // SELECT over the real ledgers — there is no column an admin can tick.
  registerCompliancePackRoutes(app, db);
  // ADR-0351 slice 2: the EU AI Act deployer-obligation register (admin-only via the default gate)
  registerDeployerRegisterRoutes(app, db);
  // ADR-0056 — THE AI GOVERNANCE COPILOT. The ultimate dogfood: our own
  // flagship agent is a TENANT of the kernel it fronts. Its reads are narrowed
  // to the INVOKING USER's own project scope at query construction (there is no
  // copilot super-reader grant, and an identity-less caller is refused); its
  // narration is an ordinary `executeGovernedDispatch` behind the ordinary
  // `evaluateAgent` check, so it is entitlement-gated, metered into
  // usage_events and audited like any other; the audit rows it reads are
  // treated as UNTRUSTED INPUT through ADR-0042's guardrails; and it has no
  // mutating tools at all — its only route to a change is a proposal that opens
  // an ordinary Approvals-Queue item for a named human.
  // ADR-0056 §5 amendment: the copilot narrator red-team gate settings
  registerCopilotRedteamGateRoutes(app, db);
  registerCopilotRoutes(app, db, {
    dataKey: opts.dataKey,
    narrator: opts.copilotNarrator ?? null,
  });
  // ADR-0172 — the agent builder. Non-admin (owner/sharing checks in-handler);
  // chat dispatches through the governed core AS THE CALLER, so a builder
  // agent never reaches more than the person using it holds.
  registerBuilderRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0053 — the published contract: the OpenAPI document, the versioning /
  // deprecation policy, and the RFC-8594 Deprecation/Sunset headers. Registered
  // here (rather than first) only for readability; the inventory hook at the top
  // of buildApp catches routes in any order.
  registerOpenApiRoutes(app);
  // ADR-0064 — the in-process scheduler's OPERATOR SURFACE. Note what is NOT
  // here: a timer. `buildApp` constructs routes and nothing else; the tick loop
  // is started by the BOOT path (boot.ts) and only when REGULAIT_SCHEDULER says
  // so. ~103 test files construct an app, and a scheduler that started on
  // construction would slow every one of them and make some flaky — which is
  // why "constructing the app starts no timer" is itself asserted in
  // scheduler.test.ts rather than left as an intention.
  registerSchedulerRoutes(app, db, { registry: schedulerJobRegistry({ dataKey: opts.dataKey, ...(opts.artifactStore === undefined ? {} : { artifactStore: opts.artifactStore }) }) });
  const stopAuditPruneScheduler = startAuditPruneScheduler(db);
  app.addHook("onClose", async () => stopAuditPruneScheduler());
  // after-the-response work (a resumed builder turn, a channel reply) finishes first
  app.addHook("onClose", async () => drainBackgroundWork(db));
  registerAnthropicCompat(app, db, { dataKey: opts.dataKey });
  registerOpenAiCompat(app, db, { dataKey: opts.dataKey });
  registerResponsesCompat(app, db, { dataKey: opts.dataKey });
  // ADR-0066 §1 — `GET /v1/models`. Gated by the same onRequest hook as the two
  // shims (on EITHER being enabled), and entitlement-filtered per caller inside
  // the handler, so what a client can list is exactly what it can call.
  registerModelsDiscovery(app, db);
  // ADR-0066 §2 — virtual keys. `GET/POST/PATCH/DELETE /v1/virtual-keys*` are
  // in NON_ADMIN_ROUTES because a user may issue and revoke keys for THEMSELVES
  // (a strict narrowing of their own entitlements); the handlers enforce
  // owner-or-admin per row, and the admin-only fields refuse in-handler.
  registerVirtualKeyRoutes(app, db);
  // ADR-0173 §3 — the model allow-list matrix. GET is any signed-in person's
  // read of the policy as it applies to them (NON_ADMIN_ROUTES); PUT is admin.
  // Enforcement is NOT here: it is the shared model-access decision's.
  registerModelPolicyRoutes(app, db);
  // ADR-0173 batch 2b — the prompt registry and the playground are a person's
  // own work (NON_ADMIN_ROUTES, visibility and edit checked in-handler; every
  // playground call is a governed dispatch as the caller under the
  // "playground" feature). Outbound webhooks are admin-only.
  registerPromptRegistryRoutes(app, db, { dataKey: opts.dataKey });
  registerPlaygroundRoutes(app, db, { dataKey: opts.dataKey });
  registerOutboundWebhookRoutes(app, db, { dataKey: opts.dataKey });

  // ADR-0173 batch 2c
  // Q: annotation queues. Queue setup, enqueue, export and the SLA sweep are
  // admin (default gate); the reviewer inbox, item read and submit are in
  // NON_ADMIN_ROUTES and gated in-handler (named reviewer or admin; no self-review).
  registerAnnotationRoutes(app, db, { dataKey: opts.dataKey });
  // (K) monitoring KRIs, series and dashboards, automation rules and retention
  // holds — all admin-only (none is in NON_ADMIN_ROUTES).
  registerKriRoutes(app, db);
  registerDashboardRoutes(app, db);
  registerAutomationRuleRoutes(app, db, { dataKey: opts.dataKey });

  // ADR-0180 (ADR-0175 batch D3) — continuous assurance. One registration per
  // owner module; each owner fills in its own file. P0: the assurance gate
  // mode (admin-only, audited). A2 measurable conditions, A3 required tests,
  // A8 autonomy, A10 risk tolerance and acceptance (stubs answer 501 until
  // their owner lands).
  registerAssuranceSettingsRoutes(app, db);
  // ADR-0363 slice 1: customer sensitivity labels (admin API; the UI is a #453 gap)
  registerSensitivityLabelRoutes(app, db);
  // ADR-0363 slice 3: AI app risk attributes and the risk-ranked shadow-AI inventory (read-only; UI is a #453 gap)
  registerAiAppRiskRoutes(app, db);
  // ADR-0211 (P17): the default-off switch for transferred and avoided risk treatments
  registerRiskTreatmentSettingsRoutes(app, db);
  registerConditionMetricRoutes(app, db);
  registerRequiredTestRoutes(app, db);
  registerAutonomyRoutes(app, db);
  registerRiskToleranceRoutes(app, db);

  // ADR-0182 (ADR-0175 batch D4) — accountability records. One registration
  // per slice module; each slice fills in its own file. P0: the use case's EU
  // AI Act role (owner or admin; narrowing is an admin's audited relaxation).
  // A11 decision regression, A12 incidents, A13 feedback and appeal (with the
  // two public signed-link routes), A14 AI literacy, S5 alert owner and
  // ticket (stubs answer 501 until their slice lands).
  registerEuAiActRoleRoutes(app, db);
  registerDecisionRegressionRoutes(app, db);
  registerIncidentRoutes(app, db, { dataKey: opts.dataKey });
  registerFeedbackRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0225 (P13 d): the public trust centre, AI system cards and the auditor portal (shipped off)
  registerTrustPagesRoutes(app, db, { dataKey: opts.dataKey });
  registerAiLiteracyRoutes(app, db);
  registerAlertOwnershipRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0186 (batch 4, AgentCoordination §4.9). A: passkeys and step-up (self
  // routes are in NON_ADMIN_ROUTES; the admin passkey routes are not). B: the
  // approval signing options (the extended decide is the existing route).
  // R: receipts. S: anchor timestamps. V: detection content. All admin-only
  // unless listed in NON_ADMIN_ROUTES.
  registerPasskeyRoutes(app, db);
  registerStepUpRoutes(app, db, { dataKey: opts.dataKey });
  registerApprovalSigningRoutes(app, db);
  registerDecisionReceiptRoutes(app, db, { dataKey: opts.dataKey });
  registerAuditTimestampRoutes(app, db);
  registerDetectionContentRoutes(app, db);
  registerDetectionFeedRoutes(app, db);
  // ADR-0188 S1: per-agent and workload identity (route classes in route-classes.ts)
  registerIdentityRoutes(app, db, { dataKey: opts.dataKey });
  // ADR-0189 B1: the Decision BOM and AI BOM (admin-only route class until B4's export-role check)
  registerBomRoutes(app, db);
  // ADR-0189 B9 (R51): supplier-declared SPDX properties of models and datasets (admin-only, audited)
  registerAiBomSpdxFieldRoutes(app, db);
  registerIsolationRoutes(app, db);
  // ADR-0190 I5: an engine task's artifact input is streamed from the same artifact store the upload route writes
  const engineTaskStore = opts.artifactStore === undefined ? {} : { artifactStore: opts.artifactStore };
  registerExecutorChannelRoutes(app, db, {
    // ADR-0364 S3: a robot placement's end carries its Smokescreen log, stored as that run's egress evidence
    robotEgressLog: robotEgressLogHook(opts.artifactStore ?? null),
    ...(opts.executorChannel ?? {}),
    ...(opts.dataKey ? { dataKey: opts.dataKey } : {}),
    ...engineTaskStore,
    engineTasks: engineTaskChannelHooks,
  });
  // ADR-0187 (batch 5, AgentCoordination §4.10): the engines (admin; GET is any
  // user), engine runs and schedules (any user, own runs), and the runner routes
  // (the runner's self token only: registerEngineRunnerScopeHook).
  registerEngineRoutes(app, db, { dataKey: opts.dataKey, ...opts.engines });
  registerEngineRunRoutes(app, db, { dataKey: opts.dataKey, ...engineTaskStore, ...opts.engines });
  // ADR-0187 B5-M: model-artifact upload, list and view (own uploads; an admin sees all), and the
  // runner's artifact stream (the runner's self token, live lease only)
  registerModelArtifactRoutes(app, db, opts.artifactStore === undefined ? {} : { artifactStore: opts.artifactStore });
  // ADR-0216: signing keys (admin), signatures (uploader or admin), supply-chain relaxations (admin, step-up)
  registerModelSupplyChainRoutes(app, db);
  // lane L7 (P14 + P16): model-file lineage
  registerModelLineageRoutes(app, db);
  // ADR-0224 (P13 c): records of processing and data-subject requests (admin-only, the default gate)
  registerPrivacyOpsRoutes(app, db, { dataKey: opts.dataKey });

  // ADR-0031 item 2: the audit read surface used to be hard-capped at 100 rows
  // with a userId filter (plus PR #79's deployMode) and nothing else — for a
  // compliance product that means no admin could ever see row 101. It now pages
  // with an opaque keyset cursor on the stable (at DESC, id DESC) sort, and
  // filters on from/to/objectType/objectId/effect as well as userId and deployMode —
  // all through the SAME auditFilters() the CSV export uses. Callers that pass
  // nothing get EXACTLY the old behaviour: the newest 100 rows under `entries`.
  // ADR-0226: the audit trail under the shared list contract. The trail already pages by a keyset `cursor`, so here
  // the switch is any of sort/dir/offset/count (a caller paging with `cursor` alone keeps the old response); the
  // default sort is the same (at DESC, id DESC) keyset, so the contract's cursor is the same cursor.
  const auditListReader: ListReader<AuditListRow> = {
    fetch: (q) =>
      db
        .select({ ...auditLogColumns, userName: userNameSql(auditLog.userId), _cursorAt: q.cursorAt })
        .from(auditLog)
        .where(q.where)
        .orderBy(...q.orderBy)
        .limit(q.limit)
        .offset(q.offset),
    countable: (where) => db.select({ one: sql`1` }).from(auditLog).where(where),
    idOf: (r) => r.id,
  };
  const auditListWhere = (q: AuditFilterInput): SQL | undefined => {
    const filters = auditFilters(q, q.from ?? null, q.to ?? null);
    return filters.length ? and(...filters) : undefined;
  };
  app.get("/v1/audit/export.xlsx", async (req, reply) => {
    try {
      const q = req.query as Record<string, unknown>;
      const filters = auditFilterQuery.strict().parse(filterParams(q));
      const unknownType = unknownAuditObjectType(filters);
      if (unknownType) return reply.status(400).send(unknownType);
      const ex = parseListExport(AUDIT_LIST, q);
      await sendListExport(db, req, reply, AUDIT_LIST, auditListReader, auditListWhere(filters), ex, filters);
      return reply;
    } catch (e) {
      return sendListError(reply, e);
    }
  });
  app.get("/v1/audit", async (req, reply) => {
    const raw = (req.query ?? {}) as Record<string, unknown>;
    if (["sort", "dir", "offset", "count"].some((k) => raw[k] !== undefined)) {
      try {
        const filters = auditFilterQuery.strict().parse(filterParams(raw));
        const unknownType = unknownAuditObjectType(filters);
        if (unknownType) return reply.status(400).send(unknownType);
        const page = parseListPage(AUDIT_LIST, raw);
        return await runListPage(db, AUDIT_LIST, auditListReader, auditListWhere(filters), page);
      } catch (e) {
        return sendListError(reply, e);
      }
    }
    const q = auditQuery.parse(req.query);
    const unknownType = unknownAuditObjectType(q);
    if (unknownType) return reply.status(400).send(unknownType);
    const cursor = q.cursor ? decodeCursor(q.cursor) : null;
    if (q.cursor && !cursor) return reply.status(400).send({ error: "invalid_cursor" });

    const filters = auditFilters(q, q.from ?? null, q.to ?? null);
    if (cursor) filters.push(afterCursorDesc(auditLog.at, auditLog.id, cursor));

    // one extra row decides hasMore without a second COUNT over a table that
    // grows a row per governed call
    const rows = await db
      .select({ ...auditLogColumns, atText: atTextSql(auditLog.at) })
      .from(auditLog)
      .where(filters.length ? and(...filters) : undefined)
      .orderBy(desc(auditLog.at), desc(auditLog.id))
      .limit(q.limit + 1);

    const hasMore = rows.length > q.limit;
    const page = hasMore ? rows.slice(0, q.limit) : rows;
    const last = page[page.length - 1];
    return {
      // `atText` is a cursor-derivation detail, never part of the row contract
      entries: page.map(({ atText: _atText, ...entry }) => entry),
      pageSize: page.length,
      maxPageSize: AUDIT_MAX_PAGE_SIZE,
      hasMore,
      nextCursor: hasMore && last ? encodeCursor({ at: last.atText, id: last.id }) : null,
    };
  });

  // ADR-0022: CSV export of the (filtered) audit trail — the compliance
  // deliverable auditors actually ask for. Admin-only via the default gate;
  // same download pattern as the per-project costs CSV.
  //
  // ADR-0031: this used to `select()` the WHOLE filtered table, materialise it
  // into a JS array and concatenate one giant string — with audit_log growing a
  // row per governed call and auto-prune OFF by default, that is an OOM of the
  // container waiting to happen. It now streams: keyset batches over
  // (at DESC, id DESC), written to reply.raw a batch at a time, under a
  // defaulted date window and a hard row ceiling — BOTH disclosed (headers
  // always, plus a trailing comment row whenever the file is not the complete
  // answer). The column shape is unchanged, so a complete export is
  // byte-identical to what the old code produced.
  // A4 (ADR-0027): `deployMode` is its own column. A row with no mode is
  // written as the literal `unknown` rather than an empty cell — the same word
  // the filter uses — so an auditor reading the export can never mistake "we
  // never recorded a mode here" for "hosted" or for a lost value.
  const AUDIT_CSV_HEADER = [
    "at",
    "userId",
    "userName",
    "objectType",
    "objectId",
    "serverId",
    "toolName",
    "effect",
    "ruleId",
    "deployMode",
    "reason",
    "detail",
  ] as const;

  app.get("/v1/audit.csv", async (req, reply) => {
    const q = auditCsvQuery.parse(req.query);
    const unknownType = unknownAuditObjectType(q);
    if (unknownType) return reply.status(400).send(unknownType);
    // ADR-0116. `signed=1` wraps THE SAME bytes in an offline-verifiable
    // bundle. It is a separate parse because auditFilterQuery is shared with
    // the JSON list route, which has no bundle form.
    const wantsBundle = (() => {
      const raw = (req.query as Record<string, unknown> | undefined)?.signed;
      return raw === "1" || raw === "true";
    })();
    const win = resolveCsvWindow(q.from, q.to);
    const filters = auditFilters(q, win.from, win.to);
    const where = filters.length ? and(...filters) : undefined;

    // The userName column needs a display name per row. The old code loaded
    // EVERY user up front; we resolve lazily per batch and memoise, so the map
    // is bounded by the distinct users actually present in the export.
    const nameOf = new Map<string, string>();
    const resolveNames = async (ids: string[]) => {
      const missing = [...new Set(ids)].filter((id) => !nameOf.has(id));
      if (missing.length === 0) return;
      const rows = await db
        .select({ id: users.id, displayName: users.displayName, email: users.email })
        .from(users)
        .where(inArray(users.id, missing));
      for (const u of rows) nameOf.set(u.id, u.displayName || u.email);
      for (const id of missing) if (!nameOf.has(id)) nameOf.set(id, "");
    };

    // ADR-0173 batch 2c fix round A: rows are formatted by the shared
    // `csvRecord` (csv-stringify, `escape_formulas`), so a reason or detail
    // that starts with = + - @ opens as text, never as a spreadsheet formula.

    // filename names every filter that shaped the file, so two downloads taken
    // with different filters never collide in a downloads folder
    const suffix = `${q.userId ? `-${q.userId.slice(0, 8)}` : ""}${q.objectId ? `-${q.objectId.slice(0, 8)}` : ""}${q.deployMode ? `-${q.deployMode}` : ""}`;
    type Row = typeof auditLog.$inferSelect & { atText: string };
    // A bundle is held in memory to be hashed and signed, so it takes its own
    // (lower, and DISCLOSED) ceiling rather than the streaming one. The
    // truncation notice `emitCsv` appends is inside the signed bytes, so a
    // short bundle says it is short.
    const bundleMaxRows = exportBundleMaxCsvRows();
    const spec: CsvStreamSpec<Row> = {
      filename: `audit-log${suffix}.csv`,
      header: AUDIT_CSV_HEADER,
      eol: "\n",
      batchSize: csvBatchRows(),
      maxRows: wantsBundle ? Math.min(csvMaxRows(), bundleMaxRows) : csvMaxRows(),
      window: win,
      fetchPage: async (after, limit) => {
        const pageWhere = after
          ? and(...filters, afterCursorDesc(auditLog.at, auditLog.id, after))
          : where;
        const rows = (await db
          .select({ ...auditLogColumns, atText: atTextSql(auditLog.at) })
          .from(auditLog)
          .where(pageWhere)
          .orderBy(desc(auditLog.at), desc(auditLog.id))
          .limit(limit)) as Row[];
        await resolveNames(rows.map((r) => r.userId));
        return rows;
      },
      cursorOf: (r) => ({ at: r.atText, id: r.id }),
      renderRow: (r) =>
        csvRecord([
          r.at.toISOString(),
          r.userId,
          nameOf.get(r.userId) ?? "",
          r.objectType,
          r.objectId,
          r.serverId,
          r.toolName,
          r.effect,
          r.ruleId,
          r.deployMode ?? "unknown",
          r.reason,
          r.detail,
        ]),
      hasRowsOutsideWindow: async () => {
        if (!win.from) return false;
        // the SAME filters with the window inverted — the disclosure must speak
        // about the rows this export would have covered, not about every row
        const older = auditFilters(q, null, win.from);
        const rows = await db
          .select({ id: auditLog.id })
          .from(auditLog)
          .where(older.length ? and(...older) : undefined)
          .limit(1);
        return rows.length > 0;
      },
    };

    if (!wantsBundle) {
      await streamCsv<Row>(reply, spec);
      return;
    }

    // AER-008: check the signing key BEFORE the export is recorded. A keyless deployment must leave
    // an accurate refusal in the trail — never an "exported" row for a bundle that was not produced.
    const signingKey = resolveExportSigningKey();
    if (!signingKey.ok) {
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
        objectType: "audit_export",
        objectId: null,
        effect: "deny",
        ruleId: "audit-export-unsigned-refused",
        ruleChain: [signingKey.ruleId],
        reason:
          "a signed audit export was requested and REFUSED because the export signing key is not usable " +
          `(${signingKey.ruleId}) — no bundle was produced and an unsigned one is not emitted in its place`,
        detail: { refusal: signingKey.ruleId },
      });
      return reply.status(409).send({ error: signingKey.ruleId, detail: signingKey.reason });
    }

    const collected = await collectCsv<Row>(spec);
    await db.insert(auditLog).values({
      userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
      objectType: "audit_export",
      objectId: null,
      effect: "allow",
      ruleId: "audit-export-signed",
      ruleChain: [],
      reason:
        `the audit trail was exported as a SIGNED, offline-verifiable bundle (${collected.rows} row(s)` +
        `${collected.truncated ? ", TRUNCATED at the bundle row ceiling" : ""}) — the whole point of ` +
        "the bundle is that it leaves the platform and is checked without it, so the act of producing " +
        "one is itself a chained record",
      detail: {
        rows: collected.rows,
        truncated: collected.truncated,
        disclosed: collected.disclosed,
        maxRows: spec.maxRows,
        windowSource: win.source,
      },
    });
    const license = await resolveLicense(db);
    const bundle = await buildExportBundle({
      db,
      subject: {
        kind: "audit-log",
        id: null,
        descriptor: {
          filters: {
            userId: q.userId ?? null,
            objectType: q.objectType ?? null,
            effect: q.effect ?? null,
            deployMode: q.deployMode ?? null,
          },
          windowFrom: win.from ? win.from.toISOString() : null,
          windowTo: win.to ? win.to.toISOString() : null,
          windowSource: win.source,
          rows: collected.rows,
          rowCeiling: spec.maxRows,
          truncated: collected.truncated,
          disclosureRowAppended: collected.disclosed,
        },
      },
      content: [
        { name: spec.filename, contentType: "text/csv", body: Buffer.from(collected.csv, "utf8") },
      ],
      actor: { userId: req.authCtx.userId ?? null, via: req.authCtx.via },
      licenseId: license.document?.licenseId ?? null,
    });
    if (!bundle.ok) {
      // the key passed the preflight but the build still refused (e.g. the file changed underneath):
      // the "exported" row above is now false, so the trail records the correction next to it
      await db.insert(auditLog).values({
        userId: req.authCtx.userId ?? "00000000-0000-0000-0000-000000000000",
        objectType: "audit_export",
        objectId: null,
        effect: "deny",
        ruleId: "audit-export-signed-failed",
        ruleChain: [bundle.ruleId],
        reason:
          "the signed audit export recorded just before this row was NOT produced — building the bundle " +
          `was refused (${bundle.ruleId}); no archive left the platform`,
        detail: { refusal: bundle.ruleId },
      });
      return reply.status(409).send({ error: bundle.ruleId, detail: bundle.reason });
    }
    for (const [k, v] of Object.entries(securityHeaders("application/gzip"))) reply.header(k, v);
    reply.header("content-type", "application/gzip");
    reply.header("content-disposition", `attachment; filename="${bundle.filename}"`);
    reply.header("x-regulait-export-signing-key-id", bundle.keyId);
    reply.header("x-regulait-export-signing-key-fingerprint", bundle.fingerprint);
    reply.header("x-regulait-export-row-limit", String(spec.maxRows));
    return reply.send(bundle.archive);
  });

  /**
   * ADR-0116 — the OUT-OF-BAND publication point for the export trust root.
   *
   * This is the value an admin reads once and hands to their auditor through a
   * channel the auditor already trusts. It is deliberately NOT what
   * `scripts/verify-export-bundle.sh` fetches: a verifier that phoned this
   * endpoint would be back to "verification requires the product running",
   * which is the thing the bundle exists to escape.
   */
  app.get("/v1/exports/signing-key", async (_req, reply) => {
    const key = resolveExportSigningKey();
    if (!key.ok) {
      return reply.status(409).send({
        configured: false,
        error: key.ruleId,
        detail: key.reason,
      });
    }
    return {
      configured: true,
      keyId: key.keyId,
      fingerprint: key.fingerprint,
      publicKeyPem: key.publicKeyPem,
      algorithm: "ed25519",
      reproduce: "openssl pkey -pubin -in <key>.pub -outform DER | sha256sum",
      note:
        "Give this fingerprint to your auditor ONCE, through a channel they already trust. They pass " +
        "it to scripts/verify-export-bundle.sh --fingerprint and never need to contact this " +
        "deployment, or the vendor, again. The key is held by THIS deployment; the vendor does not " +
        "have it and cannot verify on your behalf.",
    };
  });

  return app;
}

/**
 * The gateway's global error handler (registered by `buildApp`). Exported so
 * `log-leak.test.ts` drives the real mapping offline (N8 F5): what reaches
 * the caller and what reaches the log for every error shape.
 */
export function handleGatewayError(err: unknown, req: FastifyRequest, reply: FastifyReply): FastifyReply {
  if (err instanceof z.ZodError) {
    return reply.status(400).send({ error: "validation", issues: err.issues });
  }
  // Postgres constraint violations surface as DrizzleQueryError wrapping the
  // pg error; map them to client errors instead of a generic 500.
  if (err instanceof WorkflowStateError) {
    return reply.status(409).send({ error: "invalid_workflow_state", detail: err.message });
  }
  if (err instanceof RunStateError) {
    return reply.status(409).send({ error: "invalid_run_state", detail: err.message });
  }
  if (err instanceof MergeConflictError) {
    return reply.status(422).send({ error: "template_merge_conflict", detail: err.message });
  }
  // ADR-0073: a governance artifact has stored versions but none is active.
  // A real refusal with the reason stated, never a call that proceeds with the
  // rule/profile silently absent.
  if (err instanceof ConfigVersionUnresolvableError) {
    return reply.status(409).send({ error: "config_version_unresolvable", detail: err.message });
  }
  // ADR-0186 A: an approval-rule write whose pool can never reach its quorum
  if (err instanceof ApprovalRuleWriteRefusedError) {
    return reply.status(err.status).send(err.body);
  }
  if (err instanceof ExternalEffectBlockedError) {
    return reply.status(err.statusCode).send({ error: err.code, detail: err.message });
  }
  // ADR-0338: a vendor control decision refused inside its transaction (the whole decision rolled back)
  if (err instanceof VendorAgentControlDecideError || err instanceof VendorControlDelegatedDecideError) {
    return reply.status(err.statusCode).send({ error: err.code, detail: err.message });
  }
  // ADR-0189 R25 item 6: a sign-off refused because its AI BOM snapshot cannot be
  // signed (409 bom_signing_unavailable); its transaction has already rolled back
  // ADR-0233 (S6): credential-shaped text in a content column is refused, naming the field and the
  // rule labels, never the value; the caller's transaction has already rolled back
  if (err instanceof ContentCredentialError) {
    return reply.status(422).send({ error: err.code, field: err.field, column: `${err.table}.${err.column}`, rules: err.rules, detail: err.message });
  }
  if (err instanceof AiBomError) {
    return reply.status(err.status).send({ ...(err.extra ?? {}), error: err.code, detail: err.message });
  }
  const pgCode = (err as { cause?: { code?: string } }).cause?.code;
  if (pgCode === "23505") return reply.status(409).send({ error: "conflict" });
  if (pgCode === "23503") return reply.status(400).send({ error: "invalid_reference" });
  // ADR-0167 (SEC-03): Fastify's OWN client-side refusals — a body over the
  // limit (413), a malformed JSON body (400), an unknown content type (415)
  // — are FastifyErrors carrying `code: FST_ERR_*` and a 4xx statusCode.
  // They used to fall through to the 500 below, which reported a client
  // fault as a server fault, discarded the reason, and made the two import
  // routes' honest "payloads are bounded at N bytes" messages unreachable.
  // N8 (2026-10-17): neither the line nor the response carries the parser's
  // message, which can quote the uploaded body — a fixed sentence per code
  // to the caller, the code, route and status (and pino's reqId) to the log.
  const refusal = parserRefusal(err);
  if (refusal) {
    req.log.warn(parserRefusalLogFields(req, refusal), "request body refused");
    return reply.status(refusal.status).send(refusal.body);
  }
  const fields = unhandledErrorLogFields(req, err);
  req.log.error(fields, "unhandled error");
  // DEBUG_ERRORS=1 additionally prints the line and the stack to stderr even
  // when the logger is off — documented in docs/deployment/INSTALL.md. N8 F1:
  // the same withheld fields as the log line, never the raw error (a failed
  // query's bound values, a SyntaxError's quoted body): turning a debug knob
  // on must not relax what reaches a collector (ADR-0180).
  if (process.env.DEBUG_ERRORS) {
    console.error("GATEWAY ERR:", redactLogText(JSON.stringify({ ...fields, err: errSerializer(err) })));
  }
  return reply.status(500).send({ error: "internal" });
}
