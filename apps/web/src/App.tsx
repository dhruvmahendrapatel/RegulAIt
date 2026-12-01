import { lazy, Suspense, type ComponentType } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createBrowserRouter, Navigate, Outlet, Route, RouterProvider, Routes, useLocation } from "react-router-dom";
import { SessionProvider, useSession } from "./session/SessionContext";
import { ToastProvider } from "./ui/toast";
import { SkeletonBlock } from "./ui/kit";
import { RouteFallback, RouteLoadingAnnouncer } from "./shell/RouteFallback";
import { RootRouteError, ShellRouteBoundary } from "./shell/RouteError";
import AppShell from "./shell/AppShell";
import { RequireAdmin } from "./views/admin/RequireAdmin";

// ADR-0196 U4: the screens load on demand. Each module under ./screens is one chunk, the screens of one console
// section (the admin groups in shell/suites.tsx) or one workspace area; a section's screens share their code, so
// a chunk per screen would cost more in total than it saves on a first visit. A navigation runs in a transition
// (the router's default), so the current screen stays up while the next one loads; RouteFallback shows only on a
// first load, inside the shell.
const LoginPage = screen(() => import("./screens/auth"), "LoginPage");
const ForcedPasswordChange = screen(() => import("./screens/auth"), "ForcedPasswordChange");
const ForcedMfaEnroll = screen(() => import("./screens/auth"), "ForcedMfaEnroll");
const HomePage = lazy(() => import("./views/home/HomePage"));
const ChatPage = lazy(() => import("./views/chat/ChatPage"));
const BuilderChatPage = screen(() => import("./screens/builder"), "BuilderChatPage");
const BuilderInboxPage = screen(() => import("./screens/builder"), "BuilderInboxPage");
const BuilderAgentsPage = screen(() => import("./screens/builder"), "BuilderAgentsPage");
const BuilderAgentEditorPage = screen(() => import("./screens/builder"), "BuilderAgentEditorPage");
const BuilderTemplatesPage = screen(() => import("./screens/builder"), "BuilderTemplatesPage");
const BuilderTemplateDetailPage = screen(() => import("./screens/builder"), "BuilderTemplateDetailPage");
const BuilderIntegrationsPage = screen(() => import("./screens/builder"), "BuilderIntegrationsPage");
const BuilderSkillsPage = screen(() => import("./screens/builder"), "BuilderSkillsPage");
const BuilderUsagePage = screen(() => import("./screens/builder"), "BuilderUsagePage");
// ADR-0173 batch 2b — the governed prompt registry, the playground and outbound webhooks
const BuilderPromptsPage = screen(() => import("./screens/builder"), "BuilderPromptsPage");
const BuilderPromptDetailPage = screen(() => import("./screens/builder"), "BuilderPromptDetailPage");
const BuilderPlaygroundPage = screen(() => import("./screens/builder"), "BuilderPlaygroundPage");
const WebhooksPage = screen(() => import("./screens/admin-integrations"), "WebhooksPage");
const SiemDeliveryPage = screen(() => import("./screens/admin-integrations"), "SiemDeliveryPage");
const ModelsPage = lazy(() => import("./views/models/ModelsPage"));
const RunsPage = screen(() => import("./screens/runs"), "RunsPage");
const RunDetailPage = screen(() => import("./screens/runs"), "RunDetailPage");
const WorkflowsPage = screen(() => import("./screens/workflows"), "WorkflowsPage");
const WorkflowDetailPage = screen(() => import("./screens/workflows"), "WorkflowDetailPage");
const InboxPage = screen(() => import("./screens/inbox"), "InboxPage");
// ADR-0173 batch 2c (Q): annotation queues (admin setup) and the reviewer view
const AnnotationReviewPage = screen(() => import("./screens/inbox"), "AnnotationReviewPage");
const AnnotationQueuesPage = screen(() => import("./screens/admin-quality-security"), "AnnotationQueuesPage");
const ProjectsPage = screen(() => import("./screens/projects"), "ProjectsPage");
const ProjectDetailPage = screen(() => import("./screens/projects"), "ProjectDetailPage");
const ProjectContextPage = screen(() => import("./screens/projects"), "ProjectContextPage");
const ContextGraphPage = screen(() => import("./screens/projects"), "ContextGraphPage");
const ContextIndexPage = screen(() => import("./screens/projects"), "ContextIndexPage");
const SpendPage = lazy(() => import("./views/spend/SpendPage"));
// P3 (#453): the Account area (the Account page + its full sessions and passkeys lists) as one lazy chunk owning its
// nested <Routes> (views/account/AccountSubpages.tsx); the SPA route census follows it.
const AccountArea = lazy(() => import("./views/account/AccountSubpages"));
const UsersPage = screen(() => import("./screens/admin-identity-access"), "UsersPage");
const RolesPage = screen(() => import("./screens/admin-identity-access"), "RolesPage");
const TeamsPage = screen(() => import("./screens/admin-identity-access"), "TeamsPage");
const ClientAccessPage = screen(() => import("./screens/admin-identity-access"), "ClientAccessPage");
const SsoArea = screen(() => import("./screens/admin-identity-access"), "SsoArea");
const ScimPage = screen(() => import("./screens/admin-identity-access"), "ScimPage");
const CredentialsPage = screen(() => import("./screens/admin-identity-access"), "CredentialsPage");
const AgentCredentialsPage = screen(() => import("./screens/admin-identity-access"), "AgentCredentialsPage");
const GroupMappingsPage = screen(() => import("./screens/admin-identity-access"), "GroupMappingsPage");
const VirtualKeysPage = screen(() => import("./screens/admin-identity-access"), "VirtualKeysPage");
const WorkloadIdentitiesArea = screen(() => import("./screens/admin-identity-access"), "WorkloadIdentitiesArea");
const RulesEnginePage = screen(() => import("./screens/admin-policies-gates"), "RulesEnginePage");
const SimulationPage = screen(() => import("./screens/admin-policies-gates"), "SimulationPage");
const AbacPoliciesPage = screen(() => import("./screens/admin-policies-gates"), "AbacPoliciesPage");
const GuardrailsPage = screen(() => import("./screens/admin-policies-gates"), "GuardrailsPage");
// ADR-0363 (lane E13): its own lazy chunk with its own ADR-0344 ceiling, loaded only when sensitivity labels is opened
const SensitivityLabelsPage = lazy(() => import("./views/admin/governance/SensitivityLabelsPage"));
const ContentTrustPage = screen(() => import("./screens/admin-policies-gates"), "ContentTrustPage");
const ModelPolicyPage = screen(() => import("./screens/admin-policies-gates"), "ModelPolicyPage");
const EvalsPage = screen(() => import("./screens/admin-quality-security"), "EvalsPage");
const ModelRiskPage = screen(() => import("./screens/admin-ai-governance"), "ModelRiskPage");
// ADR-0222 (P13(a)): its own lazy chunk, loaded only when fairness testing is opened
const FairnessTestingPage = lazy(() => import("./views/admin/governance/FairnessTestingPage"));
const UseCasesPage = screen(() => import("./screens/admin-ai-governance"), "UseCasesPage");
const IntakeWizardPage = screen(() => import("./screens/admin-ai-governance"), "IntakeWizardPage");
const ReviewPolicyPage = screen(() => import("./screens/admin-ai-governance"), "ReviewPolicyPage");
const TrustDashboardPage = screen(() => import("./screens/admin-overview"), "TrustDashboardPage");
const UseCaseOverviewPage = screen(() => import("./screens/admin-ai-governance"), "UseCaseOverviewPage");
const GovernanceAlertsPage = screen(() => import("./screens/admin-overview"), "GovernanceAlertsPage");
const DependencyGraphPage = screen(() => import("./screens/admin-ai-governance"), "DependencyGraphPage");
const RegulatoryIntelligencePage = screen(() => import("./screens/admin-ai-governance"), "RegulatoryIntelligencePage");
const RegulatoryFeedSourcesPage = screen(() => import("./screens/admin-ai-governance"), "RegulatoryFeedSourcesPage");
const VendorsPage = screen(() => import("./screens/admin-ai-governance"), "VendorsPage");
// ADR-0221: the supplier portal switch and the custom supplier questionnaires
const SupplierQuestionnairesPage = screen(() => import("./screens/admin-ai-governance"), "SupplierQuestionnairesPage");
const RisksPage = screen(() => import("./screens/admin-ai-governance"), "RisksPage");
const InventoryPage = screen(() => import("./screens/admin-access-reviews"), "InventoryPage");
const CampaignsPage = screen(() => import("./screens/admin-access-reviews"), "CampaignsPage");
const RecommendationsPage = screen(() => import("./screens/admin-access-reviews"), "RecommendationsPage");
const SodRulesPage = screen(() => import("./screens/admin-access-reviews"), "SodRulesPage");
const EndpointDecisionsPage = screen(() => import("./screens/admin-endpoint"), "EndpointDecisionsPage");
const EndpointFleetPage = screen(() => import("./screens/admin-endpoint-fleet"), "EndpointFleetPage");
const ManagedSettingsDriftPage = screen(() => import("./screens/admin-endpoint"), "ManagedSettingsDriftPage");
const AgentRiskPage = screen(() => import("./screens/admin-agent-risk"), "AgentRiskPage");
const AgentRiskDetailPage = screen(() => import("./screens/admin-agent-risk"), "AgentRiskDetailPage");
const AiSaasMonitoringPage = screen(() => import("./screens/admin-ai-saas"), "AiSaasMonitoringPage");
const AiSaasRemediationPage = screen(() => import("./screens/admin-ai-saas-remediation"), "AiSaasRemediationPage");
const AiSaasConnectorPage = screen(() => import("./screens/admin-ai-saas"), "AiSaasConnectorPage");
const PosturePage = screen(() => import("./screens/admin-overview"), "PosturePage");
const RedTeamPage = screen(() => import("./screens/admin-quality-security"), "RedTeamPage");
const OpenApiToolSourcesPage = screen(() => import("./screens/admin-openapi-tools"), "OpenApiToolSourcesPage");
const OpenApiToolSourcePage = screen(() => import("./screens/admin-openapi-tools"), "OpenApiToolSourcePage");
const AdmissionReviewPage = screen(() => import("./screens/admin-integrations"), "AdmissionReviewPage");
const ReportsPage = screen(() => import("./screens/admin-overview"), "ReportsPage");
const PromptVersionsPage = screen(() => import("./screens/admin-policies-gates"), "PromptVersionsPage");
const ApprovalsAdminPage = screen(() => import("./screens/admin-approvals-audit"), "ApprovalsAdminPage");
const ReviewWorkbenchPage = screen(() => import("./screens/admin-approvals-audit"), "ReviewWorkbenchPage");
const AuditLogPage = screen(() => import("./screens/admin-approvals-audit"), "AuditLogPage");
const ShadowAiPage = screen(() => import("./screens/admin-ai-governance"), "ShadowAiPage");
const DiscoverySourcesArea = screen(() => import("./screens/admin-ai-governance"), "DiscoverySourcesArea");
const CopilotPage = screen(() => import("./screens/admin-overview"), "CopilotPage");
const ChatOpsArea = screen(() => import("./screens/admin-approvals-audit"), "ChatOpsArea");
const LineagePage = screen(() => import("./screens/admin-approvals-audit"), "LineagePage");
const RegulAItLlmPage = screen(() => import("./screens/admin-integrations"), "RegulAItLlmPage");
const TracesPage = screen(() => import("./screens/admin-approvals-audit"), "TracesPage");
// ADR-0173 batch 2c (K)
const MonitoringPage = screen(() => import("./screens/admin-overview"), "MonitoringPage");
const WorkflowTemplatesPage = screen(() => import("./screens/admin-policies-gates"), "WorkflowTemplatesPage");
// ADR-0341 follow-up: the sub-process catalogue, its own lazy chunk
const SubProcessesPage = lazy(() => import("./views/builder/pipelines/SubProcessesPage"));
// ADR-0341 — the visual pipeline builder: its own chunk (the canvas inside it is a further lazy chunk)
const PipelineBuilderPage = lazy(() => import("./views/builder/pipelines/PipelineBuilderPage"));
const AgentsArea = screen(() => import("./screens/admin-integrations"), "AgentsArea");
const ModelCredentialsPage = screen(() => import("./screens/admin-integrations"), "ModelCredentialsPage");
const CustomProvidersPage = screen(() => import("./screens/admin-integrations"), "CustomProvidersPage");
const ExternalScorersPage = screen(() => import("./screens/admin-quality-security"), "ExternalScorersPage");
// CX slice 11 (INT-002..005): the connector credential and entitlement screen is its own lazy chunk, as the catalogue
// below is, so its growth stays inside its own ceiling and adds nothing to admin-integrations (ADR-0344)
const ConnectorsPage = screen(() => import("./views/admin/integrations/ConnectorsPage"), "default");
// ADR-0255: the governed connector catalogue is its own lazy chunk, loaded only when opened, so it adds nothing to the
// entry bundle or to admin-integrations (ADR-0344 per-route budgets)
const ConnectorCataloguePage = screen(() => import("./views/admin/integrations/ConnectorCataloguePage"), "default");
const ReadSetupPage = screen(() => import("./views/admin/governance/ReadSetupPage"), "default");
const EntitlementLinksPage = screen(() => import("./views/admin/governance/EntitlementLinksPage"), "default");
const EntitlementFindingsPage = screen(() => import("./views/admin/governance/EntitlementFindingsPage"), "default");
const ProcessAnalyticsPage = screen(() => import("./views/admin/governance/ProcessAnalyticsPage"), "default");
const WorkflowSchedulesPage = screen(() => import("./views/admin/governance/WorkflowSchedulesPage"), "default");
const WorkflowIncidentsPage = screen(() => import("./views/admin/governance/WorkflowIncidentsPage"), "default");
// P3 (#453 c6527514889): each long operations/cost area is one lazy chunk whose module owns its nested <Routes> — the
// overview at the index, each full list on its own page — so the sub-pages add nothing to the entry bundle.
const McpServersArea = screen(() => import("./screens/admin-integrations"), "McpServersArea");
// ADR-0246 (P27): a server's definition pins, in the MCP pinning chunk rather than admin-integrations (ADR-0344 budgets)
const McpDefinitionPinsPage = screen(() => import("./views/admin/integrations/McpPinning"), "McpDefinitionPinsPage");
const McpPinningPage = screen(() => import("./views/admin/integrations/McpPinning"), "McpPinningPage");
const GitConnectionsPage = screen(() => import("./screens/admin-integrations"), "GitConnectionsPage");
const PmConnectionsPage = screen(() => import("./screens/admin-integrations"), "PmConnectionsPage");
const DeployTargetsPage = screen(() => import("./screens/admin-integrations"), "DeployTargetsPage");
const EnginesArea = screen(() => import("./screens/admin-integrations"), "EnginesArea");
const CostDashboardPage = screen(() => import("./screens/admin-cost-optimization"), "CostDashboardPage");
const CostConsolidationArea = screen(() => import("./screens/admin-cost-optimization"), "CostConsolidationArea");
const AdoptionPage = screen(() => import("./screens/admin-adoption"), "AdoptionPage");
const CmdbPage = screen(() => import("./screens/admin-cmdb"), "CmdbPage");
const SpendMonitorPage = screen(() => import("./screens/admin-cost-optimization"), "SpendMonitorPage");
const BillingPage = screen(() => import("./screens/admin-cost-optimization"), "BillingPage");
const OptimizationPage = screen(() => import("./screens/admin-cost-optimization"), "OptimizationPage");
const ComplianceProfilesPage = screen(() => import("./screens/admin-compliance-infra"), "ComplianceProfilesPage");
const CompliancePacksPage = screen(() => import("./screens/admin-compliance-infra"), "CompliancePacksPage");
const FrameworkImportsPage = screen(() => import("./screens/admin-compliance-infra"), "FrameworkImportsPage");
const InfrastructureArea = screen(() => import("./screens/admin-compliance-infra"), "InfrastructureArea");
const TrustPublishingPage = screen(() => import("./screens/admin-compliance-infra"), "TrustPublishingPage");
// ADR-0225 (P13 d): the public trust centre and the auditor portal (their own chunk, no app shell)
const TrustCenterPage = screen(() => import("./screens/trust"), "TrustCenterPage");
const AuditorPortalPage = screen(() => import("./screens/trust"), "AuditorPortalPage");
const ProcessingRecordsPage = screen(() => import("./screens/admin-compliance-infra"), "ProcessingRecordsPage");
const DataSubjectRequestsPage = screen(() => import("./screens/admin-compliance-infra"), "DataSubjectRequestsPage");
const OrganizationPage = screen(() => import("./screens/admin-settings"), "OrganizationPage");
const RetentionPage = screen(() => import("./screens/admin-settings"), "RetentionPage");
const GettingStartedPage = screen(() => import("./screens/admin-settings"), "GettingStartedPage");
const FirstRunPage = screen(() => import("./screens/admin-settings"), "FirstRunPage");
const LicensingArea = screen(() => import("./screens/admin-settings"), "LicensingArea");
const DataKeyPage = screen(() => import("./screens/admin-settings"), "DataKeyPage");
const SchedulerPage = screen(() => import("./screens/admin-settings"), "SchedulerPage");
const EnforcementPosturePage = screen(() => import("./screens/admin-settings"), "EnforcementPosturePage");
const ExecutionControlPage = screen(() => import("./screens/admin-settings"), "ExecutionControlPage");
// ADR-0182 (ADR-0175 batch D4) — each page is its slice's file (P0 stubs)
const DecisionRegressionPage = screen(() => import("./screens/admin-ai-governance"), "DecisionRegressionPage");
const LiteracyPage = screen(() => import("./screens/admin-ai-governance"), "LiteracyPage");
const IncidentsPage = screen(() => import("./screens/incidents"), "IncidentsPage");
const IncidentDetailPage = screen(() => import("./screens/incidents"), "IncidentDetailPage");
const FeedbackPage = screen(() => import("./screens/feedback"), "FeedbackPage");
const FeedbackFormPage = screen(() => import("./screens/feedback"), "FeedbackFormPage");
// ADR-0221: the supplier portal, its own small chunk (no admin code, no platform API client)
const SupplierPortalPage = lazy(() => import("./views/supplier/SupplierPortalPage"));

/** one screen of a ./screens chunk, as a lazy component */
function screen<M extends Record<K, ComponentType<any>>, K extends keyof M & string>(load: () => Promise<M>, name: K) {
  return lazy(() => load().then((m) => ({ default: m[name] })));
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (failureCount, error) => {
        // never retry auth/permission answers; one retry for the transient rest
        const status = (error as { status?: number }).status;
        if (status === 401 || status === 403 || status === 404) return false;
        return failureCount < 1;
      },
      refetchOnWindowFocus: false,
      staleTime: 5_000,
    },
  },
});

/** Auth boundary: probe → login redirect (with return-to) → forced gates → shell. */
function Protected() {
  const { auth } = useSession();
  const location = useLocation();

  if (auth === undefined) {
    return (
      <div style={{ padding: "var(--s5)", maxWidth: 720, margin: "0 auto" }}>
        <SkeletonBlock lines={5} />
      </div>
    );
  }
  if (auth === null) {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }
  if (auth.mustChangePassword) return <ForcedPasswordChange />;
  if (auth.mfaSetupRequired) return <ForcedMfaEnroll />;
  return (
    <AppShell>
      <ShellRouteBoundary pathname={location.pathname}>
        <Suspense fallback={<RouteFallback />}>
          <Outlet />
        </Suspense>
      </ShellRouteBoundary>
    </AppShell>
  );
}

function ApplicationRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      {/* ADR-0182 A13: a PUBLIC signed feedback link — no app chrome, no
          session; the gateway authenticates the link itself (shipped off) */}
      <Route path="/f/:token" element={<FeedbackFormPage public />} />
      {/* ADR-0225 (P13 d): PUBLIC, no app chrome, no session; the gateway answers 404 while the pages are off */}
      <Route path="/trust" element={<TrustCenterPage />} />
      <Route path="/audit" element={<AuditorPortalPage />} />
      {/* ADR-0221: the SUPPLIER portal — no app chrome, no platform session;
          the single-use link's token arrives in the fragment (shipped off) */}
      <Route path="/supplier" element={<SupplierPortalPage />} />
      <Route element={<Protected />}>
        <Route path="/" element={<HomePage />} />
        <Route path="/chat" element={<ChatPage />} />
        <Route path="/models" element={<ModelsPage />} />
        <Route path="/builder" element={<BuilderChatPage />} />
        <Route path="/builder/inbox" element={<BuilderInboxPage />} />
        <Route path="/builder/agents" element={<BuilderAgentsPage />} />
        <Route path="/builder/agents/:agentId" element={<BuilderAgentEditorPage />} />
        <Route path="/builder/templates" element={<BuilderTemplatesPage />} />
        <Route path="/builder/templates/:templateId" element={<BuilderTemplateDetailPage />} />
        <Route path="/builder/integrations" element={<BuilderIntegrationsPage />} />
        <Route path="/builder/skills" element={<BuilderSkillsPage />} />
        <Route path="/builder/usage" element={<BuilderUsagePage />} />
        <Route path="/builder/prompts" element={<BuilderPromptsPage />} />
        <Route path="/builder/prompts/:promptId" element={<BuilderPromptDetailPage />} />
        <Route path="/builder/playground" element={<BuilderPlaygroundPage />} />
        <Route path="/runs" element={<RunsPage />} />
        <Route path="/runs/:runId" element={<RunDetailPage />} />
        <Route path="/workflows" element={<WorkflowsPage />} />
        <Route path="/workflows/:instanceId" element={<WorkflowDetailPage />} />
        <Route path="/inbox" element={<InboxPage />} />
        {/* ADR-0173 batch 2c (Q): outside RequireAdmin — a named reviewer works here; the server gates the read */}
        <Route path="/inbox/annotations/:itemId" element={<AnnotationReviewPage />} />
        <Route path="/projects" element={<ProjectsPage />} />
        <Route path="/projects/:projectId" element={<ProjectDetailPage />} />
        <Route path="/projects/:projectId/context" element={<ProjectContextPage />} />
        <Route path="/projects/:projectId/context/graph" element={<ContextGraphPage />} />
        <Route path="/context" element={<ContextIndexPage />} />
        <Route path="/spend" element={<SpendPage />} />
        <Route path="/account/*" element={<AccountArea />} />
        {/* ADR-0182 (D4): outside RequireAdmin — anyone may report an incident
            or a problem; the server filters what each person may see */}
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
        <Route path="/feedback" element={<FeedbackPage />} />
        <Route path="/feedback/:useCaseId" element={<FeedbackFormPage />} />
        {/* #453 (owner, 2026-11-07): outside RequireAdmin — the use-case record opens to its OWNER (and the
            reviewers of its intake sign-off) read only. Same URL as before, so every link and ?tab= deep link
            still works. The SERVER decides: GET /v1/use-cases/:id/overview answers 403/404 to anyone
            `canReadUseCase` refuses, and the page renders that refusal under its own heading */}
        <Route path="/admin/governance/use-cases/:id" element={<UseCaseOverviewPage />} />
        <Route
          path="/admin/*"
          element={
            <RequireAdmin>
              <Routes>
                <Route path="users" element={<UsersPage />} />
                <Route path="roles" element={<RolesPage />} />
                <Route path="teams" element={<TeamsPage />} />
                <Route path="client-access" element={<ClientAccessPage />} />
                <Route path="sso/*" element={<SsoArea />} />
                <Route path="provisioning" element={<ScimPage />} />
                <Route path="group-mappings" element={<GroupMappingsPage />} />
                {/* ADR-0066 */}
                <Route path="virtual-keys" element={<VirtualKeysPage />} />
                {/* ADR-0175 A7 */}
                <Route path="credentials" element={<CredentialsPage />} />
                {/* ADR-0315 G7 */}
                <Route path="agent-credentials" element={<AgentCredentialsPage />} />
                {/* ADR-0188 S6 preview: routed but deliberately NOT in the navigation
                    (suites.tsx) until creating/revoking an identity and binding a
                    credential stop answering 501 — see the page's header comment */}
                <Route path="workload-identities/*" element={<WorkloadIdentitiesArea />} />
                <Route path="rules" element={<RulesEnginePage />} />
                <Route path="simulation" element={<SimulationPage />} />
                <Route path="abac-policies" element={<AbacPoliciesPage />} />
                <Route path="guardrails" element={<GuardrailsPage />} />
                <Route path="sensitivity-labels" element={<SensitivityLabelsPage />} />
                {/* ADR-0193 (I4) P0/P1 */}
                <Route path="content-trust" element={<ContentTrustPage />} />
                {/* ADR-0173 §3 */}
                <Route path="model-policy" element={<ModelPolicyPage />} />
                <Route path="evals" element={<EvalsPage />} />
                {/* ADR-0173 batch 2c (Q) */}
                <Route path="annotation-queues" element={<AnnotationQueuesPage />} />
                <Route path="model-risk" element={<ModelRiskPage />} />
                {/* ADR-0222 (P13(a)) */}
                <Route path="model-risk/fairness" element={<FairnessTestingPage />} />
                {/* ADR-0080 */}
                <Route path="use-cases" element={<UseCasesPage />} />
                <Route path="governance/intake" element={<IntakeWizardPage />} />
                <Route path="governance/review-policy" element={<ReviewPolicyPage />} />
                <Route path="governance/trust" element={<TrustDashboardPage />} />
                <Route path="governance/use-cases" element={<Navigate to="/admin/use-cases" replace />} />
                <Route path="governance/alerts" element={<GovernanceAlertsPage />} />
                <Route path="governance/graph" element={<DependencyGraphPage />} />
                <Route path="governance/regulatory" element={<RegulatoryIntelligencePage />} />
                <Route path="governance/regulatory/sources" element={<RegulatoryFeedSourcesPage />} />
                {/* ADR-0182 (D4): A11 decision regression, A14 AI literacy */}
                <Route path="governance/decision-regression" element={<DecisionRegressionPage />} />
                <Route path="governance/literacy" element={<LiteracyPage />} />
                {/* ADR-0084 */}
                <Route path="vendors" element={<VendorsPage />} />
                {/* ADR-0221 */}
                <Route path="vendors/questionnaires" element={<SupplierQuestionnairesPage />} />
                {/* ADR-0081 */}
                <Route path="risks" element={<RisksPage />} />
                {/* ADR-0082 */}
                <Route path="inventory" element={<InventoryPage />} />
                <Route path="certification" element={<CampaignsPage />} />
                <Route path="recommendations" element={<RecommendationsPage />} />
                {/* ADR-0091 */}
                <Route path="sod" element={<SodRulesPage />} />
                {/* ADR-0310 (lane E1) */}
                <Route path="endpoint-decisions" element={<EndpointDecisionsPage />} />
                <Route path="endpoint-fleet" element={<EndpointFleetPage />} />
                <Route path="managed-settings-drift" element={<ManagedSettingsDriftPage />} />
                {/* ADR-0339 */}
                <Route path="agent-risk" element={<AgentRiskPage />} />
                {/* one route per subject kind, so a detail URL never carries an unknown kind (ADR-0339) */}
                <Route path="agent-risk/agent/:id" element={<AgentRiskDetailPage kind="agent" />} />
                <Route path="agent-risk/builder_agent/:id" element={<AgentRiskDetailPage kind="builder_agent" />} />
                <Route path="posture" element={<PosturePage />} />
                <Route path="redteam" element={<RedTeamPage />} />
                <Route path="reports" element={<ReportsPage />} />
                <Route path="prompt-versions" element={<PromptVersionsPage />} />
                <Route path="approvals" element={<ApprovalsAdminPage />} />
                <Route path="review-workbench" element={<ReviewWorkbenchPage />} />
                <Route path="audit" element={<AuditLogPage />} />
                <Route path="lineage" element={<LineagePage />} />
                {/* ADR-0070 */}
                <Route path="traces" element={<TracesPage />} />
                <Route path="monitoring" element={<MonitoringPage />} />
                {/* ADR-0065 */}
                <Route path="regulait-llm" element={<RegulAItLlmPage />} />
                {/* ADR-0055 */}
                <Route path="shadow-ai" element={<ShadowAiPage />} />
                {/* ADR-0361 */}
                <Route path="ai-saas-monitoring" element={<AiSaasMonitoringPage />} />
                <Route path="ai-saas-monitoring/remediation" element={<AiSaasRemediationPage />} />
                <Route path="ai-saas-monitoring/:connectorId" element={<AiSaasConnectorPage />} />
                {/* ADR-0195 SD0 */}
                {/* P3 (#453): one lazy chunk owns the overview and its full lists (see DiscoveryListPages) */}
                <Route path="shadow-ai/discovery-sources/read-setup/:sourceId" element={<ReadSetupPage />} />
                <Route path="shadow-ai/discovery-sources/apps/:sourceId" element={<EntitlementLinksPage />} />
                <Route path="shadow-ai/entitlement-findings" element={<EntitlementFindingsPage />} />
                <Route path="shadow-ai/discovery-sources/*" element={<DiscoverySourcesArea />} />
                {/* ADR-0056 */}
                <Route path="copilot" element={<CopilotPage />} />
                {/* ADR-0061 */}
                <Route path="chatops/*" element={<ChatOpsArea />} />
                <Route path="workflow-templates" element={<WorkflowTemplatesPage />} />
                <Route path="workflow-templates/sub-processes" element={<SubProcessesPage />} />
                <Route path="workflow-templates/:templateId/builder" element={<PipelineBuilderPage />} />
                <Route path="process-analytics" element={<ProcessAnalyticsPage />} />
                <Route path="workflow-schedules" element={<WorkflowSchedulesPage />} />
                <Route path="workflow-incidents" element={<WorkflowIncidentsPage />} />
                <Route path="agents/*" element={<AgentsArea />} />
                <Route path="model-credentials" element={<ModelCredentialsPage />} />
                <Route path="custom-providers" element={<CustomProvidersPage />} />
                {/* ADR-0088 */}
                <Route path="external-scorers" element={<ExternalScorersPage />} />
                <Route path="connectors" element={<ConnectorsPage />} />
                <Route path="connectors/catalogue" element={<ConnectorCataloguePage />} />
                {/* ADR-0353 */}
                <Route path="openapi-tools" element={<OpenApiToolSourcesPage />} />
                <Route path="openapi-tools/:sourceId" element={<OpenApiToolSourcePage />} />
                <Route path="mcp-servers/pinning" element={<McpPinningPage />} />
                <Route path="mcp-servers/definition-pins/:serverId" element={<McpDefinitionPinsPage />} />
                <Route path="mcp-servers/*" element={<McpServersArea />} />
                {/* ADR-0173 batch 2b */}
                <Route path="webhooks" element={<WebhooksPage />} />
                <Route path="siem" element={<SiemDeliveryPage />} />
                <Route path="admission" element={<AdmissionReviewPage />} />
                <Route path="git-connections" element={<GitConnectionsPage />} />
                <Route path="pm-connections" element={<PmConnectionsPage />} />
                <Route path="deploy-targets" element={<DeployTargetsPage />} />
                {/* ADR-0187 (X26) */}
                <Route path="engines/*" element={<EnginesArea />} />
                <Route path="cost" element={<CostDashboardPage />} />
                {/* ADR-0069 */}
                <Route path="cost-consolidation/*" element={<CostConsolidationArea />} />
                {/* ADR-0358 (E39) */}
                <Route path="adoption" element={<AdoptionPage />} />
                {/* ADR-0358 (E39) */}
                <Route path="cmdb" element={<CmdbPage />} />
                <Route path="spend-monitor" element={<SpendMonitorPage />} />
                <Route path="billing" element={<BillingPage />} />
                <Route path="optimization" element={<OptimizationPage />} />
                <Route path="compliance" element={<ComplianceProfilesPage />} />
                {/* ADR-0058 */}
                <Route path="compliance-packs" element={<CompliancePacksPage />} />
                <Route path="compliance-packs/imports" element={<FrameworkImportsPage />} />
                {/* ADR-0225 (P13 d) */}
                <Route path="trust-publishing" element={<TrustPublishingPage />} />
                <Route path="infrastructure/*" element={<InfrastructureArea />} />
                {/* ADR-0224 (P13 c) */}
                <Route path="privacy" element={<ProcessingRecordsPage />} />
                <Route path="privacy/requests" element={<DataSubjectRequestsPage />} />
                <Route path="organization" element={<OrganizationPage />} />
                <Route path="retention" element={<RetentionPage />} />
                <Route path="licensing/*" element={<LicensingArea />} />
                {/* ADR-0063 */}
                <Route path="data-key" element={<DataKeyPage />} />
                {/* ADR-0064 */}
                <Route path="scheduler" element={<SchedulerPage />} />
                {/* ADR-0118 — distinct from "posture" above, which is the
                    ADR-0082 executive one-pager: this is the configuration read. */}
                <Route path="enforcement-posture" element={<EnforcementPosturePage />} />
                {/* ADR-0124 — the emergency stop */}
                <Route path="execution" element={<ExecutionControlPage />} />
                <Route path="setup" element={<GettingStartedPage />} />
                {/* ADR-0054: the ordered, resumable first-run FLOW. Distinct from
                    "setup" above, which is a read-only readiness mirror. */}
                <Route path="first-run" element={<FirstRunPage />} />
                <Route path="*" element={<Navigate to="/admin/users" replace />} />
              </Routes>
            </RequireAdmin>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

// Keep the existing route tree while enabling the router's supported blocker
// for links, programmatic navigation and browser history transitions (X13).
// The outer boundary covers the screens outside the shell (sign-in, the public feedback link, the forced gates);
// a signed-in screen suspends to the one in Protected, so the shell and its focus stay put while it loads.
// A screen that fails to load or render shows RouteError's panel: inside the shell for a signed-in screen, from the
// root route's errorElement for the rest, never the router's developer page.
const router = createBrowserRouter(
  [
    {
      path: "*",
      errorElement: <RootRouteError />,
      element: (
        <Suspense fallback={<RouteFallback />}>
          <ApplicationRoutes />
        </Suspense>
      ),
    },
  ],
  { basename: "/ui" },
);

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <SessionProvider>
          <RouterProvider router={router} />
          <RouteLoadingAnnouncer />
        </SessionProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}
