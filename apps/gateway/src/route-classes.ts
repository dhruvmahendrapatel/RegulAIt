/**
 * ADR-0053 — THE ROUTE AUTH CLASSES, IN ONE PLACE.
 *
 * These two sets ARE the gateway's authorization posture: `app.ts`'s auth hook
 * refuses anything not in `AUTH_EXEMPT_ROUTES` without a credential, and its
 * admin gate refuses anything not in `NON_ADMIN_ROUTES` without `isAdmin`.
 *
 * They used to live inside `buildApp`, invisible to anything but the two hooks
 * that read them. ADR-0053 needs a published spec to state, per route, what
 * credential it requires — and a spec that *restates* the posture in a second
 * table is a spec that will be wrong the first time someone edits one and not
 * the other. So the sets moved here, unchanged, and `openapi.ts` derives the
 * documented auth class from THESE OBJECTS rather than from a parallel list.
 * The documented auth cannot drift from the enforced auth because there is only
 * one of them.
 *
 * The declaration order matters: this module must not import `app.ts` (which
 * imports it), so it depends only on the two route-name constants that were
 * already module-level.
 */
import { SCIM_ROUTES } from "./scim.js";
import {
  PROTECTED_RESOURCE_METADATA_MCP_PATH,
  PROTECTED_RESOURCE_METADATA_PATH,
} from "./mcp-auth-metadata.js";
import { WEB_UI_ROUTES } from "./web-serving.js";
import { ENDPOINT_AGENT_ENROLMENT_PATHS } from "./endpoint-agent.js";
import {
  ENGINE_ENROLLMENT_ROUTES,
  ENGINE_RUNNER_ROUTES,
  EXECUTOR_CHANNEL_ROUTES,
  FEDERATION_DISCOVERY_PATH,
  FEDERATION_JWKS_PATH,
  MCP_IDENTITY_OIDC_DISCOVERY_PATH,
  MCP_IDENTITY_OIDC_JWKS_PATH,
  AGENT_CREDENTIAL_DISCOVERY_PATH,
  AGENT_CREDENTIAL_JWKS_PATH,
  AGENT_CREDENTIAL_STATUS_PATH,
  IDENTITY_JWKS_PATH,
  SUPPLIER_ROUTE_PATHS,
  SUPPLIER_ROUTES,
  OAUTH_INTROSPECTION_PATH,
  OAUTH_REVOCATION_PATH,
  OAUTH_TOKEN_PATH,
  DEFENSECLAW_INGEST_PATH,
  DEFENSECLAW_OTLP_LOGS_PATH,
  BROWSER_EXTENSION_PATHS,
} from "@regulait/shared";

/** ADR-0334: the browser extension route authenticated in-route (registration); the rest take its self token */
const BROWSER_EXTENSION_AUTH_PATHS: readonly string[] = [BROWSER_EXTENSION_PATHS.register];

/** ADR-0187: the routes only an engine runner credential reaches */
const RUNNER_ROUTE_KEYS: ReadonlySet<string> = new Set<string>([...ENGINE_RUNNER_ROUTES, ...ENGINE_ENROLLMENT_ROUTES]);

export const AUTH_EXEMPT_ROUTES = new Set([
  "/v1/pm/webhooks/:connectionName",
  // ADR-0360 slice 2: the EDR vendor webhook, authenticated in-route (HMAC or shared token, freshness, replay table)
  "/v1/edr-webhooks/:connectionId",
  // ADR-0338 slice 1c — the vendor's sign-in redirect for a delegated control credential. A cross-site top-level
  // navigation from Entra never carries the SameSite=Strict session cookie, so it authenticates IN-ROUTE on ADR-0167's
  // browser binding (an HMAC of the server-side state, set Lax at the admin's start) and acts as that admin.
  "/v1/discovery/control-credential/delegated/callback",
  // ADR-0061 — the ChatOps interaction callback. Slack/Teams hold no RegulAIt
  // credential, so this route cannot require one: it authenticates IN-ROUTE on
  // the workspace's signing secret over the exact raw body, with a replay
  // window, before it does anything else. Identical posture to the PM webhook
  // above. Passing the signature does NOT authorize a decision — the chat user
  // id is then mapped to a real human and the ONE decide path re-checks
  // entitlement server-side.
  "/v1/chatops/:connectionName/interactions",
  // ADR-0173 §2 — inbound conversations to builder agents (Slack Events API,
  // Teams outgoing webhook). Same posture as the interaction callback: the
  // platform holds no RegulAIt credential, so the route authenticates IN-ROUTE
  // on the workspace signing secret over the raw body (+ a replay guard)
  // before anything else, and the sender then becomes a person only through
  // an admin-made identity link; the turn runs as that person.
  "/v1/chatops/:connectionName/events",
  "/v1/chatops/:connectionName/messages",
  // ADR-0173 batch 2b — the Teams Bot Framework endpoint. The platform holds
  // no RegulAIt credential; the route authenticates IN-ROUTE on the Bot
  // Framework's Bearer JWT (keys from the workspace's OpenID metadata,
  // audience = its bot app id), then maps the sender through an identity link.
  "/v1/chatops/:connectionName/bot",
  // /admin and /app are 302s to /ui (ADR-0026 phase-2 swap) — a browser
  // hits a bookmark before it has any credential, so the redirect itself
  // must not require one. The legacy shells they used to serve are GONE
  // (ADR-0033); /legacy/* registers no route at all.
  "/admin",
  "/app",
  "/",
  "/health",
  // ADR-0343: the readiness probe (503 while draining); like /health it names no data
  "/ready",
  // ADR-0185 G5 — mounted only when REGULAIT_METRICS_ON_MAIN_LISTENER is on
  // (otherwise no route exists: 404). The scraper holds no RegulAIt
  // credential; the route authenticates IN-ROUTE on REGULAIT_METRICS_TOKEN
  // (Bearer, constant-time) before it answers anything.
  "/metrics",
  "/auth/login",
  "/auth/mfa/verify",
  "/auth/login-with-key",
  "/auth/logout",
  "/auth/oidc/providers",
  "/auth/oidc/:providerId/start",
  "/auth/oidc/callback",
  // ADR-0174 — the sign-in page's options (no configuration, no secrets), the
  // broker-hinted start, and the link proof (authenticated in-route by the
  // browser-bound proof cookie plus the account's own password/TOTP).
  "/auth/sign-in-options",
  "/auth/oidc/:providerId/login",
  "/auth/link/pending",
  "/auth/link/confirm",
  // ADR-0036 — the SAML twin. The provider list and /start are pre-credential
  // by definition; the ACS is called by the IdP (or by the user's browser
  // carrying the IdP's POST), which likewise holds no RegulAIt credential —
  // the assertion IS the credential and it is validated in-route. The
  // metadata document is public by design: entity id, ACS URL and our PUBLIC
  // certificate, i.e. exactly what an IdP admin would otherwise retype.
  "/auth/saml/providers",
  "/auth/saml/:providerId/start",
  "/auth/saml/:providerId/acs",
  "/auth/saml/:providerId/metadata",
  // ADR-0097 — RFC 9728 protected-resource metadata. Unauthenticated BY
  // DEFINITION: the whole point of the document is to tell a client that has
  // no credential yet how to get one, and RFC 9728 §3 places it at a
  // well-known path a client fetches before any authenticated call. Same
  // posture, and the same reasoning, as the SAML metadata document above: it
  // contains no secret and names no fact an unauthenticated caller could not
  // already observe. The scoped variant deliberately does not check whether
  // the server id exists — a 404 there would enumerate the registry.
  PROTECTED_RESOURCE_METADATA_PATH,
  PROTECTED_RESOURCE_METADATA_MCP_PATH,
  // ADR-0188 — the issuer's JWKS is public by definition (public keys, fetched
  // before any credential exists), and the token endpoint and its revocation
  // and introspection siblings hold no RegulAIt session or key: they
  // authenticate IN-ROUTE on the workload's client assertion, mTLS certificate
  // or SVID, plus DPoP (S5). Listed in NON_ADMIN_ROUTES too, so `public`.
  // Until their slices land they answer 501 and touch nothing.
  IDENTITY_JWKS_PATH,
  OAUTH_TOKEN_PATH,
  OAUTH_REVOCATION_PATH,
  OAUTH_INTROSPECTION_PATH,
  // ADR-0195 SD2b — the cloud FEDERATION issuer's OIDC discovery document and RS256 JWKS: public by definition
  // (AWS IAM, GCP and Entra fetch them, holding no RegulAIt credential, to verify a federation token). Public keys
  // and metadata only. Listed in NON_ADMIN_ROUTES too, so `public`.
  FEDERATION_DISCOVERY_PATH,
  FEDERATION_JWKS_PATH,
  // ADR-0210 — the OIDC-profile MCP identity assertion issuer's discovery document and ES256 JWKS: public by definition
  // (an upstream's OIDC validator fetches them, holding no RegulAIt credential). Public keys and metadata only. Listed
  // in NON_ADMIN_ROUTES too, so `public`.
  MCP_IDENTITY_OIDC_DISCOVERY_PATH,
  MCP_IDENTITY_OIDC_JWKS_PATH,
  // ADR-0315 (G7) — the agent credential issuer's discovery document and JWKS: public by definition (a third-party
  // enforcement point verifies offline, holding no RegulAIt credential). Public keys and metadata only. Listed in
  // NON_ADMIN_ROUTES too, so `public`.
  AGENT_CREDENTIAL_DISCOVERY_PATH,
  AGENT_CREDENTIAL_JWKS_PATH,
  // ADR-0315 slice 2 — its signed Token Status List: public by definition (the same verifier fetches it to learn of a
  // revocation or a kill). Bits and a signature only; no credential, grant or identity is named in it.
  AGENT_CREDENTIAL_STATUS_PATH,
  // ADR-0182 (D4) A13 — a PUBLIC SIGNED FEEDBACK LINK: the one D4 exemption.
  // People outside the organisation, who hold no RegulAIt credential, report a
  // problem or appeal a decision through a link a use-case owner minted. The
  // route authenticates IN-ROUTE on the opaque token (only its SHA-256 is
  // stored, per link revocable, at most 30 days and `max_uses`), answers 404
  // while `feedback_signed_links_enabled` is off (the shipped default), is
  // rate-limited per token and address, and GET returns only the use case's
  // public name. Listed in NON_ADMIN_ROUTES too, so it is `public`.
  "/v1/feedback/l/:token",
  // ADR-0225 (P13 d) — the PUBLIC trust centre and the auditor portal. Both answer 404 while
  // `trust_pages_enabled` is off (the shipped default) and are rate-limited per address. The trust centre is
  // read-only and serves only what an admin published. The auditor routes authenticate IN-ROUTE: a single-use
  // link token (only its SHA-256 stored, at most 72 hours) opens a session cookie (HttpOnly, SameSite=Strict,
  // Path=/v1/auditor, at most an hour); the reads are scoped to the grant's selected items and every view is
  // audited. Listed in NON_ADMIN_ROUTES too, so they are `public`.
  "/v1/trust-center",
  "/v1/auditor/session",
  // ADR-0240: the auditor's second factor (challenge cookie + TOTP code; authenticated in-route)
  "/v1/auditor/session/mfa",
  "/v1/auditor/items/:slug",
  // ADR-0221 (P4) — the SUPPLIER PORTAL: the routes a supplier, who holds no platform credential, signs in to and
  // answers one assessment through. They authenticate IN-ROUTE on the supplier's own cookie (supplier-portal.ts) and
  // never read a platform session or key; they answer 404 while `supplier_portal_enabled` is off (the shipped
  // default). Listed in NON_ADMIN_ROUTES too, so they are `public` to the platform hooks.
  ...SUPPLIER_ROUTE_PATHS,
  // ADR-0223 amendment 1 — the drift monitor's WRITE-ONLY ingestion credential. A pipeline holds no platform
  // credential: the route authenticates IN-ROUTE on `Authorization: Bearer rgldi_…` only (drift-ingest-credentials.ts;
  // only its SHA-256 stored, always expiring, revocable, bound to one monitor by the row), never reads a platform
  // session or key, and is rate-limited per address and per credential. Only POST is registered on this path, so
  // the credential reads nothing. Listed in NON_ADMIN_ROUTES too, so it is `public` to the platform hooks.
  "/v1/model-drift/ingest/:monitorId/reports",
  // ADR-0037 — SCIM is a SEPARATE TRUST PATH, and this exemption is what
  // makes that true rather than aspirational. These routes must never
  // authenticate via a human session cookie or a user's API key: they
  // authenticate ONLY against `scim_tokens`, inside scim.ts's own
  // encapsulated preHandler. Exempting them here means the hook below cannot
  // be the thing that lets a user credential in; presenting one to /scim/v2
  // gets a SCIM 401 from that preHandler, because it is not in `scim_tokens`.
  ...SCIM_ROUTES,
  // the /ui SPA shell (ADR-0026): a static, zero-data page like /app and
  // /admin above — the browser hits it before it has any credential; every
  // API call the page makes still authenticates normally.
  ...WEB_UI_ROUTES,
  // ADR-0190 I3 — the executor channel: no RegulAIt credential, authenticated
  // IN-ROUTE on a one-use proof under the executor's registered ADR-0188 key
  // (executor-channel-auth.ts), like the token endpoint above. A request
  // without a valid proof is a 401 before any handler runs.
  ...EXECUTOR_CHANNEL_ROUTES.map((r) => r.split(" ")[1]!),
  // ADR-0195 SD4b — the endpoint agent's ticket redemption and registration hold no RegulAIt session or key: they
  // authenticate IN-ROUTE on the bulk enrolment token (`rgea_…`) or the device ticket (`rgat_…`), compared by SHA-256,
  // and refuse everything while the endpoint agent source is disabled (the strict default). Listed in
  // NON_ADMIN_ROUTES too, so `public`. The agent's other routes take its DPoP-bound self token only.
  ...ENDPOINT_AGENT_ENROLMENT_PATHS,
  // ADR-0261 (P37): a DefenseClaw exporter holds no RegulAIt session or API key; the route authenticates IN-ROUTE on
  // the source's write-only `rgti_` token (hash lookup), and that token reaches nothing else.
  DEFENSECLAW_INGEST_PATH,
  // ADR-0302 decision 2: the same exporter channel over OTLP/HTTP logs, the same in-route `rgti_` token
  DEFENSECLAW_OTLP_LOGS_PATH,
  // ADR-0334 (lane E16): a browser extension's registration holds no RegulAIt session or key yet: it authenticates
  // IN-ROUTE on the bulk enrolment token (`rgbe_`, SHA-256 lookup) and refuses while browser governance is off. Its
  // other routes take its DPoP-bound self token only (the endpoint agent's pattern).
  ...BROWSER_EXTENSION_AUTH_PATHS,
]);

export const NON_ADMIN_ROUTES = new Set([
  // ADR-0097 — RFC 9728 protected-resource metadata. A route must be BOTH
  // auth-exempt (above) and non-admin (here) to be reachable with no
  // credential — either gate refusing is a refusal — and a discovery document
  // a client can only read once it is already authenticated discovers nothing.
  `GET ${PROTECTED_RESOURCE_METADATA_PATH}`,
  `GET ${PROTECTED_RESOURCE_METADATA_MCP_PATH}`,
  "POST /v1/approvals/:approvalId/decide",
  "GET /v1/users/:userId/servers/:serverId/tools",
  "POST /mcp/:serverId",
  // the Streamable HTTP GET probe answers 405 to any authenticated caller
  "GET /mcp/:serverId",
  // ADR-0311: DELETE (end a session) answers 405 too: no session is ever issued
  "DELETE /mcp/:serverId",
  "POST /v1/agents/:agentId/invoke",
  // ADR-0219 (P10): any person may ASK; executeGovernedA2aCall decides on their own grant (default-deny)
  "POST /v1/a2a/agents/:agentId/messages",
  // ADR-0168 amendment item 6 — agent stewardship. The gate is "an admin OR
  // this agent's CURRENT steward", checked inside the handler (403
  // not_agent_steward for anyone else): a steward who is not an admin must be
  // able to hand the agent over, name a successor and record its review.
  "PATCH /v1/agents/:agentId/stewardship",
  "POST /v1/agents/:agentId/stewardship/review",
  // ADR-0172 — the agent builder. Every route is a signed-in person's own
  // workspace: visibility (owner / workspace / named people / admin) and edit
  // (owner or admin) are checked in-handler, an identity-less token is refused
  // (403 builder_requires_identity), tools are bounded by the EDITOR's own
  // grants, and chat dispatches through the governed core as the caller. The
  // manual schedule sweep (`POST /v1/builder/schedules/sweep`) is deliberately
  // NOT here: running every due schedule is an operator act.
  "GET /v1/builder/agents",
  "POST /v1/builder/agents",
  "POST /v1/builder/agents/import",
  "GET /v1/builder/agents/:id",
  "PATCH /v1/builder/agents/:id",
  "DELETE /v1/builder/agents/:id",
  "PUT /v1/builder/agents/:id/tools",
  "PUT /v1/builder/agents/:id/subagents",
  "PUT /v1/builder/agents/:id/skills",
  "POST /v1/builder/agents/:id/skills/:skillId/reattach",
  "POST /v1/builder/agents/:id/memory",
  "DELETE /v1/builder/agents/:id/memory/:memoryId",
  "POST /v1/builder/agents/:id/schedules",
  "PATCH /v1/builder/agents/:id/schedules/:scheduleId",
  "DELETE /v1/builder/agents/:id/schedules/:scheduleId",
  "POST /v1/builder/agents/:id/channels",
  "DELETE /v1/builder/agents/:id/channels/:channelId",
  "GET /v1/builder/agents/:id/export",
  "POST /v1/builder/agents/:id/chat",
  "GET /v1/builder/threads",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/builder/threads/export.xlsx",
  "GET /v1/builder/threads/:id",
  "PATCH /v1/builder/threads/:id",
  "POST /v1/builder/threads/:id/steps/:stepId/confirm",
  "POST /v1/builder/threads/:id/steps/:stepId/cancel",
  "GET /v1/builder/skills",
  "POST /v1/builder/skills",
  "POST /v1/builder/skills/import",
  "GET /v1/builder/skills/:id",
  "PATCH /v1/builder/skills/:id",
  "DELETE /v1/builder/skills/:id",
  "GET /v1/builder/templates",
  "GET /v1/builder/templates/:id",
  "GET /v1/builder/integrations",
  "GET /v1/builder/toolbox-options",
  "GET /v1/builder/usage",
  // ADR-0364 (lane E45 S2) — robots. Each route is gated in the handler to the robot's owner or an admin (404
  // unknown_robot otherwise); a version's review is decided in the one approvals queue, never here.
  "GET /v1/robots",
  "POST /v1/robots",
  "GET /v1/robots/:robotId",
  "POST /v1/robots/:robotId/retire",
  "POST /v1/robots/:robotId/versions",
  "PUT /v1/robots/:robotId/versions/:version",
  "POST /v1/robots/:robotId/versions/:version/submit",
  "POST /v1/robots/:robotId/versions/:version/retire",
  "PUT /v1/robots/:robotId/secrets/:name/:scope",
  "DELETE /v1/robots/:robotId/secrets/:name/:scope",
  // ADR-0364 S3: the author's test run (owner or admin; one of the requester's projects) and one run's record
  "POST /v1/robots/:robotId/versions/:version/test-runs",
  "GET /v1/robots/:robotId/runs/:runId",
  // ADR-0173 batch 2b — the run graph. Read-only, and each read is gated in the
  // handler by exactly who may open the underlying object: a builder turn by
  // the thread's person or an admin (404 unknown_thread otherwise), a run by
  // GET /v1/runs/:runId's rule (404), a use case by canReadUseCase (403).
  "GET /v1/run-graph/builder-turn/:threadId/:turn",
  "GET /v1/run-graph/orchestration/:runId",
  "GET /v1/run-graph/use-case/:useCaseId",
  // ADR-0065 — creating a training job. Its gate is the caller's OWN
  // entitlement to the base agent the customisation is anchored to, checked
  // inside the handler by the same `evaluateAgent` path an invoke takes: a
  // person who may not use a model may not train a derivative of it. Every
  // other RegulAIt-LLM route stays admin-only through the default gate, because
  // uploading a corpus, configuring a backend credential and promoting an
  // artifact to a dispatchable agent are all org-wide acts.
  "POST /v1/llm/jobs",
  // ADR-0020: the provider-shaped compatibility surfaces are the DEVELOPER's
  // path — a non-admin calling from their IDE — exactly like the MCP proxy
  // above. Their governance is the ordinary evaluateAgent entitlement check
  // inside the shim, not admin-ness. The interception SETTINGS endpoints are
  // deliberately NOT here: writing the posture stays admin-only.
  "POST /v1/messages",
  "POST /v1/chat/completions",
  // ADR-0287: the OpenAI Responses dialect of the same developer path.
  "POST /v1/responses",
  // ADR-0066 §1 — the discovery endpoint. Non-admin for exactly the reason the
  // two shims above are: it is the DEVELOPER's setup call, and its governance
  // is the per-caller entitlement filter inside the handler, not admin-ness.
  // The list is scoped to the caller, so a non-admin learns nothing about
  // models they were not granted — an ungranted model is ABSENT, not 403'd.
  "GET /v1/models",
  // ADR-0066 §2 — a user may issue, inspect and revoke virtual keys for
  // THEMSELVES. That is a strict narrowing of their own entitlements and needs
  // no admin. Issuing on behalf of another user, and pinning which platform
  // credential a key burns, both refuse in-handler unless the caller is admin.
  // Note these are NOT in VIRTUAL_KEY_ALLOWED_ROUTES: a virtual key cannot
  // reach them, so a key can never mint another key.
  "POST /v1/virtual-keys",
  "GET /v1/virtual-keys",
  "GET /v1/virtual-keys/:keyId/usage",
  // ADR-0226: the Excel exports of the two lists above, under the same visibility (own keys; 404 for another's)
  "GET /v1/virtual-keys/export.xlsx",
  "GET /v1/virtual-keys/:keyId/usage/export.xlsx",
  "PATCH /v1/virtual-keys/:keyId",
  "DELETE /v1/virtual-keys/:keyId",
  "POST /v1/connectors/:connectorId/invoke",
  "POST /v1/conversations",
  "GET /v1/conversations",
  "GET /v1/conversations/:conversationId",
  "DELETE /v1/conversations/:conversationId",
  "GET /v1/users/:userId/agents",
  "GET /v1/users/:userId/connectors",
  // ADR-0080 — the AI use-case FRONT-door. Non-admin for the same reason
  // starting a workflow instance is: the person proposing an AI use case is
  // the requester, not an admin. List/detail/edit are self-scoped INSIDE the
  // handler (owner-or-admin, exactly like the traces routes above refuse a
  // cross-user read). Conspicuously NOT here: the RETIRE endpoint — taking a
  // registered use case out of service is an org-wide act and stays admin —
  // and there is no status-writing route at all, because approved/rejected
  // exist only as decisions of the linked intake instance on the one queue.
  "POST /v1/use-cases",
  // ADR-0149: any proposer may ask for suggestions; nothing is written
  "POST /v1/use-cases/intake/assist",
  // C3: owner-or-admin, enforced in the handler like the detail route
  "GET /v1/use-cases/:useCaseId/overview",
  // ADR-0161: the deploy gate — owner-or-admin, enforced in the handler (a
  // pipeline runs as the service account that owns the use case it ships)
  "POST /v1/gates/deploy",
  "GET /v1/use-cases",
  // ADR-0226: the Excel export of the same list, under the same scope
  "GET /v1/use-cases/export.xlsx",
  "GET /v1/use-cases/:useCaseId",
  // ADR-0058 mapping view. Non-admin for the same reason the detail route is:
  // it is the owner's own use case. The EVIDENCE half is separately gated by
  // evaluateReportAccess, so a non-admin owner sees the control mapping and
  // only the counts their report entitlement already permits.
  "GET /v1/use-cases/:useCaseId/frameworks",
  // ADR-0124 — the execution read is NOT admin-only, on purpose. It is the
  // endpoint somebody opens when their work starts being refused, and "the
  // deployment is halted" is a far better answer than a silent denial that
  // looks like lost access. It exposes no secret and no other user's data.
  "GET /v1/execution",
  // ADR-0173 §3 — the model allow-list as it applies to the caller: the model
  // picker shows "Not allowed here" from it. Non-admins see binding ids only
  // for bindings they hold a grant on. The PUT stays admin-only.
  "GET /v1/model-policy",
  // ADR-0173 batch 2b — the prompt registry and the playground are a person's
  // own work, like the builder: visibility (owner / workspace / named people /
  // a promotion's named approver / admin) and edit (owner or admin) are
  // checked in-handler, an identity-less token is refused, moving `prod` goes
  // through the approvals queue, and every playground call is a governed
  // dispatch as the caller. The outbound-webhook routes are deliberately NOT
  // here: what leaves the deployment, and to where, is an admin decision.
  "GET /v1/prompts",
  "POST /v1/prompts",
  "GET /v1/prompts/resolve",
  "GET /v1/prompts/:promptId",
  "PATCH /v1/prompts/:promptId",
  "DELETE /v1/prompts/:promptId",
  "POST /v1/prompts/:promptId/commits",
  "GET /v1/prompts/:promptId/commits/:hash",
  "GET /v1/prompts/:promptId/diff",
  "PUT /v1/prompts/:promptId/tags/:tag",
  "POST /v1/playground/run",
  "POST /v1/playground/evaluate",
  // ADR-0173 batch 2c (K) — deliberately NONE of the KRI, series, dashboard,
  // automation-rule or retention-hold routes is here: a KRI or a rule is
  // policy, a series reads every user's traces, and a rule acts on them.
  // They stay behind the admin gate (zz-k-monitoring.test.ts asserts 403).
  "PATCH /v1/use-cases/:useCaseId",
  // ADR-0171 / AER-050: the intake wizard's own drafts. Any signed-in user
  // keeps their OWN draft (the handler refuses a token with no user identity,
  // never reads another user's draft, and allows a use-case scope only to
  // someone who may edit that use case — owner or admin).
  "GET /v1/use-cases/draft",
  "PUT /v1/use-cases/draft",
  "DELETE /v1/use-cases/draft",
  // ADR-0168: a condition's OWNER may mark it met without being an admin or
  // the use case's owner — the handler enforces owner / use-case owner / admin
  "POST /v1/use-cases/:useCaseId/conditions/:conditionId/met",
  // ADR-0168 amendment: any signed-in user may READ the review policy — a
  // reviewer needs to know which roles they hold. Editing it (PUT) and the
  // recertification sweep stay admin through the default gate.
  "GET /v1/governance/review-policy",
  // ADR-0081 — the AI risk register, the same shape as the use-case routes
  // above: naming a risk is a front-door act, and list/detail/edit/transition
  // are owner-or-admin INSIDE the handler. Conspicuously NOT here: the ACCEPT
  // endpoint — recording that the org accepts a residual risk is an org-wide
  // act and stays admin — and there is no status-writing PATCH at all
  // (transitions are their own audited endpoint, acceptance its own record).
  "POST /v1/risks",
  // ADR-0214 amendment — per-asset posture scores: any user, scoped in the handler to the assets the caller can
  // already read (an agent they steward, a use case they own or may read; everything for an admin)
  "GET /v1/reports/posture/assets",
  "GET /v1/reports/posture/assets/:kind/:assetId",
  // ADR-0339 — one agent's risk score and its history: any user, scoped in the handler to an admin or the agent's own
  // steward/owner (404 otherwise). The ranked list and the recompute stay admin through the default gate.
  "GET /v1/agent-risk/:kind/:subjectId",
  "GET /v1/agent-risk/:kind/:subjectId/history",
  // ADR-0339 slice 2 — one agent's author, runner and identity links: same scoping as its risk score. The findings
  // list and the link writes stay admin through the default gate.
  "GET /v1/agent-identity/:kind/:subjectId",
  "GET /v1/risks",
  // CXR-REV-003: the register's Excel export reads the list's own WHERE (own risks for a non-admin)
  "GET /v1/risks/export.xlsx",
  "GET /v1/risks/library",
  // G2/X8: the scenario library — same class as the risk library
  "GET /v1/risks/scenarios",
  "GET /v1/risks/:riskId",
  "PATCH /v1/risks/:riskId",
  "POST /v1/risks/:riskId/transition",
  // ADR-0147: owner-or-admin, enforced in the handler like PATCH
  "PUT /v1/risks/:riskId/residual",
  "POST /v1/risks/:riskId/controls",
  "DELETE /v1/risks/:riskId/controls/:controlRef",
  // ADR-0084 — the AI vendor registry, the same shape again: proposing a
  // vendor is a front-door act, and list/detail/edit are owner-or-admin
  // INSIDE the handler. Recording a vendor ATTESTATION is owner-or-admin too
  // (it records a claim, it enforces nothing and satisfies nothing).
  // Conspicuously NOT here: the RETIRE endpoint — taking a vendor out of the
  // registry is an org-wide act and stays admin — and there is no
  // status-writing route at all, because approved/rejected exist only as
  // decisions of the linked assessment instance on the one queue.
  "POST /v1/vendors",
  "GET /v1/vendors",
  // ADR-0226: the Excel export of the same list, under the same scope
  "GET /v1/vendors/export.xlsx",
  "GET /v1/vendors/:vendorId",
  "PATCH /v1/vendors/:vendorId",
  "POST /v1/vendors/:vendorId/attestations",
  // ADR-0213: owner-or-admin in the handler; drafts only, nothing is written but an audit row
  "POST /v1/vendors/:vendorId/questionnaire/draft",
  "POST /v1/workflows/instances",
  "POST /v1/workflows/instances/:instanceId/artifacts",
  "POST /v1/workflows/instances/:instanceId/advance",
  "POST /v1/workflows/instances/:instanceId/checks",
  "POST /v1/workflows/instances/:instanceId/recheck",
  "POST /v1/workflows/instances/:instanceId/deploy-override",
  "POST /v1/workflows/instances/:instanceId/abort",
  "GET /v1/workflows/instances/:instanceId",
  // ADR-0349 slice 5: what the instance waits for; the same readers as the instance itself (initiator, admins, approvers)
  "GET /v1/workflows/instances/:instanceId/pending",
  "GET /v1/approvals",
  // ADR-0226: the queue's Excel export, read through the same visibility as the list (never wider)
  "GET /v1/approvals/export.xlsx",
  // ADR-0046 — the review workbench's REVIEWER-facing surface. Each of these
  // is a non-admin route for the same reason deciding an approval is: the
  // person doing the reviewing is not an admin. Every one of them still
  // applies the caller's own eligibility inside the handler — bulk goes
  // through the ONE decide path per item, claim refuses a non-member, views
  // are scoped to the owner, and workload is scoped by ADR-0022 visibility.
  // Authoring ROUTING RULES and SLA POLICIES is conspicuously NOT here:
  // deciding whose queue work lands in, and when it escalates, stays admin.
  "POST /v1/approvals/bulk",
  "POST /v1/approvals/:approvalId/claim",
  "GET /v1/approvals/workload",
  "GET /v1/approvals/task-widget",
  "GET /v1/approvals/views",
  "POST /v1/approvals/views",
  "DELETE /v1/approvals/views/:id",
  // ADR-0069 — a person may read THEIR OWN consolidated (metered + imported)
  // spend. The handler refuses unless the caller IS that user, so this widens
  // nothing: cross-user cost visibility stays an admin surface, because a
  // colleague's imported per-seat spend is exactly the figure that must not
  // leak sideways. Every other cost-import route — uploading a file, asserting
  // an identity mapping, reading fleet-wide — is absent here on purpose.
  "GET /v1/users/:userId/cost-consolidated",
  // ADR-0312: a non-admin pages the outcomes of workflows they initiated (handler predicate and the table's RLS)
  "GET /v1/cost-outcomes",
  // ADR-0312 (pilot addendum): a person reads their own spend budget and spend (refused in-handler otherwise)
  "GET /v1/users/:userId/spend-budget",
  // ADR-0342 (lane E23): process analytics. Each read applies `evaluateReportAccess` in the handler and is narrowed to
  // the projects in scope the caller is a member of (org scope is admin-only); refresh stays admin.
  "GET /v1/process-analytics/templates",
  "GET /v1/process-analytics/stages",
  "GET /v1/process-analytics/heatmap",
  "GET /v1/process-analytics/throughput",
  // ADR-0070 — a person may list and read THEIR OWN traces, and only their own.
  // Every one of these four is self-scoped INSIDE the handler: a non-admin who
  // passes `userId` for somebody else gets a 403 rather than a silently-ignored
  // parameter, and a non-admin reading another person's trace id gets a 403
  // naming why. A trace carries prompts, tool arguments and outputs — the most
  // sensitive data in this system — so this is default-deny with a self
  // exception, exactly like the consolidated-cost route directly above it. The
  // exporter routes (`/v1/tracing/*`) are conspicuously NOT here: configuring
  // and firing an outbound telemetry pipe is an admin act.
  "GET /v1/traces",
  "GET /v1/traces/:traceId",
  "GET /v1/sessions",
  // ADR-0173 batch 2c (T) — trace TAGS. A person labels their OWN traces; the
  // handler refuses (403 + deny audit) anyone but the trace's owner or an
  // admin, and the bulk route skips such traces with a reason. Non-admin on
  // purpose: tagging your own work is not a policy act.
  "PUT /v1/traces/:traceId/tags/:key",
  "DELETE /v1/traces/:traceId/tags/:key",
  "POST /v1/traces/tags",
  "GET /v1/cost-events",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/cost-events/export.xlsx",
  "GET /v1/usage-events",
  // ADR-0226: the ledger's Excel export, with the identical self-scoping (userId forced to self)
  "GET /v1/usage-events/export.xlsx",
  // the windowed by-agent / by-connector aggregate of the same ledger; the
  // handler applies the identical self-scoping (userId forced to self)
  "GET /v1/usage-events/summary",
  // ADR-0047: a team lead generating and reading THEIR OWN scorecard. Every
  // one of these applies `evaluateReportAccess` inside the handler, which
  // returns the exact project-id list the caller may query and refuses
  // outright when that list is empty or the definition carries an ORG
  // reporting grant. Authoring DEFINITIONS and SCHEDULES, and driving the
  // schedule sweep, are conspicuously NOT here: deciding what an org-wide
  // board report contains, and who receives it, stays admin.
  "POST /v1/reports/definitions/:id/generate",
  "GET /v1/reports/runs",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/reports/runs/export.xlsx",
  "GET /v1/reports/runs/:id",
  "GET /v1/reports/runs/:id/export",
  // ADR-0059: running and reading a BLAST-RADIUS PREVIEW. Non-admin for the
  // same reason report generation is — the team lead asking "would this rule
  // break my team" is exactly the person it exists for — and scoped inside by
  // `resolvePolicySimulationScope`, which REFUSES (never silently narrows) a
  // request naming subjects outside the caller's team visibility. Changing the
  // preview-required-before-activate dial is conspicuously NOT here.
  "POST /v1/policy-simulations",
  "GET /v1/policy-simulations",
  // ADR-0226: the Excel export of the same list, under the same scope
  "GET /v1/policy-simulations/export.xlsx",
  "GET /v1/policy-simulations/:id",
  // ADR-0058: EVALUATING a compliance pack and reading the resulting scorecard.
  // Same reasoning, same function: the handler applies `evaluateReportAccess`
  // — ADR-0047's, not a second copy — and every evidence collector builds its
  // WHERE clause FROM the returned project-id list, so a team lead's HIPAA
  // scorecard cannot contain another team's audit rows. AUTHORING packs,
  // ACTIVATING a version and RECORDING an attestation are conspicuously NOT
  // here: deciding what a framework's controls mean, and stating on the
  // organisation's behalf that an organisational control is met, stays admin.
  "POST /v1/compliance/packs/:id/evaluate",
  "GET /v1/compliance/pack-reports",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/compliance/pack-reports/export.xlsx",
  "GET /v1/compliance/pack-reports/:id",
  // ADR-0056: the governance copilot. NON-ADMIN ON PURPOSE — the compliance
  // officer asking "who accessed PII last quarter" is exactly the person this
  // exists for, and gating it on admin would have made the entitlement-scoped
  // retrieval untested theatre. The containment is in the handler and it is
  // structural: the retrieval resolves the CALLER to a concrete project-id list
  // and builds every WHERE clause from it, an identity-less caller is refused
  // outright (there is no entitlement set to inherit), and a non-admin sees
  // only their own questions and their own proposals. The copilot has no
  // mutating tools, so there is nothing here an admin gate would be protecting.
  "GET /v1/copilot/tools",
  "POST /v1/copilot/ask",
  "GET /v1/copilot/queries",
  // ADR-0226: the Excel export of the same list, under the same scope
  "GET /v1/copilot/queries/export.xlsx",
  "POST /v1/copilot/proposals",
  "GET /v1/copilot/proposals",
  // ADR-0226: the Excel export of the same list, under the same scope
  "GET /v1/copilot/proposals/export.xlsx",
  // ADR-0049: a team lead reading THEIR OWN forecast and THEIR OWN project's
  // anomaly flags. Both resolve the caller's entitlement to a CONCRETE
  // project-id set through ADR-0047's `evaluateReportAccess` — the same
  // function, not a second copy — and build every ledger query FROM that set,
  // so neither a projection nor a flag can reveal another team's spend.
  // Authoring POLICIES, recording SCHEDULED CHANGES and DRIVING the evaluator
  // are conspicuously NOT here: deciding what counts as anomalous, and
  // reading every project's ledger to find out, stays admin.
  "GET /v1/spend/forecast",
  "GET /v1/spend/anomalies",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/spend/anomalies/export.xlsx",
  // ADR-0051: a team lead cutting and reading THEIR OWN team's billing view.
  // Same mechanism as ADR-0047/0049 — `evaluateReportAccess` resolves the
  // caller to a CONCRETE project-id set and every usage_events query is built
  // FROM that set, so an invoice can never total another team's spend. A view
  // cut by a caller who can see only PART of the period's scope is recorded
  // `coversFullScope: false` and is refused at issue time. Authoring RATE
  // CARDS, opening PERIODS, CLOSING a period and ISSUING an invoice are
  // conspicuously NOT here: deciding what a customer owes stays admin.
  "POST /v1/billing/periods/:id/statements",
  "GET /v1/billing/statements",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/billing/statements/export.xlsx",
  "GET /v1/billing/statements/:id",
  "GET /v1/billing/statements/:id/export",
  "POST /v1/billing/statements/:id/reconcile",
  // ADR-0050: lineage reads. Every one narrows to the caller's own project
  // memberships INSIDE the handler — the same narrowing pillar 4 applies to
  // the context store itself, so lineage cannot become a side channel that
  // reveals context the /context endpoints would refuse. `GET
  // /v1/lineage/overview` is conspicuously NOT here: an org-wide census of
  // every project's provenance volume is an admin view.
  "GET /v1/lineage",
  "GET /v1/lineage/runs/:runId",
  "GET /v1/lineage/nodes",
  "POST /v1/users/:userId/model-credentials",
  "GET /v1/users/:userId/model-credentials",
  "DELETE /v1/users/:userId/model-credentials/:provider",
  "POST /v1/projects/:projectId/members",
  "GET /v1/projects/:projectId/members",
  "PATCH /v1/projects/:projectId/members/:userId",
  "DELETE /v1/projects/:projectId/members/:userId",
  "POST /v1/projects/:projectId/context",
  "GET /v1/projects/:projectId/context",
  "GET /v1/projects/:projectId/context/graph",
  "POST /v1/projects/:projectId/context/promote",
  // ADR-0365 (lane E46): the live context graph's reads. Any signed-in principal; every result is filtered in-route by
  // the caller's own project memberships (and by row-level security), and a node they cannot read is a 404. The
  // source binding and sync routes stay admin-only (absent here).
  "GET /v1/context-graph/nodes",
  "GET /v1/context-graph/nodes/:nodeId",
  "GET /v1/context-graph/nodes/:nodeId/neighbours",
  "GET /v1/projects/:projectId/compliance",
  // ADR-0362: a project viewer may read whether its files are inspected (projectRoleGate in the handler); PUT stays admin
  "GET /v1/projects/:projectId/content-inspection",
  "GET /v1/projects/:projectId/costs",
  "GET /v1/projects/:projectId/costs.csv",
  // ADR-0044: triggering an eval run is governed by the caller's own AGENT
  // entitlement (evaluateAgent inside the runner), not by admin-ness — the
  // same reasoning as the invoke path above. Everything that AUTHORS what a
  // gate measures (datasets, cases, versions, the baseline) stays admin-only.
  "POST /v1/evals/runs",
  // ADR-0057: a red-team run IS an eval run (its probes go through the very
  // same `runEvalSuite` → `executeGovernedDispatch`), so it is gated by the
  // caller's own AGENT entitlement for exactly the reason above — a user who
  // cannot invoke an agent cannot probe it either. Authoring the ATTACK LIBRARY
  // stays admin-only: a library edit changes what the promotion gate measures.
  "POST /v1/redteam/runs",
  "POST /v1/runs",
  "POST /v1/runs/decompose",
  "POST /v1/runs/:runId/events",
  "POST /v1/runs/:runId/nodes/:nodeId/dispatch",
  "POST /v1/runs/:runId/auto",
  "GET /v1/runs/:runId",
  "POST /v1/runs/:runId/pm-sync",
  "POST /v1/workflows/instances/:instanceId/pm-sync",
  "GET /v1/pm/links",
  "POST /v1/decisions",
  "GET /v1/decisions",
  "POST /v1/pm/webhooks/:connectionName",
  "POST /v1/edr-webhooks/:connectionId",
  // ADR-0338 slice 1c: see AUTH_EXEMPT_ROUTES (bound to the starting browser, acts as the admin who started it)
  "GET /v1/discovery/control-credential/delegated/callback",
  "GET /admin",
  "GET /app",
  "GET /",
  "GET /health",
  // ADR-0343: the readiness probe; no credential, no data
  "GET /ready",
  // ADR-0185 G5 — see AUTH_EXEMPT_ROUTES: the metrics token is the credential
  "GET /metrics",
  // ADR-0026: the SPA shell, same static-page reasoning as /app above
  ...WEB_UI_ROUTES.map((r) => `GET ${r}`),
  // ADR-0025: the auth surface — login endpoints are pre-identity, the
  // self-service endpoints (me/change-password/TOTP) are every signed-in
  // human's own account. Admin-ness is not the point of any of them.
  "POST /auth/login",
  "POST /auth/mfa/verify",
  "POST /auth/login-with-key",
  "POST /auth/logout",
  "GET /auth/me",
  "POST /auth/change-password",
  // ADR-0030: a user managing their OWN username — their own account, like
  // change-password. Whether it is ALLOWED at all is the org's call
  // (org_settings.username_self_service, default false = admin-managed);
  // admin-ness is not the point of the route, so it is not the gate.
  "POST /auth/username",
  "POST /auth/totp/enroll",
  "POST /auth/totp/activate",
  "POST /auth/totp/disable",
  // ADR-0039: self-service session management — every route operates only
  // on the CALLER's own sessions (ownership is inside the WHERE clause);
  // admin-ness is not the point, exactly like change-password above.
  "GET /auth/sessions",
  "POST /auth/sessions/:sessionId/revoke",
  "POST /auth/sessions/revoke-others",
  // ADR-0218: a person's OWN palette and mode — the row is keyed by the caller's user id alone (no id in the
  // path or body), like change-password above. Whether a palette is allowed is the org's lock, read in the handler.
  "PUT /auth/appearance",
  "GET /auth/oidc/providers",
  "GET /auth/oidc/:providerId/start",
  "GET /auth/oidc/callback",
  // ADR-0174 — pre-credential by definition, like the three above
  "GET /auth/sign-in-options",
  "GET /auth/oidc/:providerId/login",
  "GET /auth/link/pending",
  "POST /auth/link/confirm",
  // ADR-0036 — the SAML twin of the three above. Auth-exempt AND non-admin:
  // a browser at the login screen has no credential, and the IdP posting an
  // assertion to the ACS has no RegulAIt identity at all — the assertion is
  // the credential, and it is validated in-route.
  "GET /auth/saml/providers",
  "GET /auth/saml/:providerId/start",
  "POST /auth/saml/:providerId/acs",
  "GET /auth/saml/:providerId/metadata",
  // ADR-0037: the admin gate keys on a USER's isAdmin flag, and a SCIM
  // connector deliberately has no user identity at all — so it would 403
  // here on every request. The gate that actually applies to these routes is
  // scim.ts's own token check; admin-ness is not, and cannot be, the point.
  // The /v1/scim/* token-management endpoints are conspicuously NOT listed:
  // issuing a provisioning credential stays admin-only.
  ...SCIM_ROUTES.flatMap((r) =>
    ["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => `${m} ${r}`),
  ),
  // ADR-0053: the published contract and its versioning policy. Any
  // AUTHENTICATED caller may read the spec they are building against —
  // admin-ness is not the point of a contract document. It is deliberately not
  // auth-EXEMPT: the route list of a governance deployment is not something to
  // hand an anonymous prober. `?include=all` (the internal routes) re-checks
  // isAdmin inside the handler, because THAT part is an operator view.
  "GET /v1/openapi.json",
  "GET /v1/api/versioning",
  "GET /v1/me",
  // ADR-0348: the declared lifecycle tables (definitions only, no record), for every signed-in caller and agent
  "GET /v1/state-machines",
  "GET /v1/model-providers/status",
  "GET /v1/runs",
  // ADR-0226: the Excel export of the same list, under the same scope (a non-admin gets only their own runs)
  "GET /v1/runs/export.xlsx",
  "GET /v1/workflows/instances",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/workflows/instances/export.xlsx",
  "GET /v1/projects",
  "GET /v1/users/directory",
  // ADR-0061: see the AUTH_EXEMPT note above. The admin gate keys on a USER's
  // isAdmin flag and Slack has no user identity at all, so admin-ness is not,
  // and cannot be, the gate here. The gate that applies is the signature check
  // plus the identity mapping plus the one decide path.
  "POST /v1/chatops/:connectionName/interactions",
  // ADR-0173 §2 — see the AUTH_EXEMPT note: signature + identity link, not
  // admin-ness, is the gate on the two inbound conversation routes
  "POST /v1/chatops/:connectionName/events",
  "POST /v1/chatops/:connectionName/messages",
  // ADR-0173 batch 2b — the bot's token + identity link, not admin-ness, is the gate
  "POST /v1/chatops/:connectionName/bot",
  // ADR-0173 batch 2c (Q) — a named reviewer works an annotation queue from
  // their inbox without being an admin (owner decision, 2026-10-05). Each
  // handler checks in-handler: the inbox is the caller's own assignments; the
  // item read admits a named reviewer of the item's queue or an admin (anyone
  // else: 403 + a deny audit row; every read audited; previews only for a
  // non-admin); submit admits a named reviewer only and refuses self-review.
  // Queue setup, enqueue, export and the SLA sweep stay admin (not here).
  "GET /v1/annotations/inbox",
  "GET /v1/annotations/items/:itemId",
  "POST /v1/annotations/items/:itemId/submissions",
  // ADR-0173 batch 2c (E) — DELIBERATELY ABSENT, so each stays ADMIN-ONLY (the
  // default): GET /v1/evals/catalog, GET /v1/evals/catalog/tested-by (an
  // org-wide read of run evidence), POST /v1/evals/datasets/:id/from-traces and
  // POST /v1/evals/traces/evaluate (an admin reading other people's trace
  // previews, audited), GET /v1/evals/compare and POST /v1/evals/runs/:id/
  // calibration (fleet-wide result reads). Nothing is added to this set.

  // ===== ADR-0180 (ADR-0175 batch D3) — continuous assurance ================
  // Each owner's block below is APPEND-ONLY for that owner.
  //
  // --- P0: the assurance gate mode -------------------------------------------
  // DELIBERATELY ABSENT, so ADMIN-ONLY: GET and PUT /v1/org/settings/
  // assurance-gate-mode. Relaxing the strict default is an org-wide act.
  //
  // --- A2: measurable conditions ---------------------------------------------
  // DELIBERATELY ABSENT, so ADMIN-ONLY: POST /v1/use-cases/:useCaseId/
  // conditions/:conditionId/evaluate (reads fleet ledgers) and .../waive (only
  // an admin may waive, with a reason; ADR-0180 §3).
  //
  // --- A3: required AI test classes ------------------------------------------
  // Any signed-in user may READ the required tests, as they may read the review
  // policy they belong to. The PUT stays admin through the default gate.
  "GET /v1/governance/review-policy/required-tests",
  //
  // --- A8: agent autonomy class ----------------------------------------------
  // A builder agent is a person's own workspace (ADR-0172): visibility and
  // edit (owner or admin, the agent's steward) are checked in-handler, as for
  // every other builder route above.
  "GET /v1/builder/agents/:id/autonomy",
  "PUT /v1/builder/agents/:id/autonomy",
  // DELIBERATELY ABSENT, so ADMIN-ONLY (ADR-0180 addendum, lane E51): PUT
  // /v1/builder/agents/:id/autonomy/enforcement. Relaxing the oversight gate
  // loosens a strict default; it takes a step-up and is audited.
  //
  // --- A10: risk tolerance and acceptance ------------------------------------
  // The acceptance HISTORY reads like the risk detail: owner-or-admin in the
  // handler. RECORDING an acceptance admits an admin OR a risk acceptor the
  // review policy names (the ADR-0168 rule, the same people who may accept on
  // a sign-off), checked in the handler, which also refuses the use case's
  // owner (ADR-0170 §8); every refusal is audited. DELIBERATELY ABSENT, so
  // ADMIN-ONLY: GET/PUT /v1/risk-tolerances (org policy) and the legacy
  // POST /v1/risks/:riskId/accept.
  "GET /v1/risks/:riskId/acceptances",
  "POST /v1/risks/:riskId/acceptances",
  //
  // --- ADR-0211 (P17): transferred and avoided treatments ---------------------
  // Recording a treatment is owner-or-admin INSIDE the handler, exactly like a
  // transition, and only while the org switch is on. DELIBERATELY ABSENT, so
  // ADMIN-ONLY: GET and PUT /v1/org/settings/risk-treatments (the switch).
  "POST /v1/risks/:riskId/treatment",

  // ===== ADR-0182 (ADR-0175 batch D4) — accountability records ==============
  // Each slice's block below is APPEND-ONLY for that slice. Every route a
  // slice lists here is admitted for ANY signed-in user by this gate, so its
  // handler states and checks the narrower rule (owner / admin / self).
  //
  // --- P0: the use case's EU AI Act role --------------------------------------
  // The use case's owner or an admin, in-handler; narrowing the role away from
  // `both` is an admin's relaxation (refused 403 for the owner, audited).
  "PUT /v1/use-cases/:useCaseId/eu-ai-act-role",
  //
  // --- A11: decision regression -----------------------------------------------
  // The use case's decision records read like the use case: owner or admin,
  // in-handler. DELIBERATELY ABSENT, so ADMIN-ONLY: everything under
  // /v1/governance/decision-regression (preview, runs, cases) — org policy.
  "GET /v1/use-cases/:useCaseId/decision-records",
  //
  // --- A12: the AI incident register ------------------------------------------
  // Anyone may report an incident; the list is filtered to what the caller may
  // see (owner, linked use-case owner, admin), and each write checks owner or
  // admin in-handler. DELIBERATELY ABSENT, so ADMIN-ONLY: setting a clock
  // aside (not-required, toll), containment (it halts an agent) and the signed
  // export.
  "GET /v1/incidents",
  // ADR-0226: the register's Excel export, filtered to what the caller may see like the list
  "GET /v1/incidents/export.xlsx",
  "POST /v1/incidents",
  "GET /v1/incidents/:incidentId",
  "PATCH /v1/incidents/:incidentId",
  "POST /v1/incidents/:incidentId/events",
  "POST /v1/incidents/:incidentId/links",
  "POST /v1/incidents/:incidentId/actions",
  "PATCH /v1/incidents/:incidentId/actions/:actionId",
  "POST /v1/incidents/:incidentId/notifications/:notificationId/sent",
  "POST /v1/incidents/:incidentId/close",
  //
  // --- A13: end-user feedback and appeal --------------------------------------
  // Any signed-in user may submit; the queue, a body read (audited), a status
  // change, opening an incident and the signed links are the use case's owner
  // or an admin, in-handler. The two signed-link routes are PUBLIC (also in
  // AUTH_EXEMPT_ROUTES above).
  "POST /v1/use-cases/:useCaseId/feedback",
  "GET /v1/feedback",
  // ADR-0226: the Excel export of the same list, under the same scope
  "GET /v1/feedback/export.xlsx",
  "GET /v1/feedback/:feedbackId",
  "PATCH /v1/feedback/:feedbackId",
  "POST /v1/feedback/:feedbackId/open-incident",
  "POST /v1/use-cases/:useCaseId/feedback-links",
  "GET /v1/use-cases/:useCaseId/feedback-links",
  "DELETE /v1/use-cases/:useCaseId/feedback-links/:linkId",
  "POST /v1/feedback/l/:token",
  "GET /v1/feedback/l/:token",
  // ADR-0221 (P4): the supplier routes (see AUTH_EXEMPT_ROUTES)
  ...SUPPLIER_ROUTES,
  // ADR-0223 amendment 1: the ingestion credential's one route (see AUTH_EXEMPT_ROUTES). Issuing, rotating, revoking
  // and listing credentials (/v1/model-drift/monitors/:monitorId/ingest-credentials*) are DELIBERATELY ABSENT, so
  // ADMIN-ONLY, each write with an identity_manage step-up.
  "POST /v1/model-drift/ingest/:monitorId/reports",
  //
  // --- ADR-0225 (P13 d): the public trust pages ---------------------------------
  // Everything under /v1/trust/* (drafting, publishing, the heading, auditor grants) is DELIBERATELY ABSENT, so
  // ADMIN-ONLY. These are the public reads and the auditor portal (also in AUTH_EXEMPT_ROUTES above).
  "GET /v1/trust-center",
  "POST /v1/auditor/session",
  "POST /v1/auditor/session/mfa",
  "GET /v1/auditor/session",
  "DELETE /v1/auditor/session",
  "GET /v1/auditor/items/:slug",
  //
  // --- A14: AI literacy and acceptable use ------------------------------------
  // A person lists what applies to them, acknowledges for THEMSELVES only (the
  // handler refuses anyone else, 403), and reads their own status.
  // DELIBERATELY ABSENT, so ADMIN-ONLY: creating, publishing and retiring a
  // document, recording a completion for someone, and the coverage report.
  "GET /v1/ai-policies",
  "POST /v1/ai-policies/:policyId/acknowledge",
  "GET /v1/me/ai-literacy",
  //
  // --- S5: alert owner, SLA and ticket ----------------------------------------
  // Re-assigning an episode is an admin's OR its current owner's act, checked
  // in-handler. DELIBERATELY ABSENT, so ADMIN-ONLY: filing a PM ticket for an
  // episode (it sends alert data to a third-party tool).
  "PUT /v1/governance/alerts/:alertId/owner",

  // ADR-0186 (batch 4) — a signed-in user acting for themselves: their own
  // passkeys and step-ups (each handler requires a SESSION and the caller's
  // own identity; API keys cannot step up), and the signing options of an
  // approval they are eligible to decide (eligibility checked in the handler,
  // like the decide route above). The admin passkey routes
  // (/v1/users/:userId/passkeys…), receipts, anchor timestamps and detection
  // content stay admin-only by default.
  "POST /v1/auth/passkeys/registration-options",
  "POST /v1/auth/passkeys",
  "GET /v1/auth/passkeys",
  "PATCH /v1/auth/passkeys/:passkeyId",
  "DELETE /v1/auth/passkeys/:passkeyId",
  "POST /v1/auth/step-up/options",
  "POST /v1/auth/step-up/verify",
  "GET /v1/auth/step-up/:stepUpId",
  "POST /v1/approvals/:approvalId/signing-options",

  // ADR-0187 (batch 5) — engines. Reading the engine list is any signed-in
  // user's (the Red-teaming and Evaluations pages offer the engine choice; no
  // secret is in it). A run, its cancel and a schedule are the caller's own,
  // checked in-handler (the run-as person must be entitled to the target, as
  // for POST /v1/redteam/runs; an admin sees every run). Enabling, the dials,
  // the self-test, enrolment tokens and runner revocation stay admin-only.
  // The runner routes are not here: they take a runner key only
  // (engine-runner-auth.ts), whose own gate admits them.
  "GET /v1/engines",
  "GET /v1/engines/:engineId",
  "POST /v1/engine-runs",
  "GET /v1/engine-runs",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/engine-runs/export.xlsx",
  "GET /v1/engine-runs/:runId",
  "POST /v1/engine-runs/:runId/cancel",
  "POST /v1/engine-schedules",
  "GET /v1/engine-schedules",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/engine-schedules/export.xlsx",
  "PATCH /v1/engine-schedules/:scheduleId",
  // ADR-0208 G9: soft delete by the schedule's owner or an admin, checked in-handler
  "DELETE /v1/engine-schedules/:scheduleId",
  "POST /v1/model-artifacts",
  // B5-M: the caller's own uploads (an admin sees all), checked in-handler
  "GET /v1/model-artifacts",
  // ADR-0226: the list's Excel export, under the same scope as the list
  "GET /v1/model-artifacts/export.xlsx",
  "GET /v1/model-artifacts/:artifactId",
  // ADR-0187 decision 127: the uploader deletes their own (an admin any), with a step-up, checked in-handler
  "DELETE /v1/model-artifacts/:artifactId",
  // ADR-0216: the uploader attaches a signature to their own artifact (an admin to any), checked in-handler
  "POST /v1/model-artifacts/:artifactId/signature",
  // lane L7 (P14 + P16): the child's uploader records its derivation (an admin any); reads under the same rule.
  // Checked in-handler; a relative the caller cannot see is a count, never an id
  "POST /v1/model-artifacts/:artifactId/lineage",
  "GET /v1/model-artifacts/:artifactId/lineage",

  // ADR-0188 (batch 6 item 1) — the public identity surface (auth-exempt above
  // too): the JWKS and the token endpoint family.
  `GET ${IDENTITY_JWKS_PATH}`,
  // ADR-0195 SD2b — the cloud federation issuer's public metadata (auth-exempt above too)
  `GET ${FEDERATION_DISCOVERY_PATH}`,
  `GET ${FEDERATION_JWKS_PATH}`,
  // ADR-0210 — the OIDC-profile identity assertion issuer's public metadata (auth-exempt above too)
  `GET ${MCP_IDENTITY_OIDC_DISCOVERY_PATH}`,
  `GET ${MCP_IDENTITY_OIDC_JWKS_PATH}`,
  // ADR-0315 (G7) — the agent credential issuer's public metadata (auth-exempt above too)
  `GET ${AGENT_CREDENTIAL_DISCOVERY_PATH}`,
  `GET ${AGENT_CREDENTIAL_JWKS_PATH}`,
  `GET ${AGENT_CREDENTIAL_STATUS_PATH}`,
  `POST ${OAUTH_TOKEN_PATH}`,
  `POST ${OAUTH_REVOCATION_PATH}`,
  `POST ${OAUTH_INTROSPECTION_PATH}`,
  // a person starts a delegation for themselves (OWNER DECISION 4: the handler
  // admits only a session or an MFA-qualified API key, never the bootstrap
  // token or a virtual key). Every other identity route stays ADMIN-ONLY.
  "POST /v1/delegations/proofs",
  // ADR-0190 I3 — the executor channel (auth-exempt above too; in-route proof)
  ...EXECUTOR_CHANNEL_ROUTES,
  // ADR-0195 SD4b — the endpoint agent's enrolment (auth-exempt above too; in-route bulk token or device ticket)
  ...ENDPOINT_AGENT_ENROLMENT_PATHS.map((p) => `POST ${p}`),
  // ADR-0261 (P37): the third-party exporter route (authenticated in-route by its source token)
  `POST ${DEFENSECLAW_INGEST_PATH}`,
  // ADR-0302 decision 2: its OTLP/HTTP logs twin
  `POST ${DEFENSECLAW_OTLP_LOGS_PATH}`,
  // ADR-0334 (lane E16): the browser extension's registration (auth-exempt above too; in-route enrolment token)
  ...BROWSER_EXTENSION_AUTH_PATHS.map((p) => `POST ${p}`),

  // ADR-0189 slice B4 — the Decision BOM and AI BOM reads, bundles and the
  // online verifier. The gate is `bom_export_roles` (§7, §9), checked IN THE
  // HANDLER on every request (`bom-export.ts` `bomAccessOf`): admins, or a
  // person with an active `bom_auditor_grants` row while an admin has relaxed
  // the setting to `admins_and_auditors` (audited). Anyone else gets 403
  // `bom_export_forbidden`; the strict default is admins only. The B3 snapshot
  // list, drift and freeze routes are DELIBERATELY ABSENT, so they stay
  // ADMIN-ONLY (R8: drift is admins only, never auditors).
  "GET /v1/decisions/:auditId/bom",
  "GET /v1/decisions/:auditId/bom/bundle",
  "GET /v1/ai-bom/snapshots/:snapshotId",
  "GET /v1/ai-bom/snapshots/:snapshotId/bundle",
  "POST /v1/boms/verify",
]);

/**
 * What credential does a route actually demand? Read STRAIGHT off the two sets
 * above plus SCIM_ROUTES — the same data the hooks branch on.
 *
 *  - `public`      no credential at all (login surface, health, the SPA shell,
 *                  the PM webhook which authenticates in-route on its own
 *                  per-connection secret);
 *  - `scim-token`  a SEPARATE TRUST PATH (ADR-0037): authenticates ONLY against
 *                  `scim_tokens` inside scim.ts's own preHandler. A human
 *                  session or a user's API key is NOT accepted here, so this is
 *                  deliberately not a weaker or stronger form of `user` — it is
 *                  a different credential type entirely;
 *  - `user`        any authenticated identity (API key, bootstrap token or
 *                  session cookie); admin-ness is not the gate, though the
 *                  handler still applies the caller's own entitlement;
 *  - `engine-runner` ADR-0187: a runner key (or, to register, a one-time
 *                  enrolment token) and nothing else — engine-runner-auth.ts;
 *  - `admin`       the DEFAULT. `users.is_admin` is required by the preHandler
 *                  before the handler is ever reached.
 */
export type RouteAuthClass = "public" | "scim-token" | "engine-runner" | "user" | "admin";

const SCIM_ROUTE_SET: ReadonlySet<string> = new Set<string>(SCIM_ROUTES);

/** ADR-0234 batch 7a: the exempt routes that create or link a user from an identity provider's assertion */
const IDENTITY_PROVISIONING_EXEMPT: ReadonlySet<string> = new Set<string>([
  "/auth/oidc/callback",
  "/auth/link/confirm",
  "/auth/saml/:providerId/acs",
]);
/** ADR-0234 batch 7a: the exempt routes that route or decide an approval (signed in-route by the platform) */
const APPROVAL_EXEMPT: ReadonlySet<string> = new Set<string>([
  "/v1/pm/webhooks/:connectionName",
  "/v1/chatops/:connectionName/interactions",
]);

/** the closed set of reasons an auth-exempt route may run under (a subset of RLS_SYSTEM_REASONS) */
export type ExemptRouteRlsReason = "authenticate" | "identity_provisioning" | "approval_maintenance" | "public_ingest";

/**
 * ADR-0234 batch 7a: the named RLS system reason an auth-exempt route runs under. Such a route resolves no principal,
 * so it used to run with no scope at all (every row on a superuser login, zero rows on a non-superuser one). Each now
 * runs under the narrowest registered reason that fits what it does:
 *   - SCIM, and the sign-in callbacks that create or link a user: `identity_provisioning`;
 *   - every other `/auth/*` route (login, MFA, logout, provider lists): `authenticate`;
 *   - the PM webhook and the chat approval callback: `approval_maintenance`;
 *   - everything else (health, portals, ingest, agents, OAuth endpoints, chat events): `public_ingest`, the
 *     narrowest reason (users read, audit append), because these take attacker-shaped input.
 */
export function exemptRouteRlsReason(url: string): ExemptRouteRlsReason {
  if (SCIM_ROUTE_SET.has(url) || IDENTITY_PROVISIONING_EXEMPT.has(url)) return "identity_provisioning";
  if (url.startsWith("/auth/")) return "authenticate";
  if (APPROVAL_EXEMPT.has(url)) return "approval_maintenance";
  return "public_ingest";
}

/**
 * ADR-0234 batch 7a: the RLS scope a request runs under once authentication has resolved (or not), in order:
 *   - a user id (a person, an API key, a session, a workload identity's sponsor): that principal, never a system scope;
 *   - an auth-exempt route: the reason its class needs (`exemptRouteRlsReason`), before any credential branch, so an
 *     exempt route never lands in `bootstrap_admin` or `credential_request`;
 *   - the bootstrap token (an admin with no user row): `bootstrap_admin`;
 *   - any other credential (engine runner or enrolment token, PDP client, endpoint agent): `credential_request`,
 *     which reads users and appends to the ledger and nothing else (#809 review);
 *   - no credential at all: no scope (the authentication hook has already refused it).
 */
export type RequestRlsScope =
  | { kind: "principal"; userId: string }
  | { kind: "exempt"; reason: ExemptRouteRlsReason }
  | { kind: "bootstrap" }
  | { kind: "credential"; via: string }
  | { kind: "none" };

export function requestRlsScope(
  ctx: { userId: string | null; isAdmin: boolean; via: string } | undefined,
  routeUrl: string,
): RequestRlsScope {
  const userId = ctx?.userId;
  if (typeof userId === "string" && userId.length > 0) return { kind: "principal", userId };
  if (AUTH_EXEMPT_ROUTES.has(routeUrl)) return { kind: "exempt", reason: exemptRouteRlsReason(routeUrl) };
  if (ctx?.isAdmin === true) return { kind: "bootstrap" };
  if (ctx) return { kind: "credential", via: ctx.via };
  return { kind: "none" };
}

export function routeAuthClass(method: string, url: string): RouteAuthClass {
  if (SCIM_ROUTE_SET.has(url)) return "scim-token";
  const key = `${method.toUpperCase()} ${url}`;
  // ADR-0187: a separate trust path, like SCIM — a runner or enrolment token only
  if (RUNNER_ROUTE_KEYS.has(key)) return "engine-runner";
  const nonAdmin = NON_ADMIN_ROUTES.has(key);
  const exempt = AUTH_EXEMPT_ROUTES.has(url);
  // A route must be BOTH auth-exempt and non-admin to be reachable with no
  // credential: the auth hook and the admin gate both run, and either one
  // refusing is a refusal. `/v1/pm/webhooks/:connectionName` is exempt and
  // non-admin; `/auth/login` likewise. Anything exempt but NOT non-admin would
  // 403 for an anonymous caller, so it is honestly `admin`.
  if (exempt && nonAdmin) return "public";
  if (nonAdmin) return "user";
  return "admin";
}
