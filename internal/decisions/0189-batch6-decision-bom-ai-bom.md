# ADR-0189: Batch 6 item 2 — Decision BOM and AI BOM (PF-09)

- **Status:** Accepted (owner, 2026-10-10)
- **Date:** 2026-10-10
- **Deciders:** owner (the twelve OWNER DECISION items below; decision 12 added after review); the rest follows ADR-0180 (secure by default) and ADR-0176
  (open source first)
- **Builds on:** ADR-0183 §1 batch 6 item 2 (DELIVERY_PLAN_2026-10-06 §Batch 6: "Decision BOM and AI BOM v1 (PF-09,
  CycloneDX ML), including training-data sources and per-model data flow"), PathForward **PF-09** (and its extension
  rows), ENTERPRISE_READINESS_PLAN **C3**, ROADMAP §7.1 row 12 and §7.2 **I5**, ADR-0060 (`canonicalJson`, WORM
  anchoring), ADR-0067 (hash-chained audit), ADR-0082 (granted vs observed inventory), ADR-0104 (approval argument
  digest), ADR-0116 (signed offline-verifiable export bundle), ADR-0177 amendment items 2 and 3, ADR-0182 (decision
  records of use-case sign-off), ADR-0184 (our own CycloneDX SBOMs), ADR-0186 R and S (signed receipts, RFC 3161
  anchor timestamps), ADR-0187 (engines, `engine_scan` evidence), **ADR-0188** (sponsor, actor chain, delegation
  grants, audit v2)
- **Sequencing:** built only after ADR-0188's identity slices S1 to S4 have merged (the in-process actor chain and the
  audit v2 cutover). Slices B0, B1 (schema only) and B3 can start earlier because they touch no ADR-0188 file; see the
  slice table.

## Context

### What is asked

- **PF-09** (PathForward.md §PF-09): evidence is "spread across audit, trace, config, lineage, approval, cost, and
  deployment records".
  - **Decision BOM:** "one signed/verifiable bundle per consequential decision containing human and workload identity,
    delegation chain, exact action digests, policy/config versions, evaluated rules, approval, inputs by
    hash/classification, target, result status, post-action verification, cost, trace, audit-chain proof, and
    WORM-anchor proof. Verification must work offline."
  - **AI BOM:** "models, weights/artifacts, datasets, prompts, embeddings/vector stores, agents, skills, tools,
    MCP/A2A endpoints, providers, libraries, licenses, owners, versions, hashes, relationships, deployment locations,
    and scan attestations. Generate standards-compatible exports rather than inventing a closed format."
  - PathForward's later-items table adds "training-data sources and per-model data flow; inventory of AI tools in the
    development stack", with the prerequisite "Standard choice (OWASP AIBOM / CycloneDX ML)".
  - PathForward's immediate package item 4: "publish the first Decision BOM schema using that same envelope" (the
    PF-01 action envelope).
- **PF-02 acceptance** (PathForward.md §PF-02, carried into ADR-0188): "Every trace and Decision BOM distinguishes the
  human sponsor, invoking workload, and delegated chain."
- **ENTERPRISE_READINESS_PLAN** §1: PF-09 "OPEN, ingredients present … not exportable as one verifiable per-decision
  bundle"; C3: "Ingredients exist; this is assembly + offline verification."
- **ROADMAP §7.1 row 12:** "No SBOM or AI-BOM". ADR-0184 closed the SBOM half for our own build; the AI BOM half is
  open.

### What exists on `main` @ 3119813 (read for this ADR)

**Decision evidence.**
- **Audit chain:** `audit_log` (`packages/db/src/schema.ts:973`), SHA-256 linked per ADR-0067; anchors in
  `audit_anchors` (`schema.ts:1497`) with WORM destination, `external_ref` and the ADR-0186 S RFC 3161 fields
  (`tsa_token`, `tsa_gen_time`, `tsa_message_imprint`, ...).
- **Decision receipts** are built (ADR-0188 described them as a stub at `320dfe1`; they have since landed):
  `apps/gateway/src/decision-receipts.ts` signs, in one sweep, every audit row whose `objectType` is in
  `RECEIPT_OBJECT_TYPES` (`mcp_tool`, `agent`, `connector`, `approval`; `packages/shared/src/batch4.ts:99`) and whose
  `detail.receiptClass` is `decision` (written by the governed paths, e.g. `mcp-proxy.ts:506`). Payload
  `regulait.receipt.v1` (`batch4.ts:111`), Ed25519 from `REGULAIT_RECEIPT_SIGNING_KEY`, public keys in
  `receipt_signing_keys`, rows in `decision_receipts` (`schema.ts:11710`). Routes `/v1/receipts`, `/status`, `/keys`,
  `/export`, `/verify`, `/:auditId` (`decision-receipts.ts:100-144`); the pure verifier is
  `packages/shared/src/receipts/verify.ts`, the CLI `scripts/verify-receipts.mjs`. The payload deliberately carries no
  reason or detail text.
- **Signed export bundle** (ADR-0116, `apps/gateway/src/export-bundle.ts`): `manifest.json` in `canonicalJson`,
  `manifest.json.sig` (Ed25519 from `REGULAIT_EXPORT_SIGNING_KEY`), `content/`, `audit/chain.tsv`,
  `audit/rows/<seq>.payload`, a convenience public key that is never the trust root, and `README.txt`.
  `scripts/verify-export-bundle.sh` refuses to run without an out-of-band `--fingerprint` or `--keyring`. No key
  means no bundle (409). Schemas `regulait.export-bundle/1` and `/2`.
- **Approval digests:** `approvals.arguments_digest` and `context_digest` (`schema.ts:1650`); the governed evaluation
  path computes `argumentsDigest` (`apps/gateway/src/governed-evaluate.ts:98`, `:466`, `:576`). Whether that digest is
  persisted for every receipt-eligible decision, not only approval-routed ones, was **not verified** for this ADR;
  slice B2 records it as a fact either way.
- **Approval signatures:** `approval_decisions` (passkey-signed payload, `signed_digest`, step-up method; ADR-0186 B).
- **Versions behind a decision:** `governance_policy_epoch` (`schema.ts:4717`), `abac_policy_versions` (`:4739`,
  with `schema_version`), `config_versions` (`:5736`, artifact versions with canary), `usage_events.config_version_id`
  and `agent_config_version_id` (`:2867`), and ADR-0182's per-sign-off decision records for use cases
  (`DecisionRecordTab.tsx`).
- **Cost and trace:** `usage_events` (provider, model, served model, tokens, `cost_usd`), `trace_spans` (`:8618`,
  linked to `audit_log_id` and `usage_event_id`).
- **Identity after ADR-0188:** `audit_log.actor_identity_id`, `delegation_grant_id`, `actor_chain` (ADR-0188 decision 9,
  inside the v2 content hash per decision 19), `delegation_grants` (decisions 4, 12, 22), `issued_tokens` (decision 12),
  `workload_identities` and `workload_credentials` (decision 2). None of these exist on `main` yet.

**AI inventory.**
- **Models:** `agents` (`schema.ts:2062`: `provider`, `model`, `expected_served_model`, `custom_provider_id`, tier,
  owner, lifecycle, halt) and `custom_model_providers`; `model_cards` (`:5243`: `intended_use`, `data_claims`,
  `limitations`, `bias_fairness`, `standard_refs`, `pinned_model_version`) with `model_card_approvals` and
  `model_card_evidence` (`:5351`, kinds `eval_run | external | engine_scan`, `MODEL_CARD_EVIDENCE_KINDS`
  `schema.ts:5223`; `engine_scan` requires an `artifact_scan_id`, `packages/shared/src/mrm.ts:116-127`).
- **Weights and scans:** `model_artifacts` (`:11843`, `sha256`, `format`, `size_bytes`) and `artifact_scans`
  (`:12036`, `artifact_sha256`, `verdict`, `issues`, `scanner_version`), produced by ADR-0187 engine runs
  (`engine_runs`, `engines` with `image_digest`, `licence`, `maintainer_count`).
- **Datasets:** `training_datasets` (`:7897`, `version`, `checksum`, `row_count`, `pii_verdict`, `pii_mode`),
  `training_jobs` and `training_artifacts` (`:8043`, `base_model`, `agent_id`, `model_card_id`); `eval_datasets`
  (`:4949`) with versions and `eval_runs` (`system_prompt_hash`, `config_hash`).
- **Prompts:** `prompts` and `prompt_commits` (`:4508`, `:4545`: content-addressed `hash`, `parent_hash`,
  `model_config`, `tools`), `prompt_promotions` (`binding_digest`); `apps/gateway/src/prompt-registry.ts`.
- **Tools and endpoints:** `mcp_servers` (`:683`: `admission_manifest_digest`, `release_digest`, `registry_version`,
  `stdio_command_digest`, transport, owner), `mcp_tools` (`:900`), `connectors`; builder agents and skills
  (`builder_agents` `:9746`, `builder_skills` `:9859` with `content_digest`, `admitted_digest`, admission state).
- **Use cases:** `ai_use_cases` (`schema.ts:8730`: owner, `intended_agent_ids`, `data_sensitivity`, compliance tags,
  `eu_ai_act_tier`, status).
- **Relationships:** the ADR-0082 inventory (`apps/gateway/src/inventory.ts`; `/v1/inventory/agents`,
  `/v1/inventory/agents/:agentId`, `/v1/inventory/memory-stores`) keeps **granted** and **observed** apart; lineage
  (`lineage_nodes`, `lineage_edges`, `apps/gateway/src/lineage.ts`).
- **Our own SBOM:** ADR-0184's `security.yml` job writes CycloneDX SBOMs of the workspace and the image with Trivy
  (`sbom-workspace.cdx.json`, `sbom-image.cdx.json`) and keeps them as CI artifacts; nothing in the product links to
  them.

No BOM table, route or library exists today (searched `schema.ts` table names and `apps/gateway/src` file names for
`bom`; the tables listed above were read at the line numbers given).

**Numbers.** Latest migration on `main` is `0176_model_artifact_quotas_retention`; ADR-0188 takes the next numbers.
This ADR's migration is a placeholder, **`0181+`**, taken at build time with the journal `when` rule of
CONTRIBUTING_PARALLEL_SESSIONS §4.

### Standards surveyed (2026-10-10)

| Standard | What it gives us | Status checked | Fit |
|---|---|---|---|
| **CycloneDX 1.7** (cyclonedx.org specification overview, read 2026-10-10) | One object model for components (`machine-learning-model`, `data`, `container`, `file`, ...), services with endpoints, trust zones and **data flows with classification and direction**, dependencies, compositions (completeness), `modelCard` on a model component (model parameters, datasets, quantitative analysis, considerations), `data` on a data component (classification, governance, sensitive data), formulation, declarations/attestations (CDXA), BOM-Link, and JSF signatures | Current version 1.7, released 2025-10-21; standardised by Ecma TC54 as ECMA-424 (the overview lists a publication date of 2025-12-10). ML-BOM capability page read | **AI BOM primary export.** Data flows answer PF-09's "per-model data flow"; compositions let us say "incomplete" instead of implying completeness |
| **CycloneDX 1.6** | The same ML-BOM fields (`modelCard`, `data`, declarations) | Previous version; the bundled 1.6 schema validates it | Downgrade export for consumers that do not yet read 1.7 (OWNER DECISION 6) |
| **SPDX 3.0.1** AI and Dataset profiles (spdx.github.io/spdx-spec/v3.0.1, read 2026-10-10) | `AIPackage` (autonomyType, domain, energyConsumption, hyperparameter, informationAboutTraining, limitation, metric, modelDataPreprocessing, safetyRiskAssessment, standardCompliance, typeOfModel, useSensitivePersonalInformation, ...); `DatasetPackage` (confidentialityLevel, dataCollectionProcess, datasetAvailability, datasetType, hasSensitivePersonalInformation, intendedUse, knownBias, ...). Profile conformance requires a `hasConcludedLicense` and a `hasDeclaredLicense` relationship per `AIPackage` | 3.0.1 is the version spdx.dev lists as current; JSON-LD with an official JSON schema generated by shacl2code (`spdx.org/schema/3.0.1/spdx-json-schema.json`, draft 2020-12) | **Second AI BOM export** (OWNER DECISION 7). Licence relationships are mandatory, so unknown licences must be stated as such, never omitted |
| **OWASP AIBOM** project | Field guidance for AI BOMs on top of CycloneDX | PathForward names it; its repository page was **not read** (a fetch of the repository host was refused by this session's sandbox rule for commands naming that host, and was not routed around) | Align field choices in B0; open question 6 |
| **in-toto attestation framework / DSSE** | A typed Statement (`subject` digests + `predicateType` + `predicate`) in a signed envelope with pre-authentication encoding | Known standard; not re-read this session | Optional interoperability wrapper for the Decision BOM (OWNER DECISION 1), not the authority |
| **"Decision BOM"** | — | No standard or specification defines the term. A web search (2026-10-10) found research proposals describing a minimum action-evidence bundle for state-changing agent actions (arXiv 2604.19818) and a risk-scoping bill of materials for agentic systems meant to sit beside SBOM and AI-BOM standards (arXiv 2606.21877), and product material describing per-action evidence bundles and chained decision receipts. Seen as search abstracts only, not read in full | Market practice converges on: identity, authorisation, inputs by digest, outcome, and an integrity proof per action, exported as a signed bundle. We define our own schema (decision 2) and link it to the standard AI BOM |

One search tool failed for lack of account credits; another was used. Nothing blocked was worked around.

### Libraries surveyed (ADR-0176)

| Package | Licence | Last release | Air-gapped | Finding |
|---|---|---|---|---|
| **`@cyclonedx/cyclonedx-library`** 10.3.0 | Apache-2.0 | 2026-09-17 (maintained by the CycloneDX project, five npm maintainers) | Yes: schemas for 1.0 to 1.7 ship in `res/schema/` and are loaded from disk; no runtime network | **Bundles the official 1.7 and 1.6 JSON schemas and the spec enums.** Its object model does **not** represent what an AI BOM needs: `Component` (`src/models/component.ts`, fields read in the 10.3.0 tarball) has no `modelCard` and no `data`; `Bom` (`src/models/bom.ts`) has no `formulation`, `declarations` or `definitions`; `modelCard` appears only as an external-reference type. Its JSON validator requires the optional peer `ajv-formats-draft2019` |
| `ajv` 8.20.0, `ajv-formats` 3.0.1 | MIT | already exact-pinned in `apps/gateway/package.json` | Yes | Validate CycloneDX (draft-07) and SPDX 3.0.1 (draft 2020-12 via `Ajv2020`) offline |
| `ajv-formats-draft2019` 1.6.1 | MIT | 2022-04-11 | Yes | **Fails "maintained"** (no release in 12 months). The library uses it for the `idn-email` format only (`src/_optPlug.node/__jsonValidators/ajv.ts:25,54`). Not admitted; we compile the bundled schemas with our own Ajv and define `idn-email` as a format that rejects every value, because a BOM of ours never carries an email (decision 7) |
| `canonicalize` 5.1.0 | Apache-2.0 | 2026-09-18, already admitted (ADR-0186) | Yes | RFC 8785 bytes for every signed BOM body, subject to extending the ADR-0186 byte-identity corpus to BOM shapes (B0) |
| `pkijs` 3.4.1, `asn1js` 3.0.10 | BSD-3-Clause | already pinned (ADR-0186 S) | Yes | Re-verify the RFC 3161 token inside an exported Decision BOM offline |
| `@spdx/tools` 0.1.0 | MIT | 2023-12-18 | — | **Fails "maintained"**; not admitted. No maintained JS/TS SPDX 3 model was found on npm (searched "spdx 3", "spdx3", "spdx-3", "spdx model", "shacl2code", "spdx 3.0 jsonld") |
| `rdf-validate-shacl` 0.6.5 | MIT | 2025-05-30 | Yes | **Fails "maintained"** (16 months); not admitted for runtime SHACL validation |
| `spdx3-validate` 0.0.7 (PyPI) | MIT | 2026-08-10 | **No as shipped** (its CLI fetches the schema, model and context; amendment 4 after spike B0). Yes through the offline driver with vendored files | **CI only, not shipped:** full SHACL conformance of our SPDX output against the official model, pinned in a CI job like ADR-0184's tools, run only through the offline driver (amendments 4 and R13) |
| Two npm packages published in 2026 under AI-BOM names | Apache-2.0 | 2026-03 and 2026-09 | — | Single maintainer each; both scan source repositories for AI usage, which is not our problem (we already hold the inventory). Not admitted |
| `@cyclonedx/cdxgen` 12.8.5 | Apache-2.0 | 2026-09-29 | — | A repository/SBOM generator CLI; it does not read our database. Not needed: ADR-0184's Trivy already produces our software SBOMs |

**What we write ourselves, and the ADR-0176 §4 exception.** Building the BOM from our tables is RegulAIt-specific
(governance facts, evidence format) and is ours by ADR-0176 §4. Emitting the CycloneDX `modelCard`, `data`,
`declarations` and service data-flow objects is a solved-format problem, but **no maintained JS module can emit
them**: the one maintained CycloneDX library's model lacks those fields (above). So the mapper writes CycloneDX JSON
objects directly, typed by hand against the 1.7 schema, and every output is validated against the official schema
shipped in `@cyclonedx/cyclonedx-library` before it is stored. The unmet requirement is recorded here and re-checked
when the library's model gains `modelCard` or `data` (B0 re-checks against the pinned version at runtime, not only by
reading source). The same exception covers SPDX 3.0.1, for which no maintained JS model exists.

## Options considered

**A. Decision BOM = an on-demand join over live tables (no capture).** Cheapest, but not exact: policies, configs,
prompt tags, model cards and grants change after the decision, and a later export would describe today's state, not
the state the decision ran under. It also cannot be byte-reproducible. Rejected.

**B. Decision BOM as a CycloneDX document** (formulation for the steps, declarations for the claims). Uses one
standard for both BOMs, but formulation describes how an artefact was made, and declarations assert conformance to
standards; neither has slots for an actor chain, an approval quorum, a rule chain or an audit-chain proof without
pushing everything into free `properties`, which no consumer would read. Rejected as the authority; CycloneDX stays
the AI BOM format and the Decision BOM links to it.

**C. A native, signed Decision BOM built from facts captured at decision time, linked by BOM-Link to a signed,
versioned AI BOM snapshot in CycloneDX (recommended).** The Decision BOM is our own small schema (no standard exists),
canonical RFC 8785 JSON, signed with the receipt key and bound to the decision's receipt; its inputs are captured in
the decision's own transaction, so nothing is re-derived from mutable state. The AI BOM is a standard document.

**D. in-toto Statement with a custom predicate, DSSE-signed, as the authority.** A real envelope standard with good
tooling for software provenance, but it adds a second signature format beside our receipts and export bundles, and its
subject is an artefact digest, which a decision does not naturally have. Kept as an optional export view (OWNER
DECISION 1).

## Decision (Accepted 2026-10-10)

### 1. Two documents, two scopes

- An **AI BOM** describes *what an AI system is made of*, for one subject: an **AI use case** (`ai_use_cases`), an
  **agent** (`agents` or `builder_agents`), or the **install** (every model, tool, endpoint and engine the deployment
  holds). It is a versioned, signed **snapshot**, exported as CycloneDX 1.7 (and 1.6, SPDX 3.0.1 per OWNER DECISIONS
  6 and 7).
- A **Decision BOM** describes *what produced one governed decision*: one receipt-eligible audit row (the same set
  ADR-0186 R signs). It names the inputs, policies, models, approvals, identity and evidence behind it, links to the
  decision's signed receipt, and links by BOM-Link to the AI BOM snapshot that was current for the subject at decision
  time.

### 2. The Decision BOM schema `regulait.decision-bom.v1`

A canonical JSON object (RFC 8785 via `canonicalize`, B0 extends the ADR-0186 byte-identity corpus to these shapes).
Sections, each built from stored facts only:

| Section | Content | Source |
|---|---|---|
| `decision` | audit id and `seq`, time (database clock), object type and id, server, tool or connector, effect, `ruleId`, rule chain ids | `audit_log` |
| `receipt` | `receiptSeq`, payload hash, `keyId`, and the exact stored envelope: canonical payload bytes and signature (R48) | `decision_receipts` |
| `principal` | **sponsor** user id (an id, never an email or name; decision 7) | `audit_log.user_id` (the sponsor under ADR-0188 decision 9) |
| `actors` | the **actor chain** as workload identifiers (`spiffe://…/regulait/<kind>/<id>`), the delegation grant id, its stored `path` and `depth`, the grant's scope and cap at decision time, `binding_kind` and thumbprint, `auth_credential_id` | ADR-0188: `audit_log.actor_chain`, `actor_identity_id`, `delegation_grant_id` (decision 9); `delegation_grants` (decisions 4, 12, 22); `issued_tokens` (decision 12); `workload_identities` (decision 2) |
| `action` | the ADR-0104 `argumentsDigest` and `contextDigest`; target (server, tool, connector, model); **inputs by digest and classification only** (prompt commit hash, dataset version and checksum, project `data_sensitivity`, compliance profile), never content | `decision_facts` (decision 4) |
| `policy` | governance policy epoch; ABAC policy version ids with their schema version; config version ids and canary bucket; guardrail config; model policy rule ids; the kill-switch dial state | `decision_facts` |
| `model` | agent id, provider, requested model, served model, `pinned_model_version`, model card id and the approval in force, the AI BOM snapshot reference | `decision_facts`, `usage_events` |
| `approval` | approval id, quorum, each decider id, step-up method, passkey `signed_digest` and credential id | `approvals`, `approval_decisions`, **bound by row digest in `decision_facts`** (amendment R5) |
| `outcome` | result status, refusal code, upstream status class, post-action verification result where a workflow stage recorded one | `audit_log` and `trace_spans` rows bound by digest in `decision_facts`; later facts only from signed addenda (amendment R5) |
| `cost` | usage event ids, tokens, cost as a lossless decimal string of the stored value (amendment R23; never a float in a signed body) | `usage_events` row projections stored in `decision_facts` or an addendum (amendments R5, R18) |
| `trace` | trace id and span ids (no previews) | `trace_spans` rows bound by digest in `decision_facts` or a signed addendum (amendment R5) |
| `proof` | the audit-chain segment from the decision row to the anchor that covers it (`seq`, `contentHash`, `prevHash`, `rowHash` per row, as ADR-0116's `chain.tsv`), the **complete canonical anchor record** (`seq`, `rowHash`, `headAt`, `algorithm`, `payloadVersion`, `capturedAt`) plus destination, status, `external_ref`, `flushed_at` and the recorded tamper-resistance observation, the finality state, and the RFC 3161 token where one exists (amendments R1 and R4) | `audit_log`, `audit_anchors` |
| `completeness` | for every section: `recorded`, `not_applicable`, or `not_recorded` with a reason (for example, a decision made before ADR-0188's audit v2 boundary has `actors: not_recorded, reason: pre_identity`) | builder |
| `basis` | the exact watermarks the document was built from (audit `seq`, anchor id, receipt seq, AI BOM snapshot id) and `supersedes` | builder |

Nothing is inferred to fill a gap: a missing fact is `not_recorded`, and the verifier reports it as a limit, not a
failure (decision 6).

### 3. The AI BOM: CycloneDX 1.7 mapping

Built from a signed native snapshot (`regulait.ai-bom.v1`, the authority) and rendered to CycloneDX:

| RegulAIt record | CycloneDX 1.7 |
|---|---|
| Use case / agent / install | `metadata.component` (type `application`), with owner, `data_sensitivity`, compliance tags and EU AI Act tier as properties |
| `agents` + `model_cards` | component type `machine-learning-model`: supplier = provider, version = `pinned_model_version`, `modelCard` (`considerations.useCases` ← `intended_use`, `technicalLimitations` ← `limitations`, `fairnessAssessments`/`ethicalConsiderations` ← `bias_fairness`, `modelParameters.datasets` ← dataset refs, `quantitativeAnalysis` ← evaluation results), external references ← `standard_refs` |
| Provider API endpoint | `service` with `endpoints`, `trustZone`, and **`data` flows** (direction and classification: what the model receives and returns, by the project's sensitivity; one pair per use case for agent and install snapshots, amendment R27). This is PF-09's "per-model data flow" |
| `model_artifacts` | component (type `machine-learning-model` or `file`) with SHA-256 hash and format |
| `artifact_scans`, `model_card_evidence` (`engine_scan`, `eval_run`, `external`) | `declarations` (attestations: the claim, the scanner and version, the verdict, evidence references); the engine is a `container` component with its `image_digest` |
| `training_datasets`, `eval_datasets` | component type `data` with `data[].type = dataset`, hash from `checksum`, classification, `governance` (owner), sensitive-data flag from `pii_verdict`; evaluation datasets map only what is recorded (amendment R24); hashes parsed per R26 |
| Training-data sources of third-party models | from `model_cards.data_claims`, marked **supplier-declared**; when absent, `unknown` (OWNER DECISION 10) |
| `prompt_commits` (the promoted commit) | component type `data`, `data[].type = configuration`, hash = commit `hash` |
| `builder_skills` | component type `data` (`configuration`) with `admitted_digest` |
| `mcp_servers`, `mcp_tools`, `connectors` | `service` entries with endpoints, transport, `release_digest`/`admission_manifest_digest`, owner, admission state, and ADR-0188's `identity_propagation` mode; tools as nested services |
| Memory stores (ADR-0082 inventory) | component type `data` describing the store (never its contents) |
| Workload identity (ADR-0188) | the agent component's `bom-ref` carries its identity URI as a property |
| Libraries and licences | for the install-scope BOM, a BOM-Link `externalReference` to ADR-0184's workspace and image SBOMs of the running release |
| Granted vs observed (ADR-0082) | `dependencies` = **granted** (what may happen); observed use is a property on the dependent component (`regulait:observed:lastSeen`, count); the two are never merged |
| Gaps | `compositions` with `aggregate: incomplete` or `unknown` for every assembly we cannot fully describe; never `complete` unless every member is recorded |

SPDX 3.0.1 (slice B5): `ai_AIPackage` for models, `dataset_DatasetPackage` for datasets, `Relationship` for
dependencies; `hasDeclaredLicense` and `hasConcludedLicense` always present, pointing to `NoAssertionLicense` where
unknown. The mandatory `AIPackage` properties follow amendment R3.

### 4. Decision facts are captured in the decision's transaction

New append-only table `decision_facts`, one row per receipt-eligible audit row, written in the same transaction as the
audit row by the governed paths (`mcp-proxy.ts`, `connector-call.ts`, `governed-evaluate.ts`, the approvals and
agent-dispatch writers): the versions, digests and classifications of the `action`, `policy` and `model` sections,
and the immutable row digests of the approval, outcome, cost and trace rows that exist at that point (amendment R5;
later facts go in signed addenda). Its canonical bytes hash to `facts_hash`. The receipt payload carries
`factsHash`, so the receipt signature covers the facts (open question 1: one receipt payload v2 shared with ADR-0188
decision 9). Free text never enters `decision_facts` (ids, digests, enums and integers only), so no new prose column
needs the ADR-0102 scrub (M-055 check done at B1 anyway).

### 5. Signing, freezing and exact-byte reproducibility

- **Signer:** the ADR-0186 receipt key (`REGULAIT_RECEIPT_SIGNING_KEY`, `receipt_signing_keys`), Ed25519 over the
  RFC 8785 bytes of the BOM body. Domain separation is by the body's `v` field (`regulait.decision-bom.v1`,
  `regulait.ai-bom.v1`), which is inside the signed bytes; every verifier rejects an unknown `v`, so a receipt
  signature can never verify as a BOM or the reverse (OWNER DECISION 2). No key, no new BOM: 409
  `bom_signing_unavailable` on the routes that create or sign; there is no unsigned fallback and no key generated on
  the box (the ADR-0116 rule). Verification and reading already-frozen bytes never need the private key (amendment R6).
- **Freezing:** a Decision BOM is assembled on first request and **frozen** (stored bytes, hash, signature) only once
  the decision's receipt is signed and an anchor covering its audit row has flushed **to a destination observed as
  tamper-resistant** (with an RFC 3161 token when `audit_anchor_timestamp_mode` is `required`); before that the route
  answers 409 `bom_anchor_pending` with a `Retry-After` (OWNER DECISION 4; the weaker states are in amendment R4). An AI
  BOM snapshot is frozen when it is taken, and only once every v1 renderer has shipped (amendment R2).
- **Exact bytes:** an export always returns the stored bytes; nothing is re-rendered after freezing. The builder is a
  pure function of the `basis` watermarks and stored rows, with no clock reads (times come from rows), no random
  values (the CycloneDX `serialNumber` is a UUID derived from the snapshot id, fixed at freeze), sorted lists, and
  integer money. Renderings (CycloneDX 1.7, 1.6, SPDX) are produced once at freeze with the pinned libraries and
  stored with their SHA-256 inside the signed native body. A test rebuilds every document from its basis on another
  replica and after unrelated writes, and requires identical bytes.
- **New facts make new versions.** A later fact (a post-action verification, a late timestamp) produces version
  `n+1` with `supersedes`; the earlier version is never edited.

### 6. Verification, offline

- `packages/shared/src/bom/verify.ts` (pure, no I/O) and `scripts/verify-bom.mjs` verify a Decision BOM or AI BOM
  (amendment R19) bundle with an out-of-band trust root only (`--fingerprint` or `--keyring`, as ADR-0116); the key inside a bundle is
  a convenience, never the authority (the lesson of ADR-0186 review finding R21-01, "online verify trusts the bundle's
  keys").
- Checks: the body signature; the receipt signature and that the receipt's `factsHash` equals the facts in the body;
  the audit-chain segment's links row by row up to the anchor (the decision row's content binding is reported
  `unverifiable`, `preimage_not_exported`, R39); the anchor's row hash; the RFC 3161 token with `pkijs` against
  a supplied TSA trust bundle; and the BOM-Link to the AI BOM snapshot by serial, version and SHA-256 when that
  snapshot is in the bundle.
- Results per section: `valid`, `invalid`, or `unverifiable` (with the reason), plus a fixed `cannotProve` list: that
  nothing was omitted after the anchor, that the facts were true (only that they were recorded and signed), and
  signing time beyond the anchor timestamp.
- The bundle is an ADR-0116 bundle with a new schema `regulait.export-bundle/3` (subject `decision-bom` or
  `ai-bom`), so `verify-export-bundle.sh` still checks the file manifest with stock tools.
- CycloneDX and SPDX renderings are additionally validated against the official schemas (offline, bundled), and in CI
  the SPDX output passes `spdx3-validate`.

### 7. Strict defaults (ADR-0180)

| Setting | Default (strict) | Relaxable to | Notes |
|---|---|---|---|
| `decision_facts_capture` | `on` for every receipt-eligible decision | `off` | audited, `settings_relax` step-up; the posture page shows "Decision BOM: not captured" while off; decisions made while off have `not_recorded` sections forever |
| `decision_bom_finality` | `anchored`: flushed to a destination **observed** tamper-resistant (and timestamped when `audit_anchor_timestamp_mode = required`) | `anchored_unverified_destination` (flushed to a destination not observed tamper-resistant; the BOM and the verifier say so), then `chain_signed` (freeze once the receipt is signed, before the anchor; the BOM records `proof.anchor: absent`) | audited; amendment R4 |
| `bom_export_roles` | admins only | admins plus an explicit auditor grant | granting is an admin act, audited |
| `bom_person_identifiers` | `id_only` (user and workload ids) | `display_name`, **AI BOMs only** (Decision BOMs are always `id_only`, R45) | audited; emails are never included (see invariants) |
| `ai_bom_snapshot_triggers` | on sign-off events (OWNER DECISION 8) | on demand only | audited |
| `ai_bom_snapshot_without_key` | `refuse`: a triggering approval or promotion gets 409 `bom_signing_unavailable` (OWNER DECISION 12, R25) | `skip_and_record` (proceeds; audited `snapshot_skipped_no_key` gap) | audited, `settings_relax` step-up; no queue |
| `cyclonedx_export_versions` | `1.7` | add `1.6` | audited |
| BOM export rate limit | 30 per minute per user | admin may raise | audited |
| Unsigned BOM | **never** | not relaxable | invariant, like ADR-0116 "no key means no bundle" |
| Raw content (prompt text, arguments, outputs, previews) in a BOM | **never** | not relaxable | invariant: a BOM is built to leave the boundary; digests and classifications only (OWNER DECISION 5) |
| Email addresses in a BOM | **never** | not relaxable | invariant; enforced also by the `idn-email` reject-all format |
| `compositions` marked `complete` with an unrecorded member | **never** | not relaxable | invariant |
| Editing a frozen BOM | **never** | not relaxable | append-only table with an immutability trigger |

Build as for a first load: no grandfathering. Decisions made before B2 ships have no facts and get BOMs whose
`action`, `policy` and `model` sections are `not_recorded`; nothing is back-filled from current state.

### 8. Data model sketch (migration `0181+`; not written here)

- `decision_facts` (`audit_id` PK, no foreign key to `audit_log` (amendment R16), `audit_seq`, `facts_version`, `facts` jsonb, `facts_hash`,
  `created_at`). Append-only, immutability trigger.
- `decision_boms` (`id`, `audit_id`, `version`, `supersedes_id`, `body` (exact canonical bytes as text), `body_sha256`,
  `signature`, `key_id`, `basis` jsonb, `created_by`, `created_at`; UNIQUE (`audit_id`, `version`)). Append-only.
- `ai_bom_snapshots` (`id`, `subject_kind` `use_case | agent | builder_agent | install`, `subject_id` (NOT NULL; nil UUID for install, R20), `version`,
  `serial_number` uuid, `supersedes_id`, `trigger`, `basis` jsonb, `body`, `body_sha256`, `signature`, `key_id`,
  `created_by`, `created_at`; UNIQUE (`subject_kind`, `subject_id`, `version`)). Append-only.
- `bom_renderings` (`id`, `decision_bom_id` or `ai_bom_snapshot_id` (exactly one, each `ON DELETE CASCADE`; R36),
  `format` `cyclonedx-1.7 | cyclonedx-1.6 | spdx-3.0.1 | in-toto`, `bytes`, `sha256`, `validator`, `created_at`;
  UNIQUE (parent, `format`)).
- Settings rows for decision 7; the auditor export grant.
- Retention follows the audit retention of the compliance profile and respects evidence holds (OWNER DECISION 11),
  through the single prune path of amendment R16.
- Receipt payload v2 field `factsHash` (open question 1), emitted only from the R34 boundary.

### 9. API and UI surface

Every route is audited (who exported what), rate-limited, and refuses anyone outside `bom_export_roles`.

- ~~`GET /v1/ai-bom/:subjectKind/:subjectId` — the live, unsigned draft~~ — **removed** (amendment R8). Review uses
  a signed snapshot taken on demand.
- `POST /v1/ai-bom/:subjectKind/:subjectId/snapshots` — freeze and sign a snapshot (disabled until B5 ships,
  amendment R2).
- `GET /v1/ai-bom/snapshots/:id?format=native|cyclonedx-1.7|cyclonedx-1.6|spdx-3.0.1` and `…/:id/bundle`. Every format
  is delivered inside a verifiable `export-bundle/3` with the signed native body, never as bare rendering bytes
  (amendment R7).
- `GET /v1/ai-bom/:subjectKind/:subjectId/drift` — a change list (added, removed, changed hash, changed version) of the
  live state against the last signed snapshot. Admins only, audited, `evidence: false` in the response, no download
  and no format parameter; it is never a BOM document (amendment R8).
- `GET /v1/decisions/:auditId/bom` (signed document; 409 `bom_anchor_pending`, 409 `bom_signing_unavailable`) and
  `…/bom/bundle`.
- `POST /v1/boms/verify` — the same pure verifier, run online for convenience; it uses the server's recorded keys as
  the trust root and says so in the result. It works with no private key configured (amendment R6).
- Keys: the existing `GET /v1/receipts/keys`.
- **UI (Codex):** an "AI BOM" tab on the use-case overview and on the agent inventory and model-risk pages (snapshot
  list, download per format, drift chips, the `incomplete` reasons); a "Decision BOM" action on an audit-log row and
  in `DecisionReceiptsPanel` (download, verify, the per-section result and the `cannotProve` list); settings rows on
  the posture page.

### 10. Air-gapped and BYOC fit (pillar 3)

- **Air-gapped:** every library above works from local files; the CycloneDX and SPDX schemas are bundled, never
  fetched; RFC 3161 needs an internal TSA or is honestly absent (ADR-0186 S); the offline verifier needs Node and the
  trust root only. No BOM route makes an outbound call.
- **BYOC:** the control plane builds and signs BOMs from control-plane records. Facts from an execution plane arrive as
  ADR-0188 identities and grant ids (a remote worker's SPIFFE identifier appears in `actors`), never as content, so the
  documents respect the ADR-0015 data boundary and can be exported across it. The signing key is the customer's
  deploy-time receipt key; no private key leaves its plane.
- **Hosted fast-start:** identical; the posture page shows "Decision BOM: unavailable (no signing key)" until a receipt
  key is set.

## Rollout: slices (one PR each)

Hot files as in earlier batches (`schema.ts`, migrations, `app.ts`, `route-classes.ts`, `openapi-registry.ts`, the
lockfile, shared zod) belong to B1. The governed call paths (`mcp-proxy.ts`, `connector-call.ts`,
`governed-evaluate.ts`, orchestration and builder runtime) belong to ADR-0188 S4 until it merges, then to B2.
**Claude builds the backend slices; Codex owns the web UI (B6) and reviews every Claude slice**, including a set of
verifier test vectors Codex writes from this ADR's text alone (not from the code), so the offline verifier is checked
against the specification rather than against itself.

| Slice | Owner | Content | Depends on | Parallel? |
|---|---|---|---|---|
| **B0 spike** (research, no product code) | Claude | Confirm at runtime that `@cyclonedx/cyclonedx-library` 10.3.0's model lacks `modelCard`/`data`/`declarations`; compile its bundled 1.7 and 1.6 schemas and the SPDX 3.0.1 schema with our pinned Ajv offline, with the reject-all `idn-email` format; extend the `canonicalize` byte-identity corpus to BOM shapes; render a sample AI BOM twice and on two Node versions and compare bytes; run `spdx3-validate` pinned in a CI container; read the OWASP AIBOM field guidance. Output: a research note and go/no-go on decision 3's exception | none | **Yes**, now, with ADR-0188 S1–S4 |
| **B1 foundation** | Claude | Migration `0181+` (decision 8 tables, settings, immutability triggers), `schema.ts`, shared zod for `regulait.decision-bom.v1` and `regulait.ai-bom.v1`, strict settings with audited relaxation, every route as a 501 stub, receipt payload v2 `factsHash` as agreed under open question 1 (verified, not emitted, until the R34 cutover), `audit_anchors.tsa_request_sent_at` (R33) | B0 go; ADR-0188 S1 merged (shared migration journal) | serial (hot files) |
| **B2 fact capture** | Claude | `decision_facts` written in the decision transaction on every governed path; `factsHash` in receipts; the `actors` facts read from ADR-0188's columns | B1; **ADR-0188 S4 merged** (same files, and the actor chain must exist) | serial |
| **B3 AI BOM builder and CycloneDX renderer** | Claude | `packages/shared/src/bom/` pure builder from a loaded record set, CycloneDX 1.7 and 1.6 renderers, validation, compositions; gateway loader, snapshot and drift routes (no draft route; snapshot routes and triggers ship disabled until both B4 and B5 merge, amendments R2 and R17) | B1 | **Yes**, with B2 (no shared files) |
| **B4 Decision BOM assembler, signer, bundle and verifier** | Claude | Assembly from facts and stored rows, freezing rules, signing with the receipt key, `export-bundle/3`, pure verifier and `scripts/verify-bom.mjs` (both subjects, R19), whole-bundle email scan (R21), `POST /v1/boms/verify` | B2, B3 (BOM-Link) | serial after B2 |
| **B5 SPDX 3.0.1 renderer** | Claude | `ai_AIPackage`, `dataset_DatasetPackage`, licence relationships; schema validation in the product, `spdx3-validate` in CI | B3 (the snapshot-route switch flips in the second of B4 and B5 to merge, R17) | **Yes**, with B4 |
| **B6 web UI** | Codex | Decision 9's tabs, actions and verify panel; drift view; posture rows | B1 stubs | **Yes** (web only); merges after B4's real routes |
| **B7 our own AI BOM** | Claude | An install-scope AI BOM per release, BOM-linked to ADR-0184's SBOMs through release-published, signed SBOM identity metadata (amendment R9); PathForward's "inventory of AI tools in the development stack" as a checked-in, reviewed list rendered into it | B3, B4 and B5 (inactive until the R17 switch flips, R28) | **Yes** (developed in parallel), with B4–B6 |
| **B8 runbooks** | Claude, reviewed by Codex | Air-gapped and BYOC verification runbooks; every command executed before it is written down (M-041) | B4, B5 | **Yes**, with B6, B7 |
| **B9 SPDX fields** | Claude | OWNER DECISION 13 and amendment R51: migration `0186` (`ai_bom_spdx_declarations`, append-only), admin routes to set, withdraw and read the supplier-declared SPDX properties of models and datasets (audited), the loader and the SPDX renderer reading them | B5 | **Yes**, with B6, B7 and B8 |

## Test strategy

Every rule gets a red proof (fails with the control removed, then passes), through the real app.

- **Exactness.** A decision is made; then its ABAC policy, config version, prompt tag, model card and the agent's
  grants all change; the Decision BOM still shows the values in force at decision time. Rebuilding a frozen BOM from
  its basis on a second replica, after unrelated writes and a restart, gives identical bytes; the export returns the
  stored bytes.
- **Signature and binding.** Editing any byte of a body, swapping the facts of two decisions, replacing the receipt,
  dropping a chain row, changing an anchor hash, a receipt signature presented as a BOM signature (domain
  separation), an unknown `v`, a bundle re-signed with a fresh key carrying its own public key → each `invalid` or
  refused, offline, with the trust root supplied out of band.
- **Honesty.** A pre-identity decision shows `actors: not_recorded`; a pre-facts decision shows its sections
  `not_recorded`; no section is filled from current state; an AI BOM with an unknown licence or training source says
  `unknown` and its composition is `incomplete`; a test fails if any `complete` aggregate has an unrecorded member.
  Loader and renderers run on rows shaped by the `packages/db` schema (nulls and defaults included), and a test fails
  on any rendered value with no source column or stated derivation (R30, R32); one snapshot per subject kind (R31).
- **No content.** Seeded prompts, arguments and outputs containing canary strings never appear in any BOM, rendering or
  bundle; an email address in any input field fails validation; a seeded endpoint `?token=` or `#fragment` never
  appears, and an endpoint with userinfo refuses the snapshot (R47).
- **Finality.** Before the anchor flushes → 409 `bom_anchor_pending`; flushed to a destination not observed
  tamper-resistant → still 409 under the default; after a tamper-resistant flush → frozen as `anchored`; with each
  relaxed setting → frozen as `anchored_unverified_destination` or with `proof.anchor: absent`, the verifier reports
  the state, and the relaxation is audited (amendment R4).
- **No key.** Unset receipt key → 409 `bom_signing_unavailable` on every route that creates or signs; verify and reads
  of frozen bytes still work; no key is generated (amendment R6).
- **Standards.** Every rendering validates against the bundled official schema offline (network disabled in the test);
  SPDX output passes `spdx3-validate` in CI; Codex's specification-only verifier vectors pass.
- **Access.** Non-admins without the auditor grant → 403; every export writes an audit row.
- **Identity (after ADR-0188).** A three-deep delegated call's Decision BOM lists sponsor, each actor and the grant
  path exactly as the audit row's `actor_chain`; a revoked credential after the decision does not change the frozen BOM.

## Owner decisions (accepted 2026-10-10)

The owner accepted all eleven recommendations on 2026-10-10, as written below, and decided a twelfth (from review
owner item 3) and a thirteenth (from review owner item 1) the same day. Spike B0 may start now; B1 onward waits
for ADR-0188 S1 and S4, as the slice plan says.

1. **OWNER DECISION — Decision BOM format.** *Recommended:* our own `regulait.decision-bom.v1` (no standard defines a
   Decision BOM), RFC 8785 canonical and signed, linked to the AI BOM by CycloneDX BOM-Link; an in-toto Statement in a
   DSSE envelope is added as an export view only when a customer asks. Alternative: CycloneDX formulation and
   declarations as the authority (Option B, rejected above).
2. **OWNER DECISION — signing key.** *Recommended:* reuse the ADR-0186 receipt key and key table, with domain
   separation by the signed `v` field, so one key and one verifier cover all decision evidence. Alternative: a separate
   BOM key (more custody work, no stronger guarantee given domain separation).
3. **OWNER DECISION — which decisions get a Decision BOM.** *Recommended:* facts captured eagerly for every
   receipt-eligible decision; the BOM itself assembled and frozen lazily on first request. Alternative: eager BOMs for
   every decision (storage and signing load for documents nobody reads).
4. **OWNER DECISION — when a Decision BOM is final.** *Recommended:* only once an anchor covering the decision has
   flushed (and is timestamped when timestamps are required); `chain_signed` available as an audited relaxation.
5. **OWNER DECISION — content in BOMs.** *Recommended:* digests and classifications only, as an invariant that an admin
   cannot relax, because a BOM is made to leave the boundary. This departs from "an admin may relax every setting"
   (ADR-0180), as ADR-0188 did for unbound tokens; the owner may prefer a relaxable setting instead.
6. **OWNER DECISION — CycloneDX version.** *Recommended:* 1.7 by default, 1.6 as an additional export for consumers
   not yet on 1.7.
7. **OWNER DECISION — SPDX 3.0.1 in v1.** *Recommended:* yes, as slice B5 in this batch, run in parallel, with
   runtime JSON-schema validation and CI-only SHACL conformance; CycloneDX stays primary.
8. **OWNER DECISION — when AI BOM snapshots are taken.** *Recommended:* automatically on sign-off events (use-case
   approval, model card approval, prompt promotion, engine-scan evidence attached, config version promotion, admission
   of a server or skill) and on demand; the drift view compares the live draft to the last snapshot. No scheduled
   snapshots.
9. **OWNER DECISION — who may export.** *Recommended:* admins, plus an explicit auditor grant; every export audited;
   no step-up for reading (step-up stays on relaxing the settings). The sponsor of a decision does not get access by
   default.
10. **OWNER DECISION — training-data sources of third-party models.** *Recommended:* record only what the supplier
    declared (from the model card's `data_claims`), marked supplier-declared, and `unknown` otherwise; never infer.
    *Read with OWNER DECISION 13 (2026-10-10):* for the mandatory SPDX properties of models and datasets, the B9
    declaration store is the only source; the `releaseTime` and `downloadLocation` keys of a model card's
    `data_claims`, B5's earlier source, are retired (R51, landing with B9, #322). Every value stays supplier-declared,
    never inferred.
11. **OWNER DECISION — retention.** *Recommended:* Decision BOMs and AI BOM snapshots follow the compliance profile's
    audit retention and are kept under evidence holds; renderings are deleted with their parent.
12. **OWNER DECISION — automatic AI BOM snapshots while no signing key is configured (accepted 2026-10-10, review
    owner item 3).** *Chosen:* (b) fail closed. An approval or promotion that would trigger an automatic snapshot is
    refused while no receipt signing key is configured (409 `bom_signing_unavailable`), the strict default under
    ADR-0180; an admin may relax it, audited, to proceed and record an audited `snapshot_skipped_no_key` gap. There is
    no queue. Rejected: (a) a durable queue of captured record sets (seven review findings across rounds 7–9), and (c)
    skip-and-record as the default. Amendment R25 states the rule.
13. **OWNER DECISION — mandatory SPDX properties with no recorded value (decided 2026-10-10, review owner item 1).**
    *Chosen:* **collect** them. The supplier-declared values are recorded, with their provenance, in a governed store
    (slice B9, amendment R51), so a model or dataset whose values are all recorded renders SPDX 3.0.1. R3's strict
    fallback stays for every record that still lacks one: no SPDX rendering, `spdx-3.0.1: not_producible` with the
    missing property names, and never a placeholder. Rejected: accepting CycloneDX-only for such subjects as the end
    state, and (b) emitting SPDX without the mandatory properties.

## Amendments after spike B0 (2026-10-10)

Spike B0 (`internal/research/R12-bom-b0-spike.md`, PR #265) returned GO on the ADR-0176 §4 exception. These amendments
bind slices B1 to B8.

1. **The CycloneDX library is used for its schema files only.** At runtime, 10.3.0's model also lacks `compositions`,
   `definitions`, `annotations`, top-level `externalReferences`, and `Service.endpoints/data/trustZone/authenticated`.
   Its 1.7 serializer silently drops fields forced onto the objects. B3 never uses the library's model or serializer.
2. **`iri-reference` maps to the ajv-formats `uri-reference` check (ASCII only).** The library's accept-all behaviour
   is an insecure default under ADR-0180.
3. **Ajv settings:** `strict: true` and `strictRequired: false`; `meta:enum` registered as an annotation-only keyword;
   schemas compiled once at boot or precompiled, because compiling takes 2-3 s.
4. **`spdx3-validate` is "No as shipped" for air-gapped use.** It fetches the schema, the SHACL model and the
   JSON-LD context. The CI job uses the vendored files, the offline driver, a hash-locked install and no network.
5. **Exact-bytes rules:**
   - SPDX `created` is truncated to whole seconds; the native body keeps the full time.
   - `serialNumber` is an RFC 9562 v8 UUID derived from SHA-256 of `regulait:ai-bom:<snapshot id>`.
   - Sorting is by code unit, never `localeCompare`.
   - Integers must not exceed 2^53.
   - Metric values are strings.
6. **CI-only Python closure (owner, 2026-10-10):** PSF-2.0 (`typing_extensions`) and W3C-20150513 (`owlrl`) are
   allowed for CI tooling that never ships; see the ADR-0176 amendment of the same date.
7. **Vendored SPDX 3.0.1 schema, model and context (owner, 2026-10-10):** admitted as standards-body specification
   data under Community-Spec-1.0 / CC-BY-3.0, with attribution in THIRD_PARTY.md; see ADR-0176.
8. **CycloneDX mapping additions,** from the OWASP AIBOM field registry:
   - `modelCard.modelParameters.task` and `modelArchitecture`;
   - `licenses` on model components, with an unknown licence stated as unknown and the composition marked
     `incomplete`;
   - `purl` or a distribution reference, only when the provider supplies one;
   - the SPDX AI-profile fields as `regulait:` properties, marked unknown or supplier-declared.

   Open question 6 is updated accordingly.
9. **B0's "CI container" was met only as a hash-locked, network-isolated venv.** B5 builds the real CI job.

## Amendments after review (2026-10-10)

A review of PRs #253 and #265 raised findings against this ADR and the B0 spike. Each was checked against the ADR text
and the code it cites on `main` @ 3119813. The real ones are resolved below, each with the secure-by-default choice
(ADR-0180). These amendments bind B1 to B8 and take precedence over any earlier text they contradict; the rows and
rules that would have contradicted them were updated in place. The B0 evidence (R12) is on branch `b6-bom-b0` and
reaches `main` with PR #265.

R1. **The proof carries the complete canonical anchor record.** The RFC 3161 imprint is SHA-256 over
    `canonicalJson({seq, rowHash, headAt, algorithm, payloadVersion, capturedAt})` (`anchorRecordFromRow`,
    `apps/gateway/src/audit-timestamp.ts:51`; `payloadVersion` is read from the versioned `tsa_token` storage and
    `capturedAt` is the row's `created_at`). The `proof.anchor` object carries those six fields exactly as stored,
    plus the anchor id, destination, status, `external_ref`, `flushed_at` and the tamper-resistance observation (R4).
    The offline verifier rebuilds the canonical bytes, checks their SHA-256 against both the stored
    `tsa_message_imprint` and the imprint inside the token, and checks that `seq` and `rowHash` match the last row of
    the chain segment. A proof without all six fields is `invalid`, not `unverifiable`.

R2. **No AI BOM snapshot is frozen until every v1 renderer has shipped.** Renderings are produced only at freeze and
    their hashes sit inside the signed native body, so a snapshot frozen before B5 could never gain SPDX. B3 ships its
    snapshot route and the automatic triggers **disabled in code** (501 `bom_snapshots_not_released`, not an admin
    setting); they are enabled in whichever of B4 and B5 merges second (R17). B3 and B5 may still merge as separate PRs.
    A renderer added after v1 (for example in-toto) applies only to snapshots taken after it ships; an older snapshot
    answers that format with 404 `format_not_rendered_for_snapshot` and the list it has. Nothing is back-filled; a new
    format for an old subject means a new snapshot version with `supersedes`.

R3. **Mandatory SPDX `AIPackage` properties are never invented.** SPDX 3.0.1 sets `releaseTime`, `suppliedBy`,
    `downloadLocation`, `packageVersion` and `primaryPurpose` to minCount 1 on `AIPackage` (the class page's "External
    properties cardinality updates", read 2026-10-10). The official SHACL model does **not** enforce these (the B0
    sample passes `spdx3-validate` without `releaseTime` or `downloadLocation`), so B5 adds its own cardinality check
    for every mandatory property and runs it beside schema and SHACL validation. Sources: `primaryPurpose` is `model`;
    `suppliedBy` is the provider `Organization`; `packageVersion` is `pinned_model_version`, else the recorded served
    model; `releaseTime` and `downloadLocation` only from a supplier-declared value recorded on the model card. Where
    the standard defines a no-assertion form for a property (element-valued properties, licences), B5 uses it and
    marks the snapshot `incomplete`. For a literal-valued property with no such form (`releaseTime` is a DateTime,
    `downloadLocation` an anyURI, `packageVersion` a string), the standard gives no unknown value. Until the owner
    decides (owner item 1 below; decided 2026-10-10: collect, OWNER DECISION 13 and R51), the strict default applies: that model's snapshot gets **no SPDX rendering**; the
    signed native body records `spdx-3.0.1: not_producible` with the missing property names, the snapshot is
    `incomplete`, and the CycloneDX renderings are unaffected. No placeholder date, URL or version is ever emitted.

R4. **`anchored` finality requires an observed tamper-resistant destination.** A flush to `local_worm`, or to an S3
    bucket whose observation is not compliance-mode Object Lock, still sets `audit_anchors.status = flushed`, while the
    sink reports `tamperResistant: false` (`apps/gateway/src/audit-chain.ts`, `LocalWormSink`, `S3ObjectLockSink`), and
    the observation is not persisted. So:
    - B1 adds to `audit_anchors` the observation made at flush time (`tamper_resistant` boolean, observation mode and
      time), written in the flush; an unobserved flush records `false`.
    - Finality states, strictest first: `anchored` (flushed, observation `true`, and timestamped when timestamps are
      required); `anchored_unverified_destination` (flushed, observation `false`); `chain_signed` (no anchor).
    - The default `decision_bom_finality = anchored` freezes only the first; otherwise the route answers 409
      `bom_anchor_pending` with reason `destination_not_tamper_resistant`. Each weaker state is an audited
      relaxation.
    - The state and the observation are inside the signed body; the verifier reports the state, and its `cannotProve`
      list gains "that the anchor destination is tamper-resistant: this is the server's recorded observation".
    - Consequence: an install without compliance-mode Object Lock (every `local_worm` install, including air-gapped
      ones until they have an S3-compatible WORM store) gets no Decision BOM until an admin relaxes the setting. The
      posture page says so.

R5. **Every historical section is bound to the receipt** (refined by R15: addenda are captured unsigned and signed
    later; and by R18: rows are stored as projections, not only digests). `decision_facts` covered only `action`,
    `policy` and `model`, so approval, outcome, cost, trace and post-action verification were read from live tables (Option A's problem).
    Now:
    - At decision time, in the same transaction, `decision_facts` also carries the immutable digests of the approval,
      approval-decision, usage-event and trace-span rows that exist then, and the outcome fields of the audit row. A row
      digest is SHA-256 over the `canonicalJson` of a fixed column list per table, defined once in the B1 shared zod.
    - Facts that arrive later (a usage event written after the upstream call, late spans, a post-action verification)
      go in a new append-only table `decision_fact_addenda` (`audit_id`, `n`, `prev_hash`, `facts`, `facts_hash`,
      `signature`, `key_id`, `created_at`), hash-chained from the decision's `facts_hash` and signed with the receipt
      key under its own `v` (`regulait.decision-facts-addendum.v1`) when written. Immutability trigger, as for
      `decision_facts`.
    - The assembler takes approval, outcome, cost and trace only from rows whose digest is in the facts or an addendum,
      and re-checks each digest when it assembles; a mismatch fails assembly. A section with no bound row is
      `not_recorded`. Live tables are never a source without a bound digest.
    - The verifier checks each addendum's signature and its chain back to the receipt's `factsHash`.

R6. **Verification never needs the private key.** 409 `bom_signing_unavailable` applies only to routes that create or
    sign: `POST …/snapshots`, the first assembly and freeze of a Decision BOM, and building a new bundle (which also
    needs the ADR-0116 export key). `POST /v1/boms/verify` uses the recorded public keys (`receipt_signing_keys`, as
    `/v1/receipts/verify` does today), and reading already-frozen bytes needs no key. A retired or removed key never
    stops verification of BOMs it signed.

R7. **Renderings ship only inside a verifiable bundle.** A CycloneDX or SPDX rendering is authenticated only by its hash
    in the signed native body. Every `format=` download is therefore an `export-bundle/3` holding the rendering, the
    signed native body, its signature and the BOM-Link data; bare rendering bytes are never served. A detached
    manifest was rejected because the rendering file can then travel without it. Recipients who need a lone file
    extract it from the bundle after verifying.

R8. **The unsigned draft route is removed.** The stricter of the two options, because an unsigned document in BOM shape
    can leave the boundary and be taken for evidence, whatever its label, and the review need is met by a signed
    snapshot taken on demand. The drift route stays as a change list only (admins only, audited, `evidence: false`,
    no download), and like the snapshot routes it needs a signing key to have a snapshot to compare with.

R9. **B7 reads signed SBOM identities from the release.** The ADR-0184 SBOMs exist only as CI artifacts, so the
    deployed gateway has no trusted source for their serials, versions and hashes. B7 makes `security.yml` publish, per
    release, an SBOM identity file (`serialNumber`, `version`, SHA-256 and kind for the workspace and image SBOMs, and
    the image digest), signed by the CI step that already signs the scanned image (ADR-0184 `sign` job) and
    shipped with the release. The install-scope
    AI BOM is built only from a file whose signature verified at install time against a trust root shipped with the
    release; without one, the `externalReferences` are omitted and the composition is `incomplete`. The trust root for
    air-gapped installs is owner item 2.

R10. **Emails are rejected by a whole-document scan.** The `idn-email` reject-all format covers only fields that the
    schema types as email. B3 runs, before freeze, a scan of every string (object keys and values) of the native body
    and every rendering, and refuses the snapshot (no redaction) when any token matches an email shape. Fail closed:
    a false positive refuses the snapshot and names the JSON path. B4 runs the same scan on Decision BOMs. The B0
    spike now has this scan and a test that puts an email into a use-case name, a model-card limitation, a
    `properties[].value` and an object key (PR #265).

R11. **PII verdicts map from the persisted vocabulary.** `training_datasets.pii_verdict` is `clean | flagged | blocked`
    (`TRAINING_SCAN_VERDICTS`). `flagged` and `blocked` render as CycloneDX `sensitiveData: ["pii"]` and SPDX
    `hasSensitivePersonalInformation: yes`. `clean` renders as no `sensitiveData` entry and SPDX `noAssertion`, with
    the verdict as a `regulait:` property, because a clean scan is not proof of absence. Any other value fails the
    build.

R12. **Evidence is complete and its scanners are exact.** Declarations include every `model_card_evidence` row
    (`eval_run`, `external`, `engine_scan`) that supports an approved model card, each as a claim with its evidence,
    not only `artifact_scans`. Each engine is a `container` component keyed by engine, version and image digest
    (`artifact_scans` allows repeated runs, so one engine name can have several versions in one snapshot), and every
    attestation names the exact scanner component that produced it.

R13. **The SPDX offline driver fails on no input.** Amendment 4's offline driver exits non-zero when it is given no
    document, so a misconfigured CI command cannot pass without validating anything.

R14. **Not reproduced or already covered.** The finding that the ADR still calls `spdx3-validate` air-gapped and that
    B5 lacks the offline path was already resolved by amendment 4 (commit `cb52d25`, after the reviewed spike commit);
    the libraries-table row is now updated to match. The finding that the B0 evidence is missing is answered above:
    it is on `b6-bom-b0` (PR #265), not on this branch, by design.

### Third review round (2026-10-10)

A third review of PRs #253 and #265 raised further findings. Each was checked against this ADR and the code on
`main` (`apps/gateway/src/decision-receipts.ts`, `apps/gateway/src/org-settings.ts` `runAuditPruneOnce`,
`apps/gateway/src/export-bundle.ts`, `packages/shared/src/audit-scrub.ts`, migrations 0168 and 0170, and the
`usage_events`, `model_cards` and `eval_datasets` tables in `packages/db/src/schema.ts`). All were real; none needed an
owner choice. They bind B1 to B8 like R1 to R14. R25 to R28 answer four further comments from the same round, and R29 to R32 the spike's comments on real-table mapping.

R15. **Late facts survive a signing-key outage.** With no receipt key the sweep returns `no_key` while governed calls
    go on (`decision-receipts.ts`, `runDecisionReceiptSignSweep`), so R5's "signed when written" would force an
    addendum writer to fail after the upstream side effect or drop the fact. Now capture and signing are separate,
    as they already are for receipts:
    - An addendum row is written **unsigned**, key-independent, in the transaction that records the late fact
      (`decision_fact_addenda`: `audit_id`, `n`, `prev_hash`, `facts`, `facts_hash`, `created_at`), hash-chained from
      the decision's `facts_hash`. Immutability trigger; no signature column.
    - The receipt sign sweep signs addenda in order once a key is present, into a separate append-only table
      `decision_fact_addendum_signatures` (`audit_id`, `n`, `facts_hash`, `signature`, `key_id`, `created_at`), under
      `v = regulait.decision-facts-addendum.v1`. The sweep re-checks the hash chain before it signs, as it re-checks
      audit rows today, and signs nothing past a break.
    - A Decision BOM is frozen only when the receipt **and every addendum that exists at assembly** are signed;
      otherwise the route answers 409 `bom_signing_unavailable` (no key) or `bom_anchor_pending` (not yet signed).
      An unsigned addendum is never assembled, never dropped, and never frozen as `not_recorded`.

R16. **Retention pruning works through the immutability rules.** OWNER DECISION 11 deletes BOM evidence at the end of
    audit retention, but the BOM tables are append-only and `decision_facts` was sketched with a foreign key to
    `audit_log`, which `runAuditPruneOnce` deletes directly. Now:
    - No BOM table has a foreign key to `audit_log` (the `decision_receipts` rule, migration 0170 §7): facts,
      addenda, addendum signatures and Decision BOMs outlive a pruned audit row, so the audit prune is never blocked.
    - Rows are deleted only by one prune function, run after the audit prune in the same scheduler pass. Each BOM
      table's trigger refuses every UPDATE and admits a DELETE only when all of these hold, checked in the database:
      the transaction has written a `bom_retention_prunes` row (append-only; cutoff, counts, actor; the audited record
      of the pass); the row's `created_at` is older than that cutoff; for decision-scoped rows, the audit row is
      already gone (the 0168 "parent gone" test with `audit_log` as the parent); and no evidence hold covers it. A
      direct DELETE, or one that fails any test, raises as `regulait_refuse_mutation` does.
    - AI BOM snapshots: the newest snapshot of each subject, and any snapshot that a retained Decision BOM links to,
      are kept only while R38 allows. `bom_renderings` go with their parent by cascade (R36).

R17. **Snapshot routes are enabled only once both B4 and B5 have merged.** R2 let B5 enable the snapshot routes while
    B4, which builds `export-bundle/3` (R7), might not have merged. The enable switch moves out of B5: it flips in
    whichever of B4 and B5 merges second, and that PR's tests download every format as a verified `export-bundle/3`.
    Until then the routes answer 501 `bom_snapshots_not_released`. B4 and B5 still run in parallel.

R18. **Facts carry the row projections, not only their digests.** R5 stored SHA-256 digests and reloaded the source
    rows at assembly, so an approval, usage event, span, grant, token or identity row pruned or changed before the
    first BOM request made its section unbuildable, and the actor and delegation rows were not bound at all. Now
    `decision_facts` and each addendum store the **fixed canonical column projection** of every row they bind (the
    column list per table defined once in the B1 shared zod; ids, digests, enums, integers and times only, never free
    text), and the digest is computed over that stored projection. The `actors` section is captured at decision time
    the same way: the actor chain, the grant's id, `path`, `depth`, scope and cap, `binding_kind`, thumbprint,
    `auth_credential_id` and the workload identity URIs. The assembler builds every section from the stored
    projections only and never reads a live table for a historical fact; a later grant change or revocation cannot
    reach a Decision BOM.

R19. **The offline verifier checks AI BOM bundles too.** §6 verified only Decision BOMs, and the stock
    `verify-export-bundle.sh` checks only the outer manifest, which the export key alone can forge. `verify.ts` and
    the script (renamed `scripts/verify-bom.mjs`, one tool for both subjects) gain an AI BOM branch: the native body's
    Ed25519 signature against the out-of-band trust root; `v` is `regulait.ai-bom.v1` and the bundle subject is
    `ai-bom`; each rendering file's SHA-256 and byte length equal the values in the signed body; the serial number
    equals the v8 UUID derived from the snapshot id (amendment 5); and `supersedes` when the earlier snapshot is in
    the bundle. A rendering whose hash is not in the signed body is `invalid`. Codex's specification-only vectors
    cover this branch.

R20. **Install snapshots use a fixed, non-null internal subject key.** ADR-0116 allows an install with no
    `REGULAIT_INSTALL_ID` and no licence, and refuses a generated install id. `ai_bom_snapshots.subject_id` is
    `NOT NULL`; for `subject_kind = install` a CHECK fixes it to the nil UUID (one database holds one install), so
    the UNIQUE (`subject_kind`, `subject_id`, `version`) constraint and `supersedes` stay sound and never fork on key
    rotation. This key is internal only and is never exported as an identity; the exported install identity follows
    ADR-0116 (operator-set, licence-derived, or absent and said so).

R21. **The email scan covers the whole bundle.** `export-bundle/3` adds files outside the native body and renderings
    (the manifest, the README, the operator-set `installId`, which is unconstrained), and the audit scrub keeps emails
    by design (`audit-scrub.ts`). B4 therefore runs R10's scan over every final bundle entry, after the bundle is
    assembled and before it is signed, and refuses the export naming the file and path. The BOM bundle profile also
    carries no audit-row payloads, only the `chain.tsv` hash columns (R39: no preimage of any row, the decision row
    included); an `installId` that matches the scan refuses the export until the operator changes it.

R22. **An AI BOM is loaded from one consistent snapshot.** B3's loader reads every source table in a single
    `REPEATABLE READ` transaction (read-write, holding the per-subject lock through the snapshot insert, R50), so a model card, prompt promotion or admission changing mid-load cannot
    produce a mix of states that never existed. The `basis` records, for each loaded row, its table, id and the
    SHA-256 of its canonical projection (as R18), so the snapshot's inputs can be reproduced and a disputed read
    diagnosed.

R23. **Cost is stored losslessly.** `usage_events.cost_usd` is a double precision column, so integer micro-dollars
    would round a sub-micro-dollar cost to zero with no stated rule. The `cost` section carries `costUsd` as a string:
    the ECMAScript shortest round-trip decimal form of the stored double (what `Number.prototype.toString` and RFC
    8785 produce), which parses back to the identical double, plus `costSource: usage_events.cost_usd`. No rounding
    happens anywhere; integer money is not used for this field. A null cost is `not_recorded`.

R24. **Evaluation datasets map only what is recorded.** `eval_datasets` has no checksum, classification, owner or
    PII verdict (only id, name, version, scorer and creator). B3 therefore renders an evaluation dataset with: a
    SHA-256 computed by the loader over the canonical projection of that version's `eval_cases` rows (versions are
    frozen once a run references them, ADR-0067), labelled `regulait:dataset:digestOf = eval_cases`; no
    classification, governance owner or `sensitiveData`; the property `regulait:dataset:piiVerdict = not_scanned`;
    SPDX `hasSensitivePersonalInformation: noAssertion` and no confidentiality level; and the dataset listed in an
    `incomplete` composition. The creator is never presented as the owner. `training_datasets` has `checksum` and
    `pii_verdict` but no classification or owner column either: its classification is the linked project's
    `data_sensitivity` when `project_id` is set and absent otherwise, it has no governance owner, and an empty
    `checksum` (the column default) means no hash, not a hash of nothing. Each such gap puts the dataset in the
    `incomplete` composition.

R25. **Automatic snapshots fail closed without a signing key (OWNER DECISION 12).** With no receipt key, an
    OWNER DECISION 8 trigger (use-case approval, model card approval, prompt promotion, evidence attached, config
    promotion, admission) cannot sign its snapshot. There is **no queue** (the earlier queued-request design is
    withdrawn):
    - Under the strict default `ai_bom_snapshot_without_key = refuse` (ADR-0180), the approval or promotion that would
      trigger an automatic snapshot is refused before it writes anything, with 409 `bom_signing_unavailable` and a
      message naming the missing key. Nothing is half-done.
    - An admin may relax the setting to `skip_and_record`; the relaxation is audited (`settings_relax` step-up). While
      relaxed, the trigger proceeds and an audited `snapshot_skipped_no_key` row records the gap for that subject and
      trigger, shown on the posture page and in the drift view. No snapshot is taken later on its behalf.
    - With a key present, the automatic snapshot is taken after the triggering transaction commits, through the same
      path as an on-demand snapshot (one `REPEATABLE READ` read-write transaction under the per-subject lock, R50). If that
      snapshot fails, an audited `snapshot_failed` row records the gap; an admin can take an on-demand snapshot.
    - Triggers do nothing before the R17 switch has flipped, as R2 says.

R26. **Every dataset hash is a valid, honest digest.** CycloneDX hashes carry an algorithm and a bare digest.
    - `training_datasets.checksum` is self-describing (`datasetChecksum`, `packages/training-provider`):
      `sha256:<64 hex>:<row count>` is parsed into a `SHA-256` hash of the hex part plus a
      `regulait:dataset:rowCount` property; a value of any other form fails the parse.
    - A retained pre-0176 `fnv1a32:` value is not a standard hash and is never relabelled as SHA-256: it is emitted
      only as the property `regulait:dataset:legacyChecksum`, with no `hashes` entry, and the dataset is in the
      `incomplete` composition. An empty checksum (the column default) gives no hash and the same composition.
    - An evaluation dataset's hash (R24) is SHA-256 over the RFC 8785 bytes of the array of its version's
      `eval_cases` projections (a fixed column list in the B1 shared zod), ordered by case id, labelled
      `regulait:dataset:digestOf = eval_cases`. The verifier can recompute it only from the cases, which never leave
      the boundary; the BOM says so.
    - SPDX `verifiedUsing` follows the same rules.

R27. **Data flows are keyed to each use case, never collapsed.** §3's service `data` flows take the classification
    from one project's sensitivity, which an agent-scoped or install-scoped snapshot does not have: an agent can serve
    several use cases with different `data_sensitivity`. For those snapshots each provider endpoint carries one
    outbound and one inbound flow **per use case that references the agent**, each with that use case's
    classification and a `regulait:dataFlow:useCase` property naming the use case id. An agent that no use case
    references gets flows with `classification: "unknown"` (R49) and `regulait:dataFlow:classification = unknown`, and is listed in
    the `incomplete` composition. Distinct classifications are never merged into one, and no project is picked
    arbitrarily. A use-case-scoped snapshot keeps §3's single flow pair.

R28. **B7 waits for the renderer release.** B7's install-scope AI BOM is a snapshot, so it is subject to R2 and R17.
    B7 now depends on B3, B4 and B5; it may be developed in parallel, but its release job stays inactive (it produces
    no snapshot and publishes nothing) until the R17 switch has flipped.

R29. **Artifact-to-agent edges are many-to-many.** `model_artifacts` has no agent column, and one `artifact_scans`
    row may be cited by model cards of several agents (`model_card_evidence` is unique only on card and scan). B3
    derives each edge through `model_card_evidence.artifact_scan_id` → the card → the card's subject (agent or custom
    provider), and keeps every edge it finds. An artifact with no such path is listed with no dependency edge and
    is in the `incomplete` composition; no association is picked or invented.

R30. **No fabricated value, from any real table.** B3 maps only what a column records, and states the rest as
    unknown:
    - `model_card_evidence` and `artifact_scans` persist no digest of the evidence itself (the scan row holds the
      scanned artifact's SHA-256). An evidence entry carries the kind-specific reference (eval run id, artifact scan
      id, external reference) and a digest only where one is persisted or canonically derived under a rule B1 writes
      down; otherwise it says `digest: not_recorded`. A value such as `sha256:undefined` is a build failure.
    - `standard_refs` are display-only identifiers or prose: they render as `regulait:standardRef` properties, never
      as `externalReferences` URLs. A URL reference needs its own validated field.
    - A service's `authenticated` comes from the provider's or connector's credential record (for example a custom
      model provider with no key is `false`); with no recorded state it is omitted, never defaulted to `true`.

R31. **Every subject kind is built, from its own root.** The spike rendered only use-case subjects. B3 branches on
    `subject_kind`: a use case roots at the use case; an agent or builder agent roots at that agent (its flows per R27);
    the install roots at the install (the R20 key, ADR-0116 identity or none). No subject is rendered through a
    synthetic use case. B3's tests render and validate one snapshot of each of the four kinds.

R32. **B3's loader is tested against real row shapes, not the spike fixtures.** The B0 fixtures were invented shapes,
    and this round found several fields that no table has (a singular artifact agent, evidence digests, URL standard
    references, a model card's task and architecture columns, eval dataset metadata). B3 and B5 test the loader and
    renderers with rows built from the `packages/db` schema types (through the real migrations in the integration
    tests), including nulls and column defaults, and a test fails if any rendered value has no source column or
    stated derivation. The spike's fixtures are not a contract.

### Fifth review round (2026-10-10)

Three findings against `91b0db0`, each checked against `main`; all real, none an owner choice.

R33. **The proof carries the timestamp request facts.** `verifyTimestampResponse`
    (`apps/gateway/src/audit-timestamp-verify.ts`) needs the request nonce and the time the request was sent: it
    refuses a missing or different nonce and a `genTime` more than five minutes before `sentAt`. `audit_anchors`
    already stores `tsa_nonce` and `tsa_policy_oid` but not the send time. So:
    - B1 adds `tsa_request_sent_at` (database clock), written in the same statement that records the nonce before
      the request leaves; a granted row without it fails the `audit_anchors_tsa_granted_check`, extended to require
      it with the nonce. No grandfathering: a token granted before the column exists has no send time, and the
      verifier reports its RFC 3161 check as `unverifiable` with reason `request_facts_not_recorded`, never `valid`.
    - `proof.anchor` adds `tsaNonce`, `tsaRequestSentAt` and `tsaPolicyOid` as stored, inside the signed body.
    - The offline verifier runs the same checks as `verifyTimestampResponse` (imprint from R1's canonical record,
      nonce, policy, `genTime` window against `tsaRequestSentAt`, chain to the supplied TSA trust bundle), using the
      verification time as `now`.

R34. **Receipt v2 is switched on at a recorded boundary, after every replica and writer is ready.** The sign sweep
    checks the chain tip against its own `RECEIPT_PAYLOAD_VERSION` and aborts when that fails
    (`apps/gateway/src/decision-receipts.ts`), so a v1-only replica stops at the first v2 tip, and a v2 emitted while
    `factsHash` is still null signs a missing fact for good. So, mirroring ADR-0188 decision 19:
    - B1 and B2 ship code that **verifies** v2 but still **emits** v1. Nothing emits v2 because a binary was
      deployed.
    - The cutover writes a boundary row (the first audit seq v2 governs, R42; activation time, actor) under the
      receipt sign lock, in a verifier-trusted table, as an audited admin step, after the drained rollout and with
      the boot refusal of R43 (after B2 and ADR-0188 S4).
      The receipt v2 payload is shared with ADR-0188 decision 9 (open question 1), so this is one cutover for both.
    - From the boundary on, every receipt is v2, a v1 receipt after it is `invalid`, and a binary that does not
      know v2 refuses to sign (it already fails closed). The boundary is never moved back.
    - A v2 receipt carries `factsHash` for every decision; it is null only when `decision_facts_capture` was off
      for that decision, with `factsStatus: capture_off` inside the signed payload. Any other missing facts stop
      the sweep, as an integrity failure does today.

R35. **Addenda are sequenced under a per-decision lock.** Two late facts for one decision (a usage event and a span)
    could both take the same `n` and `prev_hash` and fork the chain, and a uniqueness constraint alone would make
    one of them fail. So `decision_fact_addenda` has PRIMARY KEY (`audit_id`, `n`) and `n >= 1`. A writer takes
    `SELECT … FOR UPDATE` on the decision's `decision_facts` row in its own transaction, then reads the last
    addendum, and writes `n + 1` with `prev_hash` equal to that addendum's `facts_hash` (or the decision's
    `facts_hash` for `n = 1`). Concurrent writers for one decision therefore wait, never fork and never fail;
    writers for different decisions do not contend. A decision with no `decision_facts` row (capture off) gets no
    addendum; its late facts are `not_recorded`. The sign sweep (R15) signs in `n` order and stops at a gap or a
    `prev_hash` mismatch.

### Seventh review round (2026-10-10)

Nine findings against `4419a08`, each checked against `main` (`export-bundle.ts`, `audit-chain.ts`
`S3ObjectLockSink`, migration 0168, ADR-0188 decision 19); all real, none an owner choice.

R36. **Renderings have real parent keys.** `bom_renderings` replaces the polymorphic `owner_kind`/`owner_id` with two
    nullable foreign keys, `decision_bom_id` → `decision_boms` and `ai_bom_snapshot_id` → `ai_bom_snapshots`, both
    `ON DELETE CASCADE`, a CHECK that exactly one is set (`num_nonnulls(...) = 1`), and UNIQUE (parent, `format`).
    Its append-only trigger admits a DELETE only as the cascade of whichever parent is set, once that parent row is
    gone (the 0168 own-parent test, applied to the non-null column).

R37. **The Decision BOM carries the exact facts it is verified against.** The body includes `facts.payload`, the
    exact canonical bytes of `decision_facts.facts` (as a string), and `facts.addenda`, each addendum's exact
    canonical bytes with its `n`, `prev_hash`, signature and key id. The verifier hashes those bytes and compares
    them with the receipt's `factsHash` and the addendum chain. The `action`, `policy`, `model`, `approval`,
    `outcome`, `cost`, `trace` and `actors` sections are defined as a pure projection of those payloads (the mapping
    lives once in the B1 shared zod and in `verify.ts`); the verifier recomputes every section from the payloads, and
    any difference is `invalid`. The payloads hold ids, digests, enums, integers and times only (R18), so they pass
    the R21 scan.

R38. **The newest-snapshot exemption ends with retention.** R16 kept a subject's newest AI BOM snapshot
    unconditionally. Now it is kept only while the subject still exists and the snapshot is within its retention
    period. Once the subject is deleted, or the snapshot passes the cutoff with no newer snapshot, it is pruned like
    any other unless an evidence hold covers it. A snapshot linked from a retained Decision BOM is kept only while
    that Decision BOM is retained.

R39. **No audit preimage leaves in a BOM bundle; the decision row's content binding is reported unverifiable.**
    (Revised in review round 8. The earlier text exported the decision row's `audit/rows/<seq>.payload` after the
    email scan, but the canonical audit payload holds raw invocation fields, for example a connector call's
    caller-controlled `object` in `detail` (`apps/gateway/src/connector-call.ts`), so exporting it broke the
    digests-only invariant of OWNER DECISION 5. An email scan cannot detect such content.)
    - The Decision BOM bundle carries **no** `audit/rows/<seq>.payload` for any row, the decision row included. The
      chain segment is hash-only (`chain.tsv`).
    - The verifier still checks every link of the segment (`prevHash`, `rowHash`) up to the anchor. It reports the
      binding between the decision row's `contentHash` and the BOM's `decision` section as `unverifiable` with reason
      `preimage_not_exported`. `cannotProve` gains "that the audit row's content is the decision described: the
      content hash is chained and anchored, but its preimage is not disclosed".
    - **B4 entry condition:** this stays `unverifiable` unless a later slice defines a commitment over only the
      permitted projection (ids, digests, enums, integers and times) that is bound into the audit chain or the
      receipt. B4 must not disclose a raw preimage to close the gap.

R40. **Assembly holds the per-decision lock.** The freeze transaction takes the same `SELECT … FOR UPDATE` on the
    decision's `decision_facts` row as R35's writers, before its final addendum recheck, and keeps it through the
    `decision_boms` insert. A late fact therefore commits either before the recheck, so it is included or the freeze
    waits for its signature, or after the insert, so it is covered by a new version with `supersedes`.

R41. **Withdrawn (OWNER DECISION 12).** It ordered queued snapshot requests; with no queue (R25) there is nothing to
    drain, and snapshot ordering is the per-subject lock of the round 8–9 entry conditions.

R42. **The receipt v2 boundary is an audit sequence.** R34's boundary is redefined. Under the audit append lock and
    the receipt sign lock, the cutover records `from_audit_seq`, the first audit `seq` that v2 governs. A
    receipt-eligible row below it always gets a v1 receipt, whenever the sweep reaches it, so a pre-facts backlog left
    unsigned at cutover (a slow sweep or a key outage) is signed as v1 and never stops the sweep. A row at or above it
    gets v2, and R34's facts rule applies.

R43. **Replica readiness reuses ADR-0188 decision 19.** There is no replica heartbeat or registry. R34's "every live
    replica reports" prerequisite is replaced by decision 19's mechanism:
    - the cutover is run only after a rolling deploy in which every replica runs v2-aware (B2 or later) code and the
      old replicas have been drained, as a runbook step (B8);
    - every binary from B1 on checks at boot and refuses to start when a receipt v2 boundary exists and it cannot emit
      v2 receipts with facts;
    - every receipt writer reads the boundary under the sign lock before each pass, so a v1 receipt can never land at
      or above `from_audit_seq`.

    The audit v2 and receipt v2 cutovers may be one operation (open question 1).

R44. **`anchored` requires an Object Lock that covers the retention period.** `S3ObjectLockSink` writes a finite
    `ObjectLockRetainUntilDate`, and R4 persisted only a boolean.
    - B1 adds `audit_anchors.retain_until`: the retain-until date read back from the written object version at flush,
      null when there is none.
    - A Decision BOM freezes as `anchored` only when `retain_until` is on or after the end of the decision's evidence
      retention period (decision time plus the compliance profile's audit retention). A shorter lock freezes at most
      as `anchored_unverified_destination`, an audited relaxation as before.
    - `retain_until` is inside the signed proof. The verifier compares it with the verification time and reports
      `anchored` as `anchored_lapsed` once it has passed, and `cannotProve` gains "that the external commitment
      exists after its retain-until date". A frozen body is never edited; only the reported finality changes.

### Ninth review round (2026-10-10)

Two findings contradicted accepted text and are fixed here; the rest are entry conditions or owner item 3.

R45. **Decision BOMs are id-only; no display-name relaxation.** `principal` and `actors` are projected only from
    decision-time payloads that hold no free text (R18, R37), so a display name could only come from a live read and
    would sign today's name as if it were historical. `bom_person_identifiers = display_name` therefore no longer
    applies to Decision BOMs, which are `id_only` without exception. For AI BOMs the relaxation remains, and only for
    a name read inside the snapshot's own R22 capture, length-capped and email-scanned like every string.

R46. **Facts captured under v1 receipts are shown but not claimed as receipt-bound.** Between B2 and the R42 cutover,
    decisions get `decision_facts` while their receipts are still v1, with no `factsHash`. Their Decision BOM still
    carries the exact facts payloads (R37), and the verifier still checks the addendum chain from `facts_hash` and
    recomputes the sections from the payloads. It reports the receipt binding as `unverifiable` with reason
    `receipt_v1_no_factsHash`, never `valid`. `cannotProve` gains, for such a BOM, "that these facts are the ones
    recorded at decision time: the receipt does not commit to them". From the boundary on, a missing or mismatched
    `factsHash` is `invalid` as before.

### Tenth review round (2026-10-10)

Four findings were defects in the text and are fixed here. The others are spike fixes on PR #265 or entry
conditions. None was moot under OWNER DECISION 12.

R47. **Exported endpoints are sanitised; credentials never leave in a URL.** The registration schemas accept
    arbitrary URLs, and the egress guard refuses userinfo but not query strings or fragments
    (`apps/gateway/src/egress-guard.ts`). An endpoint such as `https://host/api?token=…` would otherwise ship in every
    AI BOM. So every service endpoint (provider, MCP server, connector) is exported only as scheme, host, port and
    path, with the query and fragment always removed. An endpoint with userinfo refuses the snapshot, naming the
    service. A stdio server or a connector with no recorded endpoint has no `endpoints` field. This is an invariant
    (a secret-leak class) and cannot be relaxed. Test strategy: a seeded `?token=` and `#secret` never appear in any
    rendering or bundle, and a `user:pass@` endpoint refuses the snapshot.

R48. **The bundle carries the exact receipt envelope.** The `receipt` section had only the seq, the payload hash and
    the key id, so a verifier could neither check the receipt signature nor read `factsHash`. The Decision BOM body
    now carries the receipt exactly as stored: the canonical payload bytes, the signature and the key id, for v1 and
    v2 alike. The verifier checks the signature against the out-of-band trust root and the payload hash, then reads
    `factsHash` (v2) or reports R46's `receipt_v1_no_factsHash` (v1).

R49. **A flow with no known classification says `unknown` in the field.** CycloneDX 1.7 requires `classification` on
    every service data flow, so R27's no-use-case case now sets `classification: "unknown"` (and keeps the
    `regulait:dataFlow:classification = unknown` property and the `incomplete` composition) rather than omitting the
    field.

R50. **An on-demand snapshot is one writable transaction.** R22's `READ ONLY` loader could not hold a row lock or
    insert, so the per-subject lock would end before the insert. The capture and the insert now run in **one**
    `REPEATABLE READ` read-write transaction that takes the per-subject lock first and holds it through the snapshot
    and rendering inserts. The automatic snapshot after a trigger (R25) uses the same transaction shape.

### B4 contract frozen (2026-10-10)

The request and response bodies of the five B4 routes of §9 (`GET /v1/decisions/:auditId/bom` and `…/bom/bundle`,
`GET /v1/ai-bom/snapshots/:snapshotId` and `…/bundle`, `POST /v1/boms/verify`), the `export-bundle/3` manifest and
download headers, the capability fields and the refusal envelope are frozen in
`packages/shared/src/bom/contract-b4.ts` (`BOM_B4_ROUTE_CONTRACT`) so that B6 can be built against them. B4 must
implement exactly these shapes; a change to them is a contract change reviewed with B6. This records the freeze only and
changes no decision above. Amended 2026-10-10 (B4.7-1, master): `proof.anchor.record.payloadVersion` is the stored string, not an
integer.

**Contract round 2 (2026-10-10).** Codex's consumer review (#318, X48: B4C-01 to B4C-03) and an automated review of #327
tightened the frozen contract without changing a decision above: required verify check sets and fixed results
(B4.4), section aggregation (B4.4), source bound to subject, the manifest email scan and `installId` rules (B4.1),
the export-key verification keyring (B4.2, master decision), `bundle.href` bound to the returned version, the global
`mfa_enrollment_required` 403 in every B4 route's refusals, documented path-parameter schemas, and a per-route
`bodyLimit` on `POST /v1/boms/verify` sized for the largest admitted request (`BOM_VERIFY_MAX_REQUEST_BYTES`), above
which it answers 413 `bom_bundle_too_large`.

### B4 bundle and signature specification (pre-build, 2026-10-10)

This section fixes the bytes slice B4 produces and the offline verifier checks, precisely enough that an implementer
who reads only this ADR (Codex's specification-only vectors, see the slice table) can write valid positive test
vectors. It changes no decision above. Where B1 (`packages/shared/src/bom/contract.ts`, migration 0182), B3
(`apps/gateway/src/ai-bom.ts`), ADR-0116 (`apps/gateway/src/export-bundle.ts`), ADR-0186 R
(`apps/gateway/src/decision-receipts.ts`, `packages/shared/src/receipts/verify.ts`) or the frozen B4 contract (#307,
`packages/shared/src/bom/contract-b4.ts`) already fixes a detail, it is cited by file and line and followed. Every
other choice is marked **decided here** and is the strict option (ADR-0180). Contradictions found while writing it are
listed in B4.7; the master decided them on 2026-10-10. The worked example (B4.6) is rebuilt and compared byte for byte with this text by
`apps/gateway/src/adr0189-b4-spec-example.test.ts`, so the two cannot drift apart.

Conventions. "Canonical" means the RFC 8785 bytes `bomCanonicalBytes` writes (`contract.ts:180-184`, the pinned
`canonicalize`), which `bom.test.ts:158-162` admits byte-identical to ADR-0060 `canonicalJson` for these shapes. Text
is UTF-8. "Sorted" means by UTF-16 code unit, never `localeCompare` (amendment 5). A SHA-256 is 64 lower-case hex
characters unless written `sha256:<hex>`. Short file names: `contract.ts`, `contract-b4.ts`, `finality.ts`,
`bom.test.ts` and `contract-b4.test.ts` are in `packages/shared/src/bom/`; `verify.ts` is
`packages/shared/src/receipts/verify.ts`; `batch4.ts` is `packages/shared/src/batch4.ts`; `schema.ts` is
`packages/db/src/schema.ts`; `verify-export-bundle.sh` is in `scripts/`; every other short `.ts` name is in
`apps/gateway/src/`.

#### B4.1 The `export-bundle/3` archive

**Container.** A gzip-compressed USTAR archive written by ADR-0116's `buildTarGz` (`export-bundle.ts:453-465`) and
served as `application/gzip` (`contract-b4.ts:286`). B4 reuses that writer and adds no tar dependency.

**Root directory.** Every entry sits under one directory (`verify-export-bundle.sh:169` reads exactly one). Its name
extends ADR-0116's `regulait-export-<kind>-<id>` (`export-bundle.ts:685`); **decided here**:

- Decision BOM: `regulait-export-decision-bom-<auditId>-v<version>`;
- AI BOM, `…/bundle`: `regulait-export-ai-bom-<snapshotId>`;
- AI BOM, `?format=<f>` (`native` included): `regulait-export-ai-bom-<snapshotId>-<f>`.

UUIDs are lower case. `Content-Disposition` is `attachment; filename="<root>.tar.gz"` (`contract-b4.ts:287`).

**Files** (paths relative to the root). No other file and no directory entry exists; in particular there is no
`audit/rows/` (R39, `contract-b4.ts:374`).

| Path | Exact bytes | In `manifest.files` | Fixed by |
|---|---|---|---|
| `manifest.json` | the canonical manifest (below), no trailing newline | no: it is the signed list | ADR-0116 `export-bundle.ts:681`; RFC 8785 decided here |
| `manifest.json.sig` | padded standard base64 of the 64-byte Ed25519 signature over `manifest.json`'s bytes (export key), then `\n` | no | `export-bundle.ts:682-689` |
| `README.txt` | informational text; it must say that the bundled keys are not the trust root and that no audit payload is included | yes | ADR-0116; wording not normative |
| `audit/chain.tsv` | Decision BOM only: one line per `proof.chain` row, ascending: `<seq>\t<contentHash>\t<prevHash>\t<rowHash>\n` | yes | the 4-column form, `export-bundle.ts:616-619`; equal to `proof.chain`, decided here |
| `content/decision-bom.json` | the exact `decision_boms.body`, no trailing newline | yes | §5, `contract-b4.ts:220-221` |
| `content/decision-bom.json.sig` | the body signature file (B4.2) | yes | decided here |
| `content/decision-bom.<format>.json` | the exact `bom_renderings.bytes` of each rendering of this version (none in v1 unless in-toto is asked for) | yes | R7 |
| `content/ai-bom.json` | the exact `ai_bom_snapshots.body`: the AI BOM bundle's own snapshot, or, in a Decision BOM bundle, the snapshot `basis.aiBomSnapshotId` names (when not null) | yes | R19; carrying the linked snapshot in a Decision BOM bundle decided here |
| `content/ai-bom.json.sig` | that body's signature file (B4.2) | yes | decided here |
| `content/ai-bom.<format>.json` | AI BOM bundles only: the exact `bom_renderings.bytes` of each format carried | yes | R7, R19 |
| `receipt-keys.json` | canonical `{"keys":[{"fingerprint","jwk","keyId"}]}`, one entry per distinct receipt key id named by the bundle's body, receipt and addendum signatures, sorted by `keyId`; a convenience copy, never the trust root | yes | decided here (the receipt-key counterpart of `signing-key.pub`) |
| `signing-key.pub` | the export public key as SPKI PEM, as `KeyObject.export({type: "spki", format: "pem"})` writes it; a convenience copy | yes | `export-bundle.ts:629` |

**AI BOM formats** (**decided here**). `?format=native` carries the native body, its `.sig`, `receipt-keys.json`,
`README.txt` and `signing-key.pub`. `?format=<rendering>` adds `content/ai-bom.<rendering>.json`. `…/bundle` adds every
format of `AI_BOM_DOWNLOAD_FORMATS` (`contract-b4.ts:67`) whose `renderings.<format>.status` is `rendered`; `in-toto`
is not a download format and is never added. `descriptor.formats` lists `native` and then the carried renderings, in
`AI_BOM_DOWNLOAD_FORMATS` order. A superseded snapshot is never carried, so `supersedes` reports `unverifiable`
`earlier_snapshot_not_in_bundle` for any version above 1.

**The manifest** is exactly `exportBundleV3ManifestSchema` (`contract-b4.ts:335-381`) in canonical bytes (RFC 8785 via
`bomCanonicalBytes` rather than ADR-0116's `canonicalJson`, **decided here**; the bytes are equal for this shape):

- `installId`, `installIdSource`: ADR-0116's `resolveInstallIdentity` (`export-bundle.ts:242-271`), its sources mapped
  `environment` → `operator`, `license` → `license`, `none` → `absent`.
- `exportedAt`: the database clock (`select now()`) in `toISOString()` form; `exportedAtSource: "database"`.
- `exportedByUserId`: the caller's user id; no name and no email (`contract-b4.ts:329-334`).
- `subject.id`: the `auditId` for a Decision BOM (as the #307 fixture, `contract-b4.test.ts:172`), the `snapshotId` for
  an AI BOM. `descriptor` follows `contract-b4.ts:303-327`; its `bodySha256` is the SHA-256 of
  `content/<subject>.json`.
- `files`: every file in the table except `manifest.json` and `manifest.json.sig`, as `{path, sha256}`, sorted by path,
  each once (`contract-b4.ts:372-373`).
- `audit`: for a Decision BOM `{payloadScope: "none", segmentFromSeq, segmentToSeq, segmentRowCount}`, the first and
  last `proof.chain` seq and the row count; `null` for an AI BOM.
- `signingKeyId`, `signingKeyFingerprint`: the export key (`REGULAIT_EXPORT_SIGNING_KEY` and `…_ID`,
  `export-bundle.ts:152-219`). The fingerprint is `sha256:` and the SHA-256 of the DER SubjectPublicKeyInfo
  (`export-bundle.ts:139-142`); for Ed25519 that DER is the 12 bytes `302a300506032b6570032100` followed by the 32-byte
  public key.

**Tar order and headers** (`export-bundle.ts:413-465`). The entries are every file, `manifest.json` and its `.sig`
included, named `<root>/<path>` and sorted by that full name. Each 512-byte header holds: the name (past 99 bytes, split
into the ustar `prefix` at the last `/` that fits, `export-bundle.ts:413-426`); mode `0000644\0`; uid and gid
`0000000\0`; size as 11 octal digits and NUL; mtime `00000000000\0`; the checksum as 6 octal digits, NUL and space,
computed with the field read as 8 spaces; typeflag `0`; magic `ustar\0`; version `00`; linkname, uname, gname,
devmajor and devminor all NUL. Each body is NUL-padded to a multiple of 512; two zero blocks end the archive, with no
padding to a 10 240-byte record. The gzip stream is one member from `zlib` level 9 with MTIME 0 and no file name.

The uncompressed tar is a pure function of the files. The compressed bytes are **not** a reproducibility claim: the
gzip OS byte and the deflate output depend on the zlib build (the owner's Windows checkout among them). Only
`x-regulait-bundle-sha256` covers them, as the SHA-256 of the bytes actually served (**decided here**). The other
headers (`contract-b4.ts:272-297`): `x-regulait-bundle-manifest-sha256` is the SHA-256 of `manifest.json`;
`x-regulait-bom-body-sha256` is `descriptor.bodySha256`.

**Build order** (R21, **decided here**; amended in contract round 2, 2026-10-10): write every file, then write the
manifest, then run the email scan over every entry **including `manifest.json`**, then sign the manifest. The manifest
holds the operator-set `installId` (`REGULAIT_INSTALL_ID`, verbatim), so scanning it is what keeps an email-shaped id
out of a signed bundle; `exportBundleV3ManifestSchema` also refuses an email-shaped `installId` and any email shape in
the manifest, and requires `installIdSource: "absent"` exactly when `installId` is null. The scan runs `findEmailShapes` (`contract.ts:276-292`) on the parsed value of every `.json`
file and `hasEmailShape` (`contract.ts:264-273`) on the whole text of every file, JSON included. Any hit refuses the
export with 422 `bom_export_refused`, naming the file and the JSON path, never the value (`contract-b4.ts:173`).

**What is signed.** Two keys sign two layers. The export key signs `manifest.json`, which authenticates every listed
file's bytes (the envelope). The receipt key signs the BOM body, and the body embeds the receipt and each addendum with
their own receipt-key signatures. A verifier checks both layers; the export key alone can forge the envelope but never
a body (R19).

#### B4.2 The signatures

**Algorithm and key.** Ed25519 (`sign(null, bytes, key)`: no pre-hash, no options) with the ADR-0186 R receipt key,
loaded exactly as the receipt sweep loads it: `REGULAIT_RECEIPT_SIGNING_KEY` (PKCS#8 PEM, Ed25519 only) and
`REGULAIT_RECEIPT_SIGNING_KEY_ID` (`[A-Za-z0-9._:-]{1,128}`), refused when it conflicts with its recorded public key or
is retired (`decision-receipts.ts:18-33`, `:79`). B3 already signs AI BOM bodies this way (`ai-bom.ts:412-459`); B4
reuses `loadReceiptSigningKey` (`decision-receipts.ts:194`) and records the public JWK in `receipt_signing_keys` on
first use, as the sweep does (`decision-receipts.ts:95`).

**Signed bytes.** Domain separation is the `v` field inside each signed object (OWNER DECISION 2).

| Object | Signed bytes | `v` |
|---|---|---|
| Decision BOM body | `bomCanonicalBytes(body)`, which is the stored `decision_boms.body` | `regulait.decision-bom.v1` |
| AI BOM native body | `bomCanonicalBytes(body)`, which is the stored `ai_bom_snapshots.body` (`ai-bom.ts:459`) | `regulait.ai-bom.v1` |
| receipt (embedded) | `receiptCanonicalBytes(payload)`, ADR-0060 `canonicalJson` (`batch4.ts:304-306`, `decision-receipts.ts:118`) | `regulait.receipt.v1` or `.v2` |
| facts addendum (embedded) | the addendum's canonical bytes, exactly `facts.addenda[i].payload` (**decided here**: R15 fixes the key and the `v`, not the bytes) | `regulait.decision-facts-addendum.v1` |

The ADR-0116 manifest is a fifth signed object, signed with the export key.

**Encoding.** A body, receipt or addendum signature is the unpadded base64url of the 64 signature bytes, exactly 86
characters (`contract.ts:647`, `decision-receipts.ts:118`, CHECK `schema.ts:12183`). The manifest signature is padded
standard base64 and a newline (B4.1).

**Signature file** (**decided here**). `content/decision-bom.json.sig` and `content/ai-bom.json.sig` are detached
signatures: the canonical bytes, with no trailing newline, of
`{"alg":"Ed25519","keyId":<key id>,"signature":<86 characters>,"signedSha256":<SHA-256 of the body file>}`. `keyId` is
the row's `key_id`, `signature` its `signature`, and `signedSha256` its `body_sha256`, which must equal
`descriptor.bodySha256` (the AI BOM linked from a Decision BOM bundle has no descriptor; its `signedSha256` must equal
the SHA-256 of `content/ai-bom.json`). A body never carries its own signature.

**Finding the key.** By key id, never from the bundle alone:

- Online (`POST /v1/boms/verify`, `trust: "deployment_registry"`, `contract-b4.ts:648`): a receipt key is the
  `receipt_signing_keys` row with that `key_id`, its `public_jwk` `{kty: "OKP", crv: "Ed25519", x}`
  (`schema.ts:11893-11907`), retired keys included (R6), exactly as `/v1/receipts/verify` does
  (`decision-receipts.ts:178-183`). The export key (**master decision, contract round 2, 2026-10-10**; supersedes the
  earlier "pinned fingerprints only" answer for online verification) is looked up by the manifest's `signingKeyId` in
  a public-only verification keyring loaded independently of the signing key: the JSON list
  `bomExportVerifyKeyringSchema` (`[{keyId, publicKeyPem, fingerprint?}]`, SPKI PEM, each id once; a given
  `fingerprint` must match its key or the keyring is refused at load), inline in `REGULAIT_EXPORT_VERIFY_PUBLIC_KEYS`
  or in the file named by `REGULAIT_EXPORT_VERIFY_PUBLIC_KEYS_FILE` (air-gapped installs). When an export signing key
  is configured, its derived public key is trusted as well, so a deployment verifies its own current bundles without
  listing it; a deployment with no export private key verifies against the list alone. A `signingKeyId` in neither is
  `bundle_manifest_signature` `invalid` `unknown_key`. That configured list plus the deployment's own configured
  export key are the whole online export trust root (accepted by the master, 2026-10-10): a key read from the bundle
  (`signing-key.pub`, or a fingerprint in `manifest.json`) is never trusted. B4 implements the loader.
- Offline (`scripts/verify-bom.mjs`): the receipt trust root is an out-of-band keyring in the shape
  `GET /v1/receipts/keys` returns (`{"keys":[{"keyId","jwk",…}]}`, `decision-receipts.ts:168`), or a list of pinned
  receipt-key fingerprints, each matched against the `receipt-keys.json` entry of that id. A receipt-key fingerprint is
  `sha256:` and the SHA-256 of `302a300506032b6570032100` followed by the base64url-decoded `x`. The export trust root
  is ADR-0116's `--fingerprint` or `--keyring`.
- A key id the trust root does not hold, or holds twice with different keys, makes that signature `invalid` with
  reason `unknown_key` (**decided here**; the contract has `unknown_key` only as an invalid reason,
  `contract-b4.ts:507`).
- The receipt v2 boundary (`receiptV2FromAuditSeq`) is a trust-root input as well: online from
  `receipt_payload_versions`, offline from the keyring file's field of that name (as `/v1/receipts/export` writes it,
  `decision-receipts.ts:176`). It is never read from the bundle.

#### B4.3 The receipt payload the Decision BOM binds to

The body's `receipt` section is the stored receipt (R48, `contract.ts:641-650`): `receiptSeq`, `payloadHash`
(`decision_receipts.payload_hash`, the SHA-256 of `payload`), `keyId`, `payload` (the `receiptCanonicalBytes` of the
stored payload, as a string) and `signature`.

- **v1** (`regulait.receipt.v1`; `batch4.ts:258-280`, schema `verify.ts:31-39`): `v`, `receiptSeq`,
  `audit {id, seq, rowHash, contentHash}`, `decision {at, userId, objectType, objectId, serverId, toolName,
  toolNameHash?, effect, ruleId, ruleIdHash?}`, `prev` (the previous receipt's payload hash; 64 zeros for receipt 1)
  and `keyId`. `objectType` is one of `mcp_tool`, `agent`, `connector`, `approval`. A field over 4096 characters is
  null, with its SHA-256 in the matching `…Hash` field (`decision-receipts.ts:69`).
- **v2** (`regulait.receipt.v2`; `batch4.ts:288-300`, `verify.ts:42-45`): v1's fields plus
  `actor {identityId, delegationGrantId, chain}` (identity ids, root first, or null), `factsStatus` (`captured` or
  `capture_off`) and `factsHash`, which is null exactly when `capture_off`.
- **`factsHash`** is `decision_facts.facts_hash`: the SHA-256 of the canonical bytes of `decision_facts.facts` (CHECK
  `schema.ts:12083-12084`; `bomDigestOf`, `contract.ts:187`). Those bytes are exactly `body.facts.payload`.
- **The v2 boundary** (R34, R42, R43): a receipt for an audit seq at or above `from_audit_seq` is v2, one below it v1
  (`receiptVersionForAuditSeq`, `verify.ts:56-58`). Nothing emits v2 before the cutover
  (`RECEIPT_EMITTER_SUPPORTS_V2 = false`, `batch4.ts:125`).

The verifier's receipt checks (`contract-b4.ts:463-465`):

- `receipt_payload_hash`: the SHA-256 of `payload` is `payloadHash`; `payload` re-canonicalises to itself; it parses
  as v1 or v2 (`isDecisionReceiptPayload`).
- `receipt_signature`: Ed25519 over `payload`'s bytes with the key `receipt.keyId`. Also `payload.keyId` is
  `receipt.keyId` and `payload.receiptSeq` is `receipt.receiptSeq` (as `verify.ts:74`), and `payload.audit` is
  `{id: auditId, seq: decision.auditSeq}` with the `rowHash` and `contentHash` of `proof.chain[0]` (**decided here**).
  The receipt chain (`prev`) is not checked: a bundle carries one receipt.
- `receipt_facts_binding`: for v2 `captured`, the SHA-256 of `facts.payload` must be `factsHash` (else `invalid`
  `facts_hash_mismatch`); for v2 `capture_off`, `facts.payload` must be null; for v1 below the boundary, or with no
  boundary known, `unverifiable` `receipt_v1_no_factsHash` (R46); for v1 at or above a known boundary, `invalid`
  `v1_receipt_after_boundary`.
- v2 only (**decided here**): when `actors` is recorded, `actor.identityId` and `actor.delegationGrantId` equal
  `actors.actorIdentityId` and `actors.delegationGrantId`. The receipt's `chain` (identity ids) and
  `actors.actorChain` (SPIFFE URIs) are different spellings and are not compared.

#### B4.4 From facts to sections, and freezing

**Sources.** The receipt payload; `decision_facts.facts` (absent when the decision has none); its addenda in `n` order,
each signed (R15); `audit_log.rule_chain` of the decision row; the chain rows and the anchor row for `proof`. Every
section is a pure function of these (R37); nothing is read from a live table for a historical fact (R18). "Bound rows"
below means `facts.rows`, then each addendum's `rows`, in `n` order.

| Section | Built from | Completeness |
|---|---|---|
| `decision` | the receipt payload: `auditSeq` is `audit.seq`; `at`, `objectType` and `effect` are copied; `serverId` is copied when it is a lower-case UUID, else null; `toolName` and `ruleId` are copied when they match `bomIdentifierSchema`, else null; `objectId` is copied when at most 256 characters, else null; `ruleChain` is `audit_log.rule_chain` (at most 64 entries, each matching `bomIdentifierSchema`; otherwise assembly answers 422 `bom_decision_not_eligible`) | `recorded` |
| `receipt` | B4.3 | `recorded` |
| `principal` | `sponsorUserId` is the receipt's `decision.userId` (`audit_log.user_id`, the sponsor under ADR-0188 decision 9); when `facts.actors` is present it must hold the same id, else 500 `bom_integrity_failure` | `recorded` |
| `actors` | `facts.actors`, verbatim | no facts: `pre_facts` or `capture_off`; `facts.actors` null: `not_recorded` `pre_identity` |
| `action`, `policy`, `model` | `facts.action`, `facts.policy`, `facts.model`, verbatim | no facts: `pre_facts` or `capture_off`; the field null: `not_recorded` `not_captured_by_path` |
| `approval` | the bound rows whose `table` is `approvals` or `approval_decisions`, verbatim `{table, id, projection, digest}`, stable-sorted by `table` then `id`; every binding is kept (an approval re-bound by an addendum after its status changed appears twice) | no facts: as above; no such row: `not_recorded` `no_bound_row` |
| `outcome` | `facts.outcome`, verbatim; a post-action verification is not projected here, it travels only in the addenda (B4.7-2) | no facts: as above |
| `cost` | the bound `usage_events` rows, sorted by `id`: `usageEventIds`; `inputTokens` and `outputTokens` as integer sums of the projections; `costUsd` is, for one row, its projection's `costUsd` string verbatim (R23), for several the exact decimal sum of those strings (no binary floating point; plain notation with no exponent and no trailing fractional zeros), and null when any row's `costUsd` is null; `costSource: "usage_events.cost_usd"` | no facts: as above; no row: `no_bound_row` |
| `trace` | the bound `trace_spans` rows: `spanIds`, their ids sorted; `traceIds`, their distinct `traceId` values sorted | as `cost` |
| `proof` | `chain`: the chain rows from the decision row to the covering anchor's `record.seq` inclusive (for `chain_signed`, the decision row alone), each `{seq, contentHash, prevHash, rowHash}`; `anchor`: the R1, R4, R33 and R44 fields exactly as stored (`contract.ts:581-619`; `record.payloadVersion` is the stored string, contract amended 2026-10-10, B4.7-1), null for `chain_signed` | `recorded` with an anchor; `not_recorded` `anchor_absent` for `chain_signed` |
| `facts` | `payload`: the canonical bytes of `decision_facts.facts`, or null; `addenda[i]`: `{n, prevHash, payload, signature, keyId}` of addendum `n = i + 1` with its `decision_fact_addendum_signatures` row | — |
| `basis` | `auditSeq`: the last `proof.chain` seq; `anchorId`: `proof.anchor.id` or null; `receiptSeq`; `aiBomSnapshotId`: `facts.model.aiBomSnapshotId` (equal to `decision_facts.ai_bom_snapshot_id`), else null | — |

**Decided here:**

- "No facts" is `capture_off` when the decision's `decision_capture_status.status` is `capture_off` (a v2 receipt then
  says `factsStatus: capture_off`), and `pre_facts` when the decision has no capture-status row (made before B2). A
  verifier given a v1 receipt accepts either reason, since it cannot tell them apart.
- B4 never emits `not_applicable`: the facts do not record inapplicability, and a gap is never inferred.
  `unsigned_addendum` never appears in a frozen body, because R15 waits instead.
- A `usage_events` or `trace_spans` id bound more than once fails assembly with 500 `bom_integrity_failure`: such a
  row is bound once, and a second binding would be counted twice.
- At assembly every bound row's digest is re-checked (`bomRowDigest`, `contract.ts:397`), and so is the addendum chain
  from `facts_hash` (R35); a mismatch is 500 `bom_integrity_failure` and nothing is frozen (R5).
- The verifier's `sections_projection` recomputes `decision` (all but `ruleChain`, which only
  `decision_content_binding` covers, reported `unverifiable` `preimage_not_exported` under R39), `principal`, the eight
  fact sections and every completeness entry from the same inputs. Any difference is `invalid` `section_mismatch`.
- A check that does not apply to a bundle is left out of `checks` (for example `ai_bom_link` when
  `basis.aiBomSnapshotId` is null, or the addendum checks when there are no addenda); the anchor checks of a
  `chain_signed` BOM are reported `unverifiable` `anchor_absent`.
- **Required checks** (contract round 2, B4C-01; `contract-b4.ts` `DECISION_BOM_REQUIRED_CHECKS`,
  `AI_BOM_REQUIRED_CHECKS`, `BOM_BUNDLE_REQUIRED_CHECKS`). A readable response whose outcome is not `invalid` reports
  at least these; a response missing one can only be `invalid`:
  - Decision BOM: `body_version`, `body_schema`, `body_signature`, `receipt_signature`, `receipt_payload_hash`,
    `receipt_facts_binding`, `sections_projection`, `chain_links`, `decision_content_binding`, `anchor_record`,
    `anchor_imprint`, `tsa_token`, `finality`. Conditional, left out when they do not apply: `facts_addenda_chain` and
    `facts_addenda_signatures` (no addenda), `ai_bom_link` (no linked snapshot).
  - AI BOM (bundle or stored): `body_version`, `body_schema`, `body_signature`, `serial_number`; `supersedes` exactly
    when the snapshot's version is above 1 (left out for version 1); `rendering_hashes` once per carried rendering
    (`ref` = the format), left out when none is carried.
  - A `bundle` source adds `bundle_manifest_signature`, `bundle_manifest_files`, `bundle_subject` and
    `bundle_email_scan`. A stored source has no envelope: it leaves those out or reports them `unverifiable`
    `not_a_bundle`, never `valid`; `not_a_bundle` is never reported for a bundle.
  - A check reported more than once carries a distinct, non-null `ref` each time.
  - Fixed results: `decision_content_binding` is always `unverifiable` `preimage_not_exported` (R39). With a v1 receipt,
    `receipt_facts_binding` is `unverifiable` `receipt_v1_no_factsHash`, or `invalid` `v1_receipt_after_boundary` at
    or above a known boundary (B4.3, R46), never `valid`; a v2 receipt never takes either reason. `anchor_absent`
    appears only on the anchor checks of a `chain_signed` BOM.
  - A stored source names its own subject (B4C-03): `decision_bom` verifies a Decision BOM, `ai_bom_snapshot` an AI
    BOM; a bundle may hold either.
- **Sections** (contract round 2, B4C-02). A Decision BOM response lists every section in order. A section's `status`
  is the `sections_projection` result for that section: `invalid` exactly when `sections_projection` is `invalid`
  (`section_mismatch`), which makes the outcome `invalid`; `sections_projection` itself is never `unverifiable`. A
  section is `unverifiable` only through an `unverifiable` check it depends on. `completeness` (`recorded`,
  `not_applicable`, `not_recorded` with its reason) is separate from validity: a `not_recorded` section whose
  recomputed gap matches the body is `valid`. The outcome aggregates checks and sections: any `invalid` gives
  `invalid`, otherwise any `unverifiable` gives `valid_with_unverifiable`, otherwise `valid`. *Superseded by B4.8
  (2026-10-10): a result unverifiable by design does not lower the outcome, the middle outcome is `unverifiable`, and
  a section is never `unverifiable`.*

**Freezing** (§5, R15, R40, R44 and the round 8–10 entry conditions):

1. Version allocation and assembly lock the decision's `decision_capture_status` row `FOR UPDATE` (for a decision
   without one, `pg_advisory_xact_lock` keyed by the audit id) and hold the lock through the `decision_boms` insert, so
   two first requests return the same frozen version.
2. A BOM freezes only when the receipt is signed and every addendum present at the final recheck has its signature row
   (R15). Otherwise the route answers 409 `bom_signing_unavailable` (`missingKey: "receipt"`) when no receipt key is
   configured, and 409 `bom_anchor_pending` with reason `receipt_unsigned` when the key exists but the sweep has not
   signed yet.
3. Finality follows B4.5; a pending result is 409 `bom_anchor_pending` with its reason and `Retry-After`.
4. The body is email-scanned (the refusal names the file `body`), signed, and inserted with the decision's shared
   `expires_at` (entry condition 4237322627).
5. **Decided here:** a request assembles a new version only when the body it would build differs from the newest
   version's in anything but `id`, `version` and `supersedes`. Then it freezes version `n + 1` with `supersedes` set to
   the newest version's `id`; no version is ever edited.

#### B4.5 Finality as emitted

The `decision_bom_finality` setting is a **floor**, not the state written into the BOM (`finality.ts` as fixed by PR
#315 on branch `b1-finality-fix`: `strongest` at `finality.ts:88-103`, `decisionBomFinality` at `:105-112`). At
freeze, B4 computes the strongest state the recorded facts support. The ranks are `anchored` 4,
`anchored_finite_lock` 3, `anchored_unverified_destination` 2 and `chain_signed` 1:

- no flushed anchor covers the row: `chain_signed` (short of `anchored` by `anchor_not_flushed`);
- flushed, but the recorded `tamper_resistant` is false: `anchored_unverified_destination`
  (`destination_not_tamper_resistant`); likewise when timestamps are required and none is granted
  (`timestamp_pending`), when `retain_until` is null (`lock_not_recorded`), and when `retain_until` is not after the
  freeze time (`lock_lapsed`);
- unbounded retention (the evidence retention has no end): under `decision_bom_finite_lock_finality = accept`,
  `anchored_finite_lock`; under the strict default `refuse`, `anchored_unverified_destination`
  (`retention_unbounded`);
- `retain_until` before the end of the evidence retention: `anchored_unverified_destination`
  (`lock_shorter_than_retention`); otherwise `anchored`.

The BOM freezes when that state's rank is at or above the floor (`anchored` 4, `anchored_unverified_destination` 2,
`chain_signed` 1); under `accept`, an `anchored_finite_lock` state freezes whatever the floor. Otherwise the route
answers 409 `bom_anchor_pending` with the short-of reason. So, under `refuse` with unbounded retention, the state is
`anchored_unverified_destination` (reason `retention_unbounded`) when the floor is at or below that rank, and pending
with `retention_unbounded` under the `anchored` floor; `anchored_finite_lock` is never emitted under `refuse`. The
emitted state, never the floor, is written into the body's `finality` and the descriptor's.

The verifier's `finality` check (**decided here**) is structural, because the retention period is not in the body:
`chain_signed` holds exactly when `proof.anchor` is null; every `anchored*` state needs `anchor.status = flushed`;
`anchored` and `anchored_finite_lock` also need `tamperResistant: true` and a non-null `retainUntil`. It reports
`anchored_lapsed` for those two once `retainUntil` is not after the verification time, adding
`commitment_after_retain_until`; `anchored_finite_lock` always adds `finite_lock_under_unbounded_retention`
(`contract-b4.ts:571-604`). Whether a lock was shorter than the retention stays the server's recorded judgement.

#### B4.6 The worked example (TEST-ONLY CANARY keys)

A minimal valid Decision BOM bundle: one allowed MCP tool call (`search`), facts captured, a v2 receipt (so the facts
binding can be checked; the verifier needs a recorded v2 boundary at or below seq 42 in its trust root), one usage
event and one span bound, no approval, no model, no addenda, and finality `chain_signed`. Such a BOM freezes only under
the audited relaxation `decision_bom_finality = chain_signed`; it is kept minimal on purpose (an anchored example is
left to B4's own vectors, now that B4.7 item 1 is decided). It is built by `apps/gateway/src/testing/bom-b4-spec-example.ts`, written to disk by
`node scripts/bom-b4-spec-example.mjs <dir>` (after `pnpm -r build`), and compared with every block below by
`apps/gateway/src/adr0189-b4-spec-example.test.ts`.

**Keys (TEST-ONLY: never configure them).** Each is the Ed25519 key whose 32-byte seed is the SHA-256 of the UTF-8
seed text. No private key material is checked in.

| Key id | Seed text | Signs |
|---|---|---|
| `TEST-ONLY-CANARY-receipt-key-1` | `regulait ADR-0189 B4 spec TEST-ONLY CANARY receipt key seed` | the body and the receipt; public JWK in `receipt-keys.json` |
| `TEST-ONLY-CANARY-export-key-1` | `regulait ADR-0189 B4 spec TEST-ONLY CANARY export key seed` | `manifest.json`; public key in `signing-key.pub` |

**Inputs.** Audit id `a0000000-0000-4000-8000-000000000042` at seq 42 and `2026-10-10T12:00:00.000Z`; BOM id
`b0000000-0000-4000-8000-000000000001`; sponsor `c0000000-0000-4000-8000-000000000001`; exporter
`c0000000-0000-4000-8000-000000000002`; MCP server `d0000000-0000-4000-8000-000000000001`; usage event
`e0000000-0000-4000-8000-000000000001` (12 input and 34 output tokens, cost 0.000123); trace
`f0000000-0000-4000-8000-000000000001` and span `f0000000-0000-4000-8000-000000000002`; exported at
`2026-10-10T12:30:00.000Z`. The chain row's `prevHash` and `contentHash` are the SHA-256 of
`TEST-ONLY CANARY audit row 41` and `TEST-ONLY CANARY audit row 42 content` (the preimage is never exported, R39, so any
digest serves), its `rowHash` is the SHA-256 of `prevHash` followed by `contentHash` (`packages/shared/src/audit-chain.ts:406-408`), and
`argumentsDigest` is the SHA-256 of `TEST-ONLY CANARY arguments`.

**The canonical receipt payload** (the string in `receipt.payload`; it signs with the receipt key to the
`receipt.signature` inside the body):

```text b4-example:receipt-payload
{"actor":{"chain":null,"delegationGrantId":null,"identityId":null},"audit":{"contentHash":"e5a75b4792799bfb7dfba6c9da30cdde03d3480c68cc11b29a901e462776b203","id":"a0000000-0000-4000-8000-000000000042","rowHash":"5ca72bb27bd111c676eaf7d494433506b6afa0fbaa351ed21783b44019c2773c","seq":42},"decision":{"at":"2026-10-10T12:00:00.000Z","effect":"allow","objectId":null,"objectType":"mcp_tool","ruleId":"rule-allow-search","serverId":"d0000000-0000-4000-8000-000000000001","toolName":"search","userId":"c0000000-0000-4000-8000-000000000001"},"factsHash":"17a8bd8dabeac8a9e6b7215d353b329f295984810a047319f2841c7b0652bee2","factsStatus":"captured","keyId":"TEST-ONLY-CANARY-receipt-key-1","prev":"0000000000000000000000000000000000000000000000000000000000000000","receiptSeq":1,"v":"regulait.receipt.v2"}
```

**The canonical facts payload** (the string in `facts.payload`; its SHA-256 is the receipt's `factsHash`):

```text b4-example:facts-payload
{"action":{"argumentsDigest":"a1631c01d215115175610f5e1243a1724371a1da51e5ea480fb9016f1ac894bf","complianceTags":[],"contextDigest":null,"dataSensitivity":"internal","inputs":[],"target":{"agentId":null,"connectorId":null,"kind":"mcp_tool","serverId":"d0000000-0000-4000-8000-000000000001","toolName":"search","toolNameHash":null}},"actors":{"actorChain":[],"actorIdentityId":null,"delegationGrantId":null,"sponsorUserId":"c0000000-0000-4000-8000-000000000001"},"auditId":"a0000000-0000-4000-8000-000000000042","auditSeq":42,"model":null,"outcome":{"effect":"allow","refusalCode":null,"upstreamStatusClass":"2xx"},"policy":{"abacPolicyVersions":[],"configVersions":[],"governancePolicyEpoch":7,"guardrailConfigDigest":null,"killSwitch":"off","modelPolicyRuleIds":[]},"rows":[{"digest":"bd932f5599fd6686fd13af24c6134d9dbaee61270ea09587445e373512d56f99","id":"f0000000-0000-4000-8000-000000000002","projection":{"actorIdentityId":null,"agentId":null,"auditLogId":"a0000000-0000-4000-8000-000000000042","connectorId":null,"contentWithheld":true,"costUsd":"0.000123","delegationGrantId":null,"durationMs":100,"endedAt":"2026-10-10T12:00:00.200Z","id":"f0000000-0000-4000-8000-000000000002","inputTokens":12,"kind":"mcp_tool","mcpServerId":"d0000000-0000-4000-8000-000000000001","model":null,"outputTokens":34,"parentSpanId":null,"provider":null,"seq":1,"startedAt":"2026-10-10T12:00:00.100Z","status":"ok","traceId":"f0000000-0000-4000-8000-000000000001","usageEventId":"e0000000-0000-4000-8000-000000000001"},"table":"trace_spans"},{"digest":"88c1833ffb7291ef9ecc725724c5760cd2eabec5ea92ff3e349d94656bc2aecd","id":"e0000000-0000-4000-8000-000000000001","projection":{"actorIdentityId":null,"agentConfigVersion":null,"agentConfigVersionId":null,"agentId":null,"at":"2026-10-10T12:00:00.250Z","configCanary":false,"configVersion":null,"configVersionId":null,"connectorId":null,"costUsd":"0.000123","delegationGrantId":null,"id":"e0000000-0000-4000-8000-000000000001","inputTokens":12,"model":null,"objectType":"mcp_tool","operation":"tool_call","outputTokens":34,"projectId":null,"provider":null,"refusal":null,"requestedAgentId":null,"servedModel":null,"userId":"c0000000-0000-4000-8000-000000000001"},"table":"usage_events"}],"v":"regulait.decision-facts.v1"}
```

**The files.** Each block holds the file's exact bytes. A fence ends its last line itself, so a file that ends with a
newline (`README.txt`, `audit/chain.tsv`, `manifest.json.sig`, `signing-key.pub`) has exactly one, and the JSON files
have none. `audit/chain.tsv` separates its columns with tab characters.

`README.txt` (570 bytes):

```text b4-example:README.txt
RegulAIt signed export bundle (regulait.export-bundle/3, subject decision-bom)

TEST-ONLY CANARY EXAMPLE: every key that signed this bundle is a published test key.

Verify with an out-of-band trust root only: the export key fingerprint for
manifest.json.sig, and the receipt key for content/decision-bom.json.sig,
the receipt and any addenda. signing-key.pub and receipt-keys.json are
convenience copies, never the trust root.

This bundle carries no audit row payloads (ADR-0189 R39): audit/chain.tsv
holds hashes only, so the decision row's content is not disclosed.
```

`audit/chain.tsv` (198 bytes):

```text b4-example:audit/chain.tsv
42	e5a75b4792799bfb7dfba6c9da30cdde03d3480c68cc11b29a901e462776b203	3befa193af44c4fb95b4c0d8bde9bc63027c729743142f65b11c4974bab8192b	5ca72bb27bd111c676eaf7d494433506b6afa0fbaa351ed21783b44019c2773c
```

`content/decision-bom.json` (6005 bytes):

```text b4-example:content/decision-bom.json
{"action":{"argumentsDigest":"a1631c01d215115175610f5e1243a1724371a1da51e5ea480fb9016f1ac894bf","complianceTags":[],"contextDigest":null,"dataSensitivity":"internal","inputs":[],"target":{"agentId":null,"connectorId":null,"kind":"mcp_tool","serverId":"d0000000-0000-4000-8000-000000000001","toolName":"search","toolNameHash":null}},"actors":{"actorChain":[],"actorIdentityId":null,"delegationGrantId":null,"sponsorUserId":"c0000000-0000-4000-8000-000000000001"},"approval":null,"auditId":"a0000000-0000-4000-8000-000000000042","basis":{"aiBomSnapshotId":null,"anchorId":null,"auditSeq":42,"receiptSeq":1},"completeness":{"action":{"status":"recorded"},"actors":{"status":"recorded"},"approval":{"reason":"no_bound_row","status":"not_recorded"},"cost":{"status":"recorded"},"decision":{"status":"recorded"},"model":{"reason":"not_captured_by_path","status":"not_recorded"},"outcome":{"status":"recorded"},"policy":{"status":"recorded"},"principal":{"status":"recorded"},"proof":{"reason":"anchor_absent","status":"not_recorded"},"receipt":{"status":"recorded"},"trace":{"status":"recorded"}},"cost":{"costSource":"usage_events.cost_usd","costUsd":"0.000123","inputTokens":12,"outputTokens":34,"usageEventIds":["e0000000-0000-4000-8000-000000000001"]},"decision":{"at":"2026-10-10T12:00:00.000Z","auditSeq":42,"effect":"allow","objectId":null,"objectType":"mcp_tool","ruleChain":["rule-allow-search"],"ruleId":"rule-allow-search","serverId":"d0000000-0000-4000-8000-000000000001","toolName":"search"},"facts":{"addenda":[],"payload":"{\"action\":{\"argumentsDigest\":\"a1631c01d215115175610f5e1243a1724371a1da51e5ea480fb9016f1ac894bf\",\"complianceTags\":[],\"contextDigest\":null,\"dataSensitivity\":\"internal\",\"inputs\":[],\"target\":{\"agentId\":null,\"connectorId\":null,\"kind\":\"mcp_tool\",\"serverId\":\"d0000000-0000-4000-8000-000000000001\",\"toolName\":\"search\",\"toolNameHash\":null}},\"actors\":{\"actorChain\":[],\"actorIdentityId\":null,\"delegationGrantId\":null,\"sponsorUserId\":\"c0000000-0000-4000-8000-000000000001\"},\"auditId\":\"a0000000-0000-4000-8000-000000000042\",\"auditSeq\":42,\"model\":null,\"outcome\":{\"effect\":\"allow\",\"refusalCode\":null,\"upstreamStatusClass\":\"2xx\"},\"policy\":{\"abacPolicyVersions\":[],\"configVersions\":[],\"governancePolicyEpoch\":7,\"guardrailConfigDigest\":null,\"killSwitch\":\"off\",\"modelPolicyRuleIds\":[]},\"rows\":[{\"digest\":\"bd932f5599fd6686fd13af24c6134d9dbaee61270ea09587445e373512d56f99\",\"id\":\"f0000000-0000-4000-8000-000000000002\",\"projection\":{\"actorIdentityId\":null,\"agentId\":null,\"auditLogId\":\"a0000000-0000-4000-8000-000000000042\",\"connectorId\":null,\"contentWithheld\":true,\"costUsd\":\"0.000123\",\"delegationGrantId\":null,\"durationMs\":100,\"endedAt\":\"2026-10-10T12:00:00.200Z\",\"id\":\"f0000000-0000-4000-8000-000000000002\",\"inputTokens\":12,\"kind\":\"mcp_tool\",\"mcpServerId\":\"d0000000-0000-4000-8000-000000000001\",\"model\":null,\"outputTokens\":34,\"parentSpanId\":null,\"provider\":null,\"seq\":1,\"startedAt\":\"2026-10-10T12:00:00.100Z\",\"status\":\"ok\",\"traceId\":\"f0000000-0000-4000-8000-000000000001\",\"usageEventId\":\"e0000000-0000-4000-8000-000000000001\"},\"table\":\"trace_spans\"},{\"digest\":\"88c1833ffb7291ef9ecc725724c5760cd2eabec5ea92ff3e349d94656bc2aecd\",\"id\":\"e0000000-0000-4000-8000-000000000001\",\"projection\":{\"actorIdentityId\":null,\"agentConfigVersion\":null,\"agentConfigVersionId\":null,\"agentId\":null,\"at\":\"2026-10-10T12:00:00.250Z\",\"configCanary\":false,\"configVersion\":null,\"configVersionId\":null,\"connectorId\":null,\"costUsd\":\"0.000123\",\"delegationGrantId\":null,\"id\":\"e0000000-0000-4000-8000-000000000001\",\"inputTokens\":12,\"model\":null,\"objectType\":\"mcp_tool\",\"operation\":\"tool_call\",\"outputTokens\":34,\"projectId\":null,\"provider\":null,\"refusal\":null,\"requestedAgentId\":null,\"servedModel\":null,\"userId\":\"c0000000-0000-4000-8000-000000000001\"},\"table\":\"usage_events\"}],\"v\":\"regulait.decision-facts.v1\"}"},"finality":"chain_signed","id":"b0000000-0000-4000-8000-000000000001","model":null,"outcome":{"effect":"allow","refusalCode":null,"upstreamStatusClass":"2xx"},"policy":{"abacPolicyVersions":[],"configVersions":[],"governancePolicyEpoch":7,"guardrailConfigDigest":null,"killSwitch":"off","modelPolicyRuleIds":[]},"principal":{"sponsorUserId":"c0000000-0000-4000-8000-000000000001"},"proof":{"anchor":null,"chain":[{"contentHash":"e5a75b4792799bfb7dfba6c9da30cdde03d3480c68cc11b29a901e462776b203","prevHash":"3befa193af44c4fb95b4c0d8bde9bc63027c729743142f65b11c4974bab8192b","rowHash":"5ca72bb27bd111c676eaf7d494433506b6afa0fbaa351ed21783b44019c2773c","seq":42}]},"receipt":{"keyId":"TEST-ONLY-CANARY-receipt-key-1","payload":"{\"actor\":{\"chain\":null,\"delegationGrantId\":null,\"identityId\":null},\"audit\":{\"contentHash\":\"e5a75b4792799bfb7dfba6c9da30cdde03d3480c68cc11b29a901e462776b203\",\"id\":\"a0000000-0000-4000-8000-000000000042\",\"rowHash\":\"5ca72bb27bd111c676eaf7d494433506b6afa0fbaa351ed21783b44019c2773c\",\"seq\":42},\"decision\":{\"at\":\"2026-10-10T12:00:00.000Z\",\"effect\":\"allow\",\"objectId\":null,\"objectType\":\"mcp_tool\",\"ruleId\":\"rule-allow-search\",\"serverId\":\"d0000000-0000-4000-8000-000000000001\",\"toolName\":\"search\",\"userId\":\"c0000000-0000-4000-8000-000000000001\"},\"factsHash\":\"17a8bd8dabeac8a9e6b7215d353b329f295984810a047319f2841c7b0652bee2\",\"factsStatus\":\"captured\",\"keyId\":\"TEST-ONLY-CANARY-receipt-key-1\",\"prev\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"receiptSeq\":1,\"v\":\"regulait.receipt.v2\"}","payloadHash":"30aff5ee501f44df54cf68cf30b555f05d5442627129e7cf788444745d9022a1","receiptSeq":1,"signature":"DVYxQr-WXxTSacy6w-9bwXO8e_snJwPcfeLpF6pCvqfBoxrYKWeoUdMaaH-LvB5SzQz31j_3CKfzK8xOBjJDBg"},"supersedes":null,"trace":{"spanIds":["f0000000-0000-4000-8000-000000000002"],"traceIds":["f0000000-0000-4000-8000-000000000001"]},"v":"regulait.decision-bom.v1","version":1}
```

`content/decision-bom.json.sig` (241 bytes):

```text b4-example:content/decision-bom.json.sig
{"alg":"Ed25519","keyId":"TEST-ONLY-CANARY-receipt-key-1","signature":"oIwyHzFCKiPSS5Z1e_NSwtYJVLF9TvvjMeNYOY0RAF7mNuUQkFC4sAv7NCTmvlYZEh12s1ADPX8WKNG_nVTBDA","signedSha256":"276649d4c976bde4993d3c88d8e16d6f7e28d69e53d377cbe78f21539ce7219f"}
```

`manifest.json` (1472 bytes):

```text b4-example:manifest.json
{"audit":{"payloadScope":"none","segmentFromSeq":42,"segmentRowCount":1,"segmentToSeq":42},"exportedAt":"2026-10-10T12:30:00.000Z","exportedAtSource":"database","exportedByUserId":"c0000000-0000-4000-8000-000000000002","files":[{"path":"README.txt","sha256":"98a095d29fe1cc9d5b6f24ed1306d80208429b11c712dd87617d250a9fad43a2"},{"path":"audit/chain.tsv","sha256":"3e6aa20e5cfd37e6d7bbdbb296341e1b760563feed54c99320093633e1769350"},{"path":"content/decision-bom.json","sha256":"276649d4c976bde4993d3c88d8e16d6f7e28d69e53d377cbe78f21539ce7219f"},{"path":"content/decision-bom.json.sig","sha256":"54bfccb312b1fdae3c0a18d9dcd3ab8c81c7efbbb04e6c8e404f108f7936e986"},{"path":"receipt-keys.json","sha256":"46e04c4e90c3b52fc7e04c33db66aa7137cc7e870a5601c356b0af33a7860369"},{"path":"signing-key.pub","sha256":"299e95e7e4e7635f5de72dc34c532b9d80c194c9dee29780b1cb31ef13bd260e"}],"installId":null,"installIdSource":"absent","product":"regulait","schema":"regulait.export-bundle/3","signingKeyFingerprint":"sha256:3133075a6bffc999dede86075e66ac42685946d768c1ffbfdacb7c7009096b20","signingKeyId":"TEST-ONLY-CANARY-export-key-1","subject":{"descriptor":{"aiBomSnapshotId":null,"auditId":"a0000000-0000-4000-8000-000000000042","bodySha256":"276649d4c976bde4993d3c88d8e16d6f7e28d69e53d377cbe78f21539ce7219f","bomId":"b0000000-0000-4000-8000-000000000001","finality":"chain_signed","formats":[],"receiptSeq":1,"version":1},"id":"a0000000-0000-4000-8000-000000000042","kind":"decision-bom"}}
```

`manifest.json.sig` (89 bytes):

```text b4-example:manifest.json.sig
gWJN+hk68R0nBFSzIdeU0c4ez4Q99G0+nIk49r8UHPVRzH7REyObwEco+okjH/6KW29Ny2uhjmqLNlT70rSZCA==
```

`receipt-keys.json` (227 bytes):

```text b4-example:receipt-keys.json
{"keys":[{"fingerprint":"sha256:505e806bf46aedd490d099490e7e8d69bd2dec822045e37703cfb4749c746deb","jwk":{"crv":"Ed25519","kty":"OKP","x":"2XdRU9LAxJprz1nYeh91Zo3d_FLZNQZZar-CQBNFuLk"},"keyId":"TEST-ONLY-CANARY-receipt-key-1"}]}
```

`signing-key.pub` (113 bytes):

```text b4-example:signing-key.pub
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA7Js05bL98Bz37ZfEk/4JZiLIA9LPdsG2/5gDPj2HcTE=
-----END PUBLIC KEY-----
```

**Digests** (`sha256sum -c` format, run inside the root directory):

```text b4-example:SHA256SUMS
98a095d29fe1cc9d5b6f24ed1306d80208429b11c712dd87617d250a9fad43a2  README.txt
3e6aa20e5cfd37e6d7bbdbb296341e1b760563feed54c99320093633e1769350  audit/chain.tsv
276649d4c976bde4993d3c88d8e16d6f7e28d69e53d377cbe78f21539ce7219f  content/decision-bom.json
54bfccb312b1fdae3c0a18d9dcd3ab8c81c7efbbb04e6c8e404f108f7936e986  content/decision-bom.json.sig
a93fffa719a1e52ad03e797f1d5122724892c474d01a5acb28c9853b742e383a  manifest.json
d7cb4f3e0b1a462d95cff4040db371c919998d351302d8aef1efe57c9765661b  manifest.json.sig
46e04c4e90c3b52fc7e04c33db66aa7137cc7e870a5601c356b0af33a7860369  receipt-keys.json
299e95e7e4e7635f5de72dc34c532b9d80c194c9dee29780b1cb31ef13bd260e  signing-key.pub
```

**The archive.** The eight entries, in order: `regulait-export-decision-bom-a0000000-0000-4000-8000-000000000042-v1/README.txt`, `…/audit/chain.tsv`, `…/content/decision-bom.json`, `…/content/decision-bom.json.sig`, `…/manifest.json`, `…/manifest.json.sig`, `…/receipt-keys.json`, `…/signing-key.pub`. Every name fits the 100-byte name field, so no `prefix`
is used. The uncompressed tar:

```text b4-example:tar.sha256
08869812cfd0c9b973fbcd0e72034eeadd165bbaa2a52f50f9a515fe5d790201  regulait-export-decision-bom-a0000000-0000-4000-8000-000000000042-v1.tar (uncompressed, 16384 bytes)
```

The served `.tar.gz` starts `1f 8b 08 00 00 00 00 00` (magic, deflate, no flags, MTIME 0); its remaining bytes are not
pinned (B4.1).

**What a verifier reports** for this bundle, given both trust roots and a v2 boundary at or below 42:
`bundle_manifest_signature`, `bundle_manifest_files`, `bundle_subject`, `bundle_email_scan`, `body_version`,
`body_schema`, `body_signature`, `receipt_signature`, `receipt_payload_hash`, `receipt_facts_binding`,
`sections_projection`, `chain_links` and `finality` are `valid`; `decision_content_binding` is `unverifiable`
`preimage_not_exported`; `anchor_record`, `anchor_imprint` and `tsa_token` are `unverifiable` `anchor_absent`;
`ai_bom_link`, `facts_addenda_chain` and `facts_addenda_signatures` do not apply and are left out. The outcome is
`valid` (B4.8: every unverifiable result here is by design; this read `valid_with_unverifiable` before B4.8), the
recorded and reported finality are `chain_signed`, `receiptPayloadVersion` is `v2`, and `cannotProve` is the five
fixed Decision BOM entries (`contract-b4.ts:583-589`) plus `external_commitment` (B4.8, B4.10). Every section is `valid`; the
completeness is as in the body (`model` `not_recorded` `not_captured_by_path`, `approval` `not_recorded`
`no_bound_row`, `proof` `not_recorded` `anchor_absent`, the rest `recorded`).

#### B4.7 Questions found while specifying: decided (master, 2026-10-10)

Each item was open when this specification was first written (`195ccae`); the master decided all seven on
2026-10-10. They bind B4 like the rest of this section.

1. **The anchor record's `payloadVersion` is the stored string. Contract amended 2026-10-10 (B4.7-1).** R1 and the
   code that builds the RFC 3161 imprint store a string (`AnchorRecord.payloadVersion: string`,
   `apps/gateway/src/audit-chain.ts:89-96`; `anchorRecordFromRow` writes the stored timestamp's version or
   `"regulait.audit.v1"`, `audit-timestamp.ts:64-66`), and the frozen body typed it as an integer. The stored and
   signed value wins: `proof.anchor.record.payloadVersion` is now `bomIdentifierSchema` (`contract.ts:590-592`),
   holding exactly the string the anchor stores and imprints, so the verifier rebuilds the imprint from the body's
   six fields unchanged. The B1 and #307 fixtures (`bom.test.ts`, `contract-b4.test.ts`) now use
   `"regulait.audit.v1"`, and `bom.test.ts` refuses an integer. This is a contract change, to be reviewed with B6. The
   worked example stays `chain_signed`; an anchored example is left to B4's own vectors.
2. **Post-action verification travels in the addenda only (v1).** §2 lists it under `outcome`, but `body.outcome` is
   `decisionOutcomeFactsSchema` (`contract.ts:526-532`), which has no such field. In `regulait.decision-bom.v1` a
   post-action verification is carried only as `postActionVerification` inside the signed addendum payloads
   (`facts.addenda[].payload`, `contract.ts:561`); `body.outcome` does not project it, and the verifier checks it only
   as part of the addendum chain and signatures.
3. **Cost over several usage events is the exact decimal sum.** Confirmed: with one bound usage event `costUsd` is that
   row's R23 string verbatim; with several it is the exact decimal sum of their R23 strings (no binary floating point;
   plain notation with no exponent and no trailing fractional zeros), as B4.4 states; null when any is null.
4. **No export-key registry in v1.** After an export-key rotation, online verification cannot check an older bundle's
   manifest and reports `invalid` `unknown_key` (B4.2). That is a v1 limitation: older bundles are verified offline
   against the pinned export-key fingerprints the operator published (ADR-0116 `--fingerprint` or `--keyring`). An
   export-key registry like `receipt_signing_keys` is an **open follow-up**, not built in B4.
5. **B4 build requirement: extend `scripts/verify-export-bundle.sh` to `/3`.** The script accepts only `/1` and `/2`
   (`verify-export-bundle.sh:199-201`) and expects ADR-0116's chain fields (head, genesis). B4 extends it to accept
   `regulait.export-bundle/3`: `payloadScope: "none"`, no `audit/rows/`, no manifest head, the B4.1 file table, so
   §6's "the stock script still checks the file manifest" holds.
6. **B4 builds on PR #315.** On `b6-bom-b4-contract`, `finality.ts` still emits `anchored_finite_lock` under `refuse`
   when the floor is relaxed; B4.5 specifies #315's behaviour, and B4 is built on #315.
7. **Addendum signing bytes.** B4.2's decision stands: an addendum signature covers exactly the addendum's canonical
   payload bytes (`facts.addenda[i].payload`). The future sweep that signs addenda must sign exactly those bytes.

### B4 spec gaps settled (2026-10-10)

The specification-only vectors (PR #333, `packages/shared/test-vectors/decision-bom/`, written from B4.1 to B4.7
alone) found fifteen gaps, G1 to G15, and one consequence of B4.4's aggregation: a Decision BOM could never verify
`valid`, because `decision_content_binding` is always `unverifiable` (R39). This section decides all sixteen. It binds
B4 like B4.1 to B4.7 and overrides them where it says so. Where `main` already fixes the answer it is cited by file and
line and followed; every other answer is the strict one (ADR-0180). The changes it needs in the frozen contract are
listed in B4.10; they are made in the ADR text only, and the contract itself changes in a separate PR reviewed with
B6. The vectors follow this section.

#### B4.8 The outcome, and what is unverifiable by design

Some checks can never be `valid` for a correct BOM, because the bundle never carries what they would check. Such a
result is **unverifiable by design**: it is reported in `checks` with its reason, the limit it stands for is listed in
`cannotProve`, and it does not lower the outcome. Every other `unverifiable` result means evidence that should be
there is missing, and it does lower the outcome. This replaces B4.4's last sentence under "Sections".

| Subject | Check | Result | Exactly when | `cannotProve` entry it requires |
|---|---|---|---|---|
| Decision BOM | `decision_content_binding` | `unverifiable` `preimage_not_exported` | always (R39) | `decision_row_content` (fixed) |
| Decision BOM | `receipt_facts_binding` | `unverifiable` `receipt_v1_no_factsHash` | the receipt is v1 (R46) | `facts_recorded_at_decision_time` |
| Decision BOM | `anchor_record`, `anchor_imprint`, `tsa_token` | `unverifiable` `anchor_absent` | the recorded finality is `chain_signed` | `external_commitment` (new, B4.10) |
| AI BOM | `supersedes` | `unverifiable` `earlier_snapshot_not_in_bundle` | a `bundle` source and snapshot version above 1 (B4.1 never carries the superseded snapshot) | `superseded_snapshot` (new, B4.10) |
| both | `bundle_manifest_signature`, `bundle_manifest_files`, `bundle_subject`, `bundle_email_scan` | `unverifiable` `not_a_bundle` | a stored source (`decision_bom`, `ai_bom_snapshot`) | none: a stored source has no envelope to prove |

No other pair is by design. In particular `no_timestamp_token`, `no_tsa_trust_bundle`, `request_facts_not_recorded`,
`snapshot_not_in_bundle`, `rendering_not_producible` and `earlier_snapshot_not_in_bundle` on a stored source all lower
the outcome. The `chain_signed` case is by design and a missing timestamp token is not, because `chain_signed` is
declared inside the signed body (`finality`, and `completeness.proof` `not_recorded` `anchor_absent`), so its absence
is part of what was signed; nothing signed says whether a deployment ran with timestamps off, so the verifier cannot
tell an audited relaxation from a lost token. B4 leaves the four bundle checks out of a stored-source response (B4.4
allows either form; the contract still admits `not_a_bundle`, and treats it as by design).

**The outcome** (`BOM_VERIFY_OUTCOMES` becomes `valid`, `unverifiable`, `invalid`; B4.10):

1. any check or section `invalid` gives `invalid`;
2. otherwise any check `unverifiable` that is not by design (table above) gives `unverifiable`;
3. otherwise `valid`: every check that can be verified passed.

A section is never `unverifiable` in v1: its status is the `sections_projection` result for that section (`valid` or
`invalid`), because every section is recomputed from bytes the bundle carries. **`cannotProve`** is exactly the fixed
list of the subject, plus each conditional entry whose condition holds, in `BOM_CANNOT_PROVE` order, each once:
`facts_recorded_at_decision_time` for a v1 receipt, `commitment_after_retain_until` when the reported finality is
`anchored_lapsed`, `finite_lock_under_unbounded_retention` when the recorded finality is `anchored_finite_lock`,
`external_commitment` for `chain_signed`, and `superseded_snapshot` as in the table. So the B4.6 worked example now
verifies `valid`, with `cannotProve` the five fixed entries plus `external_commitment`.

#### B4.9 Each gap, decided

**G1. Row digest preimage.** The digest is SHA-256 over the canonical bytes of `{"projection": …, "table": …}`,
exactly `bomRowDigest` (`contract.ts:397-398`, "R5: one rule, defined once"); the table name is in the preimage. R5's
"canonicalJson of a fixed column list" means that object, whose `projection` holds exactly the table's column list
(`BOM_ROW_PROJECTIONS`, `contract.ts:328-363`, absent columns as null, `projectBomRow` at `:391-395`).

**G2. Approval projection columns.** `approvals` and `approval_decisions` project exactly the B1 lists
(`contract.ts:329-337`): `approvals` {`id`, `objectType`, `serverId`, `toolName`, `ruleId`, `connectorId`,
`projectId`, `approverUserId`, `namedApproverUserId`, `approverRoleId`, `status`, `requestedAt`, `decidedBy`,
`decidedAt`, `argumentsDigest`, `contextDigest`, `approvalScope`, `quorum`, `signatureMode`, `expiresAt`};
`approval_decisions` {`id`, `approvalId`, `deciderUserId`, `principalUserId`, `decision`, `stepUpMethod`,
`credentialId`, `signedDigest`, `counterBefore`, `decidedAt`}. A bound row whose projection keys are not exactly its
list fails `boundRowSchema` (`contract.ts:417-433`).

**G3. The addendum payload.** `facts.addenda[i].payload` is the canonical bytes of a `decisionFactsAddendumSchema`
object (`contract.ts:553-564`): `{auditId, n, postActionVerification, prev, rows, v}`, with `v`
`regulait.decision-facts-addendum.v1`, `prev` the previous addendum's `facts_hash` (the decision's own for `n = 1`,
R35) and `postActionVerification` null or `{result, stageId}` (B4.7-2). The body entry's `n` and `prevHash` must equal
the payload's `n` and `prev`, and the payload's `auditId` the body's. `facts_addenda_chain` checks, in order: the
entries are numbered 1 to k with no gap; each payload is canonical and parses; `n`, `prev` and `auditId` agree as
above; `prev` of addendum 1 is SHA-256 of `facts.payload` and each later `prev` is SHA-256 of the previous payload;
no `(table, id)` is bound twice across `facts.rows` and every addendum's `rows`. Addenda with a null `facts.payload`
fail it. Results: `addendum_chain_break`, or `schema_violation` for a payload that does not parse. It is reported once,
with `ref` null.

**G4. `proof.anchor` spellings.** Exactly `decisionBomAnchorSchema` (`contract.ts:581-619`): `id`, `record` {`seq`,
`rowHash`, `headAt`, `algorithm`, `payloadVersion`, `capturedAt`}, `destination` (`local_worm`, `s3_object_lock`,
`external_log`, `none`), `status`, `externalRef`, `flushedAt`, `tamperResistant`, `observationMode`, `observedAt`,
`retainUntil`, and `tsa`: null, or {`token`, `genTime`, `messageImprint`, `policyOid`, `nonce`, `requestSentAt`,
`requestFactsLegacy`}. `record.algorithm` is the stored `audit_anchors.algorithm`, `"sha256"` today
(`AUDIT_CHAIN_ALGORITHM`, `packages/shared/src/audit-chain.ts:88`).

**G5. Anchor checks with no RFC 3161 token.** For an `anchored*` BOM:

- `anchor_record`: `valid` when the record has all six fields and its `seq` and `rowHash` are those of the last
  `proof.chain` row; a missing field is `invalid` `anchor_record_incomplete`, a different row `invalid`
  `anchor_mismatch`.
- `anchor_imprint`: with `tsa` null, `unverifiable` `no_timestamp_token`. Otherwise `valid` when `tsa.messageImprint`
  is the SHA-256 of `canonicalJson(record)` (`anchorCanonicalBytes`, `apps/gateway/src/audit-timestamp.ts:52-54`, the
  imprint at `:74`) and the token's own message imprint is the same value; else `invalid` `anchor_mismatch`.
- `tsa_token`: with `tsa` null, `unverifiable` `no_timestamp_token`. With no TSA trust bundle, `unverifiable`
  `no_tsa_trust_bundle`. A token that does not verify under the trust bundle, or whose nonce or time disagree with
  `tsa.nonce` and `tsa.genTime`, is `invalid` `timestamp_invalid`; `requestFactsLegacy: true` is `unverifiable`
  `request_facts_not_recorded` (R33); otherwise `valid`.

None of these `unverifiable` results is by design (B4.8): timestamps are required by default
(`audit_anchor_timestamp_mode` defaults to `required`, `packages/db/src/schema.ts:3884-3886`), so an anchored BOM
with no token verifies `unverifiable` at best. node:crypto cannot build a TSA token, so the vectors carry no token and
#312's P08 obligation stands for B4's own tests.

**G6. Where the finality notes go.** `finite_lock_under_unbounded_retention` and `commitment_after_retain_until` are
`cannotProve` entries (`contract-b4.ts:571-580`; the response refinement already requires them), not a separate field.
The `finality` check stays `valid` for them and the outcome is unaffected; `reportedFinality` carries the lapse.

**G7. Lapse at equality.** Lapsed once `retainUntil` is **not after** the verification time, as B4.5 says and
`reportedFinality` does (`finality.ts:115-120`, `<=`). R44's "once it has passed" reads that way; it matches the freeze
rule's `lock_lapsed` (`finality.ts:94`).

**G8. A bound usage event with a null `costUsd`.** `cost.costUsd` is null, the token sums and `usageEventIds` are
still given, and `completeness.cost` is `recorded`, as B4.4 states. The contract leaves no other answer: a present
section is `recorded` exactly when it is non-null (`decisionBomBodySchema`'s refinement), and nulling the whole section
would drop recorded tokens. R23's "a null cost is `not_recorded`" means the value is null, never 0 and never left out
of a sum that is then reported.

**G9. Every failing check is named.** The verifier reports each rule below under the check and reason given. A vector
names the check and the reason; B4 may report further failures, and the outcome is `invalid`.

| Rule broken | Check | Reason |
|---|---|---|
| the archive is not one root directory of regular USTAR files: a directory, symlink, hard link or other typeflag; a second root; a name outside the root or with `..`; a repeated name; unreadable gzip or tar | `bundle_manifest_files` | `bundle_unreadable` (verification stops; `identity` may be null) |
| `manifest.json` not canonical, or not `exportBundleV3ManifestSchema` apart from its email refinement: `files` unsorted, repeated or listing `audit/rows/…`; `installIdSource` inconsistent with `installId`; `schema` other than `/3`; `payloadScope` other than `none`; a segment count that does not match its range | `bundle_manifest_files` | `schema_violation` |
| the listed paths are not exactly the archive's files minus `manifest.json` and `.sig`, or not the B4.1 file set of the subject (for example `manifest.json` listed, a missing `README.txt`, `content/ai-bom.json` with no `basis.aiBomSnapshotId`) | `bundle_manifest_files` | `manifest_mismatch` |
| a listed `sha256` is not the file's | `bundle_manifest_files` | `hash_mismatch` |
| `manifest.json.sig` not padded standard base64 and one `\n` | `bundle_manifest_signature` | `schema_violation` |
| it does not verify under the trusted key | `bundle_manifest_signature` | `signature_mismatch` |
| the envelope disagrees with the body: `subject.kind` or `.id`, any descriptor field, the root directory name (B4.1, version and format suffix included), the `audit` segment (`segmentFromSeq`, `segmentToSeq`, `segmentRowCount` against `proof.chain`), `audit/chain.tsv` against `proof.chain`, `descriptor.formats` against the carried renderings | `bundle_subject` | `subject_mismatch` |
| an email shape in any entry, `manifest.json` included | `bundle_email_scan` | `email_shape` |
| `v` not the subject's | `body_version` | `unknown_body_version` |
| the body file not canonical, or not `decisionBomBodySchema` / `aiBomNativeBodySchema` | `body_schema` | `schema_violation` |
| the signature file not canonical, not exactly `{alg, keyId, signature, signedSha256}`, `alg` not `Ed25519`, or the signature not 86 base64url characters | `body_signature` | `schema_violation` |
| `signedSha256` not the SHA-256 of the body file (or not `descriptor.bodySha256`) | `body_signature` | `hash_mismatch` |
| the receipt payload not canonical, or neither v1 nor v2 | `receipt_payload_hash` | `schema_violation` |
| `payloadHash` not the SHA-256 of `payload` | `receipt_payload_hash` | `hash_mismatch` |
| `payload.keyId`, `payload.receiptSeq` or `payload.audit` disagree with `receipt` and `proof.chain[0]` (B4.3) | `receipt_signature` | `subject_mismatch` |
| v2 `captured` with a different `factsHash` or a null `facts.payload`; v2 `capture_off` with a non-null `facts.payload` | `receipt_facts_binding` | `facts_hash_mismatch` |
| the v2 `actor` disagrees with `actors` (B4.3 v2 bullet), or `basis` disagrees with its inputs (G13), or a row is bound twice (G15) | `sections_projection` | `section_mismatch` |
| a `rowHash` that is not SHA-256(`prevHash` ‖ `contentHash`); rows that do not link or are not consecutive ascending seqs; a first row that is not the decision row; a `chain_signed` chain of more than one row | `chain_links` | `chain_break` |
| `finality` inconsistent with `proof.anchor` (B4.5 structural rule) | `finality` | `anchor_mismatch` |
| a body, receipt, addendum, linked-AI-BOM or manifest key id not held once by the trust root | that signature's check | `unknown_key` |
| any of those signatures not verifying | that signature's check | `signature_mismatch` |

`facts_addenda_signatures` is reported once with `ref` null and fails on the first bad addendum; an addendum signature
in the wrong encoding is `schema_violation`.

**G10. v2 receipts and the boundary.** The trust root's boundary is authoritative. A v2 receipt whose audit seq is
below the known boundary, or verified against a trust root that records no boundary (no cutover), is
`receipt_facts_binding` `invalid` `v2_receipt_before_boundary` (a new invalid reason, B4.10): nothing emits v2 before
the recorded cutover (R34, R42). A v1 receipt with no boundary stays `unverifiable` `receipt_v1_no_factsHash`.

**G11. Shortfall precedence.** The first condition that holds, in `strongest()`'s order (`finality.ts:88-103`), gives
both the state and the `shortOf` reason: `anchor_not_flushed`, `destination_not_tamper_resistant`,
`timestamp_pending`, `lock_not_recorded`, `lock_lapsed`, then the unbounded-retention branch (`anchored_finite_lock`
under `accept`, else `retention_unbounded`), then `lock_shorter_than_retention`. So a non-tamper-resistant destination
with a null `retain_until` is `destination_not_tamper_resistant`, and unbounded retention on a non-tamper-resistant
destination is `anchored_unverified_destination` (`destination_not_tamper_resistant`) under `accept` as well: a
finite lock is never emitted on a destination that failed an earlier condition. The timestamp setting's values are
`required` and `off` (`AUDIT_ANCHOR_TIMESTAMP_MODES`, `packages/shared/src/batch4.ts:139`).

**G12. AI BOM bundles.** Specified in full under "The AI BOM bundle" below.

**G13. `basis`.** `sections_projection` recomputes `basis` as B4.4's table says: `auditSeq` the last `proof.chain` seq,
`anchorId` `proof.anchor.id` or null, `receiptSeq` `receipt.receiptSeq`, `aiBomSnapshotId`
`facts.model.aiBomSnapshotId` or null (null when there are no facts or no model). A difference is `invalid`
`section_mismatch`, shown on the section the field comes from: `proof` for `auditSeq` and `anchorId`, `receipt` for
`receiptSeq`, `model` for `aiBomSnapshotId`. `descriptor.aiBomSnapshotId` against `basis` is `bundle_subject`.

**G14. Identifier and email shapes.** `bomIdentifierSchema` is 1 to 256 characters, each in `[A-Za-z0-9._:/@+#=-]`
(`contract.ts:144`); `@` is allowed. A string has an **email shape** (`hasEmailShape`, `contract.ts:261-274`) when some
`@` that is not its first character is preceded by a character in `` [A-Za-z0-9.!#$%&'*+/=?^_`{|}~-] `` and followed by
one or more of `[A-Za-z0-9-]`, then `.`, then one more of `[A-Za-z0-9-]`. `findEmailShapes` (`:276-292`) applies it to
every object key and string value and returns their JSON paths. So `search@v2` is an identifier and not an email
shape; `search@v2.x` is both, and `bundle_email_scan` refuses it (as do assembly, R10, and the body schema).

**G15. A body that binds a row twice.** The verifier's recomputation applies B4.4's duplicate rule: a
`usage_events` or `trace_spans` id bound more than once across `facts.rows` and the addenda has no valid projection,
so `sections_projection` is `invalid` `section_mismatch` with `cost` (or `trace`) `invalid`, whatever the body says;
`facts_addenda_chain` is also `invalid` `addendum_chain_break` (G3).

**Linked AI BOM in a Decision BOM bundle** (`ai_bom_link`, B4.1 row `content/ai-bom.json`). When
`basis.aiBomSnapshotId` is set and the snapshot still exists, the bundle carries it and its `.sig`, and
`receipt-keys.json` also names that signature's key. `ai_bom_link` is `valid` when the linked body is canonical,
`aiBomNativeBodySchema`, `snapshot.id` equals `basis.aiBomSnapshotId`, its signature file's `signedSha256` is the
SHA-256 of `content/ai-bom.json`, and the signature verifies; `invalid` `bom_link_mismatch` for a different
`snapshot.id`, and the signature reasons above otherwise. When the snapshot has been pruned (its own retention) the
bundle is built without it and `ai_bom_link` is `unverifiable` `snapshot_not_in_bundle`, which is not by design.

#### The AI BOM bundle (G12)

Everything below is taken from B3 on `main`; B4 adds only the envelope (B4.1, B4.2).

**The signed body** is the stored `ai_bom_snapshots.body`: the RFC 8785 bytes `buildAiBom` writes
(`packages/shared/src/bom/ai-bom-builder.ts:168-250`) and `aiBomNativeBodySchema` admits (`contract.ts:728-793`). Its
keys: `v` (`regulait.ai-bom.v1`); `snapshot` {`id`, `subjectKind`, `subjectId`, `version`, `supersedes`, `trigger`,
`createdAt` (the database clock at capture), `basis` (each loaded record's `table`, key and the SHA-256 of its
canonical record, sorted by table then key; `ai-bom-builder.ts:223-229`)}; `serialNumber`, `urn:uuid:` and
`aiBomSerialNumber(snapshot.id)` (`contract.ts:191-199`); `subject`, the subject's own record by kind
(`ai-bom-builder.ts:146-166`; for the install subject `{"installId": …, "kind": "install"}`); `records`, every list of
`AI_BOM_RECORD_LISTS` (`ai-bom-records.ts:351-356`) after `normaliseAiBomRecords` (`:684`), empty lists included;
`unrecorded` (the gaps of the CycloneDX 1.7 rendering); `compositions`; and `renderings`. It is signed with the receipt
key exactly as B4.2 says (`apps/gateway/src/ai-bom.ts:461`, `sign(null, bodyBytes, key)`, base64url), and the row
keeps `signature`, `key_id` and `body_sha256` (`ai-bom.ts:469-473`), from which `content/ai-bom.json.sig` is written
(B4.2 "Signature file").

**The rendering commitment record** is `body.renderings[<format>]` (`contract.ts:722-726`, written at
`ai-bom-builder.ts:238-241`): `{"bytes": <UTF-8 length>, "sha256": <SHA-256>, "status": "rendered", "validator":
<the validator id>}` of the rendering's exact bytes (`:192`, `:219`), or `{"missing": [...], "status":
"not_producible"}` for SPDX when a mandatory property has no value (R3, `:206-210`). CycloneDX 1.7 is always rendered
(`:173`); 1.6 when `cyclonedx_export_versions` adds it; `in-toto` never for an AI BOM. The rendered bytes are the
`bom_renderings` row's `bytes` (`ai-bom.ts:474-476`; `packages/db/src/schema.ts:12190-12205`), and a carried
`content/ai-bom.<format>.json` is exactly those bytes. Because the body holds the commitment and the body is signed,
the verifier compares hashes; it does not re-render or re-validate a rendering.

**The manifest** follows B4.1 with `subject` `{"descriptor": …, "id": <snapshot id>, "kind": "ai-bom"}` and `audit`
null. The descriptor is `aiBomBundleDescriptorSchema` (`contract-b4.ts:315-327`), every field taken from the body:
`snapshotId` = `snapshot.id`; `subjectKind`, `subjectId`, `version`, `trigger` from `snapshot`; `serialNumber` =
`serialNumber`; `bodySha256` = the SHA-256 of `content/ai-bom.json` (= `body_sha256`); `formats` = `native` followed by
each carried rendering, in `AI_BOM_DOWNLOAD_FORMATS` order (`contract-b4.ts:67`). The files are `README.txt`,
`content/ai-bom.json`, `content/ai-bom.json.sig`, one `content/ai-bom.<format>.json` per carried rendering,
`receipt-keys.json` (the body signature's key) and `signing-key.pub`; there is no `audit/chain.tsv`. The root is
B4.1's: `regulait-export-ai-bom-<snapshotId>-<format>` for `?format=` (`native` included), and
`regulait-export-ai-bom-<snapshotId>` for `…/bundle`, which carries every rendering whose status is `rendered`.

**The AI BOM checks** (B4.4 required set; G9 for the envelope and body checks):

- `serial_number`: `serialNumber` is `urn:uuid:` and `aiBomSerialNumber(snapshot.id)`; else `invalid` `serial_mismatch`.
- `supersedes`: left out for version 1. A `bundle` source above version 1: `unverifiable`
  `earlier_snapshot_not_in_bundle`, by design (B4.8). A stored source: `valid` when the subject's snapshot of
  `version - 1` exists and its id is `supersedes`; `invalid` `supersedes_mismatch` otherwise; `unverifiable`
  `earlier_snapshot_not_in_bundle` (not by design) when that row has been pruned.
- `rendering_hashes`: once per carried rendering (stored source: per `bom_renderings` row), `ref` the format. `valid`
  when `renderings[<format>]` is `rendered` and its `sha256` and `bytes` are the file's SHA-256 and UTF-8 length;
  `invalid` `rendering_not_in_body` when the body has no `rendered` entry for that format; `invalid` `hash_mismatch`
  otherwise.
- `identity` is the `ai-bom` form, `sections` is empty, and `cannotProve` is `facts_true`,
  `signing_time_beyond_anchor` and, by B4.8, `superseded_snapshot`.

**The AI BOM worked example** (TEST-ONLY; the B4.6 keys, the receipt key signing). Inputs: the install subject (nil
subject id, R20) with `installId` null and every record list empty, `trigger` `on_demand`, `cyclonedx_export_versions`
`["1.7"]`; snapshot A01 `ab000000-0000-4000-8000-000000000001`, version 1, captured `2026-10-10T11:00:00.000Z`; A03
`ab000000-0000-4000-8000-000000000002`, version 2, captured `2026-10-10T11:30:00.000Z`. `buildAiBom` writes these bytes
(on `main` @ `b19a6dc`); SPDX 3.0.1 is `rendered` too, so `…/bundle` would carry it, but the vectors use `?format=native`
and `?format=cyclonedx-1.7` only. B4's build requirement: `apps/gateway/src/adr0189-b4-spec-example.test.ts` (or a
sibling) rebuilds the three blocks with `buildAiBom` and compares them byte for byte, so they cannot drift.

`content/ai-bom.json` of A01 (snapshot `ab000000-0000-4000-8000-000000000001`, version 1; 1571 bytes, SHA-256 `5c0205a132aeda3edefd95bfcc841fdc3111fef317187f38131600f8d0498e85`):

```text b4-ai-example:v1/content/ai-bom.json
{"compositions":[{"aggregate":"incomplete","assemblies":["install"]},{"aggregate":"incomplete","assemblies":["install"]}],"records":{"agents":[],"artifactScans":[],"builderAgents":[],"builderSkills":[],"configVersions":[],"connectors":[],"customProviders":[],"devStackTools":[],"engineRuns":[],"engines":[],"evalDatasets":[],"evalRuns":[],"grants":[],"mcpServers":[],"mcpTools":[],"memoryStores":[],"modelArtifacts":[],"modelCardApprovals":[],"modelCardEvidence":[],"modelCards":[],"promptTags":[],"releaseSboms":[],"trainingArtifacts":[],"trainingDatasets":[],"trainingJobs":[],"useCases":[]},"renderings":{"cyclonedx-1.7":{"bytes":849,"sha256":"6d6c7a7601df04683145f8354e2e8441dc42a8edda7cda9e27d8d2d5b869b2c2","status":"rendered","validator":"ajv 8.20.0 ajv-formats 3.0.1 cyclonedx-library 10.3.0 bom-1.7.SNAPSHOT.schema.json"},"spdx-3.0.1":{"bytes":3326,"sha256":"bb69d44087a694d4ca9ec9b8734d62082b3933ef9fc5d9c9ed25d3a1c4037012","status":"rendered","validator":"ajv 8.20.0 ajv-formats 3.0.1 spdx-json-schema-3.0.1 sha256:582c64e809d5b3ef9bd0c4de13a32391b47b0284a3e8d199569fb96f649234b1"}},"serialNumber":"urn:uuid:589e3cf8-69ef-8a44-acc8-a8c6bda58790","snapshot":{"basis":[],"createdAt":"2026-10-10T11:00:00.000Z","id":"ab000000-0000-4000-8000-000000000001","subjectId":"00000000-0000-0000-0000-000000000000","subjectKind":"install","supersedes":null,"trigger":"on_demand","version":1},"subject":{"installId":null,"kind":"install"},"unrecorded":[{"field":"externalReferences","reason":"release_sbom_identity_not_available","ref":"install"}],"v":"regulait.ai-bom.v1"}
```

`content/ai-bom.cyclonedx-1.7.json` of A01 (849 bytes, its `renderings["cyclonedx-1.7"]` commitment):

```text b4-ai-example:v1/content/ai-bom.cyclonedx-1.7.json
{"bomFormat":"CycloneDX","components":[],"compositions":[{"aggregate":"incomplete","assemblies":["install"],"bom-ref":"composition:0"},{"aggregate":"incomplete","assemblies":["install"],"bom-ref":"composition:1"}],"dependencies":[{"ref":"install"}],"metadata":{"component":{"bom-ref":"install","name":"RegulAIt install","properties":[{"name":"regulait:install:id","value":"not_recorded"},{"name":"regulait:subject:kind","value":"install"}],"type":"application"},"properties":[{"name":"regulait:snapshot:id","value":"ab000000-0000-4000-8000-000000000001"},{"name":"regulait:snapshot:trigger","value":"on_demand"}],"timestamp":"2026-10-10T11:00:00.000Z","tools":{"components":[{"name":"regulait-ai-bom","type":"application","version":"1"}]}},"serialNumber":"urn:uuid:589e3cf8-69ef-8a44-acc8-a8c6bda58790","services":[],"specVersion":"1.7","version":1}
```

`content/ai-bom.json` of A03 (snapshot `ab000000-0000-4000-8000-000000000002`, version 2, superseding A01; 1605 bytes, SHA-256 `113cad53dbd8130f4000991ce7b53db9aaa64e24ecda2866d1c6dda415a51eeb`):

```text b4-ai-example:v2/content/ai-bom.json
{"compositions":[{"aggregate":"incomplete","assemblies":["install"]},{"aggregate":"incomplete","assemblies":["install"]}],"records":{"agents":[],"artifactScans":[],"builderAgents":[],"builderSkills":[],"configVersions":[],"connectors":[],"customProviders":[],"devStackTools":[],"engineRuns":[],"engines":[],"evalDatasets":[],"evalRuns":[],"grants":[],"mcpServers":[],"mcpTools":[],"memoryStores":[],"modelArtifacts":[],"modelCardApprovals":[],"modelCardEvidence":[],"modelCards":[],"promptTags":[],"releaseSboms":[],"trainingArtifacts":[],"trainingDatasets":[],"trainingJobs":[],"useCases":[]},"renderings":{"cyclonedx-1.7":{"bytes":936,"sha256":"0c1536c6ce07c9d63533cf88c32ced0cab979ba75902b692b6404326a4e7583a","status":"rendered","validator":"ajv 8.20.0 ajv-formats 3.0.1 cyclonedx-library 10.3.0 bom-1.7.SNAPSHOT.schema.json"},"spdx-3.0.1":{"bytes":3326,"sha256":"06429c9d723c2ef8bf616a4c44f455135d2b30d40a354084eeb74783a93e3576","status":"rendered","validator":"ajv 8.20.0 ajv-formats 3.0.1 spdx-json-schema-3.0.1 sha256:582c64e809d5b3ef9bd0c4de13a32391b47b0284a3e8d199569fb96f649234b1"}},"serialNumber":"urn:uuid:8c36266d-1ddf-80a0-a7d1-56380ffafcc8","snapshot":{"basis":[],"createdAt":"2026-10-10T11:30:00.000Z","id":"ab000000-0000-4000-8000-000000000002","subjectId":"00000000-0000-0000-0000-000000000000","subjectKind":"install","supersedes":"ab000000-0000-4000-8000-000000000001","trigger":"on_demand","version":2},"subject":{"installId":null,"kind":"install"},"unrecorded":[{"field":"externalReferences","reason":"release_sbom_identity_not_available","ref":"install"}],"v":"regulait.ai-bom.v1"}
```

#### B4.10 Contract changes this needs (a separate PR, reviewed with B6)

Made in the contract PR from branch `b4-contract-outcomes` (2026-10-10), which also requires an AI BOM bundle above
version 1 to report `supersedes` `unverifiable` `earlier_snapshot_not_in_bundle`, mirroring the `chain_signed` anchor
rule. Nothing else in the frozen contract changes: the manifest, descriptor, body and route shapes stay as they are.

1. `BOM_VERIFY_OUTCOMES` becomes `["valid", "unverifiable", "invalid"]` (`valid_with_unverifiable` is removed; B6 has
   not shipped, so no consumer reads it).
2. `BOM_CANNOT_PROVE` gains `external_commitment` ("That the chain row was committed outside this deployment: this
   BOM is chain_signed and has no anchor.") and `superseded_snapshot` ("What the snapshot this one supersedes held:
   only its id is named, and it is not in the bundle."), appended in that order, with `BOM_CANNOT_PROVE_COPY` entries.
3. `BOM_VERIFY_INVALID_REASONS` gains `v2_receipt_before_boundary`; the refinement that keeps v1 reasons off a v2
   receipt also keeps this one off a v1 receipt.
4. A pure exported `isUnverifiableByDesign(check, reason, {subject, source, receiptPayloadVersion, recordedFinality,
   version})` holding B4.8's table, and `bomVerifyResponseSchema`'s refinement rewritten to B4.8: the three-step
   outcome; `cannotProve` exactly the fixed list plus the conditional entries, in `BOM_CANNOT_PROVE` order; and no
   section `unverifiable` (replacing "a section is unverifiable only through an unverifiable check it depends on").
5. `contract-b4.test.ts`'s fixtures move from `valid_with_unverifiable` to `valid` or `unverifiable` accordingly.

### Owner items from the review (not decided here)

1. **SPDX mandatory literal properties with no known value** (R3). *Decided 2026-10-10: collect (OWNER DECISION 13,
   amendment R51, slice B9).* The options as they were put: (a) the strict default above: no SPDX
   rendering for that snapshot, with the reason recorded; (b) emit the SPDX document without those properties, marked
   `incomplete`, knowing it does not meet the AI profile's cardinality; (c) require the supplier's release time and
   download location as mandatory model-card fields before a model can be approved. Recommended: (a) now, with (c)
   added for models that will be exported as SPDX. Until the owner decides, (a) applies.
2. **Trust root for the release's SBOM identity file in air-gapped installs** (R9): verify the release's existing
   keyless signature offline against a trusted-root file shipped with the release, or an owner-held release key.
   Recommended: the existing signature with the shipped trusted root, so no new key needs custody.
   B7 security review (F7, 2026-10-10): whichever trust root is chosen, the install-time `cosign verify-blob` must pin
   the signing workflow's identity (`.github/workflows/release-ai-bom.yml@refs/heads/main`, a different identity from
   the image signer) and the OIDC issuer, and must also pin `--certificate-github-workflow-sha` to the release commit or
   `--certificate-github-workflow-trigger` to `workflow_run`, so a signature from another run of the same workflow
   file is not accepted.

Owner item 3 (automatic snapshots without a signing key) was decided on 2026-10-10: OWNER DECISION 12 under "Owner decisions".

### Owner decision 13: collect the mandatory SPDX properties (2026-10-10)

R51. **The mandatory SPDX properties are collected, never invented (slice B9).** OWNER DECISION 13 answers owner
    item 1. These rules bind B9 and every later reader of the values.
    - **What is collected.** For a model (a `model_cards` row, the model component of B3 and B5): `releaseTime`,
      `downloadLocation`, and `packageVersion`, which is used only when the card has no `pinned_model_version` (the
      pin stays first, as B5 renders it). For a dataset (a `training_datasets` or `eval_datasets` row, each row one
      dataset version): `builtTime`, `originatedBy`, `releaseTime`, `downloadLocation` and `datasetType`.
      `suppliedBy` (the provider) and `primaryPurpose` (`model`, `data`) already come from recorded columns, as R3
      says. A dataset version is its own row, so a new version starts with no values; nothing is carried over.
    - **Where it is stored.** One append-only table, `ai_bom_spdx_declarations` (migration `0186`). Each row holds one
      property value for exactly one parent (`model_card_id`, `training_dataset_id` or `eval_dataset_id`, each a
      real foreign key with `ON DELETE CASCADE`, as R36 asks of renderings), its source (`supplier_declared` or
      `admin_entered`), the declaring user, and `declared_at`, which a trigger sets to the database clock (M-075). A
      correction is a new row; a `withdrawn` row clears the value. The current value is the newest row for that
      parent and property. UPDATE, DELETE (except the parent's cascade) and TRUNCATE are refused in the database.
    - **Who may write.** Admins only: the routes sit behind the global admin gate and are not in `NON_ADMIN_ROUTES`
      (default-deny). Every write, including a withdrawal, writes an audit row in the same transaction. Reads are
      admin-only too. The read returns the subject's display name for a confirmation screen (a model card as
      "<agent or provider> · <intended use>", a dataset as "<name> v<version>"), passed through the same
      presentation scrub as the model-card views (ADR-0115).
    - **No step-up (checked 2026-10-10).** Comparable evidence-affecting admin writes need none: model card authoring
      and edits, evidence attachment, and training and evaluation dataset writes. In `step-up.ts`, step-up guards
      relaxing a strict setting (`settings_relax`, which includes the BOM settings), approvals, evidence holds,
      break-glass, passkeys, owner changes, identity administration and model-artifact deletion. Declaring a value
      relaxes no setting. Withdrawing one only makes a rendering `not_producible`, the stricter outcome, and the
      table keeps the history. So the SPDX routes require no step-up, like the writes they sit beside. If model card
      edits ever gain a step-up, these routes take the same kind.
    - **Validation, strict.** A time is accepted **only** as `YYYY-MM-DDThh:mm:ssZ`: a real instant, whole seconds,
      UTC with `Z`. That is exactly what is stored and rendered as the `xsd:dateTime`. A minutes-only time, any
      offset (even `+00:00`) and fractional seconds are refused, never normalised (owner, 2026-10-10). A download location follows R47 and #280 (4237493036), the rule B3 and B5 already apply
      to every exported endpoint: an `https` origin (`https://host[:port]`) only. A value with a path, query, fragment
      or userinfo, a non-https scheme, or a non-ASCII host is **refused** at write, never cut down to its origin,
      because cutting would record a value nobody declared. Plain `http` is refused too: B5 never exports it, so a
      stored `http` value could never render (owner accepted https only, 2026-10-10). `packageVersion` and `originatedBy` are bounded plain text,
      refused when they carry a URL, an `@`, control characters or credential-shaped material (the audit scrubber's
      own rules). `datasetType` is one or more values of the SPDX 3.0.1 `DatasetType` vocabulary. The database
      repeats the shape checks in CHECK constraints.
    - **Rendering.** The AI BOM loader reads the current values in the snapshot's own transaction, so they are in the
      signed native body and its basis. The declarations are the **only** source of these properties (owner,
      2026-10-10): the `releaseTime` and `downloadLocation` keys of a model card's `data_claims`, B5's earlier source,
      are retired, so a value can never come from two places. The loader drops those two keys from a card's claims,
      and a record set that still carries one is refused. There is no grandfathering, because the product is not live
      (ADR-0180). A declared `packageVersion` is used only when the card has no `pinned_model_version`. With every mandatory
      value present, SPDX 3.0.1 renders and passes B5's cardinality check, schema and SHACL; with any missing, R3's
      `not_producible` lists exactly the missing names. A dataset with no declared `datasetType` keeps the standard's
      own `noAssertion` value (R3). No setting can relax any of this, because nothing here is a default to relax.
    - **Accepted limits for v1 (owner, 2026-10-10).** The missing names are reported per class
      (`ai_AIPackage.releaseTime`), not per element, as B5 does; the GET route's `undeclared` list shows them per
      record. An agent with no model card has no SPDX rendering, because declarations attach to model cards. Who
      declared a value, when, and from which source stays in the table and the audit trail and is never rendered into
      SPDX or CycloneDX output.
    - **Not in B9.** Requiring these values before a model card can be approved (option (c)) is not adopted; approval
      is unchanged. It is an open follow-up (open question 8).

### Amendments from the B2 build and its review (2026-10-11)

B2 (decision fact capture) is PR #341, with migration 0189. ADR-0191 required an independent review: the first pass
at 74e533e returned fix-then-merge, rechecks were run at 4d9b5ea and e1c45f6, and the final verdict was merge.

1. **One capture point.** Facts and the capture-status marker are written by the shared chained audit writer
   (`appendChainedAuditRows`), inside the decision's own transaction. Every `insert(auditLog)` goes through that
   writer, so all 21 `receiptClass: "decision"` writers are covered. A static scan, which recurses and flags a computed
   `receiptClass`, enforces this. Migration 0189 adds a deferred constraint trigger: a decision audit row cannot commit
   without its marker. A rollback leaves no facts. Decisions made before B2 are not back-filled and read `pre_facts`
   (no grandfathering, ADR-0180).
2. **B2 still emits v1 (R34 confirmed).** `RECEIPT_EMITTER_SUPPORTS_V2` stays false. The v2 payload code ships and is
   tested only through explicit fixtures. With a recorded boundary, the sweep signs v1 rows below it and nothing at
   or above it, and never throws. The boot refusal stays B1's check. The emitter is switched on in the cutover slice
   (R42/R43), together with its admin command, never by a deploy.
3. **"Not recorded" is not "none".** `inputs`, `abacPolicyVersions`, `configVersions` and `modelPolicyRuleIds` are
   nullable. `null` means the path did not record the list, and `[]` means it recorded an empty list. The two
   canonicalise and hash differently. B2 writes `inputs: null`. A path never writes `[]` for a list it did not record.
4. **Policy facts by path (§4).** The MCP tool, MCP protocol and connector paths record the policy epoch and the
   kill-switch state from one locked read in the decision transaction. If the epoch or the kill switch moved after
   evaluation, the call is refused `governance-policy-changed`: nothing is written under the stale epoch, and the
   refusal records its own deny decision row afterwards (`receiptClass: "decision"`, with its facts and marker, and
   `policy: null` because no policy was in force for it; the stale epoch is kept as `decidedPolicyEpoch`, PR #343).
   Every other decision writer
   records `policy` as not captured by path (`not_captured_by_path`, as the contract allows). ABAC, config and rule-id
   versions are not yet recorded on any path.
5. **"Kill switch engaged" means halted.** It is true only when the deployment or the decision's subject is halted.
   `read_only` and `require_approval` are restrictions, not halts, and read as not engaged. Where a refusal is decided
   before the execution posture is read (the indeterminate-config refusal), the kill switch is `null`.
6. **Approved calls bind their approval.** The MCP proxy, connector-call and MCP protocol paths record
   `approvedApprovalId` on the approved call, so B4 can bind the approval row (R5, §4). A queued call binds nothing.
7. **Facts left null by design in B2.** `dataSensitivity` (projects have no such column), the model beyond the agent,
   `refusalCode` and `upstreamStatusClass` (later, through usage events or addenda, R5). Addenda are not B2's scope.
8. **Known limits.**
   - A database superuser can bypass the 0189 trigger with `session_replication_role = replica`, as with every
     existing guard. The deployment's application role must not be a superuser. The CI role is a superuser.
   - Capture costs about 3–10 ms per decision inside the global audit lock. The test pins a ceiling.

### Amendments from the B4 build and its review (2026-10-11)

B4 (Decision BOM assembler, signer, bundle and verifier) is PR #344. It needed no migration. Under ADR-0191 it had an
independent review at 0ea73df (fix-then-merge), and a recheck at 0363543 returned merge.

1. **Erratum to G3.** G3's sentence "no `(table, id)` is bound twice across `facts.rows` and every addendum's `rows`"
   is too broad. It contradicts B4.4's approval row ("every binding is kept; an approval re-bound by an addendum appears
   twice") and vector P11. It now reads: **no `usage_events` or `trace_spans` id is bound twice** across `facts.rows`
   and the addenda. That is the duplicate rule G15 and B4.4 already state. Other tables may be re-bound by an addendum.
2. **R17 ruling.** B5 merged first (#297), so under R17 B4 is the PR that flips `AI_BOM_SNAPSHOTS_RELEASED`. The master
   session ruled that the flip lands in **its own small PR immediately after #344**, reviewed on its own, so that a
   release switch is never buried in a large diff. Until that PR merges, the switch stays false. Both snapshot download
   routes answer 501 `bom_snapshots_not_released` after the role check, which matches R17 literally.
3. **The bundle envelope is canonical.** The B4.1 tar writer is shared (`writeBomTar`). The verifier rebuilds the
   archive from its own entries and requires a byte-exact match. It also requires:
   - exactly one gzip member, with no flags, MTIME 0, and a matching CRC and length;
   - RFC 8785 canonical JSON for every `.json` entry.

   No tar header, padding or order can therefore carry data outside the signed content. That closes the R21 scan gap
   the review found. The gzip XFL and OS bytes and the deflate encoding carry no file data, and B4.1 makes no claim
   about them.
4. **The verifier never throws.** The scan walks iteratively. Costs must match R23 (at most 32 characters, no
   exponent), and are checked before any arithmetic. Every entry point turns an unexpected fault into `invalid` with
   a fixed check: the online route answers 200, and `scripts/verify-bom.mjs` exits 1.
5. **Our own tar reader (an ADR-0176 exception).** The maintained tar libraries merge PAX and GNU long-name headers
   silently when they extract, so they cannot enforce B4.1's exact-bytes envelope. B4.1 also mandates no tar
   dependency. The reader is narrow (B4.1 entries only), and it is re-checked whenever the ecosystem changes.
   `bignumber.js` 11.1.5 (MIT, pinned, listed in `THIRD_PARTY.md`) handles R23 decimal sums.
6. **Export route class.** The five B4 routes are `NON_ADMIN_ROUTES`, and each handler is gated by `bom_export_roles`
   before any data is read. The strict default is admins only. An auditor grant works only while that setting is
   relaxed, and relaxing it goes through B1's audited `PUT /v1/org/settings` with a step-up (ADR-0180). Everyone else
   gets 403 `bom_export_forbidden`.
7. **Vector P25 corrected.** Its actor's SPIFFE trust domain was upper case, which the SPIFFE ID standard does not
   allow. The contract was right. P25 now uses `spiffe://test-only.example/TEST-ONLY-CANARY/...`, and the derived
   N-R13 and N-R14 now fail only on the actor reason. This was a reviewed correction under ADR-0191: the vector was
   wrong, not the verifier. All 33 positive vectors pass.
8. **Follow-ups.**
   - The SPIFFE contract schema is tightened in its own reviewed PR: allow `_` in the host, limit path segments to
     `[A-Za-z0-9._-]`, and refuse `.` and `..` segments.
   - The verifier catch-all logs the fault it caught. A fault that comes from the trust root answers 500, not
     `body_schema`.

### Amendments from the R17 release (2026-10-11)

PR #350 sets `AI_BOM_SNAPSHOTS_RELEASED` to true. Under ADR-0191 it had an independent review at 56623e9
(fix-then-merge) and a recheck at 80b0189 (merge).

1. **Snapshots are released, on demand only.** The snapshot freeze and both download routes are live, behind
   `bom_export_roles` (admins only by default). A download re-runs the stored-snapshot verifier before it signs: the
   body hash, signature, rendering hashes and supersedes chain. Any mismatch fails closed with 500
   `bom_integrity_failure`, and nothing is exported or audited. With no export key the download answers 409, again with
   no audit row.
2. **The R25 sign-off triggers are not wired yet.** R17 says the release enables routes *and* triggers. R25 leaves open
   which subject each sign-off event snapshots, so wiring them is its own slice. Until it lands:
   - `aiBomSnapshotTriggerGate` refuses with 501 `ai_bom_signoff_triggers_not_wired` and captures nothing;
   - the settings help, the strictness registry, the org-settings response (`aiBomSnapshotTriggerPosture`) and the
     posture report (`ai_bom_signoff_triggers: not_wired`) all say snapshots are on demand only;
   - the stored default `sign_off_events` is unchanged, so it takes effect when R25 lands. No setting claims a
     behaviour that doesn't happen (ADR-0180).
3. **Public release publication is off (owner decision, 2026-10-11).** `release-ai-bom.yml` signs our own AI BOM with
   keyless cosign and writes a permanent public Rekor entry. The owner chose to keep it off. It runs only when the code
   switch is on **and** the repo variable `RELEASE_AI_BOM_PUBLISH_APPROVED` is exactly `true`, and that variable is
   unset. GitHub merges variables from the org, repository and environment levels, so the variable must not be set at
   any level until the owner approves publication.
4. **Open for the R25 slice:**
   - map each sign-off event to its subject;
   - name the "server admission" code path;
   - decide which evidence kinds count as "evidence attached";
   - decide where the `snapshot_skipped_no_key` and `snapshot_failed` gap records live.

### Amendments settling R25 (2026-10-11)

These answers settle the four questions left open in item 4 of the R17 amendments. They were checked against main after
#350. The owner had told the master session to "go with your recommendations", so items 9 to 11 are master-set
defaults; the owner can overrule any of them.

1. **Each sign-off event snapshots these subjects. Every hook runs on the approved branch only; a rejection takes no
   snapshot.**

   | Event | Hook | Subjects |
   | --- | --- | --- |
   | Use case approval | `syncUseCaseForInstance`, on its move to `approved` | that use case |
   | Model card approval | `applyModelCardApprovalDecision` | see the model-card subject set below |
   | Evidence attached | MRM card evidence route and red-team run evidence route (both write sites) | same as model card approval |
   | Prompt promotion | `applyPromptPromotionDecision` | `modelConfig.agentId` and the use cases that list that agent |
   | Config promotion | `activateVersion` (promote, activate, rollback), for `agent_system_prompt` and `agent_config` only | the `artifactId` agent and the use cases that list it |
   | Server admission | see item 2 | the install snapshot |
   | Skill admission | skill admission | each builder agent in the skill's `releases`, as `builder_agent` (none if no agent pins the skill) |

   **Model-card subject set.**
   - An agent card snapshots its agent, the use cases whose `intendedAgentIds` include that agent, and the builder
     agents whose `modelAgentId` is that agent.
   - A custom-provider card does the same for every agent that uses that provider.

   **Not sign-offs.** These never trigger a snapshot:
   - direct non-production prompt tag moves;
   - starting a config canary;
   - scanner verdicts;
   - server registration.
2. **The "server admission" code path is the admin clear route**, `POST /v1/servers/:serverId/admission/clear`.
   - It is the only human sign-off on a server.
   - The route currently writes its update and its audit row outside a transaction. This slice wraps both in one.
3. **Every evidence kind counts as "evidence attached"** (`eval_run`, `external`, `engine_scan`).
   - R25 says "evidence attached". The review amendments supersede owner decision 8's earlier wording ("engine-scan
     evidence").
   - R12 puts every evidence kind into the BOM, so any attach changes it.
4. **Gap records are `audit_log` rows; there is no new table.**
   - Rule ids: `ai-bom-snapshot-skipped-no-key` and `ai-bom-snapshot-failed`.
   - Each row's detail carries `{subjectKind, subjectId, trigger, triggeringObjectId, code}`.
   - Posture shows gap counts.
   - Drift lists gaps, including where it now answers 409 because the subject has no snapshot.
5. **Snapshots are taken after commit, through `takeAiBomSnapshot`**, which holds the per-subject lock and writes the
   `ai-bom-snapshot-taken` audit row.
   - `captureAiBomSnapshotInTx` has no lock and no audit row, and is removed.
   - The decide path's single `postCommit` callback becomes a list, so hooks no longer overwrite one another.
6. **A missing key fails closed.**
   - When `sign_off_events` names the event and no snapshot key is configured, the sign-off is refused with 409
     `bom_signing_unavailable` inside its own transaction, so nothing commits.
   - If an admin has relaxed that setting, the sign-off proceeds and writes `ai-bom-snapshot-skipped-no-key` in the same
     transaction.
7. **A snapshot failure after commit does not undo the sign-off.**
   - It writes `ai-bom-snapshot-failed`.
   - The response carries a warning naming the subjects that failed.
8. **Release.**
   - `AI_BOM_SIGNOFF_TRIGGERS_WIRED` becomes true.
   - The 501 gate, the `not_wired` posture and the "on demand only" help text are removed.
   - The stored default `sign_off_events` takes effect.
9. **Crash between commit and snapshot.**
   - The triggering audit row's detail records the snapshots it is owed (`aiBomSnapshotsDue`: subject kind and id).
   - Posture reports any snapshot that was owed but has neither an `ai-bom-snapshot-taken` row nor a gap row, so a lost
     snapshot is visible and not silent.
   - There is no outbox table. A durable retry is revisited if posture shows this happening.
10. **Fan-out cap.**
    - One sign-off snapshots at most 100 subjects, one after another.
    - Past the cap, the sign-off still stands. Each remaining subject gets an `ai-bom-snapshot-failed` row with code
      `fanout_exceeded`, so an admin can take them on demand.
    - The cap is a constant, not a setting.
11. **Changes that stay drift-only.** These are not sign-offs under R25, so they take no snapshot:
    - evidence detach;
    - card revocation;
    - an approved use case whose agents' BOMs change through flows.

    Drift reports them. Whether revocation should snapshot is left as an open follow-up.

#### As built, and the owner's key decision (PR #352, 2026-10-11)

PR #352 implements items 1 to 11. Under ADR-0191 it had an independent review at 400a789 (fix, then merge), and its
fixes were rechecked. These are the details the build settled:

12. **Owner decision: the installer generates the receipt signing key.**
    - Without a key, every sign-off is refused (item 6), and a fresh install has no key. So the installer and first boot
      create one, stored like the other install secrets, and posture shows it as `install-generated`.
    - An admin can switch to a key they manage later.
    - A hardware-backed (HSM) key stays a separate owner decision (ADR-0183).
    - This is its own slice, built right after #352. Until it lands, an install must configure a key before anything
      can be approved.

    Test, e2e, Kong-harness and demo environments create a throwaway, test-only key. No key material is committed.
13. **A missing or unusable key is refused before a workflow transition commits.**
    - The workflow artifact and advance routes check inside their transaction, once the event is applied, whether the
      transition would approve a use case. If it would and no key is usable, they answer 409, and the transition, the
      artifact and any git effect all roll back.
    - An instance that completes later, through an executor stage, is not covered by that check.
      - There the use-case sync runs in its own transaction and refuses. The vendor sync still runs, and the response
        carries `useCaseSignoffWarning`.
      - The use case is left at `proposed` or `under_review` while its instance is completed. A completed instance
        cannot be advanced, so **nothing recovers it today**. This fails closed: nothing is approved without a snapshot.
      - **Recovery (PR #355):** an admin re-syncs the use case with `POST /v1/use-cases/:useCaseId/resync`, from the
        Re-sync action on the Posture page.
        - The route requires an admin and an `approval_decide` step-up, and refuses the bootstrap credential.
        - It runs the same key check and post-commit snapshot as any other sign-off.
        - The decision keeps the original decider and decision time. The decider is chosen in this order:
          1. **The approver,** when this round was let through by a sign-off. That is the approved or consumed
             approval in the newest request batch for the granting stage; the gate and the round are fixed by audit
             `seq`.
          2. **Otherwise, the person whose request committed the completing transition**, as the kernel records it
             on that `workflow_events` row. Examples: the submitter of the artifact, or the user who reported the
             check that let the executor finish.
          3. **A pure system completion** (no event actor) is refused with `no_decider_record`. It is never credited
             to the initiator.

          The re-syncing admin is recorded separately, in the `use-case-resynced` row. Every refusal after the admin
          check writes a `use-case-resync-refused` row.
        - The approval's lifetime runs from the original decision, so a long-stranded use case can come back already
          expired. The response reports this as `approvedUntil` and `approvalExpired`, and recertification then
          applies.
        - It refuses a use case edited after its instance completed (`use_case_edited_after_completion`). Edits and
          completion are ordered by audit `seq`, which is commit order. PATCH also refuses such an edit
          (`use_case_locked_instance_completed`).
        - It also refuses, each with its own code, when:
          - the completion record is missing (`no_completion_record`);
          - no decider can be resolved (`no_decider_record`);
          - the approval record is missing (`approval_record_missing`);
          - the EU tier would change under the current ruleset (`eu_tier_changed_since_completion`).
        - It locks the instance and then the use case, the same order the workflow uses.
        - Posture shows `useCases.instanceCompletedNotApproved` (count, sample ids, action).
      - **Prevention (PR #357).** An executor stage whose success would complete the instance, and so approve a
        governed use case, is refused before its external effect when no key is usable. Under the relaxed setting
        nothing changes.
        - **Where the guard runs.**
          - Git, deploy and nested-run stages, and check stages that would start paid evals or engine runs (unless a reported check has already failed), are guarded in the
            executor's claim transaction. The kernel lookahead decides whether the stage would complete the
            instance, and it fails closed on any error except "not executable".
          - Check stages with only reported results are guarded at the claim when every reported check has
            already passed. When a check failed or is still pending, the guard moves to the commit and runs after
            evaluation. A failing check therefore still ends at `blocked_on_check` and is never reported as a key
            problem.
          - A commit-time refusal reaches every caller, the same as a claim-time one.
          - The guard is per stage: in an automated tail, earlier stages (branch, PR) still run, and only the
            completing stage is held.
        - **What a refusal leaves behind.**
          - The instance stays `awaiting_execution`.
          - `lastError` and a `signoffRefused` marker are set.
          - One `workflow:executor-signoff-refused` audit row is written.
          - Routes answer `executorRefusal`. `/advance` answers 409, or 503 for an unusable key, when the held stage
            was its only action. Decide answers `executionWarning`.
          - Recovery is `/advance` or the same request. An Idempotency-Key replay only reports the standing
            refusal.
          - The engine hand-off stays unnotified, and the sweep retries at most once every 10 minutes, for the refused stage only. A malformed marker is treated as no back-off.
        - **Mirrored at once.** An approval's post-commit completion, a nested run's completion, an engine
          re-evaluation, an intake completing at start, and a vendor assessment completing at start now update the
          use case or vendor immediately.
        - **Still possible.** A key lost between a passed claim-time guard and the stage's commit can still strand a
          use case. The re-sync above recovers it. A second guard at commit for git and deploy stages was not added,
          because it would have to roll back the record of an external effect that has already happened.
      - The deploy-override, `/recheck` and `/checks` routes now sync the use case as well (PR #355). Deploy-override
        also checks the key inside its transaction.
14. **Bulk and chat decisions refuse one item at a time.** A refused item is reported and audited as refused, and the
    rest of the batch carries on.
15. **A configured key that cannot be used** is refused with 503 `receipt_signing_key_invalid`. Under the relaxed
    setting it is skipped and recorded with that code.
16. **Unversioned agent edits are not config promotions.**
    - A `PATCH /v1/agents/:id` on an agent with no stored `agent_config` version writes the row directly and never
      reaches `activateVersion`, so it owes no snapshot. Drift reports the change.
    - Once an agent has a stored version, every edit mints and activates a new version and is a sign-off.
    - Making version-less agents versioned on first edit is an open follow-up.
17. **Migration 0192** adds four partial indexes on `audit_log`, so the posture and drift snapshot-gap queries stay
    bounded:
    - sign-off id, subject kind and subject id, over the three snapshot rule ids;
    - subject kind, subject id and `at`, over the two gap rule ids;
    - `at`, over rows that owe snapshots;
    - rule id and `at`, over the three snapshot rule ids.

    Posture's lookup of what each sign-off owed is also bounded by the triggering row's time.
18. **Known costs, accepted for now.**
    - Snapshots run one after another in the request after commit, up to the 100-subject cap.
    - Use cases in any status, retired and rejected included, are snapshotted when they list an affected agent.

    Both are revisited if posture or latency shows a problem.
19. **The install-generated receipt key as built (PR #353).**
    - **Where the key lives.** First boot and `install.sh` generate an Ed25519 key in `<REGULAIT_INSTALL_SECRETS_DIR>/receipt-signing-key.pem`, which is the `install_secrets` Docker volume.
    - **How it is created.** Generation is create-exclusive (a temp file opened with `wx`, fsynced, then `link()`, then a directory fsync). It never overwrites an existing key. The temp link is removed right after `link()`, and a stale temp file older than 60 seconds is swept.
    - **Checks at load.** The file is opened with `O_NOFOLLOW` and checked on the handle: it must be a regular file, have mode 0600 or stricter, be owned by the gateway's user, and have exactly one link. Its directory must also be owned by the gateway's user and give no group or other access. Native Windows skips the mode and owner checks. INSTALL.md carries the full rules.
    - **Precedence.** Operator variables always win.
    - **Key id.** The key id is derived from the public key, so a key lost with its volume is replaced under a new id. The old public key stays in `receipt_signing_keys`, so old receipts still verify.
    - **Install-time check.** The installer and boot load the key exactly as a signer does. An unusable key makes `install.sh` fail; it is not reported as ok.
    - **Audit.** Every newly registered key (install-generated or operator) writes one `receipt-signing-key-registered` audit row. It is written in the same transaction as the key's insert into `receipt_signing_keys`, and holds the key id, SPKI fingerprint and source, never key material.
    - **Decision BOM routes.** An unusable key now answers 503 `receipt_signing_key_invalid` there, as on the AI BOM routes, rather than 409 `bom_signing_unavailable`. The no-key 409 text names both key sources.
    - **Posture.** Posture and receipt status report the key as `install_generated`, `operator_managed`, `missing` or `invalid`. They never block anything.
    - **Not built: key retirement.** Nothing sets `retired_at` yet. The interim procedure in BACKUP_RESTORE.md is for verifiers to drop the old public key. An audited retire action is an open follow-up slice.

## Further design review happens at slice level

From the seventh review round on, this ADR is complete as a design record. Later design findings are not added here
as further amendments. They are recorded as entry conditions on the B1–B8 slice PR that owns them, and each slice PR
gets its own review against this ADR and those conditions. An amendment is added here only when a finding contradicts
an accepted decision or needs an owner choice.

### Entry conditions from review rounds 8–10


- **B3** (4237322637): the agent's active and canary system-prompt config versions are components, each with its id,
  version and content digest only, never the prompt text.
- **B1, B3** (4237322632): snapshot `version` is allocated under a per-subject lock, as R35 does for addenda.
- **B1, B2** (4237322635): every receipt-eligible decision persists a receipt-bound capture-status marker in its own
  transaction, including `capture_off` when capture is off, so the receipt never infers the status later.
- **B1, B4** (4237322627): decision-scoped rows (facts, addenda, addendum signatures, Decision BOMs, their renderings)
  share one `expires_at` computed from the decision's audit timestamp, and R16's prune uses it.
- **B4** (4237322624, see R39): the decision row's content binding stays `unverifiable` unless a commitment over only
  the permitted projection is defined; no raw preimage is ever exported.
- **B1, B4** (4237344247): Decision BOM assembly and version allocation lock a row that exists for every decision:
  the round-8 capture-status marker row (`SELECT … FOR UPDATE`), or, for a decision older than that marker, an
  advisory lock keyed by the audit id. Two concurrent first requests then return the same frozen BOM.
- **B3** (4237344238): `model_cards.data_claims` is an arbitrary record, so the loader projects it to a typed safe
  shape before signing: allowlisted keys only, scalar strings (length-capped), numbers and booleans; any nested
  object or array, or unknown key, is refused, never copied.
- **B2** (4237346656): fact and capture-status capture sit behind one shared, transaction-aware audit writer, used by
  every `receiptClass: "decision"` writer. B2 lists them all: at least the governed paths above plus
  `mcp-protocol.ts`, `workbench.ts`, `playground.ts`, `compiled-egress.ts`, `connection-egress.ts`, `engine-runs.ts`,
  `redteam.ts` and `compat-core.ts`, and any others a grep finds. A test fails on any decision writer that bypasses
  the shared writer.
- **B3** (4237346650): the per-subject lock is taken before the repeatable-read capture and held through the snapshot
  insert, so an older capture can never take the next version after a newer one (one transaction, R50).
- **B5** (4237371312): every `dataset_DatasetPackage` gets the same explicit mandatory-property check as `AIPackage`
  (R3; including `builtTime`, `originatedBy`, `releaseTime`, `downloadLocation`, `primaryPurpose`, `datasetType`) and
  the same `not_producible` fallback, never a placeholder.
- **B3** (4237376660): a scan whose `engine_run_id` is null (`ON DELETE SET NULL`) gets an explicit unknown assessor
  and is in the `incomplete` composition; no engine name, version or image digest is invented for it.
- **Moot under OWNER DECISION 12** (fail closed, no queue): the queued-path conditions from 4237322631, 4237344250,
  4237346647, 4237346653, 4237346644 and 4237346659 (request idempotency, binding decisions to a request, fulfilment
  tombstones, full-field capture, terminal outcomes, outage-time binding) were removed.

## Open questions

1. **Receipt payload v2.** ADR-0188 decision 9 adds sponsor, actor chain and grant id to receipts; this ADR adds
   `factsHash`. *Settled (2026-10-10):* one `regulait.receipt.v2` carries both, so receipts never go through a v3. The
   payload is defined in `packages/shared/src/batch4.ts` and its schema enforced by the verifier in
   `packages/shared/src/receipts/verify.ts` (B1, #283), as amendments R34, R42 and R43 and B1's slice row describe.
   Still pending, as a rollout gate rather than an open question: **emission**. Nothing emits v2 until the recorded
   cutover of R34/R42, after B2 and ADR-0188 S4 and the drained rollout of R43 (never with a null `factsHash` except
   `capture_off`). Verifier support does not mean the cutover has happened.
2. **Suite gating.** CLAUDE.md requires checking the suite capability map before building what another module may own
   (evidence export, AI inventory). The suite documents are not reachable from this session. Proposed: the suite agent
   confirms RegulAIt owns PF-09 for its own gateway before B1.
3. **Workflow-stage and use-case sign-off decisions.** Should ADR-0182 decision records and workflow stage approvals
   also get Decision BOMs in v1, or only receipt-eligible governed calls and approvals? Proposed: governed calls and
   approvals in v1; the others next, as new `decision.kind` values.
4. **Properties namespace.** Our `regulait:` CycloneDX property names could be registered in the CycloneDX property
   taxonomy so consumers can rely on them. Proposed: register once B3's names are stable.
5. **EU AI Act Annex IV mapping.** Whether an AI BOM snapshot should be offered as part of the technical documentation
   export of a high-risk use case. Not decided here.
6. **OWASP AIBOM field guidance.** Resolved by spike B0 (R12 §6, on PR #265, branch `b6-bom-b0`): the field registry
   was read and its additions are amendment 8 above. The OWASP project page returned 404 and was not read; B3
   re-checks it if it comes back. Nothing further is open here.
7. **The argument digest coverage** (Context): if B2 finds receipt-eligible paths that never compute
   `argumentsDigest`, those paths record `not_recorded` until a follow-up computes it.
8. **Approval gate for the SPDX properties (R51, open follow-up).** Should a model card that will be exported as SPDX
   need its declared `releaseTime`, `downloadLocation` and (without a pin) `packageVersion` before it can be approved
   (owner item 1's option (c))? Slice B9 adds no gate; approval is unchanged.

## Consequences

- PF-09 becomes demonstrable: one signed, offline-verifiable document per governed decision, and a standards-format AI
  BOM per use case, agent and install, with honest `not_recorded` and `incomplete` markers where we lack data.
- Every governed decision writes one more row in its transaction (`decision_facts`). B2 measures the cost; it does not
  get a cache or a deferred writer, because a deferred writer is what would let facts drift from the decision.
- ADR-0188's actor chain becomes visible to auditors through the Decision BOM, which meets PF-02's acceptance line
  for BOMs. Decisions made before the ADR-0188 boundary say so.
- We take on a narrow ADR-0176 §4 exception (our own CycloneDX and SPDX emitters, validated against the official
  schemas) until a maintained library models the ML-BOM fields; B0 and each library upgrade re-check it.
- Receipts move to a v2 payload once (open question 1); the verifier keeps accepting v1 receipts.
- The audit and receipt keys gain one more use; HSM-backed keys stay owner-gated with HSM/FIPS (ADR-0183).
- Not decided here: in-toto/DSSE views (until asked), A2A agent cards in the AI BOM (after PF-02's A2A work),
  transparency-log entries for BOMs, and any production designation (standing guardrail).

## As built — 2026-10-12: the use-case re-sync records step-up refusals, not prompts

`POST /v1/use-cases/:id/resync` no longer records the ordinary step-up prompt as a `use-case-resync-refused` row
with the code `step_up_<status>`. A prompt is sent and not recorded, as on every other protected route. A refusal
nobody can answer (an API key or the bootstrap credential, no method enrolled) is recorded under the body's own code
(`step_up_required` with `credentialKind`, or `step_up_unavailable`). See ADR-0186, As built 2026-10-12.

## B8 as built — 2026-10-16: verification runbooks

Slice B8 (rollout table; R43's drain step) ships two runbooks and three small CLIs. No migration. One product change
came from the review (H1 below).

- **[docs/ops/BOM_VERIFICATION.md](../../docs/ops/BOM_VERIFICATION.md)**, for the auditor and the customer operator,
  air-gapped and BYOC (§6, §10, R19). Part A has the auditor prepare a verifier kit on their own connected staging machine (a built
  checkout, and a wheelhouse for `spdx3-validate` that the auditor downloads from PyPI against our hash lock; we
  provide the lock and the instructions, never the wheels, so nothing under amendment 6's CI-only licence admission
  is redistributed by us). Part B verifies on the air-gapped machine: install the
  SPDX validator from the wheelhouse; prove the toolchain on specification vectors (each must give the outcome the
  vector expects; of the 31 positives the offline script can express, 24 are `VALID` and 7 `UNVERIFIABLE`, and every
  negative is `INVALID` with its named check and reason) before trusting it; check the
  keys received against the auditor's out-of-band trust record by script; check the envelope with `verify-export-bundle.sh` and the body, receipt,
  chain and renderings with `verify-bom.mjs`; then validate the CycloneDX and SPDX renderings against the bundled
  official schemas and SPDX SHACL. Part C lists the operator's side (keys, `GET /v1/exports/signing-key`,
  `GET /v1/receipts/export`, the bundle routes, `POST /v1/boms/verify` as a convenience only).
- **[docs/ops/RECEIPT_V2_CUTOVER.md](../../docs/ops/RECEIPT_V2_CUTOVER.md)**, R43's drain of old replicas before the receipt
  v2 cutover. It states the required steps and why, but holds **no cutover or drain command**: the receipt v2
  cutover is not built (`RECEIPT_EMITTER_SUPPORTS_V2` is `false`), and the slice that builds it must execute and
  write those commands (M-041). It does show, executed, what an auditor sees from a stray v1 receipt after the
  boundary (vector N-R12: `receipt_facts_binding` `invalid` `v1_receipt_after_boundary`).
- **`scripts/bom-vector-bundle.mjs`** writes one B4 vector (`packages/shared/test-vectors/decision-bom/b4-vectors.json`)
  as a real archive through the product's `writeBomTar`, refusing unless the tar is the vector's pinned `tarSha256`,
  plus its TEST-ONLY trust root files. It is the known-answer self-test of an auditor's kit. It refuses, writing
  nothing, any vector the offline script cannot express exactly (non-file entries; the online vectors P20, P21,
  N-M02 and N-M05; an export keyring fingerprint that is not its key's; N-M04's export key id named twice; a trust
  root with no boundary), and a CI test sweeps all 141 vectors: each is refused or gives its expected outcome and
  every check and reason the vector names.
- **`scripts/bom-trust-check.mjs`** compares the keys an auditor is sent (export `.pub` files, a receipt keyring and
  its boundary) with the auditor's trust record by exact string, printing `MATCH` or `NOT IN RECORD` and exiting
  non-zero on any difference.
- **`scripts/validate-bom-rendering.mjs`** validates a rendering file against the schemas `@regulait/shared` already
  compiles (CycloneDX 1.7 and 1.6, SPDX 3.0.1) with a stated format. It also requires `bomFormat` and `specVersion`
  to match the stated CycloneDX version, because the bundled 1.6 schema alone accepts a 1.7 document (executed), and
  refuses a file over the archive cap (`BOM_ARCHIVE_MAX_TAR_BYTES`) without reading it.
- **Review H1, fail-open fixed in the product verifier.** `GET /v1/receipts/keys` carries no receipt v2 boundary, and
  `verify-bom.mjs` read a keyring without one as "no cutover", so an N-R12 bundle (a v1 receipt at the boundary)
  came out `VALID`. Now an absent boundary is never defaulted: `verify-bom.mjs` refuses (exit 2) a keyring without
  `receiptV2FromAuditSeq`, and pinned receipt fingerprints without `--receipt-v2-from`; and `verifyBomBundle`,
  `verifyStoredDecisionBom` and `verifyStoredAiBom` throw a `TypeError` for a trust boundary that is not `null` or a
  positive audit seq. An explicit `null` still means "no cutover recorded". No vector's expected outcome changed.
  After the recheck, `--receipt-v2-from` no longer overrides a boundary the keyring states: a different value is a
  conflict (exit 2), so the flag cannot turn a recorded boundary back into "none"; and the keyring and the bundle
  are read with size caps, a malformed keyring answering exit 2 without echoing its content.
- **Review M2, the trust record.** The trust root is no longer whatever keyring arrives: the export and receipt key
  fingerprints and the boundary are recorded out of band once (key generation or first engagement), every later
  keyring is checked against that record by script, and a key not in it needs a separate attestation.
- **Open source first (ADR-0176).** Searched: the repo already has the verifiers (`verify-bom.mjs`,
  `verify-export-bundle.sh` on stock `openssl`), the pinned Ajv schemas, the product's B4.1 tar writer and the
  `spdx3-validate` offline driver; both CLIs are thin wrappers over that code, with no new dependency. A standalone
  CycloneDX validator binary was considered and not taken: it would add a second, separately pinned toolchain to an
  air-gapped kit, and would not validate with the schema files the product validated with at snapshot time.

**Executed (2026-10-16, on this PR's tree based on `6b35301`; Node 22.22.2, CPython 3.11.15, OpenSSL 3.0.13).** Every
fenced command in both runbooks was extracted and re-run verbatim after the review fixes, Part A (online by design)
on the build machine and Part B and the N-R12 check inside `unshare --net`: the kit build; the wheelhouse download
and its offline install; vectors P01 (Decision BOM) and A02 (AI BOM with CycloneDX 1.7) `VALID`, NA01 and N-R12
`INVALID`; the trust-record check (`MATCH`, and `MISMATCH` plus the verifier's refusal for a keyring with no
boundary); the envelope check; `verify-bom.mjs` text and JSON reports and its refusal without a trust root; the
unpack gated on both checks; the rendering hash cross-check; CycloneDX 1.7 schema validation; SPDX
schema and SHACL validation of the product's B5 fixture renderings. Also run while building (not as runbook blocks):
A01, A03, N-M01 and N-B12 through `verify-bom.mjs`, the pinned-fingerprint trust form, the 1.7-stated-as-1.6
refusal, the SHACL negative control failing as required, and `--require-offline` refusing on a connected machine
(exit 3). The two CLIs have tests (`scripts/*.test.mjs`, run by CI's `vitest run --dir scripts`).

**Pending, not executed (listed in the runbooks without commands):** verification of bundles exported by a running
deployment, including a `regulait.decision-bom.v2` body and AI BOMs in every format; an anchored Decision BOM with an
RFC 3161 token under `--tsa-trust` (no vector carries one, no internal TSA was available); an SPDX file from a real
bundle; moving a packed kit to a separate air-gapped machine; the out-of-band trust record and key attestation in a real
engagement; Python 3.12 or later (its `venv` bundles no
`setuptools`, which the offline `halo` build needs); offline verification of the release's own AI BOM (B7; its
air-gapped trust root is owner item 2); and the whole receipt v2 cutover with the replica drain.

**B8 follow-ups (2026-10-17).** The two runbooks are linked from `docs/deployment/INSTALL.md` (already on main when
checked). `scripts/release-ai-bom.test.mjs` sets an explicit 60 s timeout per case, like the other `scripts/bom-*`
CLI tests: each case spawns processes, and the gate's near-miss case takes about 3 s alone, too close to vitest's
default 5 s under CI's parallel sweep. The prebuilt `halo` wheel is **not taken**: no pinned Python 3 wheel of
`halo` 0.0.31 exists from its publisher (only a `py2` wheel, which pip on CPython 3 never selects, and the sdist), and
`spdx3-validate` 0.0.7 needs `halo>=0.0.31`. So `--no-build-isolation` and the Python 3.11 `setuptools` dependency
stay; the reason is written in `BOM_VERIFICATION.md`.

## As built — 2026-10-17: `validateCycloneDx` and the declared spec version (SEC-DEFAULTS re-check)

Verified on main, no change in this batch: `validateCycloneDx(doc, "1.6")` refuses a document whose `specVersion` is
not `"1.6"` (the official schemas type the field as any string, so a 1.7 document could pass the 1.6 schema). Added in
commit `c9a2fb8` with its test.


## As built — 2026-11-29: `@cyclonedx/cyclonedx-library` 10.3.0 → 10.5.1, and what changes in the evidence

The bump changes one value in newly written AI BOM bodies and nothing in the evidence format. The B4.9 G12 worked
example above is kept as written: it records what `buildAiBom` wrote on its day, and its stated lengths and SHA-256
values stay true.

What was compared (the 10.3.0 and 10.5.1 npm tarballs, and `buildAiBom` on the worked example's inputs under each):

- **`res/` is byte-identical.** `diff -r` of the two `res/` trees finds no difference, so the CycloneDX 1.7 and 1.6
  schemas, the `spdx`, `jsf-0.82` and `cryptography-defs` sub-schemas, and the SPDX licence list behind
  `isSpdxLicenceId` (3.29.0) are unchanged. Validation and the SPDX licence mapping behave as before.
- **The renderings are byte-identical.** The A01 CycloneDX 1.7 rendering is the worked example's bytes (849 bytes,
  SHA-256 `6d6c7a76…b2c2`), and the SPDX 3.0.1 entry is unchanged.
- **One token changes in the native body.** Each CycloneDX rendering's `validator` is read from the installed library
  (`cycloneDxValidatorId`), so it now reads `ajv 8.20.0 ajv-formats 3.0.1 cyclonedx-library 10.5.1
  bom-1.7.SNAPSHOT.schema.json`. This is the field doing its job: it records which validator checked the rendering.
  The contract types it as a free string (1 to 256 characters), the verifier does not compare it with the installed
  version, and `v` stays `regulait.ai-bom.v1`. No format version is needed.
- **The other differences are the drift already recorded in the test:** the empty `spdxFields` (B9) and ADR-0190 I8
  execution lists, which postdate the example.
- **The library code that changed is code we do not run:** its optional-feature loading, its JSON and XML serializers
  and its own validators. We use only `res/` and, in one test, `Models`.

Consequences:

- Existing AI BOM rows and `bom_renderings` rows keep `cyclonedx-library 10.3.0` and are never rewritten. They verify as
  before, since the verifier checks hashes and signatures, not the validator text. Rows written after the bump carry
  `10.5.1`. A new snapshot of unchanged records differs from the previous one only in that token.
- `b4-verifier.test.ts` maps the installed version back to the example's `10.3.0` in each CycloneDX `validator` before
  comparing. It first requires the installed version to be present, so any other difference still fails.
- `ai-bom.test.ts` now pins the SHA-256 of the five schema files the validator reads. A later bump that changes a
  schema fails there and gets this same review before its evidence changes.
- ADR-0176 §4 re-check for 10.5.1: the library's `Component` still has no `modelCard` or `data`, and `Bom` has no
  `declarations` or `compositions` (the runtime re-check test passes), so the exception stands.
