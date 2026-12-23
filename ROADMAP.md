# Threat2Risk — development roadmap

## Product goal

Build a working GRC prototype that turns threat intelligence into organization-specific risk assessments and proposes changes to an existing risk register. Every proposed finding should trace back to source evidence, relevant assets, existing controls and an analyst's risk decision.

The demonstration uses **WurstCase Robotics GmbH**, a fictional German manufacturer of commercial food-processing machinery, with cloud, corporate IT and industrial systems. All company records and assessment results in the demonstration are synthetic. Initial company records and evaluation scenarios are in `demo/company.json` and `demo/scenarios.json`.

Development advances through phase completion criteria and validated deliverables. The finished project is a reusable local application, a documented case study and a portfolio repository.

## Architecture and project boundaries

| Component | Initial implementation |
| --- | --- |
| Document ingestion | Python and Poppler for searchable PDFs, with page-level provenance |
| Knowledge retrieval | SQLite FTS5 with source metadata and an optional later semantic retrieval adapter |
| Assessment data | Typed Python models and SQLite |
| Risk methodology | Configurable likelihood and impact matrix, existing-control evidence and analyst review |
| Interface | Streamlit application and CLI |
| AI integration | Repository instructions in `AGENTS.md`, documented CLI commands and structured JSON inputs and outputs |
| Outputs | Excel risk register and treatment plan, Markdown executive report |
| Evaluation | Synthetic scenarios with expected outcomes and source-verification checks |

The local application and CLI share the same assessment logic. An AI coding assistant with repository and terminal access can follow `AGENTS.md`, retrieve relevant passages and propose structured observations and risk changes through the CLI. The application validates references, calculates risk scores, records review decisions and exports reports. A repeatable demonstration runs using prepared synthetic observations.

### Data and repository layout

```text
local-workspace/
  private-source-documents/         # User-configured source collection
  Threat2Risk/                      # Standalone portfolio repository
    ROADMAP.md
    README.md
    AGENTS.md                        # Workflow instructions for AI coding assistants
    src/threat2risk/
    demo/                            # Public synthetic company and threat fixtures
    docs/                            # Methodology, architecture, reference links
    tests/                           # Assessment and retrieval regression checks
    local_data/                      # Ignored PDFs, index, private company assessments
    outputs/                         # Ignored generated assessment files
```

PDF collections remain in their original locations. Users configure a source directory for direct ingestion or import approved documents into `local_data/`. Private PDFs, extracted text, indexes, organizational records, exports, credentials and local configuration are excluded from Git. Public demonstration fixtures and reports are authored synthetic material. Official sources may be linked or bundled when their applicable terms permit redistribution. Public files, reports, logs and screenshots use generic paths and fictional company information; personal information and device-identifying details are excluded. Inspect candidate files, output content and commit metadata for the owner’s review. The repository owner performs all Git commits and pushes; coding assistants leave their changes uncommitted.

### Source roles

| Source | Role in the assessment |
| --- | --- |
| CrowdStrike threat reports | Threat observations and attacker behavior |
| Dragos OT cybersecurity report | Threat context for industrial environments |
| CISSP notes (especially security and risk management) | Practitioner guidance for risk and control analysis |
| AAISM reference notes | Guidance for AI-related risks and safeguards |
| MITRE ATT&CK | Technique identifiers and supporting mappings |
| NIST CSF 2.0 official PDF and structured Core | Selected cybersecurity outcomes and control recommendations |
| Synthetic company assets, controls and evidence | Basis for organization-specific exposure, impact and current risk |

Start with a small selection of the existing PDFs and official machine-readable NIST content. Record the publisher, document title, edition/date, source type, document ID, page or section, and retrieval excerpt. Treat training notes as guidance and official framework outcomes as the assessment reference. See the [official CSF 2.0 publication](https://doi.org/10.6028/NIST.CSWP.29), [NIST reference tool](https://csrc.nist.gov/Projects/cybersecurity-framework/Filters) and [MITRE ATT&CK](https://attack.mitre.org/).

## Core assessment workflow

### Phase 0 — Set up the project

**Goal:** A clean, reproducible workspace with a clear public/private data boundary.

- Establish the standalone Python project and `.gitignore`.
- Confirm the runtime, dependency versions and local source directory configuration.
- Create the demo, documentation, source, test and ignored data directories.
- Record the selected frameworks and their versions.

**Completion check:** The project starts in a fresh virtual environment, and private PDF paths, extracted content, indexes and credentials are excluded from Git.

### Phase 1 — GRC methodology and synthetic company

**Goal:** Create the organizational context required for meaningful risk decisions.

- Define WurstCase Robotics' business processes, risk appetite and impact criteria.
- Create approximately 8 assets, 10 controls, 8 evidence records and 6 baseline risks.
- Capture asset owner, service criticality, exposure, security dependencies and applicable controls.
- Define a 5 × 5 ordinal matrix with documented likelihood and business-impact criteria. Record inherent, current and target risk separately, along with rationale and evidence quality.
- Seed a few illustrative high-impact scenarios, including identity compromise, ransomware and industrial network exposure.

**Completion check:** A reviewer can inspect the complete baseline and understand the rationale for each synthetic risk rating.

### Phase 2 — Document ingestion and retrieval

**Goal:** Search private GRC documents and return verifiable evidence.

- Ingest selected searchable PDFs page by page and load selected NIST CSF Core outcomes.
- Store a document fingerprint, title, source type, page number and searchable text.
- Implement searchable citations and filters by document type, date and title.
- Handle unusable text extraction with a clear ingestion status.
- Include public synthetic source passages for the standalone demonstration.

**Completion check:** A search for identity compromise returns the correct source passage, document and page. Re-ingesting an unchanged document avoids duplicate records, and unsupported searches return an empty result.

### Phase 3 — Threat-to-risk engine

**Goal:** Generate evidence-linked draft risks and reassess existing risks.

- Define a threat observation schema with source reference, threat behavior, affected technology, and optional ATT&CK technique.
- Link a threat observation to company assets, related controls, evidence and potential business consequences.
- Validate all cited document and control identifiers against the loaded data.
- Calculate proposed risk ratings using the configured matrix and documented analyst inputs. An absent control assessment remains unknown until reviewed.
- Match candidate risks to existing risk records and classify proposals as new, updated, unchanged or requiring review.
- Preserve the original baseline and record each proposed change with its cause, evidence and review status.

**Completion check:** Given a synthetic credential-compromise observation and incomplete MFA coverage, the engine proposes an organization-specific risk with rationale, cited evidence and a treatment action. Duplicate observations link back to the existing risk, and unsupported claims are flagged for review.

## Product experience and portfolio deliverables

### Phase 4 — Dashboard and analyst workflow

**Goal:** Make the assessment process usable by a GRC professional.

- Create dashboard views for company profile, threat documents, risk changes, and risk treatment actions.
- Show original vs proposed risk ratings, a heatmap, prioritization and evidence citations.
- Allow an analyst to review a proposed risk, edit rationale and ratings, and accept or reject the draft.
- Preserve a simple history of changes and analyst decisions.

**Completion check:** A user can load the demo, review a proposed risk change, inspect its source, and save a review decision through the interface.

### Phase 5 — AI-ready repository and CLI workflow

**Goal:** Let a user clone the repository, open it in a coding assistant with terminal access, and run a GRC assessment using natural-language instructions.

- Document CLI commands around the core Python services for ingesting documents, searching evidence, reading company context and the risk register, proposing risk assessments, comparing risks and exporting reports.
- Accept structured JSON inputs and return machine-readable results with evidence references. Provide sample input files, helpful command descriptions and clear validation errors.
- Write `AGENTS.md` to explain the assessment workflow, risk methodology, document sources, input schemas, privacy boundaries and analyst review requirements.
- Provide local setup instructions and representative natural-language prompts in the README. Ensure the demo runs with the repository's own fixtures, without an external model API key.
- Run the end-to-end CLI workflow and verify that the dashboard displays its draft assessment results. Use the documented workflow from a coding assistant where available.

**Completion check:** A user or coding assistant following the repository instructions can retrieve evidence and company context, submit a structured draft risk assessment, compare the proposed register changes and export a report. The draft state is visible in the dashboard for human review.

### Phase 6 — Reporting and scenario validation

**Goal:** Refine the initial Phase 5 report exports into useful management outputs and demonstrate how the methodology behaves across evaluation cases.

- Export a risk register and treatment plan to an Excel workbook with source references, owners, scores, priorities and status.
- Generate a Markdown executive briefing summarizing proposed changes, assumptions and unresolved issues.
- Record a baseline and reassessment comparison for the fictional company.
- Run representative scenarios from the evaluation table below and document expected versus observed results.

**Completion check:** The generated files open successfully, scores agree with the database, and each material finding has traceable evidence or a documented uncertainty.

### Phase 7 — Portfolio packaging

**Goal:** Make the project easy to understand, install and demonstrate.

- Complete the README with the product problem, features, quickstart, input templates, AI assistant instructions and sample CLI commands.
- Create an architecture diagram, dashboard screenshots and a final synthetic case study walkthrough. Deliver a two-minute silent demonstration using actual application recordings and captions.
- Include risk scoring methodology, source roles, limitations and evaluation results.
- Package a redacted, synthetic sample output so reviewers can understand the tool before installing it.
- Confirm the repository contains the intended files and excludes private material.

**Completion check:** A reviewer can clone the project, run the supplied demonstration from documented commands, see risk register changes, and understand how to import their own documents.

## Risk reassessment evaluation cases

| Scenario | Expected behavior |
| --- | --- |
| New credential-compromise threat with an exposed identity system | Propose a relevant risk with an evidence link and rationale |
| Fresh report relates to an existing ransomware risk | Link to that risk and propose reassessment, retaining the original baseline |
| Repeated observation from the same source | Avoid a duplicate risk record |
| Threat concerns technology absent from the asset inventory | Identify lack of known exposure and record the reason |
| Existing control evidence is missing or stale | Report uncertainty and request review of control effectiveness |
| Invalid source page or unrecognized control ID | Reject or flag the unsupported reference |
| Analyst accepts or rejects a proposed change | Preserve the decision and assessment history |

## Final deliverables

- Reusable local document knowledge base and source retrieval.
- Working synthetic company case study and baseline risk register.
- Threat analysis and continuous risk reassessment logic with evidence traceability.
- Interactive GRC dashboard and analyst review workflow.
- AI-ready repository with `AGENTS.md`, a documented CLI and structured inputs and outputs.
- Excel risk register and treatment plan, and Markdown executive report.
- Documented setup, architecture, methodology, evaluation results and screenshots.

The prototype is complete when these deliverables work together from both the demo and the documented local setup. Schedule additional framework mappings, semantic retrieval, live threat feeds and organization integrations as subsequent releases.

## Development checkpoint

| Phase | Status | Evidence |
| --- | --- | --- |
| 0 | Validated | Imported original synthetic fixtures, installed Python package in a fresh virtual environment, verified FTS5 and Poppler availability, checked fixture IDs and references, established private-data ignore rules and project documentation. |
| 1 | Validated, 2026-12-23 | Typed company context loads all original records, derives distinct inherent/current/target ratings, assesses control evidence by date and exposes read-only baseline inspection. All 27 tests passed. |
| 2 | Validated, 2026-12-23 | PDF and structured source ingestion, nine selected official CSF Core outcomes, FTS5 filtering, verifiable page/section citations and idempotent imports. Public demo search matched identity compromise on page 1. All 44 tests passed. |
| 3 | Validated, 2026-12-23 | Structured observations and verified source/company references, computed draft ratings, all eight expected scenario outcomes, duplicate associations, immutable snapshots, and review history. All 58 tests passed. |
| 4 | Validated, 2026-12-23 | Streamlit dashboard, original/draft/reviewed heatmaps, evidence citations, prioritization and treatment views, linked rating revisions, version-bound analyst review and schema 3 migration. All 64 tests passed. |
| 5 | Validated, 2026-12-23 | Complete JSON CLI workflow, demo loading, persisted snapshot inspection, version-aware revision and review, report export and verified CLI-to-dashboard state. All 69 tests passed. |
| 6 | Validated, 2026-12-23 | Refined 14-sheet management workbook and executive briefing, all eight fixture outcomes, invalid-reference rollback, accepted/rejected versions, verified sources, numeric report/database consistency and all 73 tests passing. |
| 7 | Validated, 2026-12-23 | Final README and walkthrough, architecture diagram, real dashboard screenshots, curated synthetic sample output, silent two-minute application demo, clean public-file snapshot installation and complete workflow validation. All 74 tests passed. |

See [PROJECT_STATUS.md](PROJECT_STATUS.md) for the current phase and precise next action, and [docs/VALIDATION.md](docs/VALIDATION.md) for observed setup checks. Advance through the phases when their completion criteria are met and validated.
