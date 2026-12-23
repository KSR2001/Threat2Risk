# Architecture

## System overview

Phase 6 completes the management reporting layer over the shared CLI, Streamlit workspace, and versioned assessment and review services. Phase 7 validates the full local architecture from a clean public candidate snapshot and provides the portfolio walkthrough and visual architecture diagram. The reports use the same persisted company snapshot, source references and accepted-register projection as assessment comparison.

```mermaid
flowchart TD
  A[Private PDFs and permitted references] --> B[Document ingestion and SQLite retrieval]
  C[Company assets, controls, evidence and baseline risks] --> D[Company context]
  B --> E[Evidence-linked threat observations]
  D --> F[Risk assessment and reassessment engine]
  E --> F
  F --> G[Draft findings and analyst review]
  H[AI coding assistant] --> I[Python CLI]
  I --> B
  I --> D
  I --> F
  J[Streamlit dashboard] --> G
  G --> K[Excel and Markdown reports]
```

Python provides the shared domain services. The CLI calls these services for company and register inspection, source ingestion, search and citation verification. SQLite stores versioned source data and Poppler extracts PDF pages. SQLite also stores immutable company snapshots, structured observations, risk proposals and append-only review events. Streamlit uses the shared services and the local repository. The optional OpenPyXL dependency writes Excel reports alongside JSON and Markdown exports from a single persisted assessment comparison. Retrieved excerpts provide cited context for an optional assistant. The assessment engine validates structured observations, computes analyst-supplied ratings, links duplicates and persists analyst decisions.

Retrieval is lexical FTS5/BM25 search over indexed text and locator labels. An optional coding assistant uses that retrieved context to prepare structured JSON observations. Direct model and semantic retrieval adapters remain future extensions.

The [static architecture diagram](images/architecture.png) accompanies the [portfolio walkthrough](PORTFOLIO_DEMO.md) and can be viewed without a Mermaid renderer.

## Package boundaries and interfaces

| Module under `src/threat2risk/` | Responsibility and intended interface | Phase / state |
| --- | --- | --- |
| `__init__.py` | Package metadata (`__version__`) | 0 / implemented |
| `company.py` | `load_company(path)` and `parse_company(data)` return `CompanyContext` with validated immutable records and read-only ID-indexed mappings. `controls_for_asset`, `evidence_for_control`, `assess_control` and `inspect_baseline` query relationships and dated evidence. | 1 / implemented |
| `risk.py` | `parse_methodology(data)` and `calculate_rating(likelihood, impact, methodology) -> Rating` validate and apply configurable criteria and bands. These calculations are reused by the Phase 3 draft validation and assessment services. | 1 / implemented |
| `_validation.py` | Shared structured-input validation and `ValidationError` with field-specific diagnostics | 1 / implemented |
| `persistence.py` | `initialize(database_path) -> Repository` creates or opens a versioned SQLite source index. The repository persists document and locator records, supports stable ID and fingerprint lookup and migrates existing source and assessment databases to schema version 3 for linked proposal revisions. | 2–4 / implemented |
| `ingestion.py` | `ingest(sources, repository, metadata=None)` and `ingest_file(path, repository, metadata=None)` handle fingerprints, page-preserving extraction, structured sections and NIST OSCAL selection, metadata, deduplication and failure status. | 2 / implemented |
| `retrieval.py` | `search(query, filters, repository, limit=10)` returns ranked `Excerpt` records. `verify_source(repository, document_id, page=..., section=..., excerpt=...)` resolves a text-bearing locator and optionally verifies a quote. | 2 / implemented |
| `observations.py` | `validate_observation(data, context, repository, as_of=None)` returns a validated `ThreatObservation`. Verifies primary citations, optional versioned technique references, inventory IDs, dates and rating rationale. | 3 / implemented |
| `assessment.py` | `assess(observation, context, assessment_id, as_of)` creates a canonical draft `Proposal` with baseline match, classification, ratings, evidence assessments and review requirements. | 3 / implemented |
| `assessment_store.py` | `load_assessment_input`, `import_assessment(data, context, repository)` atomically persist immutable input snapshots and duplicate associations. `compare_assessment` returns baseline, proposals, review history and reviewed register; `list_assessments` lists runs. | 3 / implemented |
| `revisions.py` | `revise(proposal_id, ratings, analyst, rationale, repository, expected_revision_id=...)` revalidates the draft against the stored company snapshot and source index, and appends a pending revision. `active_proposal` and `revision_history` expose versions. | 4 / implemented |
| `review.py` | `review(proposal_id, decision, analyst, rationale, repository, expected_revision_id=...)` appends a version-bound decision. `review_history` and `review_status` expose decision history and status for the selected version. | 3–4 / implemented |
| `demo.py` | `load_demo(repository, directory="demo")` idempotently ingests the approved public sources and assessment using existing domain services. | 4 / implemented |
| `dashboard.py` | Streamlit analyst workspace backed by the shared SQLite repository for company profile, threat documents, risk comparisons, risk heatmaps, evidence, treatments, revisions and review. | 4 / implemented |
| `cli.py` | `main(argv=None) -> int` provides JSON company/register inspection, initialization, ingestion, document listing, search, citation, assessment import/comparison/revision, review, demo loading and report export commands backed by shared services. | 1 / inspection implemented. 2 / source commands implemented. 3 / assessment and review implemented. 5 / complete CLI implemented |
| `reporting.py` | `export_report(repository, assessment_id, output_dir="outputs")` creates a new local bundle with JSON comparison, Excel register/treatment plan and Markdown briefing | 5–6 / implemented and validated |

The implemented Phase 1 records are frozen dataclasses, with immutable tuples and read-only mappings returned by the loader. Assessments are derived views over those records. Source metadata and passages are stored separately from that immutable company context. Risk drafts and review events are stored as historical records. Report export uses the same immutable and reviewed views as CLI comparison.

## Storage and provenance

Phase 1 loads company JSON without writing to the source file or requiring a database. The baseline and evidence history are immutable for the life of the loaded context. Phase 2 introduced source storage with schema version 1 (`PRAGMA user_version`). Phase 3 migrated version 1 databases to version 2 transactionally, retaining source records and FTS5 content, and added immutable assessment storage. Phase 4 migrates version 2 databases to version 3 with additive revision and review-link tables.

- `local_data/threat2risk.sqlite3` is the configurable local default for the source register. Use a separate ignored `--db` path for private collections. The assessment tables have foreign keys linking runs, source documents, observations, proposals and review events. Company and baseline references are validated against the immutable run snapshot.
- The SQLite `documents` table records stable IDs, unique SHA-256 fingerprints, metadata, ingestion status and an internal local path. `source_passages` links a document to a unique one-based physical PDF page or section ID, with text. `source_fts` indexes text and section IDs using FTS5 and transactional triggers. An unchanged successful document is returned as a duplicate; changed PDFs retain distinct content-derived IDs. Failed extractions can be retried. A future semantic adapter can reuse the citation contract.
- `assessment_runs` stores an assessment ID, company ID, canonical company snapshot and SHA-256 snapshot fingerprint, and assessment date. The snapshot contains the dated original baseline, methodology, assets, controls and evidence. A run cannot be rebound to a different snapshot or date.
- `risk_proposals` stores a canonical draft payload including original baseline risk, verified source excerpts, organization links, ratings and rationale, evidence assessments, owner, treatment and review requests. `assessment_observations` records the immutable normalized input and content fingerprint, source document FK, identity key and canonical proposal association. A duplicate observation links to its original proposal without producing another proposal. `review_events` records acceptance/rejection and rationale in append-only sequence order. `proposal_revisions` links a new immutable payload to its original proposal ID and preceding revision. `revision_review_links` associates each decision about a revision with that revision, preserving existing original-draft events. The reviewed register is the projection of scored versions whose last decision is acceptance, in review-event order. A newer pending or rejected revision leaves an earlier accepted version in effect. Original ratings and previous decision records remain available.
- Ingest and store private sources locally using configured paths. Generated reports default to ignored `outputs/`.

## Available inspection commands

Run from the repository root in an activated virtual environment.

```bash
python -m threat2risk.cli company show --company demo/company.json
python -m threat2risk.cli register show --company demo/company.json
python -m threat2risk.cli register show --company demo/company.json --evidence-as-of 2026-12-15
```

The first command returns company, methodology, assets with applicable control IDs, controls, evidence history and control assessments as of the dataset's assessment date. The register command returns original baseline ratings with likelihood, impact, calculated score and label, owner, rationale, and control evidence assessments. `baseline_date` identifies when the ratings were recorded. `evidence_as_of` defaults to that date and can be set independently to review later evidence while preserving the original ratings. JSON is the default output and may also be specified with `--format json`. Invalid input produces no JSON, a field-specific diagnostic on standard error and exit status 2. File-read diagnostics omit the supplied path.

Both inspection commands accept either `--company PATH` for direct file inspection or `--assessment-id ID --db PATH` for the stored immutable snapshot. The latter includes the assessment date and company fingerprint, and company evidence uses the run date. Register evidence still defaults to the original baseline date. For private data, protect command output and store any redirected output in an ignored directory.

## Available source commands

| Command family | Input | JSON output |
| --- | --- | --- |
| `init` | `--db PATH` (optional, defaults to ignored local index) | Initialization status and schema version |
| `ingest` | `--file PATH` (repeat), `--source-dir PATH` or `--config PATH`, optional metadata fields | Document metadata, ingestion status, duplicate flag and failure count |
| `documents list` | `--db PATH` | Document register with no source paths |
| `search` | `--query TEXT`, optional `--source-type`, `--title`, `--date-from`, `--date-to`, `--limit` | Ranked excerpts with metadata, fingerprint and page or section |
| `source show` / `source verify` | `--document-id ID`, `--page N` or `--section ID`, optional `--excerpt TEXT` for verification | Resolved citation and verification status |

All source commands accept `--db`. They output JSON and report structured per-file failures on ingestion. Command-level validation failures return exit 2 with diagnostics separated from JSON. A source excerpt supports exact quote verification against the complete indexed locator; no file changes occur during verification. See [knowledge base](KNOWLEDGE_BASE.md) for executable examples, selected NIST outcomes and private source setup.

## Available assessment and review commands

Run with the sources in `demo/sources/` indexed first (see [knowledge base](KNOWLEDGE_BASE.md)).

```bash
python -m threat2risk.cli ingest --file demo/sources/synthetic_threat_brief.json --file demo/sources/attack_valid_accounts_reference.json
python -m threat2risk.cli assessment import --company demo/company.json --input demo/assessment.json
python -m threat2risk.cli assessment list
python -m threat2risk.cli assessment compare --assessment-id DEMO-2026-12-15
```

`assessment import` validates the complete batch and commits it atomically, returning classifications, risk/proposal IDs, duplicate associations and current review status. Repeating the same inputs is idempotent. `assessment compare` returns `company_context`, `baseline_risks`, `observations`, `proposals` (active payload, original draft, revision lineage and review history) and `reviewed_register` (with the accepted proposal/revision IDs). `register show` remains a read-only view of original baseline ratings, from either the supplied company file or a persisted run snapshot. A canonical no-known-exposure record has no risk ID and cannot add a risk to the register.

To record an actual analyst decision, use the proposal ID from comparison.

```bash
python -m threat2risk.cli review --proposal-id PROPOSAL_ID --decision accept --analyst 'Demo analyst' --rationale 'Reviewed the evidence and proposed treatment.'
```

The `review` command supports `accept` and `reject` for the current active version. Pass `--expected-revision-id original` or the exact active revision ID from comparison to guard against a change between inspection and submission. A review-required proposal must resolve its requirements before acceptance. Identical consecutive decisions for the same version are replayed. A changed decision appends a review event. Accepted scored versions affect the reviewed register projection for their assessment run. The company's management review and risk appetite requirements remain applicable. All assessment and review commands accept `--db`. Store private assessment input and output in ignored local paths.

## Streamlit analyst workspace (available)

Start the local dashboard from the repository root in an activated environment with the optional dashboard dependencies installed.

```bash
python -m streamlit run src/threat2risk/dashboard.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open the local URL reported by Streamlit. The sidebar selects an ignored database and assessment, with a button to idempotently load the synthetic demo. Choose a separate database for private records. The workspace provides the complete company inventory, source metadata and filtered search, original and scored active/accepted risk heatmaps, prioritized findings, treatment actions, dated evidence and source citations. The analyst review view exposes original, active and reviewed rating inputs with scores and rationale. The finding selector refreshes formatted review-state labels when its displayed choices change, preserving the selected stable proposal ID. Revisions and decisions are written through the domain services, with optimistic checking against the revision displayed by the form. Reopening the dashboard or comparing through the CLI shows the same persisted state. The local prototype uses role labels for analyst records and assumes a single trusted local operator.

## Phase 5 CLI and report commands

| Command family | Input | JSON output |
| --- | --- | --- |
| `demo load` | `--db PATH` | Assessment ID, counts, observation associations, replay and review status |
| `company show` / `register show` | `--company PATH` or `--assessment-id ID --db PATH`, optional `--evidence-as-of` for register | Company or immutable dated baseline records |
| `assessment revise` | `--proposal-id ID --input demo/revision.json --db PATH` | New revision ID, previous revision ID, proposal ID, classification and pending review status |
| `review` | `--proposal-id ID --decision accept/reject --analyst TEXT --rationale TEXT`, optional `--expected-revision-id original` or `REV-…` | Version-bound decision, history ID and review status |
| `report export` | `--assessment-id ID --output-dir outputs --db PATH` | Assessment ID, fictional flag, status and JSON/Excel/Markdown artifact paths |

Every command offers JSON (`--format json`) and help. Errors return the existing nonzero exit codes and sanitized diagnostics. The structured revision input requires an expected revision ID (null for the original version), all three rating estimates and their rationale, an analyst and reason. Revision and review checks run inside the domain write transaction. Report export obtains a single comparison read snapshot and produces a unique bundle directory under the selected output directory, preserving previous exports. The full comparison retains detailed evidence, history and assumptions. The workbook opens with assessment summary, risk comparison and configured residual band counts, followed by baseline and reviewed registers, active drafts, a prioritized treatment plan, source citations, dated control assessments, evidence records, requests, duplicate associations and revision/review events. The Markdown briefing shares the same comparison and count definitions, and summarizes material findings, assumptions, proposed treatments and unresolved issues. Source and analyst strings are stored as literal Excel text. Long fields may be shortened in the worksheet, with complete data in the JSON file. The report layer derives counts, ordering and ordinal score differences from persisted ratings. It leaves scoring, evidence evaluation and acceptance decisions to the shared domain services.

See the [end-to-end AI workflow](AI_WORKFLOW.md) and [data dictionary](DATA_DICTIONARY.md). See the [Phase 6 validation](VALIDATION.md#phase-6-checkpoint-2026-12-23) for the observed results from all eight fixture scenarios and multiple exported review states. No external model call is a dependency of the core workflow.

## Data flow

1. Load and validate company context, preserving baseline data and demonstration dates. Calculate ratings and inspect control evidence by date (implemented).
2. Ingest permitted sources, assign a stable document ID and fingerprint, and verify page or section availability. Retrieve and verify cited excerpts as needed (implemented).
3. Prepare or import structured observations and analyst assumptions. Check each locator and company ID, including applicability of referenced evidence (implemented).
4. Derive proposed scores and classifications from inputs and the configured matrix. Identify uncertainty, treatment options and related existing risks (implemented).
5. Save draft proposals, compare the baseline, create linked rating revisions and record analyst decisions through the dashboard and review services (implemented). Accepted scored versions affect the reviewed register while the original baseline and draft history remain available.
6. Export local JSON, Excel and Markdown reports from one persisted state snapshot, including evidence, assumptions, owners, rating and review status (implemented).
