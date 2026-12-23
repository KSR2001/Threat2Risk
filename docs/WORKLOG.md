# Worklog

## Phase 0 foundation

- Imported `ROADMAP.md` and the three original `demo/` files, preserving synthetic fixture contents, identifiers and dates. Added the Phase 0 checkpoint to the roadmap.
- Established `pyproject.toml`, `src/threat2risk/__init__.py`, `.gitignore`, `tests/test_demo_fixtures.py`, and ignored data and output directories. Verified the configured local source folder without ingesting its contents.
- Added `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `README.md`, `PROJECT_STATUS.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` and the project documentation under `docs/`.
- Created an isolated Python 3.12 environment. Verified editable installation, optional dependencies, SQLite FTS5 search, Poppler tool availability, source directory configuration, fixture integrity and ignored private paths. Inspected public candidate files, relative links and diff whitespace with no findings. See [VALIDATION.md](VALIDATION.md) for commands, results and limitations.
- Phase 0 validated. No implementation blocker was identified for Phase 1. CLI, dashboard, ingestion, risk engine and reporting remain planned.
- Next, read `PROJECT_STATUS.md`, implement the Phase 1 company context, typed validation and matrix scoring, and make the immutable synthetic baseline inspectable with justified ratings.

## Roadmap refinement

- Clarified that phase progression is determined by the documented deliverables and their validation. The roadmap preserves all eight phases and their completion criteria.

## 2026-12-23 · Phase 1 company context and risk scoring

- Added `_validation.py`, `company.py` and `risk.py` under `src/threat2risk/`. The validated company loader retains the complete original inventory and immutable baseline, checks cross-references and derives scores using the configured 5 × 5 matrix.
- Implemented evidence freshness and control assessment by date, including inclusive expiry, missing and stale records, unknown effectiveness, and inconsistent same-date evidence. Historical records and original ratings are retained.
- Added `cli.py` for read-only company inventory and baseline inspection with a selectable evidence date. Added `tests/test_company.py`, `tests/test_risk.py` and `tests/test_cli.py`.
- Confirmed Python 3.12.16, successful dependency and compile checks, all 27 tests passing (including the four original tests), JSON inspection of all six baseline risks and byte-for-byte preservation of the three demo files. Public candidate inspection and private-path ignore checks passed. See [VALIDATION.md](VALIDATION.md) for scores, evidence states and commands.
- Updated `PROJECT_STATUS.md`, `ROADMAP.md`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, architecture, data dictionary, methodology, AI workflow and decisions. No Phase 1 blocker remains. Source ingestion, persistent storage, full scenario reassessment and reporting are planned for later phases.
- Next, confirm the local source configuration privately, then implement Phase 2 page-level ingestion and citation retrieval according to the roadmap and [knowledge base](KNOWLEDGE_BASE.md).

## Repository ownership guardrail

- Clarified in contributor instructions and the project roadmap that the repository owner performs all Git commits and pushes. Automated assistants hand off validated, uncommitted changes.

## Phase 2 document ingestion and retrieval

- Added `persistence.py`, `ingestion.py` and `retrieval.py`. Implemented the versioned SQLite document register, unique content fingerprints, page/section storage, atomic FTS5 indexing, searchable source metadata and exact citation verification.
- Extended `cli.py` with `init`, `ingest`, `documents list`, `search` and `source show/verify`. Added original synthetic PDF and section fixtures and selected CSF outcome summaries under `demo/sources/`, with an explicit PDF ignore exception for the synthetic exercise.
- Retrieved the official NIST CSF 2.0 OSCAL catalog from a pinned source revision into ignored local data, validated its fingerprint and indexed nine selected Core statements. Initialized the local public/demo index with 4 documents and 28 locators.
- Verified the configured local source folder and ingested four selected private source PDFs into a separate ignored index, with 183 searchable pages of 184 physical pages. Verified private citation retrieval and unchanged-source deduplication without publishing private content or paths.
- Added `tests/test_knowledge_base.py` and `tests/test_knowledge_cli.py`. All 44 tests passed, including the 27 previous tests. Verified page 1 identity compromise retrieval, section citation integrity, date/title/type filtering, no-match results, extraction statuses and transaction rollback. SQLite and FTS5 integrity checks passed on both indexes, and the 40-file public candidate/privacy audit passed. See [VALIDATION.md](VALIDATION.md).
- Updated `PROJECT_STATUS.md`, `ROADMAP.md`, `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, architecture, data dictionary, methodology, knowledge base, AI workflow and decisions. The original three demo fixtures remain unchanged. The repository owner retains commit and push responsibility.
- Next, implement Phase 3 structured threat observations, evidence-linked organization-specific draft risk assessment and reassessment while preserving baseline and historical review records.

## Phase 3 threat-to-risk assessment and reassessment

- Added `observations.py`, `assessment.py`, `assessment_store.py` and `review.py`. Implemented validated source and company relationships, analyst-supplied rating calculation, baseline associations and review-gated draft classifications.
- Migrated the local repository to SQLite schema version 2, adding immutable assessment snapshots, canonical proposals, duplicate observation associations and append-only review events. Extended `cli.py` with assessment import/list/compare and review commands.
- Added `demo/assessment.json` with eight authored draft inputs and a verified MITRE ATT&CK® T1078 reference summary. Preserved `demo/company.json`, `demo/scenarios.json`, `demo/CASE_STUDY.md` and the Phase 2 sources. Expected scenarios were used solely for evaluation. All eight outcomes matched and seven canonical records were stored for eight observations.
- Added `tests/test_assessment.py` and `tests/test_assessment_cli.py`. All 58 tests passed (including the previous 44, with the schema-version assertion updated for migration). Tested exact citations, invalid references, unknown evidence, score/rationale preservation, duplicate detection, atomic rollback, schema migration and analyst accept/reject history. The default synthetic assessment remains pending, and review tests use isolated databases. See [VALIDATION.md](VALIDATION.md).
- Verified schema version 2 and FTS5 integrity on both local indexes. The original fixture comparison, 48-file public candidate audit and private-path ignore checks passed. Updated the status, roadmap, README, changelog, architecture, methodology, data dictionary, source register, AI workflow, security and decisions. All work remains uncommitted for the repository owner.
- Next, build Phase 4 Streamlit dashboard views and interactive proposal revision/review on shared persisted services, preserving the original baseline and review history.

## Phase 4 dashboard and interactive analyst workflow

- Added `dashboard.py` with local database and assessment selection, company profile and inventory, indexed document search, source verification, risk prioritization and original/draft/reviewed 5 × 5 residual heatmaps, treatment actions, control evidence and analyst review.
- Added `demo.py` for idempotent synthetic source and assessment loading with a private-index separation check. Added `revisions.py` and migrated SQLite to schema 3 with immutable rating and rationale revisions and associated review events. Updated assessment comparison and review service so active versions remain pending until reviewed and earlier accepted versions remain visible in the reviewed register.
- Declared the already installed Altair and pandas versions in the optional dashboard dependencies, and verified editable dashboard installation, dependency check and compile check. Added four revision/demo service tests and two Streamlit AppTest workflow tests. All 64 tests passed, including the previous 58.
- Validated actual local Streamlit HTTP health and visually inspected the synthetic dashboard and analyst review in a browser. Isolated interaction tests loaded the demo, checked source citation and heatmap counts, saved a rating revision, accepted it, rejected it, and verified stored state in the shared repository. The default demo's seven proposals remain pending, with original baseline and Phase 3 drafts intact. Migrated and verified both local index databases. The 53-file public candidate audit and private-path ignore checks passed. The temporary server was stopped.
- Updated `PROJECT_STATUS.md`, `ROADMAP.md`, `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, architecture, data dictionary, methodology, AI workflow, validation and decisions. All work remains uncommitted for the repository owner.
- Next, complete Phase 5 AI-ready CLI workflows and shared-state validation according to the roadmap.

## Phase 5 AI-ready repository and CLI workflow

- Extended `cli.py` with idempotent synthetic demo loading, read-only persisted company and baseline inspection, structured rating revisions and version-checked reviews. Reused the existing domain services and SQLite schema 3. Shared strict JSON input parsing for assessments and revisions.
- Added `reporting.py` for local JSON comparison, Excel register, drafts, source references, treatment plan and evidence requests, and a Markdown briefing from one persisted comparison. Each export creates a new bundle directory. Added `demo/revision.json` as a fictional S-01 sensitivity example; the original fixture IDs, dates and files remain intact.
- Ran the explicit CLI workflow from a fresh ignored synthetic database and verified reports, idempotent reloading, SQLite integrity and Streamlit AppTest against that same database. S-01 showed baseline 12, original draft 16 and active/accepted revision 20. Separate tests checked a pending or rejected revision retaining the earlier accepted score 16, validation diagnostics, complete JSON export and literal spreadsheet text. All 69 tests passed, with dashboard and report extras installed.
- Updated `AGENTS.md`, `PROJECT_STATUS.md`, `ROADMAP.md`, `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, architecture, data dictionary, methodology, knowledge base, AI workflow, validation and decisions. Phase 5 is validated. The repository owner retains commit and push responsibility.
- Next, Phase 6 reporting refinement and comprehensive scenario validation according to the roadmap.

## Phase 6 reporting refinement and comprehensive scenario validation

- Refined `src/threat2risk/reporting.py` with an assessment summary, baseline/original/active/reviewed risk comparison and configured residual band distribution, including baseline-only risks and explicit priority bases for unscored proposals. Expanded the treatment, source, control evidence, company evidence, observation association and version/history records. The 14-sheet workbook preserves all previous sheet names/fields and includes styled headings, filters, frozen panes and wrapped text. The Markdown executive briefing shares the comparison and count definitions and includes assumptions, uncertainty, owners and proposed treatments.
- Added `tests/test_reporting.py` for all eight independent fixture outcomes and report traceability, invalid-source-page and unknown-control rollback, exact version history across review decisions, multiple findings for one risk and configured rating bands. Existing and new report checks reopen workbooks, compare numeric rating fields to SQLite and verify source excerpts and fingerprints. Full suite passed 73 tests.
- Ran the normal CLI from fresh ignored synthetic databases, exporting before decisions, with a pending revision, after its rejection and after its acceptance. R-01 baseline/original/active/reviewed residual scores were 12/16/16/12 initially, 12/16/20/16 while pending or rejected, and 12/16/20/20 after acceptance. Acceptance of the S-05 new candidate added one reviewed risk; accepting the S-07 no-known-exposure conclusion added none. S-03 acceptance remained blocked and its rejection was saved. All eight fixture outcomes matched, exact sources and SQLite integrity checks passed, and replay preserved the comparison. Reports remain in ignored output directories.
- Updated the roadmap, status, README, changelog, contributor and security guidance, architecture, methodology, data dictionary, AI workflow, validation and decisions. Original fixtures were preserved byte-for-byte; the owner retains commit and push responsibility.
- Next, Phase 7 portfolio packaging and final demonstration according to the roadmap.

## Phase 7 portfolio packaging and final demonstration

- Completed the portfolio README and added `docs/PORTFOLIO_DEMO.md`, `docs/images/architecture.png`, four actual synthetic dashboard screenshots and the curated `demo/sample_output/` summary and comparison CSV. The original fixture files were preserved. `tests/test_portfolio_sample.py` reproduces the excerpt from the normal reporting service.
- Actual browser review exposed a stale formatted finding-selector label after accepting S-01, while the detail and reviewed score already showed the accepted state. Updated `dashboard.py` to refresh displayed choices while preserving the stable selection and extended dashboard regressions. Re-recorded the workflow; the selector, accepted banner, detail and reviewed score now agree.
- Demonstrated the fresh synthetic dashboard through load, company assets and controls, verified PDF retrieval, S-01 evidence inspection and illustrative acceptance, treatments, CLI comparison/export and idempotent demo replay. The actual browser decision produced baseline/original/active/reviewed residual scores 12/16/16/16. The portfolio sample and 14-sheet report agree with that state. Produced a silent 120-second MP4 at 1920 × 1080/30 fps using actual application recordings, screenshots and explanatory text. Frame inspection and full video decode passed; no audio stream. Raw captures, generated reports, local video and media tools remain ignored.
- Installed the application from a fresh public candidate-file snapshot into a separate Python 3.12 environment. The full 74-test suite passed. In that snapshot the explicit public-source CLI workflow exercised company/baseline inspection, ingest/search/verification, import, acceptance, rating revision, version-specific acceptance, comparison, report export, exact source checks, Streamlit AppTest and replay. Eight scenario outcomes matched; S-01 projected 12/16/20/20 after revision acceptance, and database integrity, foreign keys and FTS5 passed.
- Updated README, roadmap, status, architecture, methodology, data dictionary, source and AI workflow, contributor and privacy guidance, changelog, validation and decisions. Public portfolio assets contain only the synthetic demonstration. Final checkpoint validated, with all work left uncommitted for the repository owner.
