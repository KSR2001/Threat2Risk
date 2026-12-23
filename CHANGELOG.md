# Changelog

## Unreleased

### Added

- Phase 7 portfolio walkthrough, real synthetic dashboard screenshots, static local architecture diagram and curated public comparison sample. The sample is checked against a fresh accepted S-01 report by `tests/test_portfolio_sample.py`.
- Two-minute silent portfolio MP4 captured from the real local application, with text command examples and actual management report excerpts; the video is delivered from ignored local outputs for owner review.
- Finding selector refresh after review-state changes, preserving the selected proposal ID and showing the correct current decision label. Added regression assertions for revision, acceptance and rejection.

- Phase 6 management reporting with assessment summary, baseline/original/active/reviewed risk comparison, configured residual profile, version-aware reviewed treatment, prioritized draft actions, dated control evidence, duplicate links and revision/review audit worksheets.
- Refined executive briefing with risk and review counts, baseline-only risks, score comparison, priority rationale, evidence requests, rating assumptions and explicit treatment ownership. Excel tables have filters, frozen headings, wrapped text and configured band shading.
- Comprehensive scenario/report validation in `tests/test_reporting.py`, covering all eight fixture outcomes, exact citations and evidence links, numeric rating consistency, invalid-reference rollback, multiple findings per risk, custom bands and version-bound review history.

- Complete AI-ready CLI workflow with `demo load`, persisted company/register snapshot inspection, structured `assessment revise` and an optional expected-version guard for `review`.
- `report export` creates a unique local bundle with the full JSON comparison, Excel register, drafts, treatments and evidence worksheets, and a Markdown management briefing.
- Synthetic S-01 revision input and documented offline end-to-end CLI/dashboard workflow, plus five focused tests covering replay, validation, version-specific decisions, report integrity and CLI changes in Streamlit.

- Local Streamlit analyst workspace with synthetic demo loading, company inventory, indexed source search, risk prioritization, original/draft/reviewed residual heatmaps and treatment/evidence views.
- Immutable, linked rating and rationale revisions with analyst and timestamp metadata, active-version review status and exact-version decision links in SQLite schema 3.
- Version-aware reviewed register projection and revision-history comparison output shared by the dashboard and CLI.
- Service regression tests and Streamlit AppTest workflow checks covering demo loading, citation inspection, rating editing, acceptance/rejection and persisted baseline preservation.

- Structured, validated threat observations with exact citations, mapped assets/controls/evidence, applicability, analyst assumptions, and optional versioned technique references.
- Draft baseline matching and risk classification with deterministic existing/new risk IDs, evidence review requirements, scored analyst inputs and treatment rationale.
- SQLite schema version 2 with immutable assessment snapshots, canonical proposals, repeated observation associations and append-only analyst decisions.
- Assessment import, list, compare and review CLI commands with a reviewed-register projection that preserves the original baseline.
- Eight authored synthetic assessment inputs, a versioned T1078 ATT&CK reference summary and scenario, review, migration and CLI tests.

- Versioned local SQLite document register and transactionally maintained FTS5 source index.
- Page-preserving Poppler ingestion, SHA-256 content IDs, structured section ingestion, and selected NIST CSF 2.0 OSCAL outcome import.
- Ranked text and section-ID search with source-type, publication-date and title filters, plus exact locator and quote verification.
- Source CLI commands with per-file extraction and deduplication status, optional metadata, and configurable database/source paths.
- Public synthetic source sections and searchable PDF exercise, attributed summaries of nine selected CSF outcomes, and portable ingestion/retrieval tests.

- Typed company context with validated asset, control, evidence and baseline references and read-only record access.
- Configurable ordinal 5 × 5 risk scoring of inherent, current residual and estimated target assessments.
- Date-aware evidence and control-effectiveness inspection with unknown, missing, stale and conflicting evidence review states.
- Read-only JSON commands for company inventory and baseline register inspection, including selectable evidence dates.
- Runtime validation, risk matrix and CLI tests covering Phase 1.

- Phase 0 Python package foundation with optional Streamlit and OpenPyXL dependencies.
- WurstCase Robotics synthetic company, eight reassessment scenarios and case study imported with their original identifiers and dates.
- Fixture integrity checks for matrix criteria, entity IDs, references and scenario expectations.
- Project roadmap, methodology, architecture, development, privacy and cross-assistant handoff documentation.
- Git ignore rules and the local private-data configuration convention.
