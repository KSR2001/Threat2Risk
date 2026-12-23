# Architectural decisions

## Phase 0

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| Python 3.12 with `pyproject.toml` and `src` layout | Verified isolated installation, standard library and dependency compatibility. Supporting multiple Python minor versions would widen initial testing. | Supported minor is 3.12. Widen when tested. Core Phase 0 has no runtime dependencies. |
| SQLite and FTS5 initially | A local state store and built-in lexical search are small and inspectable. A separate server or vector database adds setup and maintenance. | FTS5 availability is required. Later retrieval adapters may share the same citation interface. |
| Poppler page-preserving extraction | Its command-line tools are available and support extracting page ranges. A Python PDF parser is an alternative if needed. | Poppler is a system dependency for Phase 2. Surface unavailable or unusable text extraction and defer OCR. |
| Ordinal configurable 5 × 5 matrix with immutable baseline | Matches the existing company methodology and supports transparent comparisons. Quantitative models would require supported loss and frequency inputs. | Store inherent, current and target inputs with rationale and review history. Calculate scores using the configured bands. |
| Shared domain services for CLI and Streamlit | Sharing risk and persistence logic yields consistent calculations and decisions. Separate implementations would increase drift. | Build common services first. The dashboard and CLI are adapters. |
| OpenPyXL for Excel and plain Markdown briefing | These support transferable management artifacts and require little reporting infrastructure. | Keep export dependencies optional. Generate outputs locally. |
| Evidence-linked AI drafts via CLI | Structured imports allow model-assisted work while preserving deterministic rules. Direct model integration introduces additional dependencies. | No model API key or hosted language model dependency for the demonstration. |
| Separate public fixtures and private runtime data | The original company case is wholly synthetic. Local runtime storage and configurable source paths preserve portability and data privacy. | Keep source collections in place and private configuration, indexes and output files ignored. |
| Repository-based handoff | Coding assistants may differ across sessions. A common status, roadmap and decision history preserves continuity. | `AGENTS.md` is canonical, with short Claude and Gemini entry points. Record observed checks each session. |

Dependency choices and verified versions are recorded in [validation](VALIDATION.md). Framework reference for the initial methodology is NIST CSF 2.0. ATT&CK is the technique verification reference and its release will be recorded when imported. See [knowledge base](KNOWLEDGE_BASE.md).

## 2026-12-23 · Phase 1

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| Frozen dataclasses, tuples and read-only ID-indexed mappings | The company JSON already provides the necessary structured data. Standard library validation and immutable records are sufficient for the first domain phase. A schema library or database-first implementation adds setup before persistence is needed. | `load_company` and `parse_company` validate required fields and references. In-memory baseline data is immutable and the original JSON is preserved. Later persistence services can consume the validated records. |
| Configurable bands and criteria with fixed 5 × 5 product | Supports organization-specific ordinal definitions without requiring arbitrary formula evaluation. | Every rating has validated integer inputs, a computed score and configured label. Complete score bands are required. The fixture appetite and shared rationale remain visible. |
| Latest eligible evidence by collection date | Using evidence from after the selected date, or falling back to an older effective record after a newer expiry, can overstate effectiveness. Conflicting same-day records need review. | Separate freshness and effectiveness. Missing, stale or conflicting evidence yields unknown effectiveness. Preserve raw records and derive flags without recalculating the original baseline ratings. |
| Read-only JSON inspection commands during Phase 1 | The baseline must be directly inspectable before shared persistence and the full CLI are implemented. | `company show` and `register show` call the same typed services directly from JSON. Future persistence, reassessment and CLI commands extend this interface. |

## Phase 2 · Document ingestion and retrieval

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| SQLite document register and external-content FTS5 table | Keeps searchable text, provenance and index state in one local database. A separate vector service adds setup and citation complexity. | Transactional triggers keep the index synchronized with source passages. Schema version 1 records the initial source tables. Store private collections in a separate ignored database. |
| Content fingerprints and stable locator IDs | PDF filenames and filesystem locations can change. Overwriting old versions would break citations. | SHA-256 identifies original source content, PDF IDs are content-derived and structured explicit IDs identify immutable versions. Duplicate successful content retains the indexed metadata and passages. Failed extraction can be retried. |
| Poppler page-preserving text extraction | Page breaks can be preserved without a new Python dependency. OCR would add tooling and provenance complexity. | Validate page boundaries against `pdfinfo`, fall back to per-page extraction if necessary and report empty or partial text explicitly. |
| Literal FTS5 terms, ranked contiguous excerpts and exact verification | Search snippets should be independently traceable to their source. A lexical index is sufficient for the initial prototype. | Retrieve BM25-ranked text or section matches and verify exact quotes against the full indexed locator. Semantic retrieval can reuse the same reference fields. |
| Selected CSF catalog outcomes and offline summaries | The official machine-readable catalog provides authoritative outcome statements with stable IDs. Bundled authored summaries permit portable demonstration without requiring network access. | Keep authoritative statement text in the local index and clearly label summary sources. Record catalog version, fingerprint and pinned official source URL. |
| Public synthetic PDF fixture and structured sources | Page-level support and original scenario references must be reproducible without disclosing private documents. | Explicitly allowlist one authored PDF and preserve `DEMO-THREAT-001` with all eight scenario sections. Other private PDFs remain ignored. |

## Phase 3 · Evidence-linked reassessment

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| Separate authored structured inputs from scenario expectations | Asset/technology mapping and likelihood estimates require analyst judgment, and deriving outputs from expected labels would invalidate evaluation. | `demo/assessment.json` contains citations, mappings, assumptions, score inputs and treatments. Runtime validation and classification use domain data; original scenario expectations are read by tests only. |
| Exact source and company validation before draft storage | Unsupported identifiers and quotes undermine provenance. Source text cannot establish organization-specific likelihood on its own. | Reject invalid references and dates transactionally, expose uncertain applicability and unknown control effectiveness for review, and retain the validated input with evidence snapshots. |
| Deterministic baseline matching and scoped observation identity | Similar threats can have different risk contexts; undocumented fuzzy matching may associate unrelated records. | Use explicit ID and shared asset scope or normalized risk name plus asset overlap. Ambiguity requires review. Stable new risk IDs represent the candidate scenario and scope. Duplicate observations use the source version, behavior, mapped scope and risk context, with explicit verified duplicate associations. |
| Versioned assessment snapshots alongside source index | Preserve the original baseline even when observations or review decisions change. Normalizing every company record into separate mutable tables would add complexity. | Schema version 2 stores immutable validated company snapshots, canonical draft payloads and linked observation records, with source/document and proposal foreign keys. Migration preserves the Phase 2 index. |
| Append-only analyst decisions and reviewed-register projection | Editing a baseline or replacing review history would lose the comparison trail. | Latest decisions determine proposal status. Accepted scored drafts affect a derived reviewed register for that run; original baseline and prior events remain available. Interactive revision is planned for Phase 4. |
| Small verified ATT&CK reference | Optional technique mappings require actual identifiers and source versions. A full technique catalog is unnecessary for the initial synthetic case. | The authored reference summary records T1078 and release v20.1/technique v3.0 with official provenance. Technique citations require matching indexed official locator and version metadata. |

## Phase 4 · Analyst dashboard and interactive review

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| Streamlit over shared domain services | The existing Python services and SQLite repository already provide verified evidence, ordinal ratings and persistence. | The dashboard and CLI expose the same company, source, assessment and review state. Native Streamlit components and Altair charts minimize frontend infrastructure. |
| Immutable linked rating revisions | Overwriting drafts or their review events would lose analyst reasoning and prior recorded estimates. | SQLite schema 3 adds proposal revisions and review-event revision links without changing original proposal or review rows. Revision input is revalidated against the stored snapshot and quote references and returns to pending. |
| Decisions bound to the reviewed revision | A stale review form could accept an unseen change. | The dashboard passes the expected active revision ID inside the write transaction. Stale revision actions fail with a reload message. Earlier accepted scored versions remain applicable while later drafts are pending or rejected. |
| Separate demo and private assessment state | Local workbooks and source citations can contain sensitive data. | The public demo loader is idempotent and rejects indexes containing private-only documents or non-fictional assessments. Use separate ignored SQLite databases and bind the local dashboard to loopback. |

## Phase 5 · AI-ready CLI and initial report export

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| One CLI over the existing shared services | Reimplementing demo loading, revisions or rating calculations in a command would allow CLI and dashboard behavior to diverge. | The CLI reuses the demo loader, company parser, assessment comparison, revision and review services. Schema 3 and existing domain invariants remain in effect. |
| Structured revision input with inspected version | A rating edit can be prepared by an assistant and reviewed independently. A version guard prevents a stale input from overwriting the analyst's intended draft. | The input includes all three rating estimates, rationale, analyst and `expected_revision_id`. Review accepts an optional expected revision ID, preserving existing callers. Both checks run inside the domain transaction. |
| Report bundle from one comparison | Generating separate reports from multiple database reads could mix draft and review states. A complete machine-readable result supports assistant workflows and retains evidence and history. | JSON, Excel and Markdown use one comparison snapshot. Each export creates a separate directory; source and analyst strings are literal Excel text. Phase 6 will refine presentation and comprehensively validate scenarios. |

## Phase 6 · Management reports and scenario evaluation

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| View findings and register risks with their own counts | A run can contain unscored findings, duplicate observations and multiple canonical findings about one risk. | Report comparison includes each canonical finding and each baseline-only risk. Distribution counts baseline and reviewed risks independently from scored active proposals. Duplicate observation links remain auditable. |
| Explicit review priority and missing-score treatment | A finding with unknown effectiveness can require urgent review even when no new score is justified. | Use the active residual or linked baseline residual for ordering, with an explicit basis and blank absent ratings/deltas. Configured bands are retained. |
| Preserve accepted version and proposed action context | The latest active proposal can be pending or rejected while an earlier version remains in the reviewed register. | Workbook and briefing retain baseline/original/active/reviewed distinctions. The reviewed register refers to its exact accepted decision and treatment; the active treatment plan records proposed actions and version status. |
| Evaluate exported records against independent fixture expectations and persistence | A report could appear plausible while containing incorrect ratings, evidence mappings or counts. | Comprehensive regression checks use `demo/scenarios.json` only as evaluation input, compare reports with persisted values, verify quotes/fingerprints, exercise invalid references and review transitions, and confirm literal worksheet text. No schema or dependency changes. |

## Phase 7 · Portfolio packaging and final demonstration

| Decision | Rationale and alternatives | Consequence |
| --- | --- | --- |
| Curated sample output derived from a public synthetic run | Reviewers should be able to inspect representative risk results immediately, with minimal exposure of local identifiers and generated content. | The public CSV and summary show selected risk-comparison fields after the original S-01 draft is accepted. A test reproduces and checks the excerpt. Full reports and databases remain ignored. |
| Actual application capture with silent text walkthrough | A portfolio demonstration needs to present reproducible functionality and the exact local workflow. | Public screenshots show the actual synthetic dashboard. The owner receives a 120-second silent MP4 using real browser recordings, screenshots and text, saved under ignored outputs. The documented workflow is available independently of the recording. |
| Refresh finding labels while preserving selection | Streamlit could retain the old selected option label after a review decision even when the persisted detail and rating table updated. | The widget key reflects the rendered choices and a stable proposal ID preserves selection across status/priority changes. Browser capture confirmed Accepted in both selector and detail. |
| Validate a clean copy of candidate files | The owner controls commits and the working tree is uncommitted. A fresh public-file snapshot can validate installability and reproducibility before publication. | A separate Python 3.12 environment installs the project, runs the full suite and exercises the explicit CLI/dashboard/report workflow using only public candidate files. |
