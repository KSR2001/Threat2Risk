# Project status

**All eight phases complete and validated on 2026-12-23.** The final Phase 7 portfolio checkpoint is ready for repository owner review and manual publication. Follow [AGENTS.md](AGENTS.md) and [ROADMAP.md](ROADMAP.md).

## Implemented and validated

- Phase 0 established the installable Python package (version 0.1.0), public synthetic fixtures, repository documentation and ignored `local_data/` and `outputs/` directories.
- Phase 1 provides immutable, validated WurstCase company context, eight assets, ten controls, eleven evidence records, six baseline risks, configurable 5 × 5 ordinal scoring and dated evidence inspection. `company show` and `register show` expose those shared services.
- Phase 2 provides local page-preserving PDF and structured source ingestion, SHA-256 source fingerprints, FTS5 search with filtering, and exact page/section citation verification. Phase 4 recorded five documents and 29 searchable locators in the default demo index, and four documents and 183 searchable pages in the separate private index.
- Phase 3 validates evidence-linked threat observations, derives analyst-supplied ratings, classifies candidate risks and links duplicates, and persists immutable assessment and review history. All eight original expected scenario outcomes matched. The default synthetic assessment has eight observation associations, seven canonical records, six baseline risks and six risks in the pending reviewed register.
- Phase 4 implemented the Streamlit analyst workspace for company inventory, indexed source search, verified citations, original/draft/reviewed heatmaps, prioritized findings, treatments, dated evidence and analyst review. SQLite schema 3 adds linked proposal revision and review association records, preserving original payloads and earlier review events. Earlier accepted versions remain in the reviewed register while a newer version is pending or rejected.
- Phase 5 extends the CLI with `demo load`, immutable persisted snapshot inspection via `company show` and `register show --assessment-id`, `assessment revise` for structured rating and rationale edits, and an expected-version option for `review`. The CLI uses the same domain services and SQLite state as Streamlit. `demo/revision.json` is a synthetic sensitivity example. Existing fixture files were verified byte-for-byte unchanged.
- `reporting.py` and `report export` provide a unique local report bundle containing `comparison.json`, `risk_register.xlsx` and `briefing.md`, all derived from one persisted comparison. The workbook contains assessment metadata, baseline and reviewed registers, active drafts, treatments, source references and evidence requests. The full JSON retains the exact evidence and complete revision/review history.
- The complete explicit CLI workflow ran from a fresh ignored synthetic database with four bundled sources, verified page and section citations, eight observations, seven canonical findings and six baseline risks. Accepted S-01 revisions and decisions appeared in the Streamlit analyst review view. The isolated final R-01 baseline/original/active/reviewed residual scores were 12/16/20/20. Replaying demo load preserved the entire comparison. An earlier accepted score 16 remained visible in separate pending/rejected revision tests.
- Phase 5 passed all 69 automated tests (64 previous and five new, with dashboard and report extras). The exported workbook opened successfully and the JSON and Markdown agreed with the stored ratings. SQLite integrity, foreign keys and FTS5 checks passed on the fresh assessment. The default demo retained eight observations, seven proposals, zero test revisions and zero decisions. Private source collections and databases were kept separate and untouched in Phase 5.
- Phase 6 refinements in `src/threat2risk/reporting.py` provide a 14-sheet management workbook and executive Markdown briefing. The workbook adds the assessment residual profile, baseline/original/active/reviewed comparison including baseline-only risks, explicit priority bases, dated control and evidence records, duplicate associations and revision/review audit history. The reviewed register includes the exact accepted treatment, version and analyst decision. The active treatment plan retains proposal status, owner, source and conditional target estimates. JSON comparison and CLI command contract are unchanged.
- `tests/test_reporting.py` systematically evaluates all eight fixture outcomes, actual source references and company evidence, numeric rating consistency, invalid-reference rollback, accepted/rejected review history, multiple findings about the same risk and custom bands. All 73 tests passed, including the 69 Phase 5 tests.
- Validated four report states from a fresh ignored synthetic CLI database: initial, pending revision, rejected revision and accepted revision. All eight outcomes matched, exact citations and workbook ratings agreed with the database, and R-01 baseline/original/active/reviewed scores were 12/16/16/12 initially, 12/16/20/16 while pending or rejected, and 12/16/20/20 after acceptance. The accepted new S-05 candidate increased reviewed risk count from six to seven; acknowledging S-07 added no risk. Six version-bound decisions, one revision, nine evidence requests and nine exact source rows were present in the final report. The initial register and original fixture files were preserved. Replay, SQLite integrity, foreign keys and FTS5 checks passed.

- Phase 7 completed the portfolio README and reproducible [walkthrough](docs/PORTFOLIO_DEMO.md), static local architecture diagram, four actual synthetic dashboard screenshots, and a curated synthetic sample [management summary and comparison CSV](demo/sample_output/README.md). The portfolio review exposed a stale formatted selector status after acceptance. The dashboard now refreshes displayed choices and preserves the selected proposal ID. Real browser capture confirmed the Accepted selector label, detail status and reviewed rating agree. Existing tests extended, and a new portfolio sample regression verifies the CSV against a fresh synthetic report.
- The silent two-minute portfolio video was created from actual Streamlit recordings, screenshots and text command/report examples. The final file is under ignored `outputs/threat2risk-portfolio-demo.mp4`, verified at 120 seconds, 1920 × 1080, 30 fps with no audio stream. Raw capture intermediates are local and ignored.
- A clean snapshot of the public Git candidate files was installed into a fresh Python 3.12 environment. The full suite passed 74 tests there and in the original environment. The explicit CLI workflow from the clean snapshot verified all eight cases, source references, report contents, revision acceptance, dashboard state and replay/integrity. A separately captured actual browser review of S-01 accepted the original draft and produced baseline/original/active/reviewed residual 12/16/16/16, matching the public sample. All original fixtures and the default demo review history were preserved. Private data remained untouched.

## Environment and last validation

Verified Python 3.12.16 and SQLite 3.55.0 with FTS5. Poppler `pdftotext` 26.01.0 and `pdfinfo` 26.05.0 are available. The optional dependencies are Streamlit 1.69.0, Altair 6.4.0, pandas 3.1.2 and OpenPyXL 3.1.5. No new application dependency or database migration was introduced in Phases 5–7.

The following checks passed on 2026-12-23. Run them from the repository root in an activated `.venv`.

```bash
python -m pip install -e '.[dashboard,reports]'
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -v
```

Run the [complete assessment workflow](docs/AI_WORKFLOW.md) or open the synthetic quickstart from [README.md](README.md) with a fresh ignored database. The Phase 7 clean public-file snapshot and actual browser assessment used separate ignored local databases and generated report bundles. All 74 automated tests passed with dashboard and report extras. See [validation](docs/VALIDATION.md) for precise commands, observed results, limitations and the repository privacy inspection.

## Remaining work and blockers

The Phase 7 completion criteria are validated and there are no outstanding roadmap implementation blockers. The owner retains final publication and sharing decisions for the repository and video. The dashboard assumes a trusted local operator. Evidence, applicability and safety requirements must be resolved separately from rating edits. The reviewed register is a projection for its assessment run, and management treatment and risk acceptance decisions remain organizational responsibilities. The repository owner performs all commits and pushes. The working tree is ready for manual review; no files have been staged or committed by the assistant.

| Phase | State | Scope |
| --- | --- | --- |
| 0 | Validated | Foundation and private/public boundaries |
| 1 | Validated | Company context, scoring and baseline inspection |
| 2 | Validated | Local PDF/structured ingestion, selected CSF Core, FTS5 and citations |
| 3 | Validated | Threat observations, draft risk assessment, scenario outcomes, persistence and review history |
| 4 | Validated | Streamlit analyst workspace, versioned scoring revisions and review decisions |
| 5 | Validated | AI-ready CLI, structured inputs, shared workflow and initial report export |
| 6 | Validated | Management reports and comprehensive scenario/report validation |
| 7 | Validated | Portfolio packaging, silent walkthrough, and final clean-environment demonstration |

## Exact next action

Review the final uncommitted repository contents, [portfolio walkthrough](docs/PORTFOLIO_DEMO.md), [curated sample](demo/sample_output/README.md), [final validation results](docs/VALIDATION.md#phase-7-checkpoint-2026-12-23) and the silent MP4 in ignored `outputs/`. The repository owner decides which approved public items to stage, commit and push manually. After the owner's commit, a fresh clone can follow the README quickstart and the portfolio workflow. No further implementation phase is required by the existing eight-phase roadmap. Future extensions may be considered separately.
