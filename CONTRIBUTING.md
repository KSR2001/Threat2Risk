# Contributing to Threat2Risk

Read [AGENTS.md](AGENTS.md), [PROJECT_STATUS.md](PROJECT_STATUS.md) and [ROADMAP.md](ROADMAP.md) before starting. The phase completion checks define scope.

## Development setup

Use Python 3.12 and a fresh environment from the repository root.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

For dashboard and reporting work, install `python -m pip install -e '.[dashboard,reports]'`. Check the recorded dependency and runtime requirements in [docs/VALIDATION.md](docs/VALIDATION.md). For PDF work, verify `pdftotext -v` and `pdfinfo -v`, then exercise the public source commands in [docs/KNOWLEDGE_BASE.md](docs/KNOWLEDGE_BASE.md). The source tests create temporary SQLite indexes and do not require private material or network access. Use platform-specific venv activation if needed.

Keep implementation modules under `src/threat2risk/` and automated checks in `tests/`. Favor shared domain services, precise validation errors and straightforward data types. For company or scoring changes, run the suite and `python -m threat2risk.cli register show --company demo/company.json` to inspect the full baseline. The roadmap defines when the remaining services are implemented.

## Adding demonstration scenarios and sources

Keep demonstration content fictional and consistent with [demo/CASE_STUDY.md](demo/CASE_STUDY.md). Add stable scenario IDs and source sections, observations, asset and evidence references, and explicitly documented expected behavior in `demo/scenarios.json`. Validate references and update the regression checks if the fixture version changes. Use expectations as acceptance criteria during testing. Maintain separate analyst-authored input observations in `demo/assessment.json`, with verified source locators, mapping context and scoring assumptions. The engine derives results from validated inputs and scoring rules; runtime logic does not read the `expected` fields.

For sources, record title, publisher, version or date, source role, permission or redistribution status and page or section metadata. Use links for official material and include public source passages only with suitable terms. Keep commercial content and private operational evidence out of committed files. See [knowledge base](docs/KNOWLEDGE_BASE.md).

## Preparing a handoff

Run relevant checks, examine `git status --short --branch`, inspect changed files and update the status, validation, worklog and relevant documentation as described in `AGENTS.md`. Examine all files and commit metadata against the [security requirements](SECURITY.md) before publication. Keep the author identity to the chosen public handle and GitHub no-reply address. Use concise, non-identifying commit messages.

Automated assistants leave changes uncommitted and return them to the repository owner for review. The repository owner performs all commits and pushes, including changes prepared by coding assistants.

## Dashboard development

Install `python -m pip install -e '.[dashboard]'` and run the complete suite with `python -m unittest discover -s tests -v`. The Streamlit AppTest coverage uses isolated temporary SQLite databases, the public synthetic sources and shared review services. It checks demo loading, risk heatmap counts, navigation, citation retrieval, revisions and version-bound decisions. Run the application on loopback with `python -m streamlit run src/threat2risk/dashboard.py --server.address 127.0.0.1 --browser.gatherUsageStats false`. Keep the demo and private databases separate. Schema migration must preserve original snapshots, sources, reviews and draft history.

## CLI and report development

Install `python -m pip install -e '.[dashboard,reports]'` to run the full integration suite and report checks. Follow [AI_WORKFLOW.md](docs/AI_WORKFLOW.md) with a fresh ignored synthetic database. The automated tests exercise real CLI subprocesses, open exported Excel files and check Streamlit against CLI-created revisions and decisions. Report export derives all three artifacts from one persisted comparison and creates a separate bundle directory on each run. Keep generated files under ignored `outputs/`. Review command help, exit statuses and sanitized diagnostics when updating the CLI.

For Phase 6 report evaluation, run `python -m unittest discover -s tests -p test_reporting.py -v` and the full suite. The reporting tests check all eight synthetic scenarios against persisted results, reopen the workbook and compare numeric ratings, configured bands, source fingerprints, evidence links and exact-version review decisions. The existing CLI contract and full JSON comparison are preserved. See [validation](docs/VALIDATION.md#phase-6-checkpoint-2026-12-23) for the observed scenario and report results.

## Portfolio packaging

The Phase 7 public preview consists of `docs/images/` (architecture diagram and real synthetic dashboard screenshots), `docs/PORTFOLIO_DEMO.md` and the deliberately curated `demo/sample_output/` excerpt. Run `python -m unittest discover -s tests -p test_portfolio_sample.py -v` to confirm that the sample comparison matches a fresh synthetic report after accepting the original S-01 draft. Keep raw databases, full generated reports, video recordings and build intermediates in ignored `local_data/` or `outputs/`. Browser and video production tools used for the portfolio capture remain separate from application dependencies. Before publishing, inspect public screenshots and sample output for personal and device-identifying data.
