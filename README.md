# Threat2Risk

An AI-ready, local cybersecurity risk assessment and reassessment workbench for GRC analysts, cybersecurity risk consultants, IT auditors and security managers.

When a new threat report arrives, which company assets are exposed, which existing risks require reassessment, which controls require more evidence and which treatments should management prioritize? Threat2Risk is designed to help analysts answer those questions with reviewable, traceable draft findings.

**The complete eight-phase prototype is validated.** Threat2Risk includes an AI-ready CLI, local management report bundles and a Streamlit workspace with risk heatmaps, evidence, treatments and versioned analyst decisions. All eight synthetic scenarios and the complete reporting workflow have been validated. See the [roadmap](ROADMAP.md) and [current checkpoint](PROJECT_STATUS.md).

## Portfolio demonstration

![Threat2Risk dashboard showing the WurstCase baseline and active draft risk heatmaps](docs/images/risk-overview.png)

Explore the [two-minute portfolio walkthrough](docs/PORTFOLIO_DEMO.md), [synthetic sample management summary](demo/sample_output/README.md) and [sample risk comparison CSV](demo/sample_output/risk_comparison.csv). The screenshots and sample output were generated from the same public synthetic demonstration workflow, including an actual analyst review decision.

## What the workbench does

- Ingest and retrieve local searchable PDFs and structured source references with verified page or section citations, document versions and fingerprints.
- Inspect company assets, controls, dated evidence, baseline risks and configurable 5 × 5 ordinal scoring.
- Validate analyst-authored or AI-assisted structured observations, propose reassessments, deduplicate findings and retain uncertainty for human review.
- Compare original, active draft and reviewed ratings; record version-specific revisions and accept/reject decisions in the CLI or dashboard.
- Export a JSON comparison, Excel register and treatment plan, and Markdown executive briefing from a consistent persisted snapshot.

## Synthetic demonstration

Meet **WurstCase Robotics GmbH**, a fictional German manufacturer of commercial food-processing machinery. Its tagline is “Serious about machines. Prepared for the WurstCase.” The case includes 500 employees, illustrative annual revenue of EUR 78 million and fictional locations in Bratburg and Brezelheim.

The [case study](demo/CASE_STUDY.md) describes the quarterly cyber risk reassessment. The baseline is dated 2026-09-30 and the reassessment is dated 2026-12-15. All company and threat data is invented for the prototype.

- [Company context](demo/company.json) includes eight assets, ten controls, eleven control evidence records, six baseline risks and a five-point likelihood and impact matrix.
- [Evaluation scenarios](demo/scenarios.json) include deteriorating MFA coverage, ransomware recovery, supplier remote access, unknown gateway patch status, payment fraud, AI security, irrelevant threats and duplicate observations.

## Local setup

Clone or download the repository and open its root. Use Python 3.12 with virtual environment support. Install Poppler command-line utilities (`pdftotext` and `pdfinfo`) for PDF ingestion. SQLite with FTS5 support is required for local search. No model API key is required.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
mkdir -p local_data outputs
python -m pip install -e '.[dashboard,reports]'
python -m unittest discover -s tests -v
python -c "import threat2risk; print(threat2risk.__version__)"
```

On Windows, use `py -3.12 -m venv .venv` and activate with `.venv\Scripts\Activate.ps1` in PowerShell. Install Poppler for your platform and make its utilities available on `PATH`.

The installation command includes the optional dashboard and Excel extras for the complete workflow. See [validation](docs/VALIDATION.md) for verified versions and checks. The core services use the Python standard library and Poppler. Tests cover fixture integrity, runtime validation, matrix scoring, evidence freshness, ingestion, retrieval, citation verification, review history, dashboard consistency and report evaluation.

## Quickstart with the public demo

From the repository root in an activated environment, choose a fresh ignored SQLite path for synthetic work. With Poppler and the optional dashboard/report dependencies installed, run the prepared demo without any model API key. The launch example uses POSIX shell syntax. On Windows, set the `THREAT2RISK_DB` environment variable separately before starting Streamlit.

```bash
python -m threat2risk.cli demo load --db local_data/quickstart.sqlite3
python -m threat2risk.cli assessment compare --db local_data/quickstart.sqlite3 --assessment-id DEMO-2026-12-15
python -m threat2risk.cli report export --db local_data/quickstart.sqlite3 --assessment-id DEMO-2026-12-15 --output-dir outputs
THREAT2RISK_DB=local_data/quickstart.sqlite3 python -m streamlit run src/threat2risk/dashboard.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open the local Streamlit URL to review source evidence and the seven canonical findings. Alternatively, start with an empty synthetic database and click **Load synthetic demo** in the sidebar. Choose **Analyst review**, inspect S-01 and record the illustrative decision from the [walkthrough](docs/PORTFOLIO_DEMO.md). Export again after a decision to see the revised reviewed projection. The loader imports four bundled sources and eight observations and is idempotent. It also checks for private-only indexed sources and non-fictional assessments. Report export returns JSON paths to the comparison data, Excel workbook and Markdown briefing in a new bundle directory. The workbook opens to the assessment summary, followed by a risk comparison, residual profile, baseline and reviewed registers, active findings, prioritized treatment plan, citations, dated evidence and audit history. The [complete assessment workflow](docs/AI_WORKFLOW.md) demonstrates manual ingestion, verified retrieval, structured draft input, a CLI rating revision and version-specific decisions in a fresh database.

## Inspect the synthetic company and baseline

```bash
python -m threat2risk.cli company show --company demo/company.json
python -m threat2risk.cli register show --company demo/company.json
python -m threat2risk.cli register show --company demo/company.json --evidence-as-of 2026-12-15
```

These commands return JSON. Company inspection lists asset owners, dependencies, applicable controls and evidence assessments. Register inspection shows all six baseline risks with inherent, current residual and estimated target ratings, risk owners, rationale and linked control evidence. Choose a later evidence date to see stale and unknown control effectiveness without revising the original ratings. R-01, for example, has baseline scores 16 (High), 12 (High) and 8 (Moderate). See [observed baseline and evidence results](docs/VALIDATION.md#phase-1-checkpoint-2026-12-23).

Use `--assessment-id DEMO-2026-12-15 --db local_data/quickstart.sqlite3` in place of `--company demo/company.json` to inspect the immutable run snapshot. The same services are available directly in Python through `load_company`, `calculate_rating`, `assess_control` and `inspect_baseline` as documented in [architecture](docs/ARCHITECTURE.md).

## Ingest and retrieve public source evidence

```bash
python -m threat2risk.cli init --db local_data/quickstart.sqlite3
python -m threat2risk.cli ingest --db local_data/quickstart.sqlite3 --file demo/sources/synthetic_threat_pages.pdf --source-type synthetic_threat_fixture --publisher Threat2Risk --version 0.1.0 --published-on 2026-12-12 --permission synthetic
python -m threat2risk.cli ingest --db local_data/quickstart.sqlite3 --source-dir demo/sources
python -m threat2risk.cli search --db local_data/quickstart.sqlite3 --query 'identity compromise' --title 'Page Exercise'
python -m threat2risk.cli source show --db local_data/quickstart.sqlite3 --document-id DEMO-THREAT-001 --section 'Identity threats'
```

The search returns the fictional identity compromise passage on PDF page 1, with a stable document ID and fingerprint. Use `source verify` with an exact quote to validate a locator and supplied excerpt. The original scenario sections, nine NIST outcome summaries and a versioned MITRE ATT&CK® T1078 reference summary are also available offline. Authoritative Core statements can be imported from the pinned official catalog. See [knowledge base](docs/KNOWLEDGE_BASE.md) for private source configuration, metadata/date/title filters, verification commands and official reference import.

The default database is ignored `local_data/threat2risk.sqlite3`. To work with private source material, select a separate ignored `--db` such as `local_data/private_sources.sqlite3`. Source files stay in place.

## Import and inspect evidence-linked draft assessments

```bash
python -m threat2risk.cli ingest --db local_data/quickstart.sqlite3 --file demo/sources/synthetic_threat_brief.json --file demo/sources/attack_valid_accounts_reference.json
python -m threat2risk.cli assessment import --db local_data/quickstart.sqlite3 --company demo/company.json --input demo/assessment.json
python -m threat2risk.cli assessment list --db local_data/quickstart.sqlite3
python -m threat2risk.cli assessment compare --db local_data/quickstart.sqlite3 --assessment-id DEMO-2026-12-15
```

The authored [draft input](demo/assessment.json) supplies eight structured observations with verified source sections, mapped company records, explicit rationale and appropriate illustrative scoring inputs. The output classifies updates, a new risk candidate, review requirements, absent known exposure and a duplicate. Compare shows the original baseline, canonical proposals, all observation associations, their current review status and the reviewed register projection. For instance, R-01 retains its original residual score of 12 (High) and has a proposed score of 16 (High) supported by the documented MFA coverage decline.

Drafts remain pending until an analyst records a decision. A scored candidate can be accepted or rejected explicitly via the CLI (replace the placeholder with a real proposal ID and supply the actual approved rationale).

```bash
python -m threat2risk.cli review --db local_data/quickstart.sqlite3 --proposal-id PROPOSAL_ID --expected-revision-id original --decision accept --analyst 'Demo analyst' --rationale 'Reviewed the evidence and proposed treatment.'
```

Use `assessment revise --proposal-id PROPOSAL_ID --input demo/revision.json --db PATH` in the isolated demonstration for a pending S-01 rating revision. The structured [revision sample](demo/revision.json) contains the expected active version and all three estimate rationales. Inspect `active_revision_id` in comparison before recording a decision, then pass `--expected-revision-id original` or the exact revision ID to `review`. Unresolved review-required drafts require resolution before acceptance. The reviewed register changes only when a scored proposal has an accepted analyst decision. The baseline and review history remain available. Refer to [GRC methodology](docs/GRC_METHODOLOGY.md), [data dictionary](docs/DATA_DICTIONARY.md) and [validation](docs/VALIDATION.md) for the actual classification rules, input format and observed scenario results.

## Launch the analyst dashboard

Install the optional dashboard dependencies and start Streamlit from the repository root.

```bash
python -m pip install -e '.[dashboard]'
THREAT2RISK_DB=local_data/quickstart.sqlite3 python -m streamlit run src/threat2risk/dashboard.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open the local URL reported by Streamlit. Select **Load synthetic demo** in the sidebar to prepare the public source index and assessment when needed. This command selects the separate quickstart database. The default database without an explicit setting is `local_data/threat2risk.sqlite3`. To work on private sources use **Open database** with a separate ignored SQLite path (or set `THREAT2RISK_DB` before launch).

- **Risk overview** shows original, active draft and reviewed residual heatmaps, risk counts, prioritized changes and unresolved review reasons.
- **Analyst review** shows original/active/reviewed ratings, verified page or section citations, control evidence, rationale, treatment and revision/decision history. Open **Revise ratings and rationale** to edit the three estimates and append a pending version. Then record the intended decision and analyst rationale against the active version.
- **Company profile**, **Threat documents** and **Treatment actions** expose inventory, source search and evidence requests.

Original baselines and drafts remain immutable. Previously accepted ratings remain in the reviewed register while a later revision is pending or rejected. Acceptance of an unresolved review-required draft is blocked. The dashboard and `assessment compare` use the same SQLite state. Run `python -m threat2risk.cli assessment compare --db local_data/quickstart.sqlite3 --assessment-id DEMO-2026-12-15` to inspect persisted history. Keep real company databases and downloaded data local (see [security guidance](SECURITY.md)).

## Input templates for your own assessment

| Input | Use |
| --- | --- |
| [Company context](demo/company.json) | Assets, controls, evidence, immutable initial risk register and ordinal criteria |
| [Structured source](demo/sources/synthetic_threat_brief.json) | Versioned document metadata and searchable section text |
| [Assessment draft](demo/assessment.json) | Observations, source citations, company references, three rating estimates and proposed treatments |
| [Revision](demo/revision.json) | All three rating estimates, analyst, rationale and expected active revision |

Use a separate ignored database and local input files for private work. Follow the [own-data walkthrough](docs/PORTFOLIO_DEMO.md) and [JSON data dictionary](docs/DATA_DICTIONARY.md). A coding assistant can follow [AGENTS.md](AGENTS.md) and the [AI workflow](docs/AI_WORKFLOW.md) to prepare structured drafts and retrieve verified source context.

## Product workflow

1. Load and validate a company profile, assets, controls, evidence and baseline register.
2. Ingest permitted sources locally and retrieve and verify excerpts with document and page or section references.
3. Use synthetic observations or AI-assisted structured drafts to map threats to company context.
4. Validate references, calculate ratings, compare proposals against the baseline and identify evidence gaps.
5. Revise draft ratings and rationale in the CLI or dashboard, inspect source evidence and record analyst decisions.
6. Export a JSON assessment comparison, Excel register and treatment plan, and Markdown briefing from the shared state.

The implemented architecture combines Python services, SQLite FTS5, Poppler, the CLI and Streamlit. CLI and dashboard workflows share assessment logic and local state. OpenPyXL powers the management workbook and preserves numeric scoring fields, accepted-version links and unscored values. The Markdown briefing summarizes the dated residual profile, baseline-only risks, draft and reviewed scores, treatment owners, assumptions and unresolved issues. See the [architecture and CLI contract](docs/ARCHITECTURE.md) and [Phase 6 evaluation results](docs/VALIDATION.md#phase-6-checkpoint-2026-12-23).

Coding assistants can start by reading `AGENTS.md` and `PROJECT_STATUS.md`. Example prompts

- “Inspect the synthetic baseline risk register and summarize the controls with evidence gaps.”
- “Find and verify the fictional identity-compromise citation, then compare the evidence-linked R-01 draft with its baseline.”
- “Run the documented synthetic CLI assessment in a fresh database, export reports and confirm the draft and decisions in Streamlit.”

See the [AI workflow](docs/AI_WORKFLOW.md) for executable instructions and structured examples.

Keep private source PDFs in their existing location or in `local_data/`, and configure a source folder locally. Store extracted text, indexes, company records and reports in ignored folders. See [knowledge base](docs/KNOWLEDGE_BASE.md) and [security](SECURITY.md).

## Architecture and limits

![Threat2Risk local architecture](docs/images/architecture.png)

The prototype assumes a trusted local operator. Search works with text-bearing documents and approved structured sources; scanned PDFs may require separate OCR. Score levels are ordinal analyst estimates based on documented organizational exposure, business consequence and evidence. Exact indexed citation verification supports provenance. Source authenticity, applicability, specialist review and management risk acceptance remain organizational responsibilities. The optional AI-assisted workflow uses structured inputs and deterministic local validation. The synthetic demonstration requires no model API key.

The retrieval layer uses local SQLite FTS5 lexical search with BM25 ranking. A coding assistant can retrieve cited excerpts as context for a structured assessment draft, which Threat2Risk validates and scores. Direct model generation and semantic/vector retrieval remain potential extensions. A fresh public demonstration imports the four bundled source fixtures; approved additional documents can be indexed locally in a separate database.

## Project documentation

- [Roadmap](ROADMAP.md), [project status](PROJECT_STATUS.md) and [portfolio walkthrough](docs/PORTFOLIO_DEMO.md)
- [Architecture](docs/ARCHITECTURE.md), [GRC methodology](docs/GRC_METHODOLOGY.md) and [data dictionary](docs/DATA_DICTIONARY.md)
- [Knowledge base](docs/KNOWLEDGE_BASE.md) and [AI workflow](docs/AI_WORKFLOW.md)
- [Decisions](docs/DECISIONS.md), [validation](docs/VALIDATION.md) and [worklog](docs/WORKLOG.md)
- [Contributing](CONTRIBUTING.md), [assistant instructions](AGENTS.md), [security](SECURITY.md) and [changelog](CHANGELOG.md)

Licensed under [Apache-2.0](LICENSE). Third-party source materials retain their own applicable terms.
