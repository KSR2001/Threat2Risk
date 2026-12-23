# Validation

## Phase 0 checkpoint

The installed foundation and original synthetic fixtures were tested in an isolated virtual environment. Future risk assessment acceptance checks are listed below. At this checkpoint the package foundation preceded the risk services, ingestion, dashboard, review persistence and reporting pipeline.

### Verified runtime and dependencies

| Dependency | Requirement or selected version | Observed result |
| --- | --- | --- |
| Python | Python 3.12 (`>=3.12,<3.13`) | 3.12.16. Fresh `venv` and editable install succeeded |
| pip | Available in venv | 26.3.1. Dependency consistency check succeeded |
| SQLite | With FTS5 | 3.55.0 in the selected Python. FTS5 table, insertion and query succeeded |
| Poppler | `pdftotext`, `pdfinfo` available on PATH | 26.01.0 and 26.05.0 respectively. Version commands succeeded |
| Streamlit | Optional dashboard extra, 1.69.0 | Installed and version command succeeded |
| OpenPyXL | Optional reports extra, 3.1.5 | Imported and in-memory workbook save/load succeeded |
| Threat2Risk | Local editable package, 0.1.0 | Imported and reported version |

The direct optional dependencies are pinned in `pyproject.toml`. Build isolation installs the setuptools backend. The standard library provides the current fixture tests. Transitive dependency resolution is handled by pip and is not locked. The test scope is the selected Python 3.12 environment.

### Reproduce setup and fixture checks

From the repository root, using a POSIX-style shell:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python --version
python -m pip --version
python -m pip install -e '.[dashboard,reports]'
python -m pip check
python -m unittest discover -s tests -v
python -c "import threat2risk; print(threat2risk.__version__)"
python -m streamlit --version
pdftotext -v
pdfinfo -v
```

Observed results include successful installation, `No broken requirements found`, four fixture tests passing, package version `0.1.0` and the dependency versions above. The three demo files were compared against the approved originals and matched byte-for-byte. The roadmap's original content and phase estimates were preserved, with a checkpoint appended.

| Fixture test | Verified property | Actual |
| --- | --- | --- |
| `test_company_identity_and_fixed_dates` | Fictional flags, dataset version, profile ID, employee count/site totals and fixed dates | Pass |
| `test_asset_control_and_evidence_references` | 8 assets, 10 controls, 11 evidence records, unique IDs, linked assets/controls, evidence status and dates | Pass |
| `test_baseline_risks_and_matrix` | 6 baseline risks, owner and rationale, asset/control links, valid input ratings and complete non-overlapping score bands | Pass |
| `test_scenario_references_and_expectations` | 8 unique scenarios, ID and section references, evidence applicability, expected baseline associations and duplicate link integrity | Pass |

### Reproduce local capability checks

```bash
python - <<'PY'
import sqlite3
from io import BytesIO
from openpyxl import Workbook, load_workbook

with sqlite3.connect(':memory:') as db:
    db.execute('CREATE VIRTUAL TABLE pages USING fts5(body)')
    db.execute('INSERT INTO pages VALUES (?)', ('credential recovery',))
    count = db.execute('SELECT COUNT(*) FROM pages WHERE pages MATCH ?', ('credential',)).fetchone()[0]
    assert count == 1
    print('SQLite', sqlite3.sqlite_version, 'FTS5 query passed')

workbook = Workbook()
workbook.active.append(['Risk', 'Score'])
output = BytesIO()
workbook.save(output)
output.seek(0)
assert load_workbook(output).active['B1'].value == 'Score'
print('OpenPyXL in-memory workbook save/load passed')
PY
```

Observed one matching FTS5 row and successful workbook save/load. Poppler checks establish tool availability. Page extraction and source verification remain Phase 2 checks.

### Local configuration and public/private boundary

For a configured `local_data/config.toml` that uses the format in [KNOWLEDGE_BASE.md](KNOWLEDGE_BASE.md), the following check reports directory availability without printing its location.

```bash
python - <<'PY'
import tomllib
from pathlib import Path
config = tomllib.loads(Path('local_data/config.toml').read_text())
assert Path(config['knowledge_base']['source_directory']).expanduser().is_dir()
print('Local source configuration: readable and directory exists')
PY

git check-ignore FIRST_PROMPT.md .env configs/local.local.json local_data/config.toml local_data/private.pdf local_data/extract.txt local_data/index.sqlite local_data/company.json local_data/setup.log outputs/private.md outputs/risk.xlsx .venv/bin/python .pytest_cache/cache
git status --short --ignored
```

The configured source directory existed. `git check-ignore` listed all representative private paths. Local configuration and setup logs are within the ignored data directory, and the Python environment, package metadata and Python caches are ignored. The public JSON fixtures are outside ignored directories and available for version control. The original source collection remains outside the repository. No source collection was ingested during Phase 0. Candidate inspection covered 25 public files (including the existing license). The private-identifier/path scan, relative documentation link check and whitespace diff check passed. The private bootstrap file is absent from the repository.

Before any future commit, inspect candidate files, diffs, staged files and commit metadata for private material, personal information and device details. Verify the owner's intended public handle and GitHub no-reply address privately. See [SECURITY.md](../SECURITY.md).

## Phase 1 checkpoint (2026-12-23)

### Reproduce implementation checks

Use the existing Python 3.12 virtual environment from the repository root.

```bash
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -v
python -m threat2risk.cli company show --company demo/company.json
python -m threat2risk.cli register show --company demo/company.json
python -m threat2risk.cli register show --company demo/company.json --evidence-as-of 2026-12-15
```

All 27 tests passed in Python 3.12.16, including the four original Phase 0 tests. Dependency and compile checks passed. The inspection commands returned valid JSON, with 8 assets, 10 controls, 11 historical evidence records, 10 derived control assessments and 6 baseline risks. The original three demo files were compared against the approved originals again and matched byte-for-byte. No dependency was added for this phase. The original roadmap prefix and phase estimates were preserved.

Representative private paths still pass the Phase 0 `git check-ignore` command, and the private bootstrap remains absent. Public candidate inspection covered all 32 tracked or unignored files, including the license. The private identifier/path scan, relative documentation link check and diff whitespace check passed.

| Test module | Tests passed | Verified behavior |
| --- | --- | --- |
| `test_demo_fixtures.py` | 4/4 | Original fixture integrity and eight scenario associations |
| `test_company.py` | 15/15 | Typed inventory, stable ID maps, immutable inputs and ratings, required fields and types, duplicate IDs, linked assets/controls/evidence, invalid dates and JSON/file errors, temporal evidence eligibility and selection, expiry-day boundary, unknown/missing/stale/partial/ineffective states, same-date conflicts, preserved baseline |
| `test_risk.py` | 5/5 | All 25 likelihood/impact combinations, custom matrix bands and criteria, invalid values and malformed configurations |
| `test_cli.py` | 3/3 | Company and baseline JSON views, later evidence inspection with original ratings, sanitized diagnostic and nonzero exit on invalid inputs |

### Observed baseline risk ratings

All published rating inputs are from the baseline dated 2026-09-30. These scores and labels were calculated by `calculate_rating` from the existing methodology and inspected through the baseline service. The second rating is the residual estimate recorded at the baseline date. The third is an estimated target.

| Risk ID | Inherent | Current residual | Estimated target |
| --- | --- | --- | --- |
| R-01 | 4 × 4 = 16 High | 3 × 4 = 12 High | 2 × 4 = 8 Moderate |
| R-02 | 4 × 5 = 20 Critical | 3 × 5 = 15 High | 2 × 4 = 8 Moderate |
| R-03 | 4 × 5 = 20 Critical | 2 × 5 = 10 High | 1 × 5 = 5 Moderate |
| R-04 | 4 × 4 = 16 High | 3 × 4 = 12 High | 2 × 4 = 8 Moderate |
| R-05 | 4 × 5 = 20 Critical | 2 × 5 = 10 High | 1 × 5 = 5 Moderate |
| R-06 | 4 × 4 = 16 High | 2 × 4 = 8 Moderate | 1 × 4 = 4 Low |

Baseline inspection returns each risk's name, owner, linked assets and controls, three computed ratings and supplied rationale. Each risk has at least one control needing evidence review on the baseline date. The command with `--evidence-as-of 2026-12-15` returns the same rating inputs, scores and labels alongside newer evidence.

### Observed control evidence assessments

| Control | Baseline 2026-09-30 | Reassessment 2026-12-15 |
| --- | --- | --- |
| C-01 | E-01 current/partial | E-02 current/partial |
| C-02 | E-03 current/effective | E-03 current/effective (expiry date inclusive) |
| C-03 | Missing/unknown | E-04 current/partial |
| C-04 | Missing/unknown | E-05 current/partial |
| C-05 | E-06 current/effective | E-06 stale/unknown |
| C-06 | Missing/unknown | E-07 current/partial |
| C-07 | Missing/unknown | E-08 current/unknown |
| C-08 | Missing/unknown | E-09 current/partial |
| C-09 | Missing/unknown | E-10 current/partial |
| C-10 | Missing/unknown | E-11 current/partial |

Both dates were inspected through the implemented company service. Missing evidence is represented by an empty selection and an unknown effectiveness state. Expired evidence retains its original observation and status. The latest eligible observation takes precedence over older observations and the original baseline ratings are preserved. Tests also verified that a later-collected record is excluded from an earlier assessment, new unknown evidence is retained, and inconsistent same-date records require review. The domain supports an explicitly evidenced ineffective status while preserving the original fixture statuses.

### Scope and limitations

Phase 1 uses in-memory typed company records and read-only inspection. The fixture supplies one shared baseline rationale per risk. It contains no individually verified target-treatment completion evidence. The inspection exposes evidence freshness and review requirements while retaining analyst-supplied ratings. Threat observation matching, reassessment decisions, persistence, retrieval, full scenario validation and reporting remain later-phase work. No private source was ingested during Phase 1.

## Phase 2 checkpoint (2026-12-23)

### Reproduce the portable checks

Use the existing Python 3.12 virtual environment from the repository root. Tests use synthetic sources, temporary databases and Poppler. They require no private documents or network access.

```bash
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -v
pdfinfo -v
pdftotext -v
python -m threat2risk.cli init
python -m threat2risk.cli ingest --file demo/sources/synthetic_threat_pages.pdf --source-type synthetic_threat_fixture --publisher Threat2Risk --version 0.1.0 --published-on 2026-12-12 --permission synthetic
python -m threat2risk.cli ingest --source-dir demo/sources
python -m threat2risk.cli search --query 'identity compromise' --title 'Page Exercise'
python -m threat2risk.cli search --query 'zzzyyx improbable term'
python -m threat2risk.cli source verify --document-id DEMO-THREAT-001 --section 'Identity threats' --excerpt 'stolen employee credentials'
python -m threat2risk.cli register show --company demo/company.json
```

All 44 tests passed in Python 3.12.16; dependency and compile checks passed. SQLite 3.55.0 had FTS5 support, and Poppler `pdftotext` 26.01.0 and `pdfinfo` 26.05.0 were present. The original 27 tests passed without modification. The 17 new tests cover the source store, retrieval and CLI. PDF checks were executed (no skipped tests). No new Python dependencies were added.

| Test module | Tests passed | Verified behavior |
| --- | --- | --- |
| Previous company, scoring, fixture and inspection modules | 27/27 | Phase 0 and Phase 1 regression coverage |
| `test_knowledge_base.py` | 14/14 | PDF page boundaries, empty and partial text, malformed/unsupported inputs, missing tool failure and retry, SHA-256 deduplication and changed-version preservation, immutable explicit IDs, transaction rollback, literal ranked search and filters, verified contiguous excerpts, scenario and NIST section locators, local config discovery |
| `test_knowledge_cli.py` | 3/3 | Initialization, ingestion, persistent listing, search and quote verification, duplicate handling, empty search and sanitized error behavior |

### Observed public source index and retrieval

The default ignored demo index contains four documents and 28 searchable locators after optional authoritative NIST catalog ingestion.

| Source | Locators | Actual result |
| --- | --- | --- |
| Synthetic threat page exercise | 2 physical PDF pages | Indexed. Identity compromise query matched page 1, ransomware recovery matched page 2. |
| `DEMO-THREAT-001` | 8 original scenario sections | Indexed; every supplied scenario observation resolves to its original section. |
| `NIST-CSF-2.0-SELECTED-SUMMARIES` | 9 attributed summary sections | Indexed; search by `PR.AA-03` resolves that section. |
| Official NIST CSF 2.0 OSCAL catalog 1.2.1 | 9 selected outcome statements | Indexed; source fingerprint verified against the pinned official catalog and `PR.AA-03` resolved. |

The synthetic identity search returned document ID `DOC-365cedda3076df8f8720fa369ef633495f90b4275a76ee89d1b8dacaa69d003b`, page 1, and its indexed text. `verify_source` verified the exact returned excerpt on that page. Unmatched terms returned an empty result. Re-ingestion reported duplicate for all four sources and document count remained four. SQLite integrity, foreign-key and FTS5 external-content integrity checks also passed on both the demo and private index. The extracted text and document IDs are stable for the stored source versions. A changed synthetic PDF test produced a new fingerprint and preserved the original citation. The exact authoritative catalog import, release, fingerprint and selected outcomes are documented in [KNOWLEDGE_BASE.md](KNOWLEDGE_BASE.md).

### Observed private source check

The configured private source directory was available. A deliberately small selection of four PDFs was ingested into a separate ignored private index. Source locations, titles, excerpts and fingerprints are retained locally and excluded from this public validation record.

| Source role | Physical pages | Searchable pages | Status |
| --- | ---: | ---: | --- |
| Threat report | 58 | 58 | Indexed |
| Threat report | 56 | 56 | Indexed |
| Practitioner guidance | 8 | 8 | Indexed |
| Practitioner guidance | 62 | 61 | Partial |
| **Total** | **184** | **183** | 4 stored documents |

Re-ingesting each private file reported duplicate. A private query returned a source citation and exact excerpt verification succeeded. Neither source files nor private extracted text were copied to public project files. Metadata was recorded where verified; dates or publishers that could not be established remain unknown. One extracted page contained no searchable text, so its physical locator remains in the register for review. OCR is a future extension.

### Privacy and scope

The three original `demo/` fixtures matched their approved originals byte-for-byte. The public PDF fixture is authored synthetic content and is explicitly allowlisted; other PDFs and databases remain ignored. The downloaded catalog, public/demo index and private index all reside in ignored `local_data/`. Representative private-path ignore checks and inspection of all 40 public candidate files passed, including synthetic PDF text and metadata checks, private-identifier/path inspection, relative documentation link checks and text-file whitespace checks. The private bootstrap file is absent. The repository owner performs commits and pushes.

Current source verification establishes provenance against stored extracted text and checks exact quote membership. Analysts must authenticate underlying sources and assess business applicability. Company context and baseline remain immutable in-memory records. Threat observation validation, draft scoring, reassessment persistence, analyst decisions and scenario outcomes remain Phase 3 and later work. FTS5 is lexical retrieval and OCR is outside this phase.

## Phase 3 checkpoint (2026-12-23)

### Reproduce the portable checks

Use the existing Python 3.12 virtual environment from the repository root. Tests use synthetic sources, temporary SQLite databases and no external model service.

```bash
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -v
python -m threat2risk.cli ingest --file demo/sources/synthetic_threat_brief.json --file demo/sources/attack_valid_accounts_reference.json
python -m threat2risk.cli assessment import --company demo/company.json --input demo/assessment.json
python -m threat2risk.cli assessment list
python -m threat2risk.cli assessment compare --assessment-id DEMO-2026-12-15
python -m threat2risk.cli register show --company demo/company.json
```

All 58 tests passed in Python 3.12.16, including 44 previous checks and 14 new checks. The previous CLI schema-version assertion was updated for the intentional version 2 migration. Dependency and compile checks passed. No additional Python dependency was required. The source DB migration preserved source records and FTS5 search results. SQLite integrity, foreign-key and FTS5 external-content integrity checks passed on both local databases.

| Test module | Tests passed | Verified behavior |
| --- | --- | --- |
| Phase 0–2 regression tests | 44/44 | Original fixture integrity, baseline scoring/evidence, source ingestion, retrieval and citations, CLI |
| `test_assessment.py` | 12/12 | Eight expected classifications and baseline associations, exact citations and invalid IDs/quotes/dates, technique verification, evidence/warnings, canonical matching and ambiguity, unchanged classification, atomic rollback, duplicate replays, immutable snapshots, later-date reassessment, schema migration, acceptance/rejection and reviewed register |
| `test_assessment_cli.py` | 2/2 | Persistent assessment import/list/compare, review event and baseline preservation, replay and sanitized input errors |

### Observed scenario outcomes

The original expected classifications and baseline associations are read from [demo/scenarios.json](../demo/scenarios.json) by the tests. The engine is driven by the independently authored [demo/assessment.json](../demo/assessment.json) inputs, which contain actual source sections, mapped company records, analyst assumptions, scoring inputs and treatments.

| Scenario | Expected | Observed | Original residual / proposed residual |
| --- | --- | --- | --- |
| S-01 Worsening workforce MFA | `update_candidate`, R-01 | Matched R-01. Verified original Identity threats section, E-01 and E-02, partial C-01, linked treatment. | 12 High / 16 High |
| S-02 Ransomware recovery | `update_candidate`, R-02 | Matched R-02, E-04/E-05 partial and linked treatment. | 15 High / 20 Critical |
| S-03 Supplier remote access | `review_required`, R-03 | Matched R-03, stale/unknown C-05 and specialist safety review. | 10 High / no draft rating |
| S-04 Emerging gateway exploit | `review_required`, R-05 | Matched R-05, current/unknown C-07 and uncertain technology applicability. | 10 High / no draft rating |
| S-05 AI-generated supplier impersonation | `new_risk_candidate` | Candidate with stable `R-NEW-` ID, no baseline ID, A-08/C-10 and partial E-11, Finance Director owner and treatment. | No baseline / 12 High |
| S-06 Malicious engineering AI document | `review_required`, R-06 | Matched R-06, partial E-10 and unresolved feasibility/leakage testing. | 8 Moderate / no draft rating |
| S-07 Unused technology | `no_known_exposure` | No mapped assets, recorded inventory limitation and no risk ID or scored proposal. | No baseline / no draft rating |
| S-08 Repeated identity observation | `duplicate`, R-01 | Linked to S-01's existing proposal ID and R-01. No second proposal or risk record. | Same R-01 association |

S-01's proposed inherent/current/target scores are 16/16/8. S-02's are 20/20/8. S-05's are 16/12/8. All scores and labels were calculated from the provided five-point methodology. The original baseline values remain unchanged. The T1078 technique reference used for S-01 is verified against its versioned indexed technique section and exact official URL, with attribution in [knowledge base](KNOWLEDGE_BASE.md).

The local demo import observed eight observation associations and seven canonical records (including the no-known-exposure conclusion). All seven remain pending in the default synthetic assessment. Six original baseline risks and six risks in the pending reviewed register were returned. Re-importing the same eight inputs replayed all eight associations without adding proposals. The source index now contains five documents and 29 searchable locators, including the newly indexed ATT&CK summary; the separate private source index still contains four documents and 183 searchable pages. Both databases use schema version 2.

### Observed decision and persistence checks

Tests use separate temporary assessment databases. Accepting S-01 created a review event and changed the reviewed register projection from residual 12 to 16 while its baseline stayed 12. Repeating the identical decision replayed the same event. Rejecting that proposal appended history and returned its reviewed rating to the original value. Accepting the scored new S-05 draft added one reviewed risk; accepting S-07's no-known-exposure conclusion added no risk. S-03 could not be accepted without resolving its outstanding requirements. Rejection remained available. A revised assessment date after C-02's expiry correctly required review for the workforce scenario without changing the prior assessment.

An invalid late observation rolled back the entire assessment batch, and invalid IDs, source locators, fabricated excerpts, future evidence and wrong technique references were rejected with sanitized diagnostics. The original baseline snapshot is fingerprint-bound to an assessment ID and date; a conflicting import fails instead of changing history. The `unchanged` classification was tested separately with the three ratings and scope held equal to the baseline.

### Privacy and scope

The three original demo fixtures matched their approved originals byte-for-byte. Source/configuration and assessment databases remain ignored, and the original private sources were not changed during Phase 3. The public assessment input and technique reference summary contain fictional analyst judgments and attributed public reference information. The default demo review state remains pending. All 48 public candidate files passed private-identifier/path inspection, relative link and text whitespace checks. The public PDF text and metadata were checked separately. Representative private paths remain ignored. The repository owner retains commit and push responsibility.

The engine verifies exact quotations and company references, calculates analyst-provided ratings and records explicit review requirements. Analysts remain responsible for assessing technology applicability, documenting assumptions and obtaining management decisions in accordance with appetite. Accepted scored proposals affect the reviewed register for the selected run. Interactive rationale/rating revisions, the Streamlit dashboard and integrated reporting remain upcoming phases. Phase 6 will run the comprehensive reporting and scenario validation.

## Phase 4 checkpoint (2026-12-23)

### Reproduce the dashboard validation

Use the existing Python 3.12 virtual environment from the repository root.

```bash
python -m pip install -e '.[dashboard]'
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -v
python -m streamlit run src/threat2risk/dashboard.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open the local URL and select **Load synthetic demo** if required. Navigate to **Risk overview**, **Analyst review**, **Company profile**, **Threat documents** and **Treatment actions**. The automated interaction tests use temporary databases rather than changing the default demo. Stop the local server with Ctrl+C when finished.

The editable dashboard installation, dependency check and compile check succeeded. All 64 tests passed in Python 3.12.16, including 58 previous checks and six new checks, with the installed dashboard dependencies (Streamlit 1.69.0, Altair 6.4.0 and pandas 3.1.2). The latter two previously installed packages are now explicitly declared dashboard dependencies.

| Test module | Tests passed | Verified behavior |
| --- | --- | --- |
| Phase 0–3 regressions | 58/58 | Original fixtures, scoring, retrieval, assessment, duplicate/replay and review |
| `test_revisions.py` | 4/4 | Immutable original draft, linked revisions, exact-version decisions, stale form rejection, invalid/no-change estimates, unresolved requirement safeguard, prior accepted projection, v2 migration and separate private/demo loading |
| `test_dashboard.py` | 2/2 | Idempotent demo load, all five views, three heatmaps and configured cell counts, indexed citation verification, real revision and accept/reject form submissions, persisted reviewed register and original baseline |

### Observed dashboard results

- Local Streamlit server returned HTTP 200 for its health endpoint and root page. Browser visual inspection confirmed the synthetic company title, four summary metrics (six baseline risks, seven findings, seven pending reviews, six reviewed register entries), baseline and scored-draft heatmaps, and the analyst review rating comparison. Adjusted heatmap display height so all five likelihood levels and cell counts are readable. The temporary server was stopped after inspection.
- Streamlit AppTest loaded the synthetic assessment in a temporary empty database, confirmed six baseline risks and three scored active drafts, inspected the configured 5 × 5 matrix, and navigated all workspace views. The baseline likelihood 3 / impact 4 cell correctly contained two High risks. Search found and verified an exact public source excerpt with its locator and fingerprint.
- In the isolated AppTest workflow the analyst selected S-01 / R-01. The original residual baseline remained score 12 and the original draft 16. Revising likelihood from 4 to 5 at impact 4 produced a pending active draft score 20, with explicit revised rationale. Accepting that revision changed the reviewed register to 20 and recorded the exact revision ID. Rejecting that accepted revision returned the reviewed risk to baseline 12, with original draft, revision payload and both decisions available in history. CLI/domain comparison reads the same persisted state.
- The service tests also accepted the original score 16, created a pending revision score 20 while the reviewed register stayed 16, accepted that revision, and rejected a later alternative revision while reviewed score 20 remained. Stale revision submissions, invalid ratings, unchanged edits, and acceptance of unresolved proposals were rejected. A synthetic assessment could not be loaded into a private-only index.

### Repository and privacy checks

Schema version 2 migrated to version 3 with original sources, proposals and review events retained. Both existing local databases passed SQLite integrity, foreign-key and FTS5 external-content integrity checks. The demo index retained five sources and 29 searchable locators; the private index retained four sources and 183 searchable pages. The default synthetic assessment retained eight observation associations, seven original canonical proposals and six baseline and reviewed risks, with all decisions pending and no validation edits. The original company, scenario and case study files were unchanged. Private records remain in ignored databases. All 53 public candidate files passed private-identifier/path inspection, relative link and text whitespace checks; synthetic PDF text and metadata were checked separately. Representative private paths remain ignored.

Interactive revisions intentionally edit rating levels and their rationale on the frozen company and evidence snapshot. Changing observation scope, source or company evidence requires a separate validated reassessment input. The reviewed register remains a projection for a selected assessment run, and management approval remains an organizational decision. Extended CLI revision/demo commands and reporting remain upcoming phases.

## Phase 5 checkpoint (2026-12-23)

### Reproduce the complete workflow

Run in the existing Python 3.12 virtual environment from the repository root.

```bash
python -m pip install -e '.[dashboard,reports]'
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -v
```

The editable installation, dependency check and compile check succeeded. OpenPyXL 3.1.5 was installed alongside Streamlit 1.69.0, Altair 6.4.0 and pandas 3.1.2. No new dependency was needed. All 69 tests passed, including the complete 64-test Phase 4 suite plus five new focused checks in `tests/test_phase5_cli.py`.

Follow the exact commands in [AI workflow](AI_WORKFLOW.md#reproduce-the-complete-synthetic-workflow), beginning with a fresh ignored database under `local_data/` and ending with report export and the same database in Streamlit. The validation run used explicit initialization, company and register inspection, PDF/structured ingestion, page-level search, section resolution and exact excerpt verification, structured import, list, compare, persisted company/register inspection, original-draft acceptance, structured revision, exact-version acceptance and export. The subsequent idempotent `demo load` and `assessment compare` returned the same complete comparison. The report bundle was kept under ignored `outputs/`.

### Observed CLI and dashboard behavior

| Check | Observed result |
| --- | --- |
| Fresh database and approved sources | Four documents, physical PDF page 1 returned for identity compromise, exact `Identity threats` excerpt verified |
| Assessment import | Eight observations, seven canonical proposals, six original baseline risks, seven pending proposals, six reviewed register entries. S-08 links to S-01. |
| Persistent inspection | Company and baseline available from the immutable assessment snapshot, including its fingerprint and assessment date |
| Original S-01 acceptance | R-01 original baseline residual remained 12, reviewed register rose to 16 |
| Structured `assessment revise` | Original draft residual remained 16, active revision became 20 (4 × 5, Critical) with explicit fictional severe-impact assumption; review status pending and reviewed residual stayed 16 |
| Exact-version acceptance | Active and reviewed residual 20, baseline 12, original draft 16; two decision events linked to their respective versions |
| Idempotent demo load | All eight observation associations replayed, no new canonical records, comparison unchanged |
| Streamlit AppTest on that exact CLI-generated database | Six baseline risks, seven canonical findings, six pending reviews, six reviewed risks. The S-01 rating table displayed baseline 12 (3 × 4), original draft 16 (4 × 4), active revision 20 (4 × 5) and reviewed 20 (4 × 5). Exact source excerpt verified in the analyst view. |
| Fresh database integrity | `PRAGMA integrity_check` returned `ok`; `PRAGMA foreign_key_check` empty; FTS5 external-content integrity check passed. |

The five new regression checks run normal CLI subprocesses. They validate demo loading/replay, filtered search, source verification, snapshot inspection, stale revision and review rejection, invalid revision JSON and rating diagnostics, review history and immutable baseline, report artifact integrity, and literal Excel text for formula-like untrusted data. A Streamlit AppTest opens the CLI-created database and reruns the same analyst view after original acceptance, a pending revision, acceptance and rejection of the revision. The reviewed rating remains 16 while the revision is pending or rejected, and displays 20 upon acceptance. The source citation and original draft remain available throughout. The test corpus uses synthetic data and separate temporary databases.

### Observed report export

The export returned JSON artifact paths to three files. `comparison.json` matched `assessment compare` exactly. OpenPyXL reopened the workbook and confirmed all seven worksheets: Assessment, Baseline, Reviewed register, Active drafts, Treatment plan, Sources and Evidence requests. R-01's baseline, active and reviewed export scores matched the saved 12/20/20 values. The workbook had numeric score fields, source document and locator references, treatment actions and evidence requests. Markdown contained the same comparison and unresolved requirements. Separate regression checks covered a pending revision with earlier accepted score 16 while the active score was 20, and verified the report operation did not modify the comparison. Repeated export created a new directory, preserving preceding reports. A file supplied as the output directory was rejected with a sanitized diagnostic.

The initial reports provide reviewable data and a management briefing. Phase 6 will refine management-facing presentation and systematically validate the full scenario table across reports. Unknown evidence, specialist requirements and governance decisions remain subject to responsible analyst and management review. The dashboard consistency check was through the real Streamlit app's AppTest rendering and reruns.

### Repository and privacy checks

All eight existing public fixture and source files matched their pre-Phase 5 hashes, including company, scenario, case study and assessment inputs. The default demo database was checked read-only and retained eight observation records, seven canonical proposals and zero revisions or review events. The separate private source collection and assessment database were left untouched. All 56 public candidate files passed text path, relative link and whitespace checks; the authorized synthetic PDF is unchanged. Representative private paths, report JSON, Markdown and workbook files are ignored. The staged list is empty. Git author metadata was checked privately for owner review. The assistant left all work uncommitted and will stop at the validated Phase 5 checkpoint.

## Phase 6 checkpoint (2026-12-23)

### Reproduce the reporting and scenario evaluation

Use the existing Python 3.12 virtual environment from the repository root.

```bash
python -m pip install -e '.[dashboard,reports]'
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -p test_reporting.py -v
python -m unittest discover -s tests -v
```

Editable installation, dependency check and compile check succeeded. OpenPyXL 3.1.5 remains the optional Excel dependency. Python 3.12.16 and the existing dashboard/report extras were used; no dependency or schema change was required. All four focused Phase 6 tests and all 73 full-suite tests passed (69 previous plus four reporting evaluations, including the earlier dashboard integration checks).

The following normal CLI commands create a fresh synthetic assessment and initial reports. Keep paths and captured JSON under ignored directories. The shell commands use Bash syntax; use corresponding variables on other platforms.

```bash
mkdir -p local_data outputs
RUN_DIR=$(mktemp -d local_data/phase6-XXXXXX)
DB="$RUN_DIR/assessment.sqlite3"
python -m threat2risk.cli demo load --db "$DB" > "$RUN_DIR/import.json"
python -m threat2risk.cli assessment compare --db "$DB" --assessment-id DEMO-2026-12-15 > "$RUN_DIR/initial.json"
python -m threat2risk.cli report export --db "$DB" --assessment-id DEMO-2026-12-15 --output-dir outputs > "$RUN_DIR/initial-export.json"
python -m threat2risk.cli search --db "$DB" --query 'identity compromise' --title 'Page Exercise'
```

The validation run then exercised the version-aware [AI workflow](AI_WORKFLOW.md#4-revise-and-review-a-specific-version) on this isolated database. For reproducibility, the fictional decisions used S-01 original acceptance, S-05 new candidate acceptance, S-07 acknowledgement, S-03 rejection after blocked acceptance, the provided S-01 revision input, and rejection followed by acceptance of that same revision. Export after each state to inspect the earlier accepted version while a new version is pending or rejected.

```bash
get_id() {
  python -c 'import json,sys; print(next(item["proposal_id"] for item in json.load(open(sys.argv[1]))["results"] if item["observation_id"] == sys.argv[2]))' "$RUN_DIR/import.json" "$1"
}
FIRST=$(get_id S-01)
THIRD=$(get_id S-03)
FIFTH=$(get_id S-05)
SEVENTH=$(get_id S-07)
python -m threat2risk.cli review --db "$DB" --proposal-id "$FIRST" --expected-revision-id original --decision accept --analyst 'Demo analyst' --rationale 'Illustrative acceptance of the original estimate.'
python -m threat2risk.cli review --db "$DB" --proposal-id "$FIFTH" --expected-revision-id original --decision accept --analyst 'Demo analyst' --rationale 'Illustrative new candidate review.'
python -m threat2risk.cli review --db "$DB" --proposal-id "$SEVENTH" --expected-revision-id original --decision accept --analyst 'Demo analyst' --rationale 'Acknowledge the supplied inventory limitation.'
python -m threat2risk.cli review --db "$DB" --proposal-id "$THIRD" --expected-revision-id original --decision reject --analyst 'Demo analyst' --rationale 'Await OT specialist review and current segmentation evidence.'
python -m threat2risk.cli assessment revise --db "$DB" --proposal-id "$FIRST" --input demo/revision.json > "$RUN_DIR/revision.json"
REVISION_ID=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["revision_id"])' "$RUN_DIR/revision.json")
python -m threat2risk.cli report export --db "$DB" --assessment-id DEMO-2026-12-15 --output-dir outputs > "$RUN_DIR/pending-export.json"
python -m threat2risk.cli review --db "$DB" --proposal-id "$FIRST" --expected-revision-id "$REVISION_ID" --decision reject --analyst 'Demo analyst' --rationale 'Return the illustrative sensitivity estimate for reassessment.'
python -m threat2risk.cli report export --db "$DB" --assessment-id DEMO-2026-12-15 --output-dir outputs > "$RUN_DIR/rejected-export.json"
python -m threat2risk.cli review --db "$DB" --proposal-id "$FIRST" --expected-revision-id "$REVISION_ID" --decision accept --analyst 'Demo analyst' --rationale 'Illustrative acceptance after reviewing the sensitivity assumption.'
python -m threat2risk.cli assessment compare --db "$DB" --assessment-id DEMO-2026-12-15 > "$RUN_DIR/final.json"
python -m threat2risk.cli report export --db "$DB" --assessment-id DEMO-2026-12-15 --output-dir outputs > "$RUN_DIR/final-export.json"
python -m threat2risk.cli demo load --db "$DB" > "$RUN_DIR/replay.json"
```

The test suite additionally builds invalid input variants on temporary databases and compares all reports with the same persisted snapshot. The manual CLI validation submitted a late observation with a nonexistent physical PDF page and a separate late observation with an unknown control ID. Both commands returned exit status 2 with diagnostics and empty stdout; neither assessment was saved. The attempted acceptance of the unresolved S-03 proposal also returned exit status 2. Validation decisions in the example are for the isolated synthetic database. Real decisions require the responsible analyst's authorization.

### Expected versus observed fixture scenarios

Expected classification and baseline association are read from the unchanged `demo/scenarios.json` fixture. Runtime assessment derives its results from the independently authored `demo/assessment.json`, source index and immutable company snapshot. All eight outcomes matched. Scores below are inherent/current residual/estimated target on the original baseline and the initial draft before any decisions or revisions.

| Scenario | Expected classification / baseline | Observed classification / baseline | Baseline / initial draft scores | Evidence and evaluation |
| --- | --- | --- | --- | --- |
| S-01 workforce MFA | `update_candidate` / R-01 | Matched | 16/12/8 → 16/16/8 | Identity threats and versioned T1078 reference verified; E-01/E-02 support partial MFA coverage and overdue exception remediation. |
| S-02 ransomware recovery | `update_candidate` / R-02 | Matched | 20/15/8 → 20/20/8 | Operational disruption verified; E-04/E-05 confirm partial endpoint reporting and over-objective recovery. |
| S-03 supplier remote access | `review_required` / R-03 | Matched | 20/10/5 → unscored | Supply chain exposure verified; C-05 stale/unknown, specialist safety review required. Scored acceptance blocked, review rejection preserved. |
| S-04 gateway exploit | `review_required` / R-05 | Matched | 20/10/5 → unscored | Internet-facing systems verified; C-07 current evidence reports unknown effectiveness. Applicability and patch confirmation required. |
| S-05 AI-generated impersonation | `new_risk_candidate` / none | Matched | No baseline → 16/12/8 | Social engineering and fraud verified; E-11 partial verification, distinct risk ID, Finance Director owner and treatment. Accepted candidate added one reviewed risk. |
| S-06 malicious AI document | `review_required` / R-06 | Matched | 16/8/4 → unscored | AI application security verified; E-10 partial, applicability and leakage evaluation remain unresolved. |
| S-07 unused technology | `no_known_exposure` / none | Matched | No baseline or draft score | Applicability test reference verified, no mapped assets; inventory limitation documented. Acknowledgement added no risk. |
| S-08 repeated identity | `duplicate` / R-01 | Matched | Shared S-01 proposal | Duplicate detection test citation verified and linked to S-01. No additional finding or treatment row. |

Additional evaluation covered invalid PDF page and control ID (atomic rejection), unknown and stale control evidence retaining original scores, acceptance/rejection sequence history, same risk with multiple canonical findings, and custom configured rating labels. The existing suite retains checks for missing evidence, unsupported source references, unchanged classifications, evidence dates, replay and source verification. In the alternate synthetic custom-band test, two distinct findings shared R-01 and the reviewed register remained six risks. The residual distribution counted two scored active findings and six reviewed risks using the organization's four custom band labels.

### Baseline/reassessment comparison and report checks

The fresh public index had four bundled source documents, with PDF search returning physical page 1. Initially the assessment contained eight observations, seven canonical findings (three scored, four unscored), six baseline risks and six reviewed risks. The initial workbook listed eight comparison rows because R-04 had no new finding and remains in the comparison. The initial and final workbook had 14 sheets. OpenPyXL reopened the reports and the regression checks verified rating values/labels for all perspectives, source locator/fingerprint/excerpt, evidence dates and links, request reasons, treatment owner/action, observation associations, version IDs and decision history. The brief and full JSON agreed with the same stored state. Source rows retain all nine exact citations including the S-08 duplicate source and T1078 reference, and all verified against their indexed locators.

| R-01 exported state | Baseline residual | Original draft residual | Active draft residual | Reviewed residual | Reviewed register risks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Initial | 12 | 16 | 16 | 12 | 6 |
| Original accepted and revision pending | 12 | 16 | 20 | 16 | 7 |
| Revision rejected | 12 | 16 | 20 | 16 | 7 |
| Revision accepted | 12 | 16 | 20 | 20 | 7 |

The mixed-decision final example had six review events, one revision, three accepted active conclusions, three pending and one rejected. It had nine evidence request records, including overlapping controls across findings. The accepted S-05 candidate had no baseline risk; S-07's acknowledgement did not create an entry. The final reviewed current scores were R-01 20 Critical; R-02 15 High; R-03 10 High; R-04 12 High; R-05 10 High; R-06 8 Moderate; new payment-redirection risk 12 High. Active S-02 retains the proposed score 20 Critical while its reviewed residual remains 15. The unscored S-03, S-04 and S-06 use baseline residual scores 10, 10 and 8 for review prioritization and keep active estimates blank.

| Configured residual band | Initial baseline risks | Initial scored findings | Initial reviewed risks | Final scored findings | Final reviewed risks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Low | 0 | 0 | 0 | 0 | 0 |
| Moderate | 1 | 0 | 1 | 0 | 1 |
| High | 5 | 2 | 5 | 1 | 5 |
| Critical | 0 | 1 | 0 | 2 | 1 |
| Total | 6 | 3 | 6 | 3 | 7 |

The profile columns represent different populations and exclude unscored findings from the active column. Ordinal score changes do not quantify financial loss. The treatment plan contains active proposed actions with conditional targets and review status. The reviewed register includes the exact accepted version, analyst decision and related treatment. Treatment completion and management risk acceptance require separate organizational decisions and verification. The Excel reports were validated by programmatic reopening and cell/style checks. Very long text can require inspecting cell contents or `comparison.json`. Report generation is read-only and the original snapshot, review history, earlier output bundles and fixture data remain preserved.

### Integrity, privacy and handoff

The isolated synthetic database passed `PRAGMA integrity_check`, `PRAGMA foreign_key_check` and FTS5 external-content integrity checks. Replaying all eight import associations returned the unchanged final comparison. All nine original public fixture/source files, including the revision example, matched their pre-Phase 6 hashes. The default synthetic database remained separate, with eight observation associations, seven proposals and zero test revisions/decisions. Private databases and private source collections were left untouched. Generated reports and test logs remain ignored in `outputs/`, validation databases and input variants in `local_data/`. All 57 public candidate files passed text path, configured email, relative link and whitespace checks. The staged list is empty. The repository owner has confirmed the intentional public Git author configuration. Phase 6 completion criteria are validated; Phase 7 portfolio packaging remains the next task.

## Phase 7 checkpoint (2026-12-23)

### Final portfolio and clean-environment validation

From the repository root in an activated Python 3.12 environment, the complete suite and checks are reproducible with:

```bash
python -m pip install -e '.[dashboard,reports]'
python -m pip check
python -m compileall -q src tests
python -m unittest discover -s tests -v
```

All 74 tests passed in the existing isolated environment, including the 73 previous tests and one new curated portfolio sample check. The dashboard interaction tests now also verify the finding selector preserves the proposal ID and refreshes the formatted review status after acceptance and rejection. Dependency and compile checks passed. Python 3.12.16, SQLite 3.55.0/FTS5, Streamlit 1.69.0, Altair 6.4.0, pandas 3.1.2 and OpenPyXL 3.1.5 remain the verified application environment. Poppler PDF ingestion is available. There is no new application dependency or schema migration.

Because publication is owner-controlled and the initial working tree is uncommitted, the clean-install test copied only the 66 public candidate files listed by `git ls-files --cached --others --exclude-standard` into a fresh ignored directory, without the existing virtual environment, Git state, source indexes or generated reports. From that public snapshot, a fresh Python 3.12 virtual environment was created and `python -m pip install -e '.[dashboard,reports]'` succeeded. Dependency checks, compilation and the full 74-test suite passed again. This exercises the intended clean checkout contents before the owner's manual commit.

The explicit [AI workflow](AI_WORKFLOW.md) was then reproduced in the clean snapshot, with a new ignored SQLite path and the four bundled sources. Initialization, direct company/register inspection, metadata-aware PDF and structured source ingestion, page-level search, exact section quote verification, structured import, assessment list/compare, stored snapshot inspection, original-draft acceptance, structured revision, exact-version acceptance and export all succeeded. The eight classifications and baseline associations matched their expected scenario fixture values. Source verification, report reopening with 14 sheets, JSON and Markdown score agreement, and Streamlit AppTest on that exact database confirmed R-01 baseline/original/active/reviewed residual 12/16/20/20. Replaying demo load retained all associations and history. SQLite integrity, foreign keys and FTS5 external-content checks passed.

### Actual application portfolio demonstration

The [portfolio walkthrough](PORTFOLIO_DEMO.md) uses public synthetic data and a fresh ignored `local_data/portfolio-demo.sqlite3` database. Streamlit ran on loopback with telemetry disabled. Local browser automation loaded the demo through its button, navigated through the asset/control inventory, searched the PDF Page Exercise for `identity compromise`, verified its page 1 excerpt, inspected S-01 and E-02, viewed revision controls, then recorded an illustrative acceptance of S-01's original draft with the role `Demo analyst`.

During capture, the finding selector originally retained its previous formatted Pending label despite successful acceptance and the correct reviewed score. The widget now refreshes when its displayed choices change, preserving the selected stable proposal ID. Repeating the actual browser sequence confirmed the selector, success message and detail all display Accepted. The reviewed R-01 residual was 16 (High) from original baseline 12 (High); the original and active draft are 16. The overview changed from seven to six pending findings, retaining six baseline/reviewed risks. The CLI on that same database returned the identical accepted state, verified the Identity threats excerpt, exported a 14-sheet report bundle, and replayed all eight observation associations without modifying the comparison.

| Portfolio artifact | Observed verification |
| --- | --- |
| `docs/images/architecture.png` | Static diagram inspected for source roles, shared services, SQLite, CLI/dashboard and report data flow. |
| `docs/images/risk-overview.png` | Actual browser capture with six baseline risks, seven canonical findings, seven pending reviews and six reviewed risks. |
| `docs/images/source-verification.png` | Actual browser capture of exact verified synthetic PDF page 1 with ID and fingerprint. |
| `docs/images/analyst-review.png` | Actual acceptance state, selector and detail show Accepted; original baseline 12 and reviewed residual 16. |
| `docs/images/treatment-actions.png` | Actual proposed treatment actions and evidence requests with owner roles. |
| `demo/sample_output/risk_comparison.csv` and summary | Curated eight-row excerpt from the actual workbook risk comparison, with seven canonical findings and one baseline-only risk. The regression test regenerates the normal report following original S-01 acceptance and matches the CSV fields. |
| `outputs/threat2risk-portfolio-demo.mp4` | 120.00 seconds, H.264 MP4, 1920 × 1080 at 30 fps, video stream only. Actual app recordings, screenshots and explanatory text. Frame inspection across chapters, metadata inspection and full video decode succeeded. |

The video contains installation/launch commands, demo loading, organization inventory, source retrieval and validation, S-01 evidence-linked score comparison and analyst acceptance, treatment actions, report export with real workbook values, and the same CLI workflow for user-supplied local inputs. It has no audio stream. Local Playwright 1.62.1 with the bundled Chromium browser was used for actual capture. Pillow 13.0.0 composed text and diagram graphics; ImageIO-FFmpeg 0.8.2 in a separate ignored media-tool environment encoded the video. These media tools are outside the application dependency set. The raw recordings, frame intermediates and video output remain under ignored local directories for the owner's portfolio review. The loopback server was stopped after capture.

### Final reproducibility and boundaries

All 66 public candidate files passed the final privacy audit, including source, documentation, tests, public fixtures, screenshots, diagram and curated sample. Text path, configured email, relative link and whitespace checks passed. The five PNG assets have no identifying EXIF/text metadata. The nine original fixture/source files matched their pre-Phase 7 hashes, including the PDF, case study and S-01 revision sample. The default synthetic database remained separate, with eight observation associations, seven proposals and zero revisions or decisions. Private source collections and databases remained untouched. The copied public sample contains only fictional role labels and source locators, omitting raw excerpts, timestamps and local paths. The actual screenshots and video frames show the synthetic example and generic relative database path. Generated reports, databases and media intermediates are ignored, as is the deliverable MP4. The owner has previously confirmed the intentional Git author configuration; no files are staged or committed by the assistant.

All eight roadmap phases meet their completion checks. The prototype remains a trusted local analyst workspace with ordinal estimates requiring human approval and verification. The final publication decision and manual commit/push belong to the repository owner.
