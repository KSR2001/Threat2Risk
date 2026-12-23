# Threat2Risk portfolio demonstration

Threat2Risk helps a GRC analyst translate threat intelligence into evidence-linked risk reassessments and proposed register changes. The example uses a fictional industrial manufacturer and can be run entirely on a local computer, without an external model or API key. The dashboard and CLI share the same assessment and review state.

![Threat2Risk risk overview with original and active draft heatmaps](images/risk-overview.png)

## Case study and outcome

WurstCase Robotics GmbH has 500 fictional employees, eight assets, ten controls, eleven evidence records and six original baseline risks. Its quarterly reassessment takes a dated baseline (2026-09-30) and evaluates eight hypothetical observations on 2026-12-15. All company data, threat behavior and analyst judgments are illustrative.

The workforce credential-compromise scenario S-01 links to existing risk R-01 and evidence E-01/E-02. Workforce multi-factor authentication coverage fell from 480/500 to 460/500 identities, with 12 expired exceptions. The configured ordinal matrix calculates original residual risk as 3 × 4 = 12 and proposed residual risk as 4 × 4 = 16. The illustrated analyst accepts the original scoped draft after inspecting the evidence, so the reviewed register displays 16 and the original baseline stays 12. The proposed treatment is to resolve overdue exceptions and verify conditional-access enforcement. This is an example of an analyst decision over hypothetical data.

The other seven observations cover ransomware recovery, supplier remote access, an uncertain gateway exploit, AI-generated payment fraud, engineering AI security, no known technology exposure and a duplicate identity entry. See the [original case study](../demo/CASE_STUDY.md), [eight scenario evaluation results](VALIDATION.md#phase-6-checkpoint-2026-12-23) and [curated sample report](../demo/sample_output/README.md).

## Reproduce the two-minute walkthrough

The walkthrough uses actual local application captures, on-screen captions and command examples. The video itself is delivered separately as a silent MP4; the screenshot sequence and steps are available here for anyone cloning the repository.

### 1. Install and start the application (00:06–00:21)

Install Python 3.12 and Poppler with `pdftotext` and `pdfinfo` available on `PATH`. Python's SQLite build must include FTS5. Clone or download the repository and open its root in a POSIX-compatible shell.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dashboard,reports]'
mkdir -p local_data outputs
THREAT2RISK_DB=local_data/portfolio-demo.sqlite3 \
  python -m streamlit run src/threat2risk/dashboard.py \
  --server.address 127.0.0.1 --browser.gatherUsageStats false
```

On Windows, create the environment with `py -3.12 -m venv .venv`, activate `.venv\Scripts\Activate.ps1` in PowerShell, and set `$env:THREAT2RISK_DB = 'local_data/portfolio-demo.sqlite3'` before running the Streamlit command. Choose a new ignored database path if the demonstration path already contains previous decisions. Keep the same path for all subsequent commands.

### 2. Load the synthetic demonstration (00:21–00:32)

Open the loopback URL printed by Streamlit. On an empty database, select **Load synthetic demo** in the sidebar. This imports the four bundled sources and the supplied structured assessment idempotently. The risk overview shows the six original risks and seven canonical findings (eight observations, including one duplicate). Compare the original and scored active draft residual heatmaps and inspect prioritization. The application preserves uncertain findings with blank proposed ratings.

The equivalent command-line shortcut, using the same database, is:

```bash
python -m threat2risk.cli demo load --db local_data/portfolio-demo.sqlite3
```

### 3. Inspect company context (00:32–00:41)

Select **Company profile** and inspect the asset inventory, controls, dated evidence and risk appetite. A threat report alone cannot establish organization-specific likelihood or business impact. The supplied company JSON gives the assessment service the contextual records for its reference checks and configured scoring.

### 4. Search and verify threat evidence (00:41–00:53)

Select **Threat documents**, enter `identity compromise` as search terms and `Page Exercise` as the title filter. Inspect the PDF page 1 match, document ID, SHA-256 fingerprint and exact verified excerpt. The structured Identity threats section used by S-01 is a separate synthetic reference with a section locator. The verification service resolves references against their indexed source versions.

![Source verification with the exact indexed PDF page](images/source-verification.png)

For explicit command-line search and quote verification:

```bash
python -m threat2risk.cli search --db local_data/portfolio-demo.sqlite3 --query 'identity compromise' --title 'Page Exercise'
python -m threat2risk.cli source verify --db local_data/portfolio-demo.sqlite3 --document-id DEMO-THREAT-001 --section 'Identity threats' --excerpt 'stolen employee credentials'
```

### 5. Inspect and review S-01 (00:53–01:25)

Open **Analyst review**, select S-01 and inspect the baseline, original draft, active draft and reviewed register rating table. Review the linked source quote, dated control assessments, E-02 details, assumptions, uncertainty and treatment. If you have evidence supporting a revised estimate, open **Revise ratings and rationale**, record the three rating inputs with their rationale, and save a pending revision.

For the portfolio example, accept the original S-01 draft. Under **Record analyst decision**, select **Accept**, enter `Demo analyst`, and use the fictional rationale `Illustrative acceptance after reviewing the dated MFA evidence and treatment.` Select **Save review decision**. The success message, finding status and current reviewed rating should agree. The R-01 original residual remains 12 and the reviewed residual becomes 16. A pending or rejected newer version would retain an earlier accepted score where applicable. Decisions about real organizations require authorized analyst review.

![S-01 accepted version, original baseline and reviewed rating](images/analyst-review.png)

### 6. Review treatment actions (01:25–01:34)

Select **Treatment actions** to inspect the proposed actions, responsible owners and evidence requests. Unscored OT and gateway findings require further assessment. The actions are proposed treatments, with risk acceptance and effectiveness verification subject to organizational authority.

![Prioritized treatments and control evidence requests](images/treatment-actions.png)

### 7. Export the assessment (01:34–01:47)

In another activated terminal at the repository root, use the same local database. Alternatively, stop Streamlit using Ctrl+C and run the export in that terminal.

```bash
python -m threat2risk.cli assessment compare --db local_data/portfolio-demo.sqlite3 --assessment-id DEMO-2026-12-15
python -m threat2risk.cli report export --db local_data/portfolio-demo.sqlite3 --assessment-id DEMO-2026-12-15 --output-dir outputs
```

The second command prints JSON with the paths to `comparison.json`, `risk_register.xlsx` and `briefing.md`. Open the Excel workbook and its **Risk comparison** and **Reviewed register** sheets. S-01 has baseline 12, original and active draft 16 and reviewed 16. S-02 has baseline and reviewed residual 15 and active residual 20 while the draft is pending. The 14 sheets also expose treatments, evidence and decision history. The [curated public comparison](../demo/sample_output/risk_comparison.csv) contains the same selected fields for this synthetic decision state.

### 8. Use permitted sources and your own company inputs (01:47–02:00)

Choose a separate ignored SQLite path for real assessments. The input examples are [company.json](../demo/company.json), [assessment.json](../demo/assessment.json), [structured source JSON](../demo/sources/synthetic_threat_brief.json) and [revision.json](../demo/revision.json). Copy and adapt your company context and draft to local ignored paths. Use your actual authorized values and IDs, target assessment date and verified evidence. The example paths below represent local files or a source directory you prepare.

```bash
python -m threat2risk.cli ingest --db local_data/my_risks.sqlite3 --source-dir local_data/approved_sources
python -m threat2risk.cli search --db local_data/my_risks.sqlite3 --query 'credential compromise'
python -m threat2risk.cli assessment import --db local_data/my_risks.sqlite3 --company local_data/company.json --input local_data/assessment.json
python -m threat2risk.cli assessment compare --db local_data/my_risks.sqlite3 --assessment-id YOUR_ASSESSMENT_ID
```

For private PDFs, metadata parameters are documented in the [knowledge base](KNOWLEDGE_BASE.md). Resolve each cited page or section through `source verify`, map relevant assets, controls, evidence, uncertainty and consequences, and document the three estimates and owner. Use `company show` and `register show` for baseline inspection. Start Streamlit with the same private database and use the analyst workflow before exporting under `outputs/`. Keep source collections, inputs and assessment results local and inspect material before sharing. The [AI workflow](AI_WORKFLOW.md) contains the complete command family and version-specific review examples; the [data dictionary](DATA_DICTIONARY.md) defines the JSON input contract.

## Architecture and limitations

![Architecture showing local documents and company context processed by shared Python services, SQLite and reporting interfaces](images/architecture.png)

Threat2Risk is a local, trusted-operator prototype. It indexes searchable PDFs and approved structured reference material; scanned documents may require separate OCR. It validates stored source locators, exact quotes and company IDs, scores explicitly supplied ordinal estimates, deduplicates observations and preserves reviews. Source authenticity, organizational applicability, specialist safety questions and management risk acceptance require human judgment. AI assistants may prepare structured evidence-linked drafts using the CLI; the synthetic demonstration operates offline with prepared observations. See the [architecture](ARCHITECTURE.md), [methodology](GRC_METHODOLOGY.md), [security](../SECURITY.md) and [validation](VALIDATION.md) for additional details.
