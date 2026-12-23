# Local knowledge base

Phase 2 provides page-preserving PDF ingestion, structured source ingestion, SQLite FTS5 search and citation verification. The system uses the standard library and Poppler (`pdfinfo`, `pdftotext`), with no model service or key.

## Retrieval-assisted assessment scope

The implemented knowledge base supports retrieval-augmented workflows through a local lexical index. SQLite FTS5 ranks matching page and section passages using BM25. A coding assistant can retrieve and verify those passages, consider them alongside company context and prepare a structured JSON observation for deterministic validation, calculation and human review. Embedded model generation, embeddings and semantic vector search remain optional future extensions.

The public demo loader indexes four bundled sources with 20 searchable locators (eight synthetic threat sections, two synthetic PDF pages, nine authored NIST CSF outcome summaries and one attributed ATT&CK technique reference summary). The optional official NIST CSF catalog ingestion adds the selected nine authoritative outcome sections. A clean checkout creates its own local database through the CLI or dashboard. Real source collections and their indexes remain separate and ignored.

## Public demonstration

From the repository root in an activated virtual environment, initialize the default ignored database. Import the authored synthetic PDF first with its explicit bibliographic metadata, then import the public structured passages.

```bash
python -m threat2risk.cli init
python -m threat2risk.cli ingest --file demo/sources/synthetic_threat_pages.pdf --source-type synthetic_threat_fixture --publisher Threat2Risk --version 0.1.0 --published-on 2026-12-12 --permission synthetic
python -m threat2risk.cli ingest --source-dir demo/sources
python -m threat2risk.cli search --query 'identity compromise' --title 'Page Exercise'
python -m threat2risk.cli source show --document-id DEMO-THREAT-001 --section 'Identity threats'
python -m threat2risk.cli source verify --document-id DEMO-THREAT-001 --section 'Identity threats' --excerpt 'stolen employee credentials'
python -m threat2risk.cli documents list
```

The first search returns page 1 of the two-page WurstCase Synthetic Threat Page Exercise. Use the returned `document_id` and `page` with `source show` or `source verify` to resolve the PDF citation. `DEMO-THREAT-001` preserves all eight original scenario source sections. The other structured sources in `demo/sources/` contain clearly labeled summaries of selected NIST outcomes and the verified MITRE ATT&CK® Valid Accounts technique reference. Repeated ingestion reports `duplicate: true` and retains existing indexed records and their metadata.

For the full assessment demonstration, `python -m threat2risk.cli demo load --db local_data/quickstart.sqlite3` ingests the four bundled sources with the approved metadata and imports the prepared draft. The [AI workflow](AI_WORKFLOW.md) documents the individual source, assessment and export commands. The [portfolio walkthrough](PORTFOLIO_DEMO.md) shows the graphical search, verified page excerpt and linked analyst assessment.

## Private sources and configuration

Leave private and commercial source materials in their original collection. Configure the folder in ignored `local_data/config.toml` with a generic example such as:

```toml
[knowledge_base]
source_directory = "path/to/approved-sources"
```

Relative paths resolve from the working directory, and home-relative paths are expanded at runtime. Select individual files for focused ingestion or use recursive discovery when the collection is approved in full. Keep private sources and results separate from the public demo by selecting a different ignored database.

```bash
python -m threat2risk.cli ingest --db local_data/private_sources.sqlite3 --file local_data/approved-report.pdf --source-type threat_report --publisher 'Example Publisher' --published-on 2026-01-15
python -m threat2risk.cli ingest --db local_data/private_sources.sqlite3 --config local_data/config.toml
python -m threat2risk.cli search --db local_data/private_sources.sqlite3 --query 'identity compromise' --source-type threat_report
```

Use actual locally verified metadata values for the private `--file` command. The first example uses fictional placeholders. The optional `--title`, `--publisher`, `--version`, `--published-on`, `--source-type`, `--permission` and `--source-url` arguments apply to the selected input(s). PDF metadata supplies a title where available, otherwise the local filename stem supplies it. Unknown publisher, edition or publication date remain null. PDF file creation dates are not interpreted as publication dates. Use `--source-dir PATH` as an alternative to `--config`. Ingest with no source argument uses the default local configuration. Directory discovery finds PDFs and JSON recursively; explicitly selected unsupported formats receive an ingestion status.

Private documents default to `local_only`. Store indices and extracted text in ignored `local_data/`, and protect any CLI results containing private excerpts or document metadata. Use ignored `outputs/` for redirected reports. The PDF exercise is an explicitly allowed original synthetic fixture. Other PDFs remain ignored.

## NIST CSF 2.0 reference

The project bundle contains authored summaries for the selected official identifiers ID.AM-01, PR.AA-01, PR.AA-03, PR.AA-05, PR.DS-11, PR.IR-01, PR.PS-02, DE.CM-01 and RC.RP-03. These are useful for offline demonstration and identify the original Core outcomes. For authoritative statement text, ingest the official NIST OSCAL catalog. The Phase 2 importer supports the CSF 2.0 framework identifier and imports the nine selected Core statements with their original outcome IDs as section locators. Implementation examples and unrelated controls are excluded from this selected set.

The recorded catalog is OSCAL version 1.2.1, published 2026-10-22 according to its metadata. Its SHA-256 fingerprint is `0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2`. It was verified against the pinned [NIST OSCAL catalog revision](https://github.com/usnistgov/oscal-content/blob/5006f18c8047643eaa70e35dd0d20a58bcc41856/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json); distribution terms are available in [NIST Copyrights & Disclaimers](https://www.nist.gov/copyrights-disclaimers). The original CSF 2.0 publication date is 2024-02-26. See the [NIST publication](https://doi.org/10.6028/NIST.CSWP.29) and [CSF Reference Tool](https://csrc.nist.gov/Projects/cybersecurity-framework/Filters).

Optional authoritative ingestion (downloaded data remains ignored):

```bash
curl --fail --location 'https://raw.githubusercontent.com/usnistgov/oscal-content/5006f18c8047643eaa70e35dd0d20a58bcc41856/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json' -o local_data/nist_csf_v2_catalog.json
python -c "import hashlib; from pathlib import Path; print(hashlib.sha256(Path('local_data/nist_csf_v2_catalog.json').read_bytes()).hexdigest())"
python -m threat2risk.cli ingest --file local_data/nist_csf_v2_catalog.json --source-url 'https://github.com/usnistgov/oscal-content/blob/5006f18c8047643eaa70e35dd0d20a58bcc41856/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json'
python -m threat2risk.cli search --query 'PR.AA-03' --source-type framework
```

Use the verified document ID and outcome section when citing the catalog. Search `--source-type framework_summary` for the bundled authored summaries. Treat the two document versions and source roles distinctly.

| Source family | Publisher or source authority | Role | Version/locator handling |
| --- | --- | --- | --- |
| NIST Cybersecurity Framework | NIST | CSF outcomes and guidance | CSF 2.0, catalog release and Core outcome ID |
| MITRE ATT&CK | MITRE | Threat behaviors and verified technique IDs | T1078, ATT&CK v20.1 / technique v3.0, official technique section |
| CrowdStrike | CrowdStrike | Threat context | Report edition/date and page |
| Dragos | Dragos | OT threat context | Report edition/date and page |
| CISSP education materials | Per document | General practitioner guidance | Record verified publisher, edition/date and page |
| AAISM education materials | Per document | AI governance and security guidance | Record verified publisher, edition/date and page |
| Synthetic threat brief | Threat2Risk | Reproducible fictional observations | dataset 0.1.0, `DEMO-THREAT-001`, `source_section` |

## MITRE ATT&CK® technique reference

Phase 3 includes a small authored reference summary for T1078 (Valid Accounts), with ATT&CK release v20.1 (2026-10-13) and technique version 3.0 verified from the official [version history](https://attack.mitre.org/resources/versions/) and [T1078 technique record](https://attack.mitre.org/techniques/T1078/). This summary is attributed to the source reference and is used by the synthetic workforce credential observation. The technique locator is `T1078` within `ATTACK-V20.1-T1078`. The observation's mapping rationale explains the relationship between compromised credentials and valid-account misuse. The public source contains an authored paraphrase of the technique behavior and its indexed metadata. Refer to the official source for authoritative details.

```bash
python -m threat2risk.cli ingest --file demo/sources/attack_valid_accounts_reference.json
python -m threat2risk.cli source show --document-id ATTACK-V20.1-T1078 --section T1078
```

Optional technique citations require a matching indexed section ID, `attack_technique_reference` source type, a recorded version, official MITRE technique URL and exact quote. Verify additional technique sources against MITRE before adding them to the collection. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. See [MITRE terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) and [legal and branding guidance](https://attack.mitre.org/resources/legal-and-branding/). ATT&CK is a registered trademark of The MITRE Corporation. Threat2Risk is an independent prototype.

## Structured JSON source format

The generic source format is a `document` object containing `title`, `source_type` and `permission`, optional `document_id`, `publisher`, `version`, `published_on` (ISO date) and `source_url`, and a `sections` array. Each section has a unique non-empty `section` locator and `text`. The optional document ID identifies a particular immutable source version; changed content with the same explicit ID is rejected and needs a new version ID. Documents without an explicit ID have an ID derived from their SHA-256 fingerprint. See the public sources for examples.

## Indexing, search and source verification

- SHA-256 is calculated from the original source bytes. PDF title and page count are read with `pdfinfo`; `pdftotext` produces UTF-8 text with page breaks. The page count is checked, with explicit single-page extraction as a fallback if the breaks do not match. Page locators are physical one-based PDF page numbers. Original files stay in place.
- The versioned SQLite index contains document records, page/section text and an FTS5 index of text and section IDs. Foreign keys, unique fingerprints and locators, and transactions preserve source consistency. Unchanged successful sources retain their original metadata and text. A changed PDF receives a new content-derived document ID. Failed extractions can be retried.
- Search treats words as literal terms combined with AND. Punctuation acts as a delimiter. It returns BM25-ranked records (lower rank is better) and a contiguous excerpt of up to 1,000 characters, with document fingerprint and page or section. Filter by exact source type, title substring or inclusive publication dates. Unknown publication dates are excluded when a date filter is given. Title/type matching is case-insensitive according to SQLite's built-in comparison. `--limit` accepts 1–100 results. Unmatched queries return an empty list.
- `source show` retrieves the full indexed page or section. `source verify` resolves the same locator and, when `--excerpt` is supplied, checks that the exact non-empty quote occurs in the indexed text. Unknown locators, blank pages and mismatched quotes are rejected. Verification establishes provenance against the indexed source version. Analysts must authenticate the underlying source and evaluate applicability to company records.

| Ingestion status | Meaning |
| --- | --- |
| `indexed` | All locators have searchable text |
| `partial` | Some locators contain no searchable text, but others are indexed |
| `no_text` | OCR or another extraction method may be needed |
| `failed` | Unreadable, malformed, encrypted, unavailable tool or other extraction/validation failure |
| `unsupported` | Explicitly selected format outside PDF/structured JSON |

The local register records source metadata and an internal local file path, which CLI outputs omit. Ingestion returns JSON with per-source results and exit status 1 when any file is failed, unsupported or contains no text. Invalid command-level inputs return a diagnostic and exit status 2. An unreadable source has no content fingerprint and therefore no persisted document. Unsupported or scanned material is reported explicitly. OCR and semantic retrieval are later extensions.

The Phase 6 report Sources worksheet retains each finding's primary and technique citations, and the original duplicate observation locators with document IDs, fingerprints, versions and exact excerpts. The Observation links worksheet connects those references to canonical proposals, including repeated observations. The [reporting evaluation](VALIDATION.md#phase-6-checkpoint-2026-12-23) resolved the exported synthetic citations against their indexed locators.
