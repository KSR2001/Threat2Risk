# Data dictionary

Phase 1 validates company JSON and creates frozen domain records without altering the original `demo/` fixtures. The table below describes implemented fields and relationships. The [fixture tests](../tests/test_demo_fixtures.py) and [runtime checks](../tests/test_company.py) cover company inventory, matrix configuration, evidence dates and references. The original scenario fixture remains evaluation data. Phase 3 loads separate analyst-authored structured inputs from `demo/assessment.json`.

## Existing JSON entities (dataset version 0.1.0)

| Entity | Key and fields | Relationship or constraint |
| --- | --- | --- |
| Company dataset | `dataset_version`, `fictional`, `description`, `company`, `risk_methodology`, `assets`, `controls`, `evidence`, `baseline_risks` | Required version, description and boolean `fictional`. IDs are non-empty, unique within each entity inventory of a loaded dataset |
| Company | `id` (`WCR`), `name`, `industry`, `country`, `employees`, `annual_revenue_eur`, `products`, `sites`, `business_priorities`, `baseline_date`, `assessment_date` | Nonnegative integer employee and annual revenue values. Dates ISO `YYYY-MM-DD` with baseline ≤ assessment. Demonstration dates 2026-09-30 and 2026-12-15 |
| Site | `id` (`SITE-01`), `name`, `employees` | Two fictional sites with staff counts summing to company headcount |
| Methodology | `scale`, `score_formula`, `ratings` (`min`, `max`, `label`), `likelihood_criteria`, `impact_criteria`, `risk_appetite`, `scoring_note` | Fixed product formula and 5 × 5 ordinal matrix. Bands cover 1–25 without gaps or overlaps, unique labels, criteria keys `1`–`5` |
| Asset | `id` (`A-01`), `name`, `type`, `owner_role`, `business_process`, `criticality`, `data_classification`, `exposure`, `dependencies` | 8 demo assets with integer criticality 1–5. Unique dependency IDs reference other assets |
| Control | `id` (`C-01`), `name`, `owner_role`, `asset_ids`, `criteria` | 10 demo controls. Each maps to one or more unique valid asset IDs |
| Evidence | `id` (`E-01`), `control_id`, `collected_on`, `valid_until`, `status`, `observation` | 11 records. `control_id` references an existing control. Collection date ≤ expiry date |
| Baseline risk | `id` (`R-01`), `name`, `asset_ids`, `control_ids`, `owner_role`, `inherent_rating`, `current_rating`, `target_rating`, `baseline_rationale` | 6 risk records. Each risk has at least one asset and all linked IDs exist and are unique. Each cited control applies to at least one risk asset. Control IDs may be empty when safeguards are undocumented. Retain original ratings |
| Rating input | `likelihood`, `impact` | Integers in 1–5. Derived score is their product and label is obtained from methodology bands |
| Scenario dataset | `dataset_version`, `fictional`, `source`, `scenarios` | Source and cases for evaluating proposed workflow behavior |
| Synthetic source | `id` (`DEMO-THREAT-001`), `title`, `source_type`, `published_on`, `note` | `source_type` is `synthetic_threat_fixture`, an original illustrative source |
| Scenario | `id` (`S-01`), `title`, `source_section`, `observation`, `asset_ids`, `evidence_ids`, optional `duplicate_of`, `expected` | 8 cases. References resolve to company IDs or previous scenario ID. An empty asset list is valid for absent known exposure |
| Expected result | `classification`, `baseline_risk_id`, `reason` | Evaluation data. Baseline ID may be null for new risk or no known exposure |

Evidence status values supplied are `effective`, `partial` and `unknown`. The runtime also supports an explicitly evidenced `ineffective` status. `Evidence.freshness(as_of)` derives `not_yet_collected`, `current` or `stale` from the dates. `valid_until` is inclusive. Future-collected records can remain in the history and are excluded from earlier assessments. Original status and validity information remain unchanged.

## Implemented derived records and queries

| Python entity or service | Fields and behavior |
| --- | --- |
| `CompanyContext` | `dataset_version`, `fictional`, `description`, `company`, `methodology` and read-only `assets`, `controls`, `evidence`, `baseline_risks` keyed by stable ID |
| `RiskMethodology` / `RatingBand` | Criteria keyed by integer level, immutable rating bands (`min_score`, `max_score`, `label`), appetite and scoring note |
| `Rating` | Immutable `likelihood`, `impact`, derived `score`, configured `label`. `BaselineRisk` retains the three original input perspectives and their calculated ratings |
| `ControlAssessment` | `control_id`, `as_of`, selected `evidence`, derived `freshness` (`current`, `stale`, `missing`), derived `effectiveness`, `reason`, `review_required` |
| `BaselineRiskInspection` | `risk` (original baseline risk), `baseline_date`, `evidence_as_of`, `control_assessments`, `evidence_review_required` |
| `controls_for_asset(asset_id)` | Validates the ID and returns controls that explicitly reference it |
| `evidence_for_control(control_id)` | Validates the ID and returns all evidence ordered by collection date and ID |
| `assess_control(control_id, as_of=None)` | Defaults to company assessment date. Selects latest eligible records, returns unknown for missing, stale or inconsistent evidence, and flags non-effective states for review |
| `inspect_baseline(as_of=None)` | Defaults to the baseline date. Returns all baseline risks with dated evidence assessments. An empty control list or a control requiring review sets `evidence_review_required`. Original ratings remain fixed |

`load_company(path)` accepts UTF-8 JSON. `parse_company(data)` accepts its decoded object. Both raise `ValidationError` for malformed or inconsistent supported inputs. Required fields must be present and correctly typed. Ratings and record maps are frozen after validation. The read-only CLI serializes these records into JSON with ISO dates. See [architecture](ARCHITECTURE.md) for commands.

Example A-04 is the remote maintenance gateway. C-07 is its patch/update control and E-08 records unknown patch verification. R-05 is the related baseline risk. S-04 uses E-08 to prompt review.

## Implemented source index and retrieval (Phase 2)

| Entity | Fields and invariants |
| --- | --- |
| `Document` / `documents` | `document_id`, unique SHA-256 `fingerprint`, `title`, `source_type`, `source_format`, optional `publisher`, `version`, ISO `published_on`, `permission`, optional `source_url`, ingestion `status`, `detail`, `total_locators`, `indexed_locators`. Internal `local_path` is stored in SQLite and omitted from returned records. |
| `Passage` / `source_passages` | Linked `document_id` and one exclusive locator (`page` as a positive physical page number or `section` as a string), extracted `text`. Locators are unique per document, including blank pages. |
| `source_fts` | FTS5 external-content index of passage text and section labels, synchronized by SQLite triggers. |
| `IngestionResult` | `document` (null if unreadable or conflicting ID), `status`, `duplicate`, `detail`. A persisted status is `indexed`, `partial`, `no_text`, `failed` or `unsupported`. |
| `SearchFilters` | Optional exact `source_type`, title substring, inclusive `date_from`, `date_to` as ISO dates. |
| `Excerpt` | `document_id`, `fingerprint`, `title`, `source_type`, `publisher`, `version`, `published_on`, `permission`, `source_url`, `page` or `section`, contiguous `excerpt`, optional BM25 `rank` (null for direct verification). |

Structured source records use a `document` object and `sections` array. Source metadata permission values are `local_only`, `synthetic` and `public_information`. Source verification checks the explicit locator exists and contains searchable text, then tests exact quote membership when supplied. Stable source IDs and locators, including `DEMO-THREAT-001` and its scenario section names, remain available for Phase 3 observations. NIST Core IDs identify selected outcome sections. See [knowledge base](KNOWLEDGE_BASE.md) for actual source formats, selected outcomes and commands.

## Implemented assessment input and records (Phase 3)

The assessment input envelope contains `assessment_id`, `company_id`, `dataset_version`, `assessment_date` (ISO date on or after the baseline) and a non-empty `observations` array. The company ID and dataset version must match the validated company input. An assessment ID binds a particular company snapshot and date. See [demo/assessment.json](../demo/assessment.json) for all eight authored inputs; the expected outcomes remain independently in `demo/scenarios.json`.

| Observation field | Format and constraint |
| --- | --- |
| `id` | Stable, non-empty observation ID scoped to the assessment |
| `source` | `document_id`, one `page` (positive integer) or `section`, exact non-empty `excerpt`, optional `fingerprint` for additional version validation. The source must resolve and be published on or before assessment date when a publication date is present. |
| `behavior`, `affected_technology`, `risk_name` | Non-empty analyst-authored behavior interpretation, affected technology description and candidate risk name |
| `asset_ids`, `control_ids`, `evidence_ids` | Arrays of unique existing company IDs. Controls apply to mapped assets; evidence belongs to mapped controls and was collected by the assessment date. |
| `applicability` | `applicable`, `uncertain`, `no_known_exposure`. Applicable requires mapped assets; no-known-exposure requires no mapped assets. |
| `mapping_rationale`, `business_consequence` | Non-empty analyst rationale and potential business consequence |
| `assumptions`, `uncertainties` | Arrays of explicit text; uncertainty is required for uncertain applicability |
| `safety_related` | Boolean analyst flag that triggers specialist review |
| `baseline_risk_id`, `owner_role` | Optional existing baseline association (must overlap mapped assets) and risk owner. Existing risk owner is preserved. New owner is required for a scored new candidate. |
| `ratings` | Optional object containing `inherent`, `current`, `target`, each with integer `likelihood` and `impact` 1–5 and non-empty `rationale`. Calculated output `RatingEstimate` contains `rating` (likelihood, impact, score, label) and `rationale`. |
| `treatment` | Optional `option` (`reduce`, `avoid`, `transfer`, `accept`), `action`, `owner_role`. Scored changes require a treatment. An observation without mapped assets cannot specify ratings or treatment. |
| `attack_techniques` | Optional array of unique `technique_id`, `source` citation and `rationale`; citation must use the exact technique section, an official ATT&CK technique URL, `attack_technique_reference` source type and a version. |
| `duplicate_of` | Optional earlier observation ID in the same assessment. Explicit repeats must refer to the same source version, risk and mapped scope. |

| Stored entity | Fields and invariants |
| --- | --- |
| `assessment_runs` | Assessment ID, company ID, fingerprint of canonical validated company snapshot, assessment date, immutable snapshot JSON containing company, methodology, assets, controls, evidence and original baseline |
| `assessment_observations` | Assessment/observation IDs, source document FK, content fingerprint, identity key, validated payload JSON with verified citations, canonical proposal ID, optional duplicate-of reference |
| `risk_proposals` / `Proposal` | Stable proposal ID, assessment/observation ID, risk ID or null, classification, payload with original `baseline_risk`, risk name, mapped scope, owner, cited evidence, dated `control_assessments`, `evidence_requests`, `review_reasons`, and normalized `observation` with proposed ratings and treatment |
| `EvidenceRequest` | Control ID or null for missing controls, owner role, reason and evidence IDs |
| `review_events` | Monotonic sequence, review ID, proposal ID, decision (`accept` or `reject`), previous status, analyst role or identifier, rationale and review timestamp |
| `compare_assessment` | Original `baseline_risks`, all observation associations, canonical `proposals` with derived `review_status` and ordered `review_history`, `company_context`, and `reviewed_register` projection |

The classifications are `new_risk_candidate`, `update_candidate`, `unchanged`, `review_required`, `no_known_exposure` and `duplicate`. The `duplicate` classification is an observation association, with no second proposal. `no_known_exposure` produces a recorded assessment conclusion with no risk ID. Review status is `pending`, `accepted` or `rejected`. Phase 4 defines it per active version as described below. An unresolved review-required proposal cannot be accepted. Accepted scored versions affect the reviewed register projection while preserving the company snapshot and baseline.

## Implemented proposal revisions and review links (Phase 4)

| Stored entity or service | Fields and invariants |
| --- | --- |
| `proposal_revisions` | Monotonic sequence, unique revision ID, original proposal FK, preceding revision ID (null for first revision), analyst, rationale, revision timestamp and full validated draft payload. Append-only. |
| `revision_review_links` | Review event ID FK and exact revision ID FK. An original-draft event has no revision link. |
| `compare_assessment.proposals` | Effective latest draft payload with `active_revision_id` (null for original), `original_draft`, ordered `revision_history`, full `review_history` with per-event `revision_id`, and `review_status` of the active version. |
| `reviewed_register` | Projection of scored currently accepted versions sorted by the sequence of their decisions. `reviewed_proposal_id` and `reviewed_revision_id` identify the accepted version. Baseline-only entries have neither ID. |
| `revise` | Requires all three 1–5 likelihood/impact estimates and rating rationale, analyst identity/role and reason. Revalidates the original observation using the stored snapshot and source index and recomputes classifications/ratings. Rejects unchanged edits, stale version checks or invalid input. |
| `review` | Records a decision for the active version. Optional expected revision ID checks protect interactive forms from a concurrent edit. A new revision has pending status. An earlier accepted version may remain in the reviewed register when a newer draft is pending or rejected. |

SQLite schema version 3 adds these tables without modifying original proposal payloads, original review event rows, or source and assessment snapshots. The dashboard and CLI comparison read the same repository state. The original company JSON and stored company snapshot are both valid sources for read-only baseline inspection.

## Phase 5 structured CLI inputs and results

`company show` and `register show` accept a mutually exclusive `--company` file or `--assessment-id` selecting a persisted run. With a run ID, the response adds its `assessment_id`, `assessment_date` and `company_fingerprint`. Company evidence assessment uses the run date, while register evidence defaults to the original baseline date and may be changed via `--evidence-as-of`.

| Revision input field | Format and constraint |
| --- | --- |
| `expected_revision_id` | Required. Null for the original draft, or the exact inspected `active_revision_id` returned by comparison. A stale ID is rejected. |
| `analyst` | Non-empty approved analyst role or identifier |
| `rationale` | Non-empty reason for saving the edit |
| `ratings` | Required object with `inherent`, `current` and `target`, each containing integer `likelihood` and `impact` 1–5 and a non-empty `rationale`. Use the input form, with no supplied calculated score or label. |

See the synthetic S-01 example in [demo/revision.json](../demo/revision.json). `assessment revise --proposal-id ID --input PATH` appends a pending revision and returns `revision_id`, `previous_revision_id` (null if first), `proposal_id`, calculated `classification` and `review_status`. Resubmission against an old version fails without appending another revision. `review --expected-revision-id original` binds a decision to the original draft; a `REV-…` identifier binds it to the inspected active revision. Omitting that option retains the prior active-at-write behavior.

| CLI result | Fields and invariants |
| --- | --- |
| `demo load` | `status`, `assessment_id`, import `results`, `document_count` in the repository, `observation_count`, `proposal_count`, `baseline_count` and `reviewed_count` for the demo run. Repeated loading preserves existing versions and decisions. |
| `report export` | `status` (`exported`), `assessment_id`, `fictional`, and `artifacts` object with `comparison`, `workbook` and `briefing` paths. Each export creates a new local directory. |
| `comparison.json` | Full `assessment compare` result from a consistent read snapshot, including original and active proposal data, all observation associations, source references, current review state and history. |
| `risk_register.xlsx` | Fourteen worksheets with assessment summary, numeric risk and residual comparisons, active and accepted version IDs, prioritized treatment actions, source and company evidence records and audit history. Unscored fields remain blank. Source/analyst-provided text is stored as literal text. |
| `briefing.md` | Dated executive summary with classification/status counts, residual band distribution, baseline/original/active/reviewed comparison, prioritized findings, sources, owners, proposed treatments, assumptions, uncertainties and evidence requests. |

The full JSON preserves original evidence and long fields for downstream processing. Generated files may contain sensitive company or source material. Keep them under ignored `outputs/` and review them before sharing. All CLI success results are JSON; validation errors use diagnostic stderr and status 2. Ingestion retains its structured per-file failure output (status 1 for reported failures).

## Phase 6 report workbook and comparison

The JSON comparison is unchanged. The workbook extends the seven initial worksheets and adds seven management and audit worksheets.

| Worksheet | Purpose and important fields |
| --- | --- |
| Assessment | Company, assessment ID, dates, fingerprint, risk appetite, methodology, observation/finding/register counts, active review status counts, classification counts and evidence-request count. |
| Risk comparison | One row per canonical finding plus each baseline-only risk. Risk and observation IDs, owner, classification and active review status, priority score/basis, baseline, original draft, active and reviewed residual scores, configured bands, ordinal deltas, target scores and active/accepted version IDs. |
| Residual profile | Configured bands in ascending score order with separate counts for baseline risks, scored active findings and reviewed risks. |
| Baseline | Original three rating perspectives and rationale, asset/control IDs and risk owner. |
| Reviewed register | The persisted reviewed projection, three rating perspectives, register state, accepted proposal/revision and source, original baseline and accepted rating rationale, accepted treatment and exact decision metadata. |
| Active drafts | Canonical findings with the active version's three numeric ratings and rationale, priority basis, mapped assets, controls, evidence, applicability, safety flag, business consequence, assumptions, uncertainties and classification/review reasons. |
| Treatment plan | Proposed option, owner and action, draft residual and estimated target, priority basis, original and reviewed residual scores, active decision status, accepted version IDs for the risk, source and evidence links. This sheet reflects the active proposed treatment. |
| Sources | Primary threat and technique references plus duplicate-observation citations, document and observation IDs, physical page or section, title, version, publisher, publication date, source role, URL, fingerprint and exact indexed excerpt. |
| Evidence requests | Proposal, risk, observation, control, owner, reason, selected evidence IDs, priority, active status/version and source. |
| Control evidence | Per-finding dated control assessment, freshness, effectiveness and reason, with selected and separately cited evidence IDs. |
| Evidence records | All persisted company evidence records, control IDs, collected/valid-until dates, recorded status and observation. |
| Observation links | Every observation and its canonical proposal, classification, duplicate-of ID, risk/baseline IDs, active version/status and source fingerprint. |
| Revision history | Each revision's ID, previous version, analyst, timestamp, reason, classification and full three-perspective rating values and rationale. |
| Review history | All decision events in sequence order, review/proposal/version IDs, decision, previous status, analyst, timestamp and reason. A blank revision ID identifies the original draft. |

Priority scores use an active residual score when available, otherwise the linked baseline residual score for an unscored finding. The explicit `Priority basis` field distinguishes these cases. No-known-exposure and other findings without a rating or baseline have blank priority scores. Baseline-only comparison rows also have blank finding priority. Score changes are differences between existing ordinal scores and are blank when either comparison value is absent. Accepted version IDs refer to the current reviewed risk projection and can differ from the active proposal in a comparison row. Findings sharing one risk can produce multiple comparison rows; reviewed and baseline register counts remain per risk. Duplicate observations remain visible in observation links and citations without generating additional draft or treatment rows. Active review statuses and treatment actions do not establish management approval or verified control completion.

Styles, wrapped text, filters, frozen headings and configured band shading support workbook inspection. Very long text may require inspecting the cell contents or full JSON comparison. Both Excel and Markdown derive counts and rankings from the same persisted data. See [Phase 6 validation](VALIDATION.md#phase-6-checkpoint-2026-12-23) for the evaluated scenario outcomes.

## Public portfolio sample (Phase 7)

[demo/sample_output/risk_comparison.csv](../demo/sample_output/risk_comparison.csv) is a deliberately curated excerpt of the Risk comparison worksheet following the original S-01 draft's illustrative acceptance. It carries observation/risk IDs, risk name, role owner, classification and active review status, baseline/original/active/reviewed residual score, active target, priority basis and source locator. Absent values remain blank. Full quotations, fingerprints, internal proposal/revision and review event details, and timestamps are omitted. The public comparison sample is checked against a fresh synthetic report by `tests/test_portfolio_sample.py`. The complete local report contract remains as documented above.

## Planned entities

| Entity | Proposed fields and invariants |
| --- | --- |
| Framework-to-control mapping | Versioned framework outcome ID, linked organizational control and mapping rationale |

Scope is per assessment run. A new run can re-evaluate a source with another date or snapshot. Material findings must trace to verified source locators, company records or explicit analyst assumptions. See [methodology](GRC_METHODOLOGY.md) and [validation](VALIDATION.md).
