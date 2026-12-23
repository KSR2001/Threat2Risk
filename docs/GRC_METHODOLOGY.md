# GRC methodology

The fixture's criteria are the selected organizational methodology. Phase 1 implements validated company context, scoring and baseline inspection. Phase 2 adds local source ingestion, indexed page and outcome citations, and exact excerpt verification. Phase 3 applies these services to validated, evidence-linked threat observations, draft reassessments and recorded analyst decisions. Phase 4 exposes an interactive dashboard with versioned analyst revisions and decisions. Phase 5 provides the same revision and review workflow through the CLI and exports the assessment comparison for local reporting. Phase 6 refines the workbook and executive briefing and validates the eight synthetic scenario outcomes. Phase 7 demonstrates the complete assessment and review workflow in the [portfolio walkthrough](PORTFOLIO_DEMO.md) with a curated example of the original S-01 draft accepted at residual score 16.

## Risk concepts

A risk scenario describes an uncertain event affecting an asset or business process and its potential consequence. A threat observation describes relevant adversary behavior or activity. An organizational control is a safeguard with an owner and effectiveness criteria. Control evidence supports an assessment of how well that safeguard operates. A framework outcome provides guidance for intended cybersecurity results.

Assess three perspectives separately.

- **Inherent risk** estimates the event's likelihood and business impact before existing safeguards are considered.
- **Current residual risk** estimates risk with current safeguards, using available evidence and documenting uncertainty.
- **Estimated target risk** estimates risk after planned treatments have been implemented and verified. Keep estimates explicit.

Record the rationale, assessment date, assumptions, uncertainties, supporting records and responsible risk owner for every perspective. The existing synthetic fixture supplies three separate rating inputs and one shared baseline rationale for each risk. Phase 1 preserves these values, derives all three scores and labels, and exposes evidence quality separately. The baseline register is dated 2026-09-30 and the reassessment is dated 2026-12-15. Reassessment records separate rationale for inherent, current residual and estimated target likelihood and impact estimates. The synthetic draft inputs are in `demo/assessment.json`.

## Scoring and appetite

The ordinal matrix in [company.json](../demo/company.json) uses integer likelihood and impact values from 1 through 5. Risk score is likelihood × impact, interpreted against the configured bands. `parse_methodology` validates both sets of five criteria, the product formula and the band coverage. Bands must cover every integer score from 1 to 25 without gaps or overlaps and have unique non-empty labels. Their thresholds, labels and criteria are configurable. `calculate_rating` rejects out-of-range values, booleans, floats and strings and returns the input levels, score and configured label.

| Level | Likelihood | Business impact |
| --- | --- | --- |
| 1 | Rare, exceptional circumstances and minimal known exposure | Negligible local disruption |
| 2 | Unlikely, plausible with restricted exposure | Minor team-level downtime or loss |
| 3 | Possible, credible scenario affecting known assets | Moderate interruption or contained disclosure |
| 4 | Likely, credible threat, material exposure or significant control weakness | Major operational, financial or confidentiality impact |
| 5 | Almost certain, recurring or observed organization-specific activity | Severe production stoppage, potential serious safety impact or major business loss |

| Score | Rating |
| --- | --- |
| 1–4 | Low |
| 5–9 | Moderate |
| 10–16 | High |
| 17–25 | Critical |

For example, the supplied baseline current R-01 assessment is likelihood 3 and impact 4, producing score 12 (High). Its inherent rating is 4 × 4 (16, High) and target estimate 2 × 4 (8, Moderate). These calculations illustrate the fixture criteria. The ordinal score supports prioritization and does not estimate financial loss or probability.

WurstCase requires management review and a documented treatment decision for High and Critical residual risks. Safety-related risks require specialist review. Consider worker safety, production continuity, timely delivery, intellectual property and customer/employee data protection when choosing impact.

## Evidence and applicability

- Map observation technology and behavior to documented asset exposure and dependencies. Link relevant controls, business consequences and a rationale for applicability. External threat prevalence provides context for likelihood alongside asset exposure and safeguard evidence.
- Evidence collected on or before the selected date is eligible for control assessment. Its `valid_until` date is inclusive. Any later date is stale. All original evidence statuses and historical records remain available. The supported observed statuses are `effective`, `partial`, `ineffective` and `unknown`.
- `assess_control` selects records from the latest eligible collection date. With no eligible record it reports `missing` freshness and `unknown` effectiveness. If any latest record is stale or their statuses disagree, it reports unknown effectiveness and flags review. It retains all selected records, including expired and conflicting records. Older unexpired evidence never supersedes a newer unknown or stale observation.
- Current records with a consistent status retain that status. Any status other than `effective` requires evidence review. Partial and ineffective observations remain distinct from uncertainty. Unverified technology or version applicability also requires review in the reassessment workflow. The Phase 1 evidence view derives freshness and effectiveness without changing the historical ratings.
- If no matching company asset is known, record the inventory coverage limitation and `no_known_exposure`. Existing risks can still require reassessment when a new observation is relevant, even when the expected rating band stays the same.
- Every material claim traces to a verified source ID and page or section, a company record ID or an explicitly marked analyst assumption. Verify related ATT&CK technique identifiers and source versions before using them.

At the baseline date, C-01 uses E-01 and C-03 has no eligible evidence. At the reassessment date, C-01 uses E-02, C-02 remains current through its expiry date (E-03), C-05 is stale and unknown (E-06) and C-07 is current but unknown (E-08). A baseline risk without documented controls also flags evidence review. See [validation](VALIDATION.md) for all calculated baseline ratings and observed evidence states.

Example S-01 links hypothetical credential abuse to A-01/A-02/A-06 and C-01. E-01 reports 480/500 MFA-enabled identities, while E-02 reports 460/500 and 12 expired exceptions. This supports reassessing R-01. A proposed likelihood of 4 would require documented rationale and analyst review. In S-04, E-08 establishes unknown patch verification, so R-05 requires applicability and evidence review.

## Proposed changes and treatment

Phase 3 accepts structured observations linking observed behavior, affected technology, quoted source evidence, mapped assets and controls, cited company evidence, business consequences, uncertainty, assumptions, and analyst-supplied estimates. The primary citation and any technique citation must resolve to existing document text with exact quote membership. Evidence must relate to a selected control and have been collected by the assessment date. A cited control must apply to at least one selected asset.

The engine matches an explicit, valid baseline risk ID when provided with shared asset scope and mapping rationale. Otherwise it matches the normalized candidate risk name and overlapping baseline assets. Ambiguous matches require review. Existing risk candidates retain the baseline owner, assets and controls with any explicitly added scope. The draft's cited evidence is recorded separately from the latest eligible control assessments. Unknown, stale or missing control effectiveness, uncertain applicability, specialist safety requirements, guidance-only primary evidence, incomplete rating inputs or absent treatment/ownership require review. Partial effectiveness creates an evidence request and supports a documented analyst estimate. Unknown effectiveness does not produce an automatic score adjustment.

| Classification | Rule |
| --- | --- |
| `new_risk_candidate` | Applicable mapped scenario, no baseline match and a complete reviewable draft with no unresolved review requirement |
| `update_candidate` | Valid baseline match with changed rating inputs or linked asset/control scope |
| `unchanged` | Valid baseline match with unchanged rating inputs and linked scope; current evidence and rationale retained |
| `review_required` | Unresolved applicability, effectiveness, ownership, treatment, scoring, specialist or mapping requirements |
| `no_known_exposure` | No mapped asset in the supplied inventory; no risk ID or rating assigned |
| `duplicate` | Identical canonical observation identity or explicit same-source repeat of an earlier observation, linked to the existing proposal |

The assessment run binds a dated company snapshot. An observation ID cannot be rebound to different input in that run. Repeated same-source behavior/technology, mapped assets, scenario name and baseline hint are linked to the original proposal; an explicit duplicate is checked against the original source version and mapped scope. Subsequent intentional reassessment runs may evaluate a source again using a new assessment ID and current evidence. Baseline risk IDs are preserved and new candidate risk IDs are deterministic from company, scenario name and mapped assets.

Each scored candidate contains inherent, residual and target inputs, configured scores and labels, supporting rationale and proposed treatment action/owner. For example, S-01 retains R-01 baseline residual 3 × 4 = 12 (High) and proposes 4 × 4 = 16 (High) following the synthetic MFA deterioration. E-01 and E-02 document the trend. The target estimate remains 2 × 4 = 8 (Moderate), conditional on verified remediation. The S-05 payment-redirection candidate includes its finance owner, linked E-11 and independent verification treatment. See [validation](VALIDATION.md#phase-3-checkpoint-2026-12-23) for all scenarios.

A proposal starts pending. An analyst can create an immutable revision of all three rating estimates and their rationale via the dashboard or a structured CLI revision input. The assessment service reuses the original observation, scope, verified citations, assumptions, treatment and dated company snapshot, recalculates scores with the configured matrix, and reevaluates classification and review requirements. Each revision links to the previous version and records the analyst, reason and timestamp. Evidence, applicability and specialist review requirements remain explicit. A rating edit alone cannot establish new missing evidence or resolve unknown applicability. A revised draft that still requires review cannot be accepted.

An analyst may accept or reject the active scored version with a documented rationale, or acknowledge a no-known-exposure conclusion. Review events are append-only and linked to the exact original draft or revision reviewed. The latest decision for a version determines its status. A new revision starts pending. Previously accepted rated versions continue in the reviewed register while a revised draft is pending or rejected. A later accepted version supersedes the earlier score in review-event order. Rejecting an accepted version withdraws that version from the projection and reveals the latest remaining accepted version or the original baseline. The baseline, original draft and previous decisions remain available. The JSON, Excel and Markdown exports preserve these distinctions using the persisted assessment comparison. Management review, treatment authority and risk acceptance follow the organization's appetite.

## Reporting and prioritization

The report compares the original baseline, original and active draft, and reviewed register using the stored assessment. The priority score is the active residual score for a scored proposal. For an unscored proposal with a linked baseline, the baseline residual score is used to prioritize review; the proposed ratings remain blank. An unscored finding without a baseline has no numeric priority. Baseline-only risks remain in the comparison. The magnitude of a score change is an ordinal comparison, so it remains blank if either score is absent.

The residual profile counts baseline and reviewed register risks independently, and counts scored canonical active findings. It retains the configured rating bands and excludes unscored findings from the active distribution. Duplicate observations remain traceable without adding a risk or treatment. Multiple findings may refer to a single register risk. Accepting a scored new candidate adds it to the reviewed projection. A no-known-exposure conclusion has no risk ID and acknowledgement does not change the register.

The treatment plan presents active proposed actions with their owners, target estimates, review status, evidence links and unresolved issues. The reviewed register separately records the accepted proposal and revision, with the related treatment and decision. The company evidence worksheet distinguishes recorded evidence status from the dated control assessment's freshness and effectiveness. Evidence requests retain the control, reason, owner and selected evidence identifiers. Assessment review and an estimated target require management treatment decisions and subsequent effectiveness verification.

The [Phase 6 validation](VALIDATION.md#phase-6-checkpoint-2026-12-23) records expected and observed scenarios, baseline comparisons and review-version outcomes.

## Framework and source roles

Use selected outcomes of **NIST CSF 2.0** as the initial framework reference. Phase 2 indexes nine selected Core statements from the official OSCAL catalog and bundles labeled summaries for portable demonstration. Outcome IDs are stable section locators and exact catalog excerpts are available through the source verification service. The optional technique mapping is verified against indexed versioned MITRE ATT&CK® reference sections. Phase 3 includes a labeled reference summary of T1078 (Valid Accounts), ATT&CK release v20.1, technique v3.0. The official technique locator and source version are recorded and the analyst explains the relationship to the observed behavior. Map outcomes to organizational controls with a rationale and preserve each entity's role.

| Source role | Intended use |
| --- | --- |
| CrowdStrike and Dragos | Threat and adversary context for IT and OT |
| CISSP | General security and risk management practitioner guidance |
| AAISM | AI security, governance and AI risk practitioner guidance |
| MITRE ATT&CK | Verified technique IDs and mapping references |
| Official NIST material | CSF 2.0 outcomes and guidance |
| Company records | Actual business exposure, safeguards, evidence and accountable owners |

For the selected imported outcomes, catalog version and verified source links, see [knowledge base](KNOWLEDGE_BASE.md). Official references are the [NIST CSF 2.0 publication](https://doi.org/10.6028/NIST.CSWP.29), [NIST CSF Reference Tool](https://csrc.nist.gov/Projects/cybersecurity-framework/Filters) and [MITRE ATT&CK](https://attack.mitre.org/).

The prototype demonstrates ordinal, evidence-linked cyber risk assessment with synthetic data. Safety engineering, quantitative loss estimation, live threat feeds and broader framework mappings are outside the initial roadmap.
