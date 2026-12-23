# Synthetic report excerpt

**WurstCase Robotics GmbH · quarterly assessment 2026-12-15**

This portfolio sample comes from the public synthetic fixture in a fresh demonstration database. It records the illustrative acceptance of S-01 by the role `Demo analyst`, after the workforce MFA evidence was reviewed. All inputs are fictional or explicitly attributed public reference summaries. The sample contains a curated comparison of risk, owner, scores, review state and source locator. Local paths, full source quotations, fingerprints, internal proposal/decision identifiers and timestamps are omitted. The complete JSON, Excel and Markdown reports can be generated locally using the [portfolio walkthrough](../../docs/PORTFOLIO_DEMO.md).

[Open the comparison CSV](risk_comparison.csv) in a spreadsheet or text editor.

## Management summary

- Six original baseline risks, eight observations and seven canonical findings. S-08 links to S-01 as a duplicate.
- R-01 workforce credential compromise rises from residual score 12 to proposed 16, based on the observed illustrative MFA decline from 480/500 to 460/500 identities and 12 expired exceptions. Acceptance updates the reviewed projection to 16. The original baseline remains 12.
- R-02 ransomware has a proposed residual score of 20 (Critical), compared with baseline and reviewed score 15 (High), while its draft is pending.
- S-03 supplier remote access, S-04 gateway exploit and S-06 engineering AI security require further evidence or applicability assessment. S-03 also requires OT specialist review. Their active ratings are unassigned.
- S-05 proposes a new payment-redirection risk with score 12 (High), pending analyst review. S-07 records no known exposure in the supplied inventory.

| Recommended review or treatment | Responsible role | Evidence / source |
| --- | --- | --- |
| Resolve overdue MFA exceptions and verify conditional-access enforcement | IT Security Manager | E-01, E-02 / Identity threats |
| Reconcile missing EDR heartbeats and repeat ERP recovery testing | Head of Operations | E-04, E-05 / Operational disruption |
| Confirm and document independent callbacks on supplier bank-detail changes | Finance Director | E-11 / Social engineering and fraud |
| Request current segmentation evidence and OT specialist review | OT Engineering Manager | E-06, E-07 / Supply chain exposure |

Scores are illustrative ordinal estimates from the configured matrix. A reviewed draft remains subject to management treatment decisions and subsequent verification. Blank CSV fields represent absent proposed ratings or unavailable register entries. The baseline-only engineering document risk R-04 is retained in the comparison. Source locators refer to `DEMO-THREAT-001` in the approved synthetic fixture. See the [complete methodology](../../docs/GRC_METHODOLOGY.md) and [scenario evaluation](../../docs/VALIDATION.md#phase-6-checkpoint-2026-12-23).
