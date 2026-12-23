# WurstCase Robotics GmbH

**Fictional company tagline:** Serious about machines. Prepared for the WurstCase.

WurstCase Robotics is an invented German industrial manufacturer of sausage-stuffing machinery, pretzel conveyors and packaging robots. It has approximately 500 employees, an illustrative €78 million annual revenue, two fictional production locations (Bratburg and Brezelheim), and an international equipment-maintenance supplier network.

The exercise follows a GRC analyst conducting the company's quarterly cyber risk reassessment. The baseline risk register is dated 30 September 2026, and the demonstration reassessment takes place on 15 December 2026.

Every asset, control record, metric, risk rating and threat scenario in the demo data is synthetic. The company is created for demonstration and does not represent an identified business.

## The analyst's assignment

The management team requests an assessment of how recent threat intelligence might affect employee identities, production continuity, remote supplier maintenance, engineering intellectual property, AI systems and payment processes. The analyst reviews proposed risk changes, traces them to evidence, and prepares a risk treatment plan for management.

## Example findings

| Threat | Company-specific evidence | Proposed GRC response |
| --- | --- | --- |
| Credential compromise | Workforce MFA coverage falls from 96% to 92% | Reassess existing identity risk; resolve overdue exceptions |
| Ransomware | ERP restore test takes 11 hours against an eight-hour objective | Reassess operational resilience; agree recovery improvement actions |
| Compromised maintenance supplier | Three legacy vendor accounts have standing access | Review OT exposure, restrict access, verify segmentation |
| Internet-facing gateway exploit | Current patch verification record is unavailable | Confirm applicability and request missing evidence |
| AI-enabled supplier impersonation | Independent callbacks are inconsistently documented | Propose a new payment-redirection risk for finance review |
| AI assistant misuse | Prompt-injection and leakage tests are pending | Review pilot risk and require testing evidence |

The scenarios also exercise unknown exposure and duplicate detection, so the prototype demonstrates how an analyst handles uncertainty in addition to identifying relevant threats.

## Files

- `company.json` contains the company profile, ordinal risk methodology, eight assets, ten controls, eleven evidence records and six baseline risks.
- `scenarios.json` contains eight fictional threat/reassessment scenarios and expected behavior for use in development and validation.

Both files are initial fixtures. The future application will load and validate them, preserve the baseline, calculate risk scores and produce reviewable recommendations and reports.
