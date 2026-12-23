"""Phase 6 end-to-end report and scenario evaluation against persisted data."""

import copy
import importlib.util
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from threat2risk._validation import ValidationError
from threat2risk.assessment_store import compare_assessment, import_assessment, list_assessments, load_assessment_input
from threat2risk.company import load_company, parse_company
from threat2risk.demo import DEMO_ASSESSMENT, load_demo
from threat2risk.persistence import initialize
from threat2risk.reporting import export_report
from threat2risk.retrieval import verify_source
from threat2risk.review import review
from threat2risk.revisions import revise

DEMO = Path(__file__).resolve().parents[1] / "demo"
PERSPECTIVES = ("inherent", "current", "target")
HAS_OPENPYXL = importlib.util.find_spec("openpyxl") is not None


@unittest.skipUnless(HAS_OPENPYXL, "Install the reports extra to validate Excel export")
class ReportingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.repository = initialize(self.directory / "report.sqlite3")
        self.addCleanup(self.repository.close)
        self.loaded = load_demo(self.repository)
        self.proposal_ids = {row["observation_id"]: row["proposal_id"] for row in self.loaded["results"]}

    def compare(self, assessment_id=DEMO_ASSESSMENT):
        return compare_assessment(self.repository, assessment_id)

    def export(self, assessment_id=DEMO_ASSESSMENT):
        from openpyxl import load_workbook
        comparison = self.compare(assessment_id)
        result = export_report(self.repository, assessment_id, self.directory)
        self.assertEqual(result["status"], "exported")
        artifacts = {key: Path(value) for key, value in result["artifacts"].items()}
        self.assertEqual(json.loads(artifacts["comparison"].read_text(encoding="utf-8")), comparison)
        workbook = load_workbook(artifacts["workbook"])
        self.addCleanup(workbook.close)
        self.assertEqual(self.compare(assessment_id), comparison)
        return comparison, workbook, artifacts["briefing"].read_text(encoding="utf-8")

    @staticmethod
    def rows(workbook, name):
        values = list(workbook[name].values)
        return [dict(zip(values[0], row, strict=True)) for row in values[1:]]

    def check_ratings(self, row, ratings):
        for perspective in PERSPECTIVES:
            rating = ratings[perspective] if ratings else None
            for field in ("likelihood", "impact", "score", "label"):
                self.assertEqual(row[f"{perspective.title()} {field}"], rating[field] if rating else None)
            if rating:
                self.assertEqual(rating["score"], rating["likelihood"] * rating["impact"])

    def test_all_scenarios_and_report_traceability(self):
        comparison, workbook, briefing = self.export()
        expected = json.loads((DEMO / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]
        self.assertEqual(len(expected), 8)
        proposals = {item["observation"]["id"]: item for item in comparison["proposals"]}
        links = {row["Observation"]: row for row in self.rows(workbook, "Observation links")}
        drafts = {row["Observation"]: row for row in self.rows(workbook, "Active drafts")}
        treatment = {row["Observation"]: row for row in self.rows(workbook, "Treatment plan")}
        risk_comparison = {row["Observation"]: row for row in self.rows(workbook, "Risk comparison") if row["Observation"]}
        sources = self.rows(workbook, "Sources")
        control_evidence = self.rows(workbook, "Control evidence")
        evidence_requests = self.rows(workbook, "Evidence requests")
        evidence = {row["Evidence ID"]: row for row in self.rows(workbook, "Evidence records")}
        self.assertEqual(len(evidence), 11)
        self.assertEqual(len(links), 8)
        self.assertEqual(len(drafts), 7)
        self.assertEqual(len(treatment), 6)
        self.assertEqual(len(risk_comparison), 7)
        self.assertEqual(len(self.rows(workbook, "Baseline")), 6)
        self.assertEqual(len(self.rows(workbook, "Reviewed register")), 6)
        self.assertEqual(len(self.rows(workbook, "Risk comparison")), 8)  # includes R-04 without a finding
        self.assertEqual(self.rows(workbook, "Review history"), [])
        self.assertEqual(self.rows(workbook, "Revision history"), [])
        expected_scores = {"S-01": (12, 16, 8), "S-02": (15, 20, 8), "S-03": (10, None, None),
                           "S-04": (10, None, None), "S-05": (None, 12, 8), "S-06": (8, None, None),
                           "S-07": (None, None, None)}
        for scenario in expected:
            identifier = scenario["id"]
            with self.subTest(scenario=identifier):
                link = links[identifier]
                self.assertEqual(link["Classification"], scenario["expected"]["classification"])
                self.assertEqual(link["Baseline risk ID"], scenario["expected"]["baseline_risk_id"])
                self.assertEqual(link["Review status"], "pending")
                actual = next(item for item in comparison["observations"] if item["observation_id"] == identifier)
                observation = actual["observation"]
                self.assertEqual(observation["asset_ids"], scenario["asset_ids"])
                self.assertEqual(observation["evidence_ids"], scenario["evidence_ids"])
                citation_rows = [row for row in sources if row["Observation"] == identifier]
                references = [observation["source"], *[item["source"] for item in observation["attack_techniques"]]]
                self.assertEqual(len(citation_rows), len(references))
                for citation, row in zip(references, citation_rows, strict=True):
                    verified = verify_source(self.repository, citation["document_id"], page=citation["page"],
                                             section=citation["section"], excerpt=citation["excerpt"])
                    self.assertEqual(verified.fingerprint, row["Fingerprint"])
                    self.assertEqual(verified.excerpt, row["Exact excerpt"])
                    self.assertEqual(row["Document ID"], citation["document_id"])
                    self.assertEqual(row["Locator"], f"Page {citation['page']}" if citation["page"] else f"Section {citation['section']}")
                    self.assertEqual(row["Version"], citation["version"])
                if identifier == "S-08":
                    self.assertEqual(link["Duplicate of"], "S-01")
                    self.assertEqual(link["Proposal ID"], links["S-01"]["Proposal ID"])
                    self.assertNotIn(identifier, drafts)
                    self.assertNotIn(identifier, treatment)
                    self.assertIn("S-08 → S-01", briefing)
                    continue
                proposal = proposals[identifier]
                row = risk_comparison[identifier]
                base, active, target = expected_scores[identifier]
                self.assertEqual((row["Baseline residual score"], row["Active residual score"], row["Active target score"]),
                                 (base, active, target))
                self.assertEqual(row["Reviewed residual score"], base)
                self.assertEqual(row["Draft score change"], active - base if active is not None and base is not None else None)
                self.assertEqual(row["Priority score"], active if active is not None else base)
                self.assertEqual(row["Priority basis"], "Active residual" if active is not None else
                                 "Baseline residual (review)" if base is not None else "Unscored")
                estimates = observation["ratings"]
                ratings = {key: estimate["rating"] for key, estimate in estimates.items()} if estimates else None
                self.check_ratings(drafts[identifier], ratings)
                self.assertEqual(drafts[identifier]["Cited evidence"] or "", ", ".join(observation["evidence_ids"]))
                self.assertEqual(drafts[identifier]["Assumptions"] or "", "\n".join(observation["assumptions"]))
                self.assertEqual(drafts[identifier]["Uncertainty"] or "", "\n".join(observation["uncertainties"]))
                for control in proposal["control_assessments"]:
                    exported = next(item for item in control_evidence if item["Proposal ID"] == proposal["proposal_id"]
                                    and item["Control ID"] == control["control_id"])
                    self.assertEqual((exported["Freshness"], exported["Effectiveness"], exported["As of"]),
                                     (control["freshness"], control["effectiveness"], control["as_of"]))
                    self.assertEqual(exported["Selected evidence IDs"] or "", ", ".join(item["id"] for item in control["evidence"]))
                for cited in proposal["cited_evidence"]:
                    self.assertEqual(evidence[cited["id"]]["Observation"], cited["observation"])
                    self.assertEqual(evidence[cited["id"]]["Collected on"], cited["collected_on"])
                requests = [item for item in evidence_requests if item["Proposal ID"] == proposal["proposal_id"]]
                self.assertEqual(len(requests), len(proposal["evidence_requests"]))
                self.assertEqual([item["Reason"] for item in requests], [item["reason"] for item in proposal["evidence_requests"]])
                if observation["treatment"]:
                    plan = treatment[identifier]
                    self.assertEqual(plan["Treatment owner"], observation["treatment"]["owner_role"])
                    self.assertEqual(plan["Action"], observation["treatment"]["action"])
                    self.assertEqual(plan["Draft residual score"], active)
                    self.assertEqual(plan["Priority score"], row["Priority score"])
                    self.assertEqual(plan["Active target score"], target)
                    self.assertEqual(plan["Review status"], "pending")
                self.assertIn(identifier, briefing)
        only_baseline = next(row for row in self.rows(workbook, "Risk comparison") if row["Risk ID"] == "R-04")
        self.assertEqual(only_baseline["Classification"], "baseline only")
        self.assertIsNone(only_baseline["Active residual score"])
        self.assertEqual(only_baseline["Reviewed residual score"], 12)
        self.assertIn("R-04", briefing)
        self.assertTrue(any("specialist" in reason.lower() for reason in proposals["S-03"]["review_reasons"]))
        for obs, ctrl, freshness in (("S-03", "C-05", "stale"), ("S-04", "C-07", "current")):
            checked = next(row for row in control_evidence if row["Observation"] == obs and row["Control ID"] == ctrl)
            self.assertEqual((checked["Freshness"], checked["Effectiveness"]), (freshness, "unknown"))
        self.assertTrue(any("applicability" in reason for reason in proposals["S-06"]["review_reasons"]))
        self.assertIsNone(risk_comparison["S-07"]["Risk ID"])
        self.assertEqual(risk_comparison["S-07"]["Reviewed state"], "No register entry")
        for sheet_name, source in (("Baseline", comparison["baseline_risks"]), ("Reviewed register", comparison["reviewed_register"])):
            for row, risk in zip(self.rows(workbook, sheet_name), source, strict=True):
                self.assertEqual(row["Risk ID"], risk["id"])
                self.check_ratings(row, {key: risk[f"{key}_rating"] for key in PERSPECTIVES})
        profile = {row["Band"]: row for row in self.rows(workbook, "Residual profile")}
        self.assertEqual([profile[band]["Baseline risks"] for band in ("Low", "Moderate", "High", "Critical")], [0, 1, 5, 0])
        self.assertEqual([profile[band]["Scored active findings"] for band in ("Low", "Moderate", "High", "Critical")], [0, 0, 2, 1])
        self.assertEqual([profile[band]["Reviewed risks"] for band in ("Low", "Moderate", "High", "Critical")], [0, 1, 5, 0])
        self.assertEqual(workbook.active.title, "Assessment")
        self.assertEqual(workbook["Risk comparison"].freeze_panes, "C2")
        for sheet in workbook:
            self.assertFalse(any(cell.data_type == "f" for row in sheet for cell in row))

    def test_invalid_page_and_control_leave_reports_unchanged(self):
        before = self.compare()
        original = load_assessment_input(DEMO / "assessment.json")
        context = load_company(DEMO / "company.json")
        pdf = next(document for document in self.repository.list_documents() if document.source_type == "synthetic_threat_fixture" and "Page Exercise" in document.title)
        for field, value in (("source", {"document_id": pdf.document_id, "page": 99, "excerpt": "credentials"}),
                             ("control_ids", ["C-99"])):
            with self.subTest(field=field):
                invalid = copy.deepcopy(original)
                invalid["assessment_id"] = "INVALID-" + field
                invalid["observations"][1][field] = value
                with self.assertRaises(ValidationError):
                    import_assessment(invalid, context, self.repository)
                self.assertEqual(len(list_assessments(self.repository)), 1)
                self.assertEqual(self.compare(), before)
        comparison, workbook, _ = self.export()
        self.assertEqual(comparison, before)
        self.assertEqual(len(self.rows(workbook, "Observation links")), 8)

    def test_reviewed_projection_and_history_across_decisions(self):
        first = self.proposal_ids["S-01"]
        new = self.proposal_ids["S-05"]
        unresolved = self.proposal_ids["S-03"]
        no_exposure = self.proposal_ids["S-07"]
        initial = self.compare()
        accepted_original = review(first, "accept", "Demo analyst", "Original estimate reviewed.", self.repository)
        review(new, "accept", "Demo analyst", "New candidate reviewed.", self.repository)
        review(no_exposure, "accept", "Demo analyst", "Inventory limitation acknowledged.", self.repository)
        with self.assertRaisesRegex(ValidationError, "Resolve"):
            review(unresolved, "accept", "Demo analyst", "Attempt without specialist evidence.", self.repository)
        review(unresolved, "reject", "Demo analyst", "Await specialist evidence.", self.repository)
        revision_input = json.loads((DEMO / "revision.json").read_text(encoding="utf-8"))
        revision = revise(first, revision_input["ratings"], revision_input["analyst"], revision_input["rationale"],
                          self.repository, expected_revision_id=None)["revision_id"]
        for decision, reviewed_score in ((None, 16), ("reject", 16), ("accept", 20)):
            with self.subTest(decision=decision):
                if decision:
                    review(first, decision, "Demo analyst", f"Illustrative revision {decision}.", self.repository,
                           expected_revision_id=revision)
                comparison, workbook, briefing = self.export()
                self.assertEqual(comparison["baseline_risks"], initial["baseline_risks"])
                self.assertEqual(comparison["proposals"][0]["original_draft"], initial["proposals"][0]["original_draft"])
                row = next(item for item in self.rows(workbook, "Risk comparison") if item["Risk ID"] == "R-01")
                self.assertEqual((row["Baseline residual score"], row["Original draft residual score"],
                                  row["Active residual score"], row["Reviewed residual score"]), (12, 16, 20, reviewed_score))
                self.assertEqual(row["Review status"], {None: "pending", "reject": "rejected", "accept": "accepted"}[decision])
                self.assertEqual(row["Active revision"], revision)
                self.assertEqual(row["Accepted revision"], revision if decision == "accept" else None)
                register = self.rows(workbook, "Reviewed register")
                self.assertEqual(len(register), 7)  # accepted new risk; acknowledged no-exposure adds none
                accepted = next(item for item in register if item["Risk ID"] == "R-01")
                self.assertEqual(accepted["Current score"], reviewed_score)
                if decision != "accept":
                    self.assertEqual(accepted["Accepted review ID"], accepted_original["review_id"])
                self.assertEqual(accepted["Accepted proposal"], first)
                self.assertTrue(accepted["Treatment action"])
                self.assertTrue(any(item["Accepted proposal"] == new for item in register))
                self.assertFalse(any(item["Accepted proposal"] == no_exposure for item in register))
                self.assertIn(f"reviewed {reviewed_score} (", briefing)
                history = self.rows(workbook, "Review history")
                expected = sorted((event for proposal in comparison["proposals"] for event in proposal["review_history"]), key=lambda event: event["sequence"])
                self.assertEqual([event["Review ID"] for event in history], [event["review_id"] for event in expected])
                self.assertEqual([event["Revision ID"] for event in history], [event["revision_id"] for event in expected])
                revisions = self.rows(workbook, "Revision history")
                self.assertEqual(len(revisions), 1)
                self.assertEqual(revisions[0]["Revision ID"], revision)
                self.assertEqual(revisions[0]["Current score"], 20)
                self.assertEqual(revisions[0]["Current rationale"], revision_input["ratings"]["current"]["rationale"])
        self.assertTrue(all(result["replayed"] for result in load_demo(self.repository)["results"]))
        self.assertEqual(len(self.compare()["proposals"]), 7)

    def test_multiple_findings_and_configured_bands(self):
        company = json.loads((DEMO / "company.json").read_text(encoding="utf-8"))
        for index, band in enumerate(company["risk_methodology"]["ratings"], 1):
            band["label"] = f"Band {index}"
        data = load_assessment_input(DEMO / "assessment.json")
        data["assessment_id"] = "DEMO-CONFIGURED-BANDS"
        data["observations"] = data["observations"][:1]
        second = copy.deepcopy(data["observations"][0])
        second["id"] = "SECOND-IDENTITY"
        second["behavior"] += " Additional illustrative scenario context."
        second["ratings"]["current"]["likelihood"] = 3
        data["observations"].append(second)
        results = import_assessment(data, parse_company(company), self.repository)["results"]
        review(results[1]["proposal_id"], "accept", "Demo analyst", "Second finding reviewed.", self.repository)
        comparison, workbook, _ = self.export(data["assessment_id"])
        rows = [row for row in self.rows(workbook, "Risk comparison") if row["Risk ID"] == "R-01"]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["Accepted proposal"] == results[1]["proposal_id"] for row in rows))
        self.assertEqual(len(self.rows(workbook, "Reviewed register")), 6)
        profile = self.rows(workbook, "Residual profile")
        self.assertEqual([row["Band"] for row in profile], ["Band 1", "Band 2", "Band 3", "Band 4"])
        self.assertEqual(sum(row["Scored active findings"] for row in profile), 2)
        self.assertEqual(sum(row["Reviewed risks"] for row in profile), 6)
        expected_counts = Counter(risk["current_rating"]["label"] for risk in comparison["reviewed_register"])
        self.assertEqual({row["Band"]: row["Reviewed risks"] for row in profile if row["Reviewed risks"]}, expected_counts)


if __name__ == "__main__":
    unittest.main()
