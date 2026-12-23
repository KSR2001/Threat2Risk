"""Phase 0 integrity checks for the original public demonstration fixtures."""

import json
import unittest
from datetime import date
from pathlib import Path


DEMO = Path(__file__).resolve().parents[1] / "demo"


class DemoFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.company = json.loads((DEMO / "company.json").read_text(encoding="utf-8"))
        cls.scenario_file = json.loads(
            (DEMO / "scenarios.json").read_text(encoding="utf-8")
        )

    def index(self, records, prefix, count):
        self.assertEqual(len(records), count)
        indexed = {record["id"]: record for record in records}
        self.assertEqual(len(indexed), count, f"Duplicate {prefix} identifiers")
        for identifier in indexed:
            self.assertRegex(identifier, rf"^{prefix}-\d{{2}}$")
        return indexed

    def assert_references(self, references, index):
        self.assertEqual(len(references), len(set(references)))
        self.assertTrue(set(references) <= index.keys())

    def test_company_identity_and_fixed_dates(self):
        self.assertTrue(self.company["fictional"])
        self.assertTrue(self.scenario_file["fictional"])
        self.assertEqual(self.company["dataset_version"], self.scenario_file["dataset_version"])
        profile = self.company["company"]
        self.assertEqual(profile["id"], "WCR")
        self.assertEqual(profile["name"], "WurstCase Robotics GmbH")
        self.assertEqual(profile["employees"], 500)
        sites = self.index(profile["sites"], "SITE", 2)
        self.assertEqual(sum(site["employees"] for site in sites.values()), profile["employees"])
        self.assertEqual(date.fromisoformat(profile["baseline_date"]), date(2026, 9, 30))
        self.assertEqual(date.fromisoformat(profile["assessment_date"]), date(2026, 12, 15))

    def test_asset_control_and_evidence_references(self):
        assets = self.index(self.company["assets"], "A", 8)
        controls = self.index(self.company["controls"], "C", 10)
        evidence = self.index(self.company["evidence"], "E", 11)
        assessment_date = date.fromisoformat(self.company["company"]["assessment_date"])
        for asset in assets.values():
            with self.subTest(asset=asset["id"]):
                self.assert_references(asset["dependencies"], assets)
                self.assertNotIn(asset["id"], asset["dependencies"])
                self.assertIn(asset["criticality"], range(1, 6))
        for control in controls.values():
            with self.subTest(control=control["id"]):
                self.assertTrue(control["asset_ids"])
                self.assert_references(control["asset_ids"], assets)
        for record in evidence.values():
            with self.subTest(evidence=record["id"]):
                self.assertIn(record["control_id"], controls)
                collected = date.fromisoformat(record["collected_on"])
                valid_until = date.fromisoformat(record["valid_until"])
                self.assertLessEqual(collected, assessment_date)
                self.assertLessEqual(collected, valid_until)
                self.assertIn(record["status"], {"effective", "partial", "unknown"})

    def test_baseline_risks_and_matrix(self):
        methodology = self.company["risk_methodology"]
        for field in ("likelihood_criteria", "impact_criteria"):
            self.assertEqual(set(methodology[field]), set("12345"))
            self.assertTrue(all(methodology[field].values()))
        bins = methodology["ratings"]
        self.assertEqual([entry["label"] for entry in bins], ["Low", "Moderate", "High", "Critical"])
        for score in range(1, 26):
            self.assertEqual(sum(entry["min"] <= score <= entry["max"] for entry in bins), 1)

        assets = self.index(self.company["assets"], "A", 8)
        controls = self.index(self.company["controls"], "C", 10)
        risks = self.index(self.company["baseline_risks"], "R", 6)
        for risk in risks.values():
            with self.subTest(risk=risk["id"]):
                self.assert_references(risk["asset_ids"], assets)
                self.assert_references(risk["control_ids"], controls)
                self.assertTrue(risk["owner_role"])
                self.assertTrue(risk["baseline_rationale"])
                for field in ("inherent_rating", "current_rating", "target_rating"):
                    rating = risk[field]
                    self.assertIn(rating["likelihood"], range(1, 6))
                    self.assertIn(rating["impact"], range(1, 6))

    def test_scenario_references_and_expectations(self):
        assets = self.index(self.company["assets"], "A", 8)
        controls = self.index(self.company["controls"], "C", 10)
        evidence = self.index(self.company["evidence"], "E", 11)
        risks = self.index(self.company["baseline_risks"], "R", 6)
        scenarios = self.index(self.scenario_file["scenarios"], "S", 8)
        source = self.scenario_file["source"]
        self.assertEqual(source["id"], "DEMO-THREAT-001")
        self.assertEqual(source["source_type"], "synthetic_threat_fixture")
        self.assertLessEqual(
            date.fromisoformat(source["published_on"]),
            date.fromisoformat(self.company["company"]["assessment_date"]),
        )
        for scenario in scenarios.values():
            with self.subTest(scenario=scenario["id"]):
                self.assertTrue(scenario["source_section"])
                self.assertTrue(scenario["observation"])
                self.assert_references(scenario["asset_ids"], assets)
                self.assert_references(scenario["evidence_ids"], evidence)
                for evidence_id in scenario["evidence_ids"]:
                    control = controls[evidence[evidence_id]["control_id"]]
                    self.assertTrue(set(control["asset_ids"]) & set(scenario["asset_ids"]))
                expected = scenario["expected"]
                baseline = expected["baseline_risk_id"]
                classification = expected["classification"]
                self.assertTrue(expected["reason"])
                self.assertIn(classification, {
                    "update_candidate", "review_required", "new_risk_candidate",
                    "no_known_exposure", "duplicate",
                })
                if classification in {"update_candidate", "review_required", "duplicate"}:
                    self.assertIn(baseline, risks)
                    self.assertTrue(set(risks[baseline]["asset_ids"]) & set(scenario["asset_ids"]))
                else:
                    self.assertIsNone(baseline)
                if classification == "no_known_exposure":
                    self.assertFalse(scenario["asset_ids"])
                    self.assertFalse(scenario["evidence_ids"])
                if classification == "duplicate":
                    original = scenario["duplicate_of"]
                    self.assertIn(original, scenarios)
                    self.assertNotEqual(original, scenario["id"])
                    self.assertEqual(scenarios[original]["expected"]["baseline_risk_id"], baseline)
                    self.assertEqual(scenarios[original]["asset_ids"], scenario["asset_ids"])
                    self.assertEqual(scenarios[original]["evidence_ids"], scenario["evidence_ids"])


if __name__ == "__main__":
    unittest.main()
