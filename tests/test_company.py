"""Phase 1 runtime validation, evidence and baseline inspection checks."""

import copy
import json
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from datetime import date
from pathlib import Path

from threat2risk.company import Effectiveness, Freshness, ValidationError, load_company, parse_company
from threat2risk.risk import calculate_rating


DEMO = Path(__file__).resolve().parents[1] / "demo" / "company.json"
BASELINE = date(2026, 9, 30)
REASSESSMENT = date(2026, 12, 15)


class CompanyContextTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(DEMO.read_text(encoding="utf-8"))
        self.context = load_company(DEMO)

    def test_company_inventory_and_relationships(self):
        context = self.context
        self.assertTrue(context.fictional)
        self.assertEqual(context.company.name, "WurstCase Robotics GmbH")
        self.assertEqual(context.company.baseline_date, BASELINE)
        self.assertEqual(context.company.assessment_date, REASSESSMENT)
        self.assertEqual(context.company.employees, 500)
        self.assertEqual(len(context.assets), 8)
        self.assertEqual(len(context.controls), 10)
        self.assertEqual(len(context.evidence), 11)
        self.assertEqual(len(context.baseline_risks), 6)
        asset = context.assets["A-04"]
        self.assertEqual(asset.criticality, 5)
        self.assertEqual(asset.owner_role, "OT Security Engineer")
        self.assertEqual(asset.dependencies, ("A-01",))
        self.assertEqual([control.id for control in context.controls_for_asset("A-04")],
                         ["C-02", "C-05", "C-06", "C-07"])
        self.assertEqual([item.id for item in context.evidence_for_control("C-01")], ["E-01", "E-02"])

    def test_invalid_queries(self):
        for query in (self.context.controls_for_asset, self.context.evidence_for_control,
                      self.context.assess_control):
            for identifier in ("MISSING-ID", None, [], 1):
                with self.subTest(query=query.__name__, identifier=identifier), self.assertRaises(ValidationError):
                    query(identifier)
        with self.assertRaisesRegex(ValidationError, "as_of"):
            self.context.inspect_baseline("2026-09-30")

    def test_context_is_immutable_and_preserves_input(self):
        original = copy.deepcopy(self.data)
        context = parse_company(self.data)
        self.assertEqual(self.data, original)
        self.data["assets"][0]["dependencies"].append("A-08")
        self.assertEqual(context.assets["A-01"].dependencies, ())
        with self.assertRaises(TypeError):
            context.baseline_risks["R-01"] = context.baseline_risks["R-02"]
        with self.assertRaises(FrozenInstanceError):
            context.baseline_risks["R-01"].current_rating = context.baseline_risks["R-01"].target_rating
        with self.assertRaises(TypeError):
            context.methodology.likelihood_criteria[1] = "Changed"

    def test_dataset_type_and_required_fields(self):
        for data in (None, [], "company"):
            with self.subTest(data=data), self.assertRaises(ValidationError):
                parse_company(data)
        cases = (
            ("fictional", "true"), ("fictional", 1), ("dataset_version", " "),
            ("company", []), ("assets", {}), ("controls", None),
            ("evidence", "records"), ("baseline_risks", [None]),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                dataset = copy.deepcopy(self.data)
                dataset[field] = value
                with self.assertRaisesRegex(ValidationError, field):
                    parse_company(dataset)
        private_flag = copy.deepcopy(self.data)
        private_flag["fictional"] = False
        self.assertFalse(parse_company(private_flag).fictional)
        del self.data["assets"][0]["owner_role"]
        with self.assertRaisesRegex(ValidationError, "owner_role"):
            parse_company(self.data)

    def test_identity_and_reference_validation(self):
        for field in ("assets", "controls", "evidence", "baseline_risks"):
            with self.subTest(field=field):
                dataset = copy.deepcopy(self.data)
                dataset[field].append(copy.deepcopy(dataset[field][0]))
                with self.assertRaisesRegex(ValidationError, "duplicates"):
                    parse_company(dataset)
        cases = (
            ("assets", 0, "dependencies", ["A-99"]),
            ("assets", 0, "dependencies", ["A-01"]),
            ("controls", 0, "asset_ids", ["A-99"]),
            ("controls", 0, "asset_ids", ["A-01", "A-01"]),
            ("controls", 0, "asset_ids", []),
            ("controls", 0, "asset_ids", "A-01"),
            ("evidence", 0, "control_id", "C-99"),
            ("baseline_risks", 0, "asset_ids", ["A-99"]),
            ("baseline_risks", 0, "asset_ids", []),
            ("baseline_risks", 0, "control_ids", ["C-99"]),
            ("baseline_risks", 0, "control_ids", ["C-07"]),
        )
        for collection, index, field, value in cases:
            with self.subTest(collection=collection, field=field, value=value):
                dataset = copy.deepcopy(self.data)
                dataset[collection][index][field] = value
                with self.assertRaisesRegex(ValidationError, field):
                    parse_company(dataset)

    def test_profile_and_criticality_validation(self):
        cases = (
            ("employees", 501), ("employees", True), ("annual_revenue_eur", -1),
            ("baseline_date", "2026-12-16"), ("baseline_date", "20260930"),
            ("assessment_date", "2026-02-31"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                dataset = copy.deepcopy(self.data)
                dataset["company"][field] = value
                with self.assertRaisesRegex(ValidationError, field):
                    parse_company(dataset)
        for value in (0, 6, True, 4.0, "5"):
            with self.subTest(criticality=value):
                dataset = copy.deepcopy(self.data)
                dataset["assets"][0]["criticality"] = value
                with self.assertRaisesRegex(ValidationError, "criticality"):
                    parse_company(dataset)
        self.data["company"]["sites"][1]["id"] = "SITE-01"
        with self.assertRaisesRegex(ValidationError, "duplicates"):
            parse_company(self.data)

    def test_evidence_date_and_status_validation(self):
        cases = (
            ("collected_on", "2026-13-01"), ("collected_on", "2026-W39-1"),
            ("valid_until", "2026-09-19"), ("valid_until", None),
            ("status", "unverified"), ("status", False),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                dataset = copy.deepcopy(self.data)
                dataset["evidence"][0][field] = value
                with self.assertRaisesRegex(ValidationError, field):
                    parse_company(dataset)

    def test_evidence_freshness_includes_expiry_day(self):
        evidence = self.context.evidence["E-03"]
        self.assertEqual(evidence.freshness(date(2026, 9, 14)), Freshness.NOT_YET_COLLECTED)
        self.assertEqual(evidence.freshness(date(2026, 9, 15)), Freshness.CURRENT)
        self.assertEqual(evidence.freshness(REASSESSMENT), Freshness.CURRENT)
        self.assertEqual(evidence.freshness(date(2026, 12, 16)), Freshness.STALE)
        assessment = self.context.assess_control("C-02", REASSESSMENT)
        self.assertEqual(assessment.effectiveness, Effectiveness.EFFECTIVE)
        self.assertFalse(assessment.review_required)

    def test_latest_evidence_as_of_date(self):
        historical = self.context.assess_control("C-01", BASELINE)
        self.assertEqual([item.id for item in historical.evidence], ["E-01"])
        current = self.context.assess_control("C-01")
        self.assertEqual(current.as_of, REASSESSMENT)
        self.assertEqual([item.id for item in current.evidence], ["E-02"])
        self.assertEqual(current.effectiveness, Effectiveness.PARTIAL)
        self.assertTrue(current.review_required)

    def test_missing_stale_and_explicit_unknown_evidence(self):
        missing = self.context.assess_control("C-03", BASELINE)
        self.assertEqual(missing.freshness, Freshness.MISSING)
        self.assertEqual(missing.evidence, ())
        stale = self.context.assess_control("C-05")
        self.assertEqual(stale.freshness, Freshness.STALE)
        self.assertEqual(stale.evidence[0].id, "E-06")
        self.assertEqual(stale.evidence[0].status, Effectiveness.EFFECTIVE)
        unknown = self.context.assess_control("C-07")
        self.assertEqual(unknown.freshness, Freshness.CURRENT)
        self.assertEqual(unknown.evidence[0].id, "E-08")
        for assessment in (missing, stale, unknown):
            self.assertEqual(assessment.effectiveness, Effectiveness.UNKNOWN)
            self.assertTrue(assessment.review_required)
            self.assertTrue(assessment.reason)

    def test_future_and_expired_latest_evidence(self):
        self.data["evidence"][0]["status"] = "effective"
        self.data["evidence"][1]["status"] = "unknown"
        context = parse_company(self.data)
        assessment = context.assess_control("C-01")
        self.assertEqual([item.id for item in assessment.evidence], ["E-02"])
        self.assertEqual(assessment.freshness, Freshness.CURRENT)
        self.assertEqual(assessment.effectiveness, Effectiveness.UNKNOWN)
        self.assertTrue(assessment.review_required)
        future = dict(self.data["evidence"][1], id="E-12", collected_on="2026-12-16",
                      valid_until="2027-01-16", status="effective")
        self.data["evidence"].append(future)
        self.data["evidence"][1]["valid_until"] = "2026-12-12"
        context = parse_company(self.data)
        assessment = context.assess_control("C-01")
        self.assertEqual([item.id for item in assessment.evidence], ["E-02"])
        self.assertEqual(assessment.freshness, Freshness.STALE)
        self.assertEqual(assessment.effectiveness, Effectiveness.UNKNOWN)
        self.assertEqual(context.assess_control("C-01", date(2026, 12, 16)).effectiveness,
                         Effectiveness.EFFECTIVE)

    def test_same_day_disagreement_and_ineffective_status(self):
        self.data["evidence"].append(dict(self.data["evidence"][1], id="E-12", status="ineffective"))
        assessment = parse_company(self.data).assess_control("C-01")
        self.assertEqual([item.id for item in assessment.evidence], ["E-02", "E-12"])
        self.assertEqual(assessment.freshness, Freshness.CURRENT)
        self.assertEqual(assessment.effectiveness, Effectiveness.UNKNOWN)
        self.data["evidence"][1]["status"] = "ineffective"
        assessment = parse_company(self.data).assess_control("C-01")
        self.assertEqual(assessment.effectiveness, Effectiveness.INEFFECTIVE)
        self.assertTrue(assessment.review_required)
        self.data["evidence"][-1]["valid_until"] = "2026-12-12"
        assessment = parse_company(self.data).assess_control("C-01")
        self.assertEqual(assessment.freshness, Freshness.STALE)
        self.assertEqual(assessment.effectiveness, Effectiveness.UNKNOWN)
        self.assertEqual(len(assessment.evidence), 2)

    def test_missing_control_relationship_and_missing_evidence(self):
        self.data["baseline_risks"][0]["control_ids"] = []
        self.data["evidence"] = []
        context = parse_company(self.data)
        risk = context.inspect_baseline()[0]
        self.assertEqual(risk.control_assessments, ())
        self.assertTrue(risk.evidence_review_required)
        result = context.assess_control("C-01")
        self.assertEqual(result.freshness, Freshness.MISSING)
        self.assertEqual(result.effectiveness, Effectiveness.UNKNOWN)

    def test_complete_baseline_ratings_and_temporal_inspection(self):
        expected = {
            "R-01": (16, 12, 8), "R-02": (20, 15, 8), "R-03": (20, 10, 5),
            "R-04": (16, 12, 8), "R-05": (20, 10, 5), "R-06": (16, 8, 4),
        }
        historical = self.context.inspect_baseline()
        later = self.context.inspect_baseline(REASSESSMENT)
        self.assertEqual({entry.risk.id for entry in historical}, set(expected))
        for before, after in zip(historical, later, strict=True):
            risk = before.risk
            with self.subTest(risk=risk.id):
                self.assertEqual(before.baseline_date, BASELINE)
                self.assertEqual(before.evidence_as_of, BASELINE)
                self.assertEqual(after.evidence_as_of, REASSESSMENT)
                self.assertEqual(after.baseline_date, BASELINE)
                self.assertEqual(risk, after.risk)
                self.assertEqual((risk.inherent_rating.score, risk.current_rating.score, risk.target_rating.score),
                                 expected[risk.id])
                for field in ("inherent_rating", "current_rating", "target_rating"):
                    original = next(item for item in self.data["baseline_risks"] if item["id"] == risk.id)[field]
                    self.assertEqual(getattr(risk, field), calculate_rating(
                        original["likelihood"], original["impact"], self.context.methodology))
                self.assertTrue(risk.owner_role)
                self.assertTrue(risk.baseline_rationale)
                self.assertEqual(tuple(item.control_id for item in before.control_assessments), risk.control_ids)
        self.assertNotEqual(historical[0].control_assessments, later[0].control_assessments)

    def test_invalid_json_and_file_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            for contents, error in ((b"{", "Invalid company JSON"),
                                    (b'{"fictional":true,"fictional":false}', "duplicate"),
                                    (b'{"employees":NaN}', "non-standard"),
                                    (b"\xff", "Could not read")):
                with self.subTest(contents=contents):
                    path.write_bytes(contents)
                    with self.assertRaisesRegex(ValidationError, error):
                        load_company(path)
            with self.assertRaisesRegex(ValidationError, "Could not read") as failure:
                load_company(Path(directory) / "missing.json")
            self.assertNotIn(directory, str(failure.exception))


if __name__ == "__main__":
    unittest.main()
