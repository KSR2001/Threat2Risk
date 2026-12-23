"""Phase 1 configurable risk scoring checks."""

import copy
import json
import unittest
from pathlib import Path

from threat2risk.company import ValidationError, parse_company
from threat2risk.risk import calculate_rating, parse_methodology


DEMO = Path(__file__).resolve().parents[1] / "demo" / "company.json"


class RiskScoringTests(unittest.TestCase):
    def setUp(self):
        self.company = json.loads(DEMO.read_text(encoding="utf-8"))
        self.data = self.company["risk_methodology"]
        self.methodology = parse_methodology(self.data)

    def test_all_25_matrix_cells(self):
        expected = {
            1: "Low", 2: "Low", 3: "Low", 4: "Low", 5: "Moderate",
            6: "Moderate", 8: "Moderate", 9: "Moderate", 10: "High",
            12: "High", 15: "High", 16: "High", 20: "Critical", 25: "Critical",
        }
        for likelihood in range(1, 6):
            for impact in range(1, 6):
                with self.subTest(likelihood=likelihood, impact=impact):
                    result = calculate_rating(likelihood, impact, self.methodology)
                    self.assertEqual(result.likelihood, likelihood)
                    self.assertEqual(result.impact, impact)
                    self.assertEqual(result.score, likelihood * impact)
                    self.assertEqual(result.label, expected[result.score])

    def test_configurable_bands_and_criteria_drive_baseline_scores(self):
        self.data["ratings"] = [
            {"min": 10, "max": 25, "label": "Elevated"},
            {"min": 1, "max": 9, "label": "Routine"},
        ]
        self.data["likelihood_criteria"]["1"] = "Custom rare criterion"
        context = parse_company(self.company)
        self.assertEqual(context.methodology.likelihood_criteria[1], "Custom rare criterion")
        self.assertEqual(context.baseline_risks["R-01"].current_rating.label, "Elevated")
        self.assertEqual(context.baseline_risks["R-01"].target_rating.label, "Routine")
        self.assertEqual(context.baseline_risks["R-01"].current_rating.score, 12)

    def test_invalid_rating_inputs(self):
        for value in (0, 6, -1, True, False, 3.0, "3", None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValidationError, "likelihood"):
                    calculate_rating(value, 3, self.methodology)
                with self.assertRaisesRegex(ValidationError, "impact"):
                    calculate_rating(3, value, self.methodology)
                dataset = copy.deepcopy(self.company)
                dataset["baseline_risks"][0]["inherent_rating"]["impact"] = value
                with self.assertRaisesRegex(ValidationError, "impact"):
                    parse_company(dataset)

    def test_invalid_bands(self):
        cases = (
            ("min", 2), ("max", 5), ("max", 3), ("max", False),
            ("label", ""), ("label", "Moderate"), ("min", 0), ("max", 26),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                data = copy.deepcopy(self.data)
                data["ratings"][0][field] = value
                with self.assertRaises(ValidationError):
                    parse_methodology(data)
        self.data["ratings"].pop()
        with self.assertRaisesRegex(ValidationError, "cover"):
            parse_methodology(self.data)

    def test_invalid_criteria_and_formula(self):
        for field in ("likelihood_criteria", "impact_criteria"):
            for level in ("1", "6"):
                with self.subTest(field=field, level=level):
                    data = copy.deepcopy(self.data)
                    if level == "1":
                        del data[field][level]
                    else:
                        data[field][level] = "extra"
                    with self.assertRaisesRegex(ValidationError, field):
                        parse_methodology(data)
            data = copy.deepcopy(self.data)
            data[field]["1"] = " "
            with self.assertRaisesRegex(ValidationError, field):
                parse_methodology(data)
        self.data["score_formula"] = "likelihood plus impact"
        with self.assertRaisesRegex(ValidationError, "score_formula"):
            parse_methodology(self.data)


if __name__ == "__main__":
    unittest.main()
