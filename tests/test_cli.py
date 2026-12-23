"""Phase 1 read-only inspection through the normal CLI entry point."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


DEMO = Path(__file__).resolve().parents[1] / "demo" / "company.json"


class InspectionCliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "threat2risk.cli", *args],
                              capture_output=True, text=True, check=False)

    def test_company_show(self):
        result = self.run_cli("company", "show", "--company", str(DEMO), "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        data = json.loads(result.stdout)
        self.assertTrue(data["fictional"])
        self.assertEqual(data["company"]["id"], "WCR")
        self.assertEqual(len(data["assets"]), 8)
        self.assertEqual(len(data["controls"]), 10)
        self.assertEqual(len(data["evidence"]), 11)
        self.assertEqual(len(data["control_assessments"]), 10)
        asset = next(item for item in data["assets"] if item["id"] == "A-04")
        self.assertEqual(asset["control_ids"], ["C-02", "C-05", "C-06", "C-07"])
        stale = next(item for item in data["control_assessments"] if item["control_id"] == "C-05")
        self.assertEqual(stale["effectiveness"], "unknown")
        self.assertTrue(stale["review_required"])

    def test_register_show_default_and_later_evidence(self):
        baseline = self.run_cli("register", "show", "--company", str(DEMO))
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        later = self.run_cli("register", "show", "--company", str(DEMO), "--evidence-as-of", "2026-12-15")
        self.assertEqual(later.returncode, 0, later.stderr)
        historical = json.loads(baseline.stdout)
        current = json.loads(later.stdout)
        self.assertEqual(historical["baseline_date"], "2026-09-30")
        self.assertEqual(historical["evidence_as_of"], "2026-09-30")
        self.assertEqual(current["baseline_date"], "2026-09-30")
        self.assertEqual(current["evidence_as_of"], "2026-12-15")
        self.assertEqual(len(historical["baseline_risks"]), 6)
        self.assertEqual(len(current["baseline_risks"]), 6)
        self.assertEqual(historical["baseline_risks"][0]["current_rating"],
                         current["baseline_risks"][0]["current_rating"])
        self.assertEqual(historical["baseline_risks"][0]["control_assessments"][0]["evidence"][0]["id"], "E-01")
        self.assertEqual(current["baseline_risks"][0]["control_assessments"][0]["evidence"][0]["id"], "E-02")

    def test_cli_errors_have_nonzero_exit_and_no_file_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.json"
            result = self.run_cli("company", "show", "--company", str(path))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn("Validation error", result.stderr)
            self.assertNotIn(directory, result.stderr)
        result = self.run_cli("register", "show", "--company", str(DEMO), "--evidence-as-of", "2026-02-31")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("evidence-as-of", result.stderr)


if __name__ == "__main__":
    unittest.main()
