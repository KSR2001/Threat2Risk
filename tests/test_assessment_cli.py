"""Phase 3 end-to-end CLI through persistent SQLite storage."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1] / "demo"


class AssessmentCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "assessment.sqlite3"
        result = self.run_cli("ingest", "--file", str(DEMO / "sources" / "synthetic_threat_brief.json"),
                              "--file", str(DEMO / "sources" / "attack_valid_accounts_reference.json"))
        self.assertEqual(result.returncode, 0, result.stderr)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "threat2risk.cli", *args, "--db", str(self.db)],
                              capture_output=True, text=True, check=False)

    def test_import_compare_review_and_list(self):
        args = ("assessment", "import", "--company", str(DEMO / "company.json"), "--input", str(DEMO / "assessment.json"))
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(len(data["results"]), 8)
        self.assertEqual(data["results"][0]["classification"], "update_candidate")
        proposal_id = data["results"][0]["proposal_id"]
        compare = self.run_cli("assessment", "compare", "--assessment-id", data["assessment_id"])
        self.assertEqual(compare.returncode, 0, compare.stderr)
        self.assertEqual(len(json.loads(compare.stdout)["proposals"]), 7)
        review = self.run_cli("review", "--proposal-id", proposal_id, "--decision", "accept",
                              "--analyst", "Demo analyst", "--rationale", "Illustrative draft review")
        self.assertEqual(review.returncode, 0, review.stderr)
        self.assertEqual(json.loads(review.stdout)["review_status"], "accepted")
        compare = self.run_cli("assessment", "compare", "--assessment-id", data["assessment_id"])
        register = json.loads(compare.stdout)
        self.assertEqual(register["baseline_risks"][0]["current_rating"]["score"], 12)
        self.assertEqual(register["reviewed_register"][0]["current_rating"]["score"], 16)
        replay = self.run_cli(*args)
        self.assertTrue(all(row["replayed"] for row in json.loads(replay.stdout)["results"]))
        listing = self.run_cli("assessment", "list")
        self.assertEqual(len(json.loads(listing.stdout)["assessments"]), 1)

    def test_missing_assessment_or_incorrect_inputs_are_diagnostics(self):
        result = self.run_cli("assessment", "compare", "--assessment-id", "UNKNOWN")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("Unknown assessment ID", result.stderr)
        missing = Path(self.temp.name) / "private-draft.json"
        result = self.run_cli("assessment", "import", "--company", str(DEMO / "company.json"), "--input", str(missing))
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(str(missing), result.stderr)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
