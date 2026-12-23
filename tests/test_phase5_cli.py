"""Phase 5 CLI and dashboard round trip on an isolated public demo database."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ASSESSMENT = "DEMO-2026-12-15"
HAS_STREAMLIT = importlib.util.find_spec("streamlit") is not None
HAS_OPENPYXL = importlib.util.find_spec("openpyxl") is not None


class Phase5CliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.database = self.directory / "demo.sqlite3"
        self.loaded = self.cli("demo", "load")
        self.proposal_id = self.loaded["results"][0]["proposal_id"]

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "threat2risk.cli", *args, "--db", str(self.database)],
                              cwd=ROOT, capture_output=True, text=True, check=False)

    def cli(self, *args):
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def error(self, *args, message):
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(message, result.stderr)
        self.assertNotIn(str(self.directory), result.stderr)

    def compare(self):
        return self.cli("assessment", "compare", "--assessment-id", ASSESSMENT)

    def revise(self, input_file="demo/revision.json"):
        return self.cli("assessment", "revise", "--proposal-id", self.proposal_id, "--input", str(input_file))

    def review(self, revision_id, decision="accept"):
        return self.cli("review", "--proposal-id", self.proposal_id, "--decision", decision,
                        "--analyst", "Demo analyst", "--rationale", "Illustrative CLI decision",
                        "--expected-revision-id", revision_id)

    def test_demo_inspection_and_versioned_cli(self):
        self.assertEqual([self.loaded[key] for key in ("document_count", "observation_count", "proposal_count",
                                                       "baseline_count", "reviewed_count")], [4, 8, 7, 6, 6])
        initial = self.compare()
        self.assertTrue(all(item["review_status"] == "pending" for item in initial["proposals"]))
        matches = self.cli("search", "--query", "identity compromise", "--title", "Page Exercise")["results"]
        self.assertEqual(matches[0]["page"], 1)
        verified = self.cli("source", "verify", "--document-id", matches[0]["document_id"], "--page", "1",
                            "--excerpt", matches[0]["excerpt"])
        self.assertTrue(verified["verified"])
        company = self.cli("company", "show", "--assessment-id", ASSESSMENT, "--format", "json")
        self.assertEqual(company["company_fingerprint"], initial["company_fingerprint"])
        self.assertEqual(len(company["assets"]), 8)
        register = self.cli("register", "show", "--assessment-id", ASSESSMENT)
        self.assertEqual(register["baseline_risks"][0]["current_rating"]["score"], 12)
        self.assertEqual(register["evidence_as_of"], initial["baseline_date"])
        self.review("original")
        revision = self.revise()
        self.assertEqual(revision["review_status"], "pending")
        pending = self.compare()
        self.assertEqual(pending["reviewed_register"][0]["current_rating"]["score"], 16)
        self.assertEqual(pending["proposals"][0]["observation"]["ratings"]["current"]["rating"]["score"], 20)
        self.error("review", "--proposal-id", self.proposal_id, "--decision", "accept", "--analyst", "Demo analyst",
                   "--rationale", "Stale review", "--expected-revision-id", "original", message="Reload")
        self.error("assessment", "revise", "--proposal-id", self.proposal_id, "--input", "demo/revision.json", message="Reload")
        accepted = self.review(revision["revision_id"])
        self.assertEqual(accepted["revision_id"], revision["revision_id"])
        self.assertEqual(self.compare()["reviewed_register"][0]["current_rating"]["score"], 20)
        self.review(revision["revision_id"], "reject")
        after = self.compare()
        self.assertEqual(after["reviewed_register"][0]["current_rating"]["score"], 16)
        self.assertEqual(after["proposals"][0]["original_draft"], initial["proposals"][0]["original_draft"])
        self.assertEqual(after["baseline_risks"], initial["baseline_risks"])
        self.assertEqual(len(after["proposals"][0]["review_history"]), 3)
        self.assertTrue(all(item["replayed"] for item in self.cli("demo", "load")["results"]))
        self.assertEqual(self.compare(), after)

    def test_invalid_revision_inputs_are_diagnostics(self):
        revision = self.directory / "revision.json"
        for contents, error in (("{", "not valid JSON"), ('{"analyst":"a", "analyst":"b"}', "duplicate object fields"),
                                ("{}", "expected_revision_id is required")):
            revision.write_text(contents, encoding="utf-8")
            self.error("assessment", "revise", "--proposal-id", self.proposal_id, "--input", str(revision), message=error)
        invalid = json.loads((ROOT / "demo/revision.json").read_text())
        invalid["ratings"]["current"]["likelihood"] = 6
        revision.write_text(json.dumps(invalid), encoding="utf-8")
        self.error("assessment", "revise", "--proposal-id", self.proposal_id, "--input", str(revision), message="ratings.current.likelihood")
        self.assertEqual(self.compare()["proposals"][0]["revision_history"], [])

    @unittest.skipUnless(HAS_OPENPYXL, "Install the reports extra to validate Excel export")
    def test_report_bundle_matches_persisted_versions(self):
        from openpyxl import load_workbook
        self.review("original")
        revision = self.revise()
        comparison = self.compare()
        result = self.cli("report", "export", "--assessment-id", ASSESSMENT, "--output-dir", str(self.directory))
        files = {key: Path(value) for key, value in result["artifacts"].items()}
        self.assertEqual(result["status"], "exported")
        self.assertEqual(json.loads(files["comparison"].read_text()), comparison)
        with files["workbook"].open("rb") as source:
            workbook = load_workbook(source)
            def rows(sheet):
                values = list(workbook[sheet].values)
                return [dict(zip(values[0], row)) for row in values[1:]]
            base = next(row for row in rows("Baseline") if row["Risk ID"] == "R-01")
            reviewed = next(row for row in rows("Reviewed register") if row["Risk ID"] == "R-01")
            draft = next(row for row in rows("Active drafts") if row["Risk ID"] == "R-01")
            self.assertEqual((base["Current score"], draft["Current score"], reviewed["Current score"]), (12, 20, 16))
            self.assertEqual(draft["Active revision"], revision["revision_id"])
            self.assertEqual(draft["Review status"], "pending")
            self.assertEqual(reviewed["Accepted proposal"], self.proposal_id)
            self.assertEqual(len(rows("Active drafts")), 7)
            self.assertTrue(any(row["Document ID"] == "DEMO-THREAT-001" and row["Locator"] == "Section Identity threats"
                                for row in rows("Sources")))
            self.assertTrue(rows("Treatment plan"))
            self.assertTrue(rows("Evidence requests"))
            workbook.close()
        briefing = files["briefing"].read_text(encoding="utf-8")
        self.assertIn("Current — baseline 12 (High) · active draft 20 (Critical) · reviewed 16 (High)", briefing)
        self.assertIn("Review required", briefing)
        self.assertEqual(self.compare(), comparison)
        self.error("report", "export", "--assessment-id", ASSESSMENT, "--output-dir", str(files["comparison"]), message="Could not write")
        second = self.cli("report", "export", "--assessment-id", ASSESSMENT, "--output-dir", str(self.directory))
        self.assertNotEqual(second["artifacts"]["comparison"], result["artifacts"]["comparison"])

    @unittest.skipUnless(HAS_OPENPYXL, "Install the reports extra to validate Excel export")
    def test_report_treats_untrusted_spreadsheet_content_as_text(self):
        from openpyxl import load_workbook
        data = json.loads((ROOT / "demo/assessment.json").read_text())
        data["assessment_id"] = "DEMO-TEXT-EXPORT"
        data["observations"] = data["observations"][:1]
        data["observations"][0]["treatment"]["action"] = "=1+1"
        draft = self.directory / "draft.json"
        draft.write_text(json.dumps(data), encoding="utf-8")
        self.cli("assessment", "import", "--company", "demo/company.json", "--input", str(draft))
        result = self.cli("report", "export", "--assessment-id", data["assessment_id"], "--output-dir", str(self.directory))
        workbook = load_workbook(result["artifacts"]["workbook"])
        header = [cell.value for cell in workbook["Treatment plan"][1]]
        action = workbook["Treatment plan"][2][header.index("Action")]
        self.assertEqual(action.value, "=1+1")
        self.assertEqual(action.data_type, "s")
        workbook.close()

    @unittest.skipUnless(HAS_STREAMLIT, "Install the dashboard extra to validate CLI/dashboard integration")
    def test_cli_changes_display_in_dashboard(self):
        from streamlit.testing.v1 import AppTest
        with patch.dict(os.environ, {"THREAT2RISK_DB": str(self.database)}):
            app = AppTest.from_file(str(ROOT / "src/threat2risk/dashboard.py"), default_timeout=30).run()
            self.assertFalse(app.exception)
            self.assertFalse(app.error)
            self.assertEqual({metric.label: metric.value for metric in app.metric}["Pending review"], "7")
            app.radio(key="workspace").set_value("Analyst review").run()
            next(widget for widget in app.selectbox if widget.label == "Select finding").set_value(self.proposal_id).run()

            def ratings():
                self.assertFalse(app.exception)
                self.assertFalse(app.error)
                self.assertTrue(any("Exact excerpt verified" in item.value for item in app.success))
                return app.dataframe[0].value.set_index("Perspective").loc["Current"]

            self.assertEqual(ratings()["Active draft"], "16 · High (4 × 4)")
            self.review("original")
            self.revise()
            app.run()
            row = ratings()
            self.assertEqual(row["Baseline"], "12 · High (3 × 4)")
            self.assertEqual(row["Original draft"], "16 · High (4 × 4)")
            self.assertEqual(row["Active draft"], "20 · Critical (4 × 5)")
            self.assertEqual(row["Reviewed register"], "16 · High (4 × 4)")
            active = self.compare()["proposals"][0]["active_revision_id"]
            self.review(active)
            app.run()
            self.assertEqual(ratings()["Reviewed register"], "20 · Critical (4 × 5)")
            self.assertTrue(any("Accepted" in item.value and "active revision" in item.value for item in app.caption))
            self.review(active, "reject")
            app.run()
            self.assertEqual(ratings()["Reviewed register"], "16 · High (4 × 4)")
            self.assertTrue(any("Rejected" in item.value and "active revision" in item.value for item in app.caption))


if __name__ == "__main__":
    unittest.main()
