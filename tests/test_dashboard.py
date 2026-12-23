"""Phase 4 Streamlit interaction tests using the real local repository."""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from threat2risk.assessment_store import compare_assessment
from threat2risk.demo import DEMO_ASSESSMENT
from threat2risk.persistence import initialize

DASHBOARD = Path(__file__).resolve().parents[1] / "src" / "threat2risk" / "dashboard.py"
HAS_STREAMLIT = importlib.util.find_spec("streamlit") is not None


@unittest.skipUnless(HAS_STREAMLIT, "Install the dashboard extra to validate Streamlit")
class DashboardTests(unittest.TestCase):
    def setUp(self):
        from streamlit.testing.v1 import AppTest
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "demo.sqlite3"
        self.env = patch.dict(os.environ, {"THREAT2RISK_DB": str(self.database)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = AppTest.from_file(str(DASHBOARD), default_timeout=30).run()
        self.assertFalse(self.app.exception)
        self.app.button(key="load-demo").click().run()
        self.assertFalse(self.app.exception)
        self.assertFalse(self.app.error)

    def compare(self):
        with initialize(self.database) as repository:
            return compare_assessment(repository, DEMO_ASSESSMENT)

    def select(self, kind, name):
        return next(widget for widget in getattr(self.app, kind) if widget.label == name)

    def test_dashboard_views_and_cited_search(self):
        self.assertEqual({metric.label: metric.value for metric in self.app.metric}["Baseline risks"], "6")
        self.assertEqual({metric.label: metric.value for metric in self.app.metric}["Pending review"], "7")
        self.assertGreaterEqual(len(self.app.get("vega_lite_chart")), 3)
        from threat2risk.dashboard import heatmap_cells, priority_rows
        comparison = self.compare()
        cells = heatmap_cells(comparison["company_context"]["risk_methodology"],
                              [(risk["name"], risk["current_rating"]) for risk in comparison["baseline_risks"]])
        self.assertEqual(len(cells), 25)
        self.assertEqual(sum(cell["Count"] for cell in cells), 6)
        r01_cell = next(cell for cell in cells if cell["Likelihood"] == 3 and cell["Impact"] == 4)
        self.assertEqual(r01_cell["Count"], 2)
        self.assertEqual(r01_cell["Band"], "High")
        self.assertIn("Workforce credential compromise", r01_cell["Risks"])
        self.assertEqual(priority_rows(comparison)[0]["Draft residual"], 20)
        for view in ("Company profile", "Treatment actions", "Threat documents"):
            self.app.radio(key="workspace").set_value(view).run()
            self.assertFalse(self.app.exception)
            self.assertFalse(self.app.error)
            self.assertGreater(len(self.app.dataframe), 0)
        self.select("text_input", "Search terms").set_value("identity compromise").run()
        self.assertFalse(self.app.exception)
        self.assertTrue(any("Exact excerpt verified" in item.value for item in self.app.success))
        self.assertEqual(len(self.compare()["proposals"]), 7)
        self.app.button(key="load-demo").click().run()
        self.assertEqual(len(self.compare()["observations"]), 8)

    def test_edit_review_persistence_and_citation(self):
        proposal = next(item for item in self.compare()["proposals"] if item["observation"]["id"] == "S-01")
        self.app.radio(key="workspace").set_value("Analyst review").run()
        self.select("selectbox", "Select finding").set_value(proposal["proposal_id"]).run()
        self.assertTrue(any("Exact excerpt verified" in item.value for item in self.app.success))
        self.select("selectbox", "Current likelihood").set_value(5)
        self.select("text_area", "Current rationale").set_value("Illustrative analyst-reviewed change after evidence inspection.")
        self.select("text_input", "Revision analyst").set_value("Demo analyst")
        self.select("text_area", "Reason for revision").set_value("Record a reviewed likelihood estimate.")
        self.app.button(key="save-revision").click().run()
        self.assertFalse(self.app.exception)
        self.assertFalse(self.app.error)
        data = self.compare()
        revised = next(item for item in data["proposals"] if item["proposal_id"] == proposal["proposal_id"])
        self.assertEqual(revised["review_status"], "pending")
        finding = self.select("selectbox", "Select finding")
        self.assertEqual(finding.value, proposal["proposal_id"])
        pending_key = finding.key
        self.assertEqual(revised["observation"]["ratings"]["current"]["rating"]["score"], 20)
        self.assertEqual(revised["original_draft"]["observation"]["ratings"]["current"]["rating"]["score"], 16)
        self.select("selectbox", "Decision").set_value("accept")
        self.select("text_input", "Review analyst").set_value("Demo analyst")
        self.select("text_area", "Decision rationale").set_value("Illustrative acceptance of the revised draft.")
        self.app.button(key="save-review").click().run()
        self.assertFalse(self.app.exception)
        self.assertFalse(self.app.error)
        data = self.compare()
        self.assertEqual(data["baseline_risks"][0]["current_rating"]["score"], 12)
        self.assertEqual(data["reviewed_register"][0]["current_rating"]["score"], 20)
        reviewed = next(item for item in data["proposals"] if item["proposal_id"] == proposal["proposal_id"])
        self.assertEqual(reviewed["review_status"], "accepted")
        self.assertEqual(reviewed["review_history"][-1]["revision_id"], reviewed["active_revision_id"])
        finding = self.select("selectbox", "Select finding")
        self.assertEqual(finding.value, proposal["proposal_id"])
        self.assertNotEqual(finding.key, pending_key)
        self.assertTrue(any(option.startswith("S-01") and option.endswith("Accepted") for option in finding.options))
        accepted_key = finding.key
        self.select("selectbox", "Decision").set_value("reject")
        self.select("text_input", "Review analyst").set_value("Demo analyst")
        self.select("text_area", "Decision rationale").set_value("Return the draft for further review.")
        self.app.button(key="save-review").click().run()
        self.assertFalse(self.app.exception)
        self.assertFalse(self.app.error)
        self.assertEqual(self.compare()["reviewed_register"][0]["current_rating"]["score"], 12)
        finding = self.select("selectbox", "Select finding")
        self.assertEqual(finding.value, proposal["proposal_id"])
        self.assertNotEqual(finding.key, accepted_key)
        self.assertTrue(any(option.startswith("S-01") and option.endswith("Rejected") for option in finding.options))


if __name__ == "__main__":
    unittest.main()
