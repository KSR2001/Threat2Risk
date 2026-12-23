"""Keep the deliberately minimal public portfolio excerpt accurate."""

import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path

from threat2risk.demo import DEMO_ASSESSMENT, load_demo
from threat2risk.persistence import initialize
from threat2risk.reporting import export_report
from threat2risk.review import review

DEMO = Path(__file__).resolve().parents[1] / "demo"


@unittest.skipUnless(importlib.util.find_spec("openpyxl"), "Install the reports extra to validate the portfolio sample")
class PortfolioSampleTests(unittest.TestCase):
    def test_curated_comparison_matches_fresh_synthetic_report(self):
        from openpyxl import load_workbook
        columns = {
            "observation_id": "Observation", "risk_id": "Risk ID", "risk": "Risk", "owner_role": "Owner",
            "classification": "Classification", "review_status": "Review status",
            "baseline_residual": "Baseline residual score", "original_draft_residual": "Original draft residual score",
            "active_residual": "Active residual score", "reviewed_residual": "Reviewed residual score",
            "active_target": "Active target score", "priority_basis": "Priority basis", "source_locator": "Source",
        }
        with (DEMO / "sample_output/risk_comparison.csv").open(encoding="utf-8", newline="") as source:
            reader = csv.DictReader(source)
            self.assertEqual(set(reader.fieldnames), set(columns))
            sample = list(reader)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with initialize(root / "sample.sqlite3") as repository:
                loaded = load_demo(repository, DEMO)
                proposal = next(item["proposal_id"] for item in loaded["results"] if item["observation_id"] == "S-01")
                review(proposal, "accept", "Demo analyst", "Illustrative acceptance after reviewing dated MFA evidence and treatment.",
                       repository, expected_revision_id=None)
                report = export_report(repository, DEMO_ASSESSMENT, root)
            workbook = load_workbook(report["artifacts"]["workbook"], read_only=True)
            try:
                values = iter(workbook["Risk comparison"].values)
                headers = next(values)
                expected = []
                for row in values:
                    record = dict(zip(headers, row, strict=True))
                    expected.append({name: "" if record[column] is None else str(record[column])
                                     for name, column in columns.items()})
                self.assertEqual(sample, expected)
            finally:
                workbook.close()
        self.assertEqual(len(sample), 8)
        first = next(row for row in sample if row["observation_id"] == "S-01")
        self.assertEqual((first["baseline_residual"], first["active_residual"], first["reviewed_residual"], first["review_status"]),
                         ("12", "16", "16", "accepted"))


if __name__ == "__main__":
    unittest.main()
