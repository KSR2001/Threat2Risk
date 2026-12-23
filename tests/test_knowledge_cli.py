"""Phase 2 normal CLI entry points backed by a temporary persistent index."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from threat2risk.persistence import SCHEMA_VERSION


SOURCES = Path(__file__).resolve().parents[1] / "demo" / "sources"


class KnowledgeCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "index.sqlite3"

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "threat2risk.cli", *args, "--db", str(self.db)],
                              capture_output=True, text=True, check=False)

    def test_ingest_search_verify_and_list(self):
        init = self.run_cli("init")
        self.assertEqual(init.returncode, 0, init.stderr)
        self.assertEqual(json.loads(init.stdout)["schema_version"], SCHEMA_VERSION)
        args = ("ingest", "--file", str(SOURCES / "synthetic_threat_brief.json"))
        first = self.run_cli(*args)
        self.assertEqual(first.returncode, 0, first.stderr)
        document = json.loads(first.stdout)["results"][0]["document"]
        self.assertEqual(document["document_id"], "DEMO-THREAT-001")
        self.assertNotIn("local_path", document)
        self.assertNotIn(str(SOURCES), first.stdout)
        second = self.run_cli(*args)
        self.assertTrue(json.loads(second.stdout)["results"][0]["duplicate"])
        listing = self.run_cli("documents", "list")
        self.assertEqual(len(json.loads(listing.stdout)["documents"]), 1)
        found = self.run_cli("search", "--query", "identity compromise")
        self.assertEqual(found.returncode, 0, found.stderr)
        hit = json.loads(found.stdout)["results"][0]
        self.assertEqual(hit["section"], "Identity threats")
        verify = self.run_cli("source", "verify", "--document-id", hit["document_id"],
                              "--section", hit["section"], "--excerpt", hit["excerpt"])
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertTrue(json.loads(verify.stdout)["verified"])
        shown = self.run_cli("source", "show", "--document-id", hit["document_id"], "--section", hit["section"])
        self.assertEqual(json.loads(shown.stdout)["citation"]["excerpt"], hit["excerpt"])
        empty = self.run_cli("search", "--query", "zzzyx nonexistent")
        self.assertEqual(json.loads(empty.stdout)["results"], [])

    def test_ingestion_failure_returns_structured_status_without_path(self):
        path = Path(self.temp.name) / "private-missing.pdf"
        result = self.run_cli("ingest", "--file", str(path))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["results"][0]["status"], "failed")
        self.assertNotIn(str(path), result.stdout + result.stderr)

    def test_invalid_filter_or_locator_returns_clear_error(self):
        result = self.run_cli("search", "--query", "identity", "--date-from", "bad-date")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("date_from", result.stderr)
        result = self.run_cli("source", "verify", "--document-id", "UNKNOWN", "--page", "1")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("locator", result.stderr)


if __name__ == "__main__":
    unittest.main()
