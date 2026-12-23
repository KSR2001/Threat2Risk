"""Phase 4 immutable revisions, version-bound decisions and migration checks."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from threat2risk._validation import ValidationError
from threat2risk.assessment_store import compare_assessment
from threat2risk.demo import DEMO_ASSESSMENT, load_demo
from threat2risk.persistence import SCHEMA_VERSION, initialize
from threat2risk.ingestion import SourceMetadata, ingest_file
from threat2risk.review import review
from threat2risk.revisions import revise


def revised_estimates(proposal, likelihood):
    estimates = proposal["observation"]["ratings"]
    ratings = {name: {"likelihood": estimate["rating"]["likelihood"], "impact": estimate["rating"]["impact"],
                      "rationale": estimate["rationale"]} for name, estimate in estimates.items()}
    ratings["current"]["likelihood"] = likelihood
    ratings["current"]["rationale"] = "Illustrative analyst revision after reviewing MFA evidence."
    return ratings


class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "revision.sqlite3"
        self.repository = initialize(self.database)
        self.addCleanup(self.repository.close)
        self.data = load_demo(self.repository)
        self.proposal_id = self.data["results"][0]["proposal_id"]

    def compare(self):
        return compare_assessment(self.repository, DEMO_ASSESSMENT)

    def proposal(self):
        return next(item for item in self.compare()["proposals"] if item["proposal_id"] == self.proposal_id)

    def reviewed_score(self):
        return next(risk["current_rating"]["score"] for risk in self.compare()["reviewed_register"] if risk["id"] == "R-01")

    def test_revision_and_decisions_preserve_original_and_prior_acceptance(self):
        original = self.proposal()
        review(self.proposal_id, "accept", "Demo analyst", "Original assessment reviewed.", self.repository)
        self.assertEqual(self.reviewed_score(), 16)
        first = revise(self.proposal_id, revised_estimates(original, 5), "Demo analyst", "New documented estimate.",
                       self.repository, expected_revision_id=None)
        active = self.proposal()
        self.assertEqual(active["active_revision_id"], first["revision_id"])
        self.assertEqual(active["review_status"], "pending")
        self.assertEqual(active["observation"]["ratings"]["current"]["rating"]["score"], 20)
        self.assertEqual(active["original_draft"]["observation"]["ratings"]["current"]["rating"]["score"], 16)
        self.assertEqual(active["baseline_risk"]["current_rating"]["score"], 12)
        self.assertEqual(self.reviewed_score(), 16)
        # A stale UI action cannot adopt a newly revised draft.
        with self.assertRaisesRegex(ValidationError, "newer proposal revision"):
            review(self.proposal_id, "accept", "Demo analyst", "Stale form", self.repository, expected_revision_id=None)
        event = review(self.proposal_id, "accept", "Demo analyst", "Revised estimate reviewed.", self.repository,
                       expected_revision_id=first["revision_id"])
        self.assertEqual(event["revision_id"], first["revision_id"])
        self.assertEqual(self.reviewed_score(), 20)
        second = revise(self.proposal_id, revised_estimates(active, 2), "Demo analyst", "Alternative estimate.",
                        self.repository, expected_revision_id=first["revision_id"])
        self.assertEqual(second["previous_revision_id"], first["revision_id"])
        self.assertEqual(self.reviewed_score(), 20)
        review(self.proposal_id, "reject", "Demo analyst", "Alternative not supported.", self.repository,
               expected_revision_id=second["revision_id"])
        self.assertEqual(self.reviewed_score(), 20)
        active = self.proposal()
        self.assertEqual(active["review_status"], "rejected")
        self.assertEqual(len(active["review_history"]), 3)
        self.assertEqual(len(active["revision_history"]), 2)
        self.assertEqual(len(self.compare()["proposals"]), 7)
        with initialize(self.database) as reopened:
            data = compare_assessment(reopened, DEMO_ASSESSMENT)
            self.assertEqual(data["baseline_risks"][0]["current_rating"]["score"], 12)
            self.assertEqual(data["reviewed_register"][0]["reviewed_revision_id"], first["revision_id"])
            self.assertTrue(all(item["replayed"] for item in load_demo(reopened)["results"]))
            self.assertEqual(len(compare_assessment(reopened, DEMO_ASSESSMENT)["proposals"]), 7)

    def test_invalid_stale_and_unresolved_revisions(self):
        original = self.proposal()
        invalid = revised_estimates(original, 6)
        with self.assertRaises(ValidationError):
            revise(self.proposal_id, invalid, "Demo analyst", "Invalid input", self.repository)
        self.assertFalse(self.proposal()["revision_history"])
        latest = revise(self.proposal_id, revised_estimates(original, 5), "Demo analyst", "New documented estimate.", self.repository)
        with self.assertRaisesRegex(ValidationError, "newer proposal revision"):
            revise(self.proposal_id, revised_estimates(original, 3), "Demo analyst", "Stale form", self.repository,
                   expected_revision_id=None)
        with self.assertRaisesRegex(ValidationError, "Change at least one"):
            revise(self.proposal_id, revised_estimates(original, 5), "Demo analyst", "No change", self.repository)
        self.assertEqual(self.proposal()["active_revision_id"], latest["revision_id"])
        unresolved = next(proposal for proposal in self.compare()["proposals"] if proposal["classification"] == "review_required")
        estimates = {name: {"likelihood": 3, "impact": 4, "rationale": "Illustrative estimate pending evidence."}
                     for name in ("inherent", "current", "target")}
        revised = revise(unresolved["proposal_id"], estimates, "Demo analyst", "Documented preliminary estimate.", self.repository)
        self.assertEqual(revised["classification"], "review_required")
        with self.assertRaisesRegex(ValidationError, "Resolve"):
            review(unresolved["proposal_id"], "accept", "Demo analyst", "Attempt without evidence", self.repository)
        no_exposure = next(proposal for proposal in self.compare()["proposals"] if proposal["classification"] == "no_known_exposure")
        with self.assertRaisesRegex(ValidationError, "mapped risk"):
            revise(no_exposure["proposal_id"], estimates, "Demo analyst", "Invalid exposure", self.repository)

    def test_demo_loader_does_not_mix_private_documents(self):
        with initialize(":memory:") as private:
            brief = Path(__file__).resolve().parents[1] / "demo/sources/synthetic_threat_brief.json"
            imported = ingest_file(brief, private, SourceMetadata(permission="local_only"))
            self.assertEqual(imported.status, "indexed")
            with self.assertRaisesRegex(ValidationError, "separate public/demo database"):
                load_demo(private)
            self.assertEqual(len(private.list_documents()), 1)
            self.assertEqual(private.connection.execute("SELECT count(*) FROM assessment_runs").fetchone()[0], 0)

    def test_v2_migration_preserves_review_on_original_draft(self):
        review(self.proposal_id, "accept", "Demo analyst", "Original draft reviewed.", self.repository)
        # An isolated database with the version 2 table set and a real original decision.
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP TABLE revision_review_links")
            connection.execute("DROP TABLE proposal_revisions")
            connection.execute("PRAGMA user_version=2")
        with initialize(self.database) as migrated:
            self.assertEqual(migrated.connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            comparison = compare_assessment(migrated, DEMO_ASSESSMENT)
            self.assertEqual(comparison["reviewed_register"][0]["current_rating"]["score"], 16)
            self.assertIsNone(comparison["proposals"][0]["review_history"][0]["revision_id"])
            self.assertFalse(migrated.connection.execute("PRAGMA foreign_key_check").fetchall())


if __name__ == "__main__":
    unittest.main()
