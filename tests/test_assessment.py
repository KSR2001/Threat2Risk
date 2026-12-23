"""Phase 3 observation validation, draft classification and persisted review checks."""

import copy
import json
import sqlite3
import tempfile
import unittest
from datetime import date
from pathlib import Path

from threat2risk._validation import ValidationError
from threat2risk.assessment import Classification, assess
from threat2risk.assessment_store import compare_assessment, import_assessment, list_assessments, load_assessment_input
from threat2risk.company import load_company, parse_company
from threat2risk.ingestion import ingest_file
from threat2risk.observations import validate_observation
from threat2risk.persistence import _SCHEMA, SCHEMA_VERSION, initialize
from threat2risk.retrieval import search, verify_source
from threat2risk.review import review

DEMO = Path(__file__).resolve().parents[1] / "demo"
ASSESSMENT = "DEMO-2026-12-15"


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "assessment.sqlite3"
        self.repository = initialize(self.database)
        self.addCleanup(self.repository.close)
        for name in ("synthetic_threat_brief.json", "attack_valid_accounts_reference.json", "nist_csf_2_reference.json"):
            self.assertEqual(ingest_file(DEMO / "sources" / name, self.repository).status, "indexed")
        self.context = load_company(DEMO / "company.json")
        self.data = load_assessment_input(DEMO / "assessment.json")

    def imported(self, data=None):
        return import_assessment(self.data if data is None else data, self.context, self.repository)

    def proposal(self, comparison, observation_id):
        return next(item for item in comparison["proposals"] if item["observation"]["id"] == observation_id)

    def test_all_eight_scenario_outcomes(self):
        expected = json.loads((DEMO / "scenarios.json").read_text())["scenarios"]
        result = self.imported()
        self.assertEqual(len(result["results"]), 8)
        for actual, scenario in zip(result["results"], expected, strict=True):
            with self.subTest(scenario=scenario["id"]):
                self.assertEqual(actual["observation_id"], scenario["id"])
                self.assertEqual(actual["classification"], scenario["expected"]["classification"])
                self.assertEqual(actual["baseline_risk_id"], scenario["expected"]["baseline_risk_id"])
                self.assertEqual(actual["review_status"], "pending")
        self.assertEqual(result["results"][7]["proposal_id"], result["results"][0]["proposal_id"])
        comparison = compare_assessment(self.repository, ASSESSMENT)
        self.assertEqual(len(comparison["proposals"]), 7)
        self.assertEqual(len(comparison["baseline_risks"]), 6)
        self.assertEqual(len(comparison["reviewed_register"]), 6)
        first = self.proposal(comparison, "S-01")
        self.assertEqual(first["baseline_risk"]["current_rating"]["score"], 12)
        self.assertEqual(first["observation"]["ratings"]["current"]["rating"]["score"], 16)
        self.assertEqual([item["id"] for item in first["cited_evidence"]], ["E-01", "E-02"])
        self.assertEqual(first["observation"]["source"]["section"], "Identity threats")
        self.assertTrue(first["observation"]["treatment"]["action"])
        self.assertEqual(first["observation"]["attack_techniques"][0]["technique_id"], "T1078")
        self.assertEqual(self.context.baseline_risks["R-01"].current_rating.score, 12)
        self.assertEqual(parse_company(comparison["company_context"]).baseline_risks["R-01"].current_rating.score, 12)
        new = self.proposal(comparison, "S-05")
        self.assertIsNone(new["baseline_risk"])
        self.assertEqual(new["owner_role"], "Finance Director")
        self.assertTrue(new["risk_id"].startswith("R-NEW-"))
        no_exposure = self.proposal(comparison, "S-07")
        self.assertIsNone(no_exposure["risk_id"])
        self.assertIsNone(no_exposure["observation"]["ratings"])

    def test_unknown_stale_partial_and_specialist_requirements(self):
        self.imported()
        comparison = compare_assessment(self.repository, ASSESSMENT)
        first = self.proposal(comparison, "S-01")
        self.assertEqual(first["control_assessments"][0]["effectiveness"], "partial")
        self.assertFalse(first["review_reasons"])
        self.assertEqual(first["evidence_requests"][0]["control_id"], "C-01")
        third = self.proposal(comparison, "S-03")
        self.assertTrue(any("specialist" in reason for reason in third["review_reasons"]))
        segmentation = next(item for item in third["control_assessments"] if item["control_id"] == "C-05")
        self.assertEqual((segmentation["freshness"], segmentation["effectiveness"]), ("stale", "unknown"))
        fourth = self.proposal(comparison, "S-04")
        patch = next(item for item in fourth["control_assessments"] if item["control_id"] == "C-07")
        self.assertEqual((patch["freshness"], patch["effectiveness"]), ("current", "unknown"))
        self.assertIsNone(fourth["observation"]["ratings"])
        sixth = self.proposal(comparison, "S-06")
        self.assertTrue(any("applicability" in item for item in sixth["review_reasons"]))

    def test_reimport_and_automatic_duplicate_persist_across_connections(self):
        inserted = self.imported()
        with initialize(self.database) as reopened:
            replay = import_assessment(self.data, self.context, reopened)
            self.assertTrue(all(result["replayed"] for result in replay["results"]))
            repeated = copy.deepcopy(self.data)
            repeated["observations"] = [copy.deepcopy(self.data["observations"][0])]
            repeated["observations"][0]["id"] = "REPEATED"
            duplicate = import_assessment(repeated, self.context, reopened)["results"][0]
            self.assertEqual(duplicate["classification"], "duplicate")
            self.assertEqual(duplicate["proposal_id"], inserted["results"][0]["proposal_id"])
            self.assertEqual(duplicate["duplicate_of"], "S-01")
            comparison = compare_assessment(reopened, ASSESSMENT)
            self.assertEqual(len(comparison["observations"]), 9)
            self.assertEqual(len(comparison["proposals"]), 7)

    def test_explicit_duplicate_scope_and_changed_id_rejected(self):
        self.imported()
        altered = copy.deepcopy(self.data)
        altered["observations"] = [copy.deepcopy(self.data["observations"][0])]
        altered["observations"][0]["behavior"] += " Changed interpretation."
        with self.assertRaisesRegex(ValidationError, "different input"):
            self.imported(altered)
        alias = copy.deepcopy(self.data)
        alias["observations"] = [copy.deepcopy(self.data["observations"][7])]
        alias["observations"][0]["id"] = "ALIAS"
        alias["observations"][0]["risk_name"] = "Different risk"
        with self.assertRaisesRegex(ValidationError, "same source version, risk and mapped scope"):
            self.imported(alias)
        self.assertEqual(len(compare_assessment(self.repository, ASSESSMENT)["observations"]), 8)

    def test_invalid_source_company_evidence_and_rating_references(self):
        original = self.data["observations"][0]
        cases = (
            ("source", {"document_id":"missing","section":"Identity threats","excerpt":"credentials"}),
            ("source", {"document_id":"DEMO-THREAT-001","page":9,"excerpt":"credentials"}),
            ("source", {"document_id":"DEMO-THREAT-001","section":"Identity threats","excerpt":"invented claim"}),
            ("source", dict(original["source"], fingerprint="wrong")),
            ("asset_ids", ["A-99"]), ("control_ids", ["C-99"]), ("control_ids", ["C-10"]),
            ("evidence_ids", ["E-99"]), ("evidence_ids", ["E-11"]),
            ("baseline_risk_id", "R-99"), ("baseline_risk_id", "R-05"),
            ("ratings", dict(original["ratings"], current={"likelihood": True,"impact":4,"rationale":"invalid"})),
            ("applicability", "no_known_exposure"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                data = copy.deepcopy(original)
                data[field] = value
                with self.assertRaises(ValidationError):
                    validate_observation(data, self.context, self.repository)
        with self.assertRaisesRegex(ValidationError, "published after"):
            validate_observation(original, self.context, self.repository, date(2026, 12, 11))
        future = copy.deepcopy(self.data["observations"][3])
        # Introduce a later evidence record while retaining known source and assessment dates.
        company = json.loads((DEMO / "company.json").read_text())
        company["evidence"][7]["collected_on"] = "2026-12-20"
        with self.assertRaisesRegex(ValidationError, "collected after"):
            validate_observation(future, parse_company(company), self.repository, date(2026, 12, 15))

    def test_attck_reference_requires_correct_id_and_versioned_technique(self):
        original = self.data["observations"][0]
        for identifier in ("T9999", "invalid"):
            data = copy.deepcopy(original)
            data["attack_techniques"][0]["technique_id"] = identifier
            with self.assertRaises(ValidationError):
                validate_observation(data, self.context, self.repository)
        data = copy.deepcopy(original)
        data["attack_techniques"][0]["source"] = original["source"]
        with self.assertRaisesRegex(ValidationError, "versioned technique"):
            validate_observation(data, self.context, self.repository)

    def test_batch_is_atomic_on_late_invalid_observation(self):
        data = copy.deepcopy(self.data)
        data["observations"][4]["evidence_ids"] = ["E-99"]
        with self.assertRaisesRegex(ValidationError, "unknown company ID"):
            self.imported(data)
        self.assertEqual(list_assessments(self.repository), ())
        for table in ("assessment_runs", "assessment_observations", "risk_proposals"):
            self.assertEqual(self.repository.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
        self.assertEqual(len(self.repository.list_documents()), 3)

    def test_assessment_id_preserves_dataset_and_date_snapshot(self):
        self.imported()
        changed = copy.deepcopy(self.data)
        changed["assessment_date"] = "2026-12-16"
        with self.assertRaisesRegex(ValidationError, "different company snapshot or date"):
            self.imported(changed)
        company = json.loads((DEMO / "company.json").read_text())
        company["assets"][0]["exposure"] += " altered"
        with self.assertRaisesRegex(ValidationError, "different company snapshot or date"):
            import_assessment(self.data, parse_company(company), self.repository)
        changed["company_id"] = "UNKNOWN"
        with self.assertRaisesRegex(ValidationError, "does not match"):
            self.imported(changed)
        changed["assessment_id"] = "DEMO-2026-12-16"
        changed["company_id"] = self.context.company.id
        later = self.imported(changed)
        # C-02 expires on December 15, so later assessment requires review without revising the earlier draft.
        self.assertEqual(later["results"][0]["classification"], "review_required")
        self.assertEqual(later["results"][0]["risk_id"], "R-01")
        self.assertEqual(self.proposal(compare_assessment(self.repository, ASSESSMENT), "S-01")["classification"],
                         "update_candidate")

    def test_unchanged_and_missing_control_assessment(self):
        data = copy.deepcopy(self.data["observations"][0])
        data["ratings"]["current"]["likelihood"] = 3
        observation = validate_observation(data, self.context, self.repository)
        unchanged = assess(observation, self.context, "OTHER", date(2026, 12, 15))
        self.assertEqual(unchanged.classification, Classification.UNCHANGED)
        company = json.loads((DEMO / "company.json").read_text())
        company["evidence"] = [item for item in company["evidence"] if item["control_id"] != "C-01"]
        context = parse_company(company)
        data["evidence_ids"] = []
        observation = validate_observation(data, context, self.repository)
        missing = assess(observation, context, "MISSING", date(2026, 12, 15))
        self.assertEqual(missing.classification, Classification.REVIEW)
        self.assertEqual(missing.control_assessments[0].effectiveness, "unknown")
        self.assertEqual(missing.control_assessments[0].freshness, "missing")
        self.assertEqual(missing.baseline_risk.current_rating.score, 12)

    def test_ambiguous_match_and_guidance_used_as_threat_source(self):
        data = copy.deepcopy(self.data["observations"][0])
        company = json.loads((DEMO / "company.json").read_text())
        company["baseline_risks"].append(dict(company["baseline_risks"][0], id="R-07"))
        context = parse_company(company)
        observation = validate_observation(data, context, self.repository)
        draft = assess(observation, context, "AMBIGUOUS", date(2026, 12, 15))
        self.assertEqual(draft.classification, Classification.REVIEW)
        self.assertIsNone(draft.risk_id)
        data["source"] = {"document_id":"NIST-CSF-2.0-SELECTED-SUMMARIES","section":"PR.AA-03",
                          "excerpt":"Verify the identity"}
        observation = validate_observation(data, self.context, self.repository)
        draft = assess(observation, self.context, "GUIDANCE", date(2026, 12, 15))
        self.assertEqual(draft.classification, Classification.REVIEW)
        self.assertTrue(any("guidance" in reason for reason in draft.review_reasons))

    def test_review_history_and_accepted_register_projection(self):
        results = self.imported()["results"]
        first, third, fifth, seventh = (results[index]["proposal_id"] for index in (0, 2, 4, 6))
        accepted = review(first, "accept", "Demo analyst", "Validated illustrative score and draft treatment.", self.repository)
        replay = review(first, "accept", "Demo analyst", "Validated illustrative score and draft treatment.", self.repository)
        self.assertEqual(replay["review_id"], accepted["review_id"])
        self.assertTrue(replay["replayed"])
        comparison = compare_assessment(self.repository, ASSESSMENT)
        self.assertEqual(comparison["baseline_risks"][0]["current_rating"]["score"], 12)
        self.assertEqual(comparison["reviewed_register"][0]["current_rating"]["score"], 16)
        self.assertEqual(len(self.proposal(comparison, "S-01")["review_history"]), 1)
        review(fifth, "accept", "Demo analyst", "Illustrative new risk accepted into reviewed view.", self.repository)
        review(seventh, "accept", "Demo analyst", "Inventory limitation acknowledged.", self.repository)
        with self.assertRaisesRegex(ValidationError, "Resolve"):
            review(third, "accept", "Demo analyst", "Pending safety review.", self.repository)
        review(third, "reject", "Demo analyst", "Await OT specialist and segmentation evidence.", self.repository)
        self.assertEqual(len(compare_assessment(self.repository, ASSESSMENT)["reviewed_register"]), 7)
        rejected = review(first, "reject", "Demo analyst", "Return draft for analysis.", self.repository)
        self.assertEqual(rejected["previous_status"], "accepted")
        comparison = compare_assessment(self.repository, ASSESSMENT)
        self.assertEqual(comparison["reviewed_register"][0]["current_rating"]["score"], 12)
        self.assertEqual(len(self.proposal(comparison, "S-01")["review_history"]), 2)
        duplicate = next(item for item in comparison["observations"] if item["observation_id"] == "S-08")
        self.assertEqual(duplicate["review_status"], "rejected")

    def test_v1_database_migration_preserves_sources(self):
        old = Path(self.temp.name) / "old.sqlite3"
        with sqlite3.connect(old) as connection:
            connection.executescript(_SCHEMA + "\nPRAGMA user_version=1;")
            connection.execute("INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("OLD", "hash", "Original source", "synthetic_threat_fixture", "json", None, None,
                                None, "synthetic", None, "indexed", None, 1, 1, "ignored"))
            connection.execute("INSERT INTO source_passages (document_id, section, text) VALUES (?,?,?)",
                               ("OLD", "Original section", "Identity compromise passage"))
        with initialize(old) as migrated:
            self.assertEqual(migrated.connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(search("identity compromise", None, migrated)[0].document_id, "OLD")
            self.assertEqual(verify_source(migrated, "OLD", section="Original section").excerpt,
                             "Identity compromise passage")
            self.assertEqual(list_assessments(migrated), ())
            self.assertFalse(migrated.connection.execute("PRAGMA foreign_key_check").fetchall())


if __name__ == "__main__":
    unittest.main()
