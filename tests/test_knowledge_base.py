"""Phase 2 source ingestion, retrieval and citation regression tests."""

import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from threat2risk._validation import ValidationError
from threat2risk.ingestion import (
    CSF_OUTCOMES, SourceMetadata, configured_source_directory, discover_sources, ingest_file,
)
from threat2risk.persistence import Passage, initialize
from threat2risk.retrieval import SearchFilters, search, verify_source

SOURCES = Path(__file__).resolve().parents[1] / "demo" / "sources"
PDF = SOURCES / "synthetic_threat_pages.pdf"
PDF_TITLE = "WurstCase Synthetic Threat Page Exercise"
BRIEF = SOURCES / "synthetic_threat_brief.json"
FRAMEWORK = SOURCES / "nist_csf_2_reference.json"
POPPLER = shutil.which("pdfinfo") and shutil.which("pdftotext")


def _write_pdf(path: Path, page_texts: list[str]) -> None:
    """Minimal deterministic PDF for empty and partial text extraction tests."""
    children = " ".join(f"{4 + 2 * index} 0 R" for index in range(len(page_texts)))
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               f"<< /Type /Pages /Kids [{children}] /Count {len(page_texts)} >>".encode(),
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    for index, text in enumerate(page_texts):
        content = f"BT /F1 12 Tf 50 750 Td ({text}) Tj ET\n".encode()
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * index} 0 R >>".encode())
        objects.append(f"<< /Length {len(content)} >>\nstream\n".encode() + content + b"endstream")
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    path.write_bytes(output)


class KnowledgeBaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.database = self.directory / "sources.sqlite3"
        self.repository = initialize(self.database)
        self.addCleanup(self.repository.close)

    def test_synthetic_sections_match_original_scenarios(self):
        result = ingest_file(BRIEF, self.repository)
        self.assertEqual(result.status, "indexed")
        self.assertEqual(result.document.document_id, "DEMO-THREAT-001")
        scenarios = json.loads((SOURCES.parent / "scenarios.json").read_text())
        for scenario in scenarios["scenarios"]:
            with self.subTest(scenario=scenario["id"]):
                citation = verify_source(self.repository, scenarios["source"]["id"],
                                         section=scenario["source_section"], excerpt=scenario["observation"])
                self.assertEqual(citation.excerpt, scenario["observation"])
        results = search("identity compromise", None, self.repository)
        self.assertEqual(results[0].section, "Identity threats")
        self.assertEqual(results[0].document_id, "DEMO-THREAT-001")

    @unittest.skipUnless(POPPLER, "Poppler PDF utilities required")
    def test_page_search_and_exact_citations(self):
        result = ingest_file(PDF, self.repository, SourceMetadata(
            publisher="Threat2Risk", version="0.1.0", published_on="2026-12-12", permission="synthetic",
        ))
        doc = result.document
        self.assertEqual(result.status, "indexed")
        self.assertEqual(doc.title, PDF_TITLE)
        self.assertEqual(doc.fingerprint, hashlib.sha256(PDF.read_bytes()).hexdigest())
        self.assertEqual((doc.total_locators, doc.indexed_locators), (2, 2))
        identity = search("identity compromise", None, self.repository)[0]
        self.assertEqual(identity.page, 1)
        self.assertIsNone(identity.section)
        self.assertEqual(identity.document_id, doc.document_id)
        self.assertEqual(identity.publisher, "Threat2Risk")
        self.assertEqual(identity.published_on, "2026-12-12")
        self.assertEqual(search("ransomware recovery", None, self.repository)[0].page, 2)
        verified = verify_source(self.repository, doc.document_id, page=1, excerpt=identity.excerpt)
        self.assertEqual(verified.excerpt, identity.excerpt)
        with self.assertRaises(ValidationError):
            verify_source(self.repository, doc.document_id, page=2, excerpt=identity.excerpt)

    def test_duplicate_fingerprint_persists_across_connections(self):
        first = ingest_file(BRIEF, self.repository)
        copy = self.directory / "renamed.json"
        shutil.copyfile(BRIEF, copy)
        with initialize(self.database) as reopened:
            second = ingest_file(copy, reopened)
            self.assertTrue(second.duplicate)
            self.assertEqual(first.document, second.document)
            self.assertEqual(len(reopened.list_documents()), 1)
            self.assertEqual(len(search("identity compromise", None, reopened)), 1)

    @unittest.skipUnless(POPPLER, "Poppler PDF utilities required")
    def test_changed_pdf_creates_new_version_without_losing_old_citations(self):
        path = self.directory / "editable.pdf"
        _write_pdf(path, ["Identity compromise first version"])
        first = ingest_file(path, self.repository).document
        _write_pdf(path, ["Identity compromise revised version"])
        second = ingest_file(path, self.repository).document
        self.assertNotEqual(first.fingerprint, second.fingerprint)
        self.assertNotEqual(first.document_id, second.document_id)
        self.assertIn("first version", verify_source(self.repository, first.document_id, page=1).excerpt)
        self.assertIn("revised version", verify_source(self.repository, second.document_id, page=1).excerpt)
        self.assertEqual(len(search("identity compromise", None, self.repository)), 2)

    def test_failed_transaction_leaves_no_document_or_search_rows(self):
        original = ingest_file(BRIEF, self.repository).document
        invalid = replace(original, document_id="TEST-ATOMIC", fingerprint="a" * 64,
                          total_locators=2, indexed_locators=2)
        passages = (Passage(None, "same", "unique atomic rollback term"),
                    Passage(None, "same", "second text"))
        with self.assertRaises(sqlite3.IntegrityError):
            self.repository.store_document(invalid, passages, BRIEF)
        self.assertIsNone(self.repository.get_document(invalid.document_id))
        self.assertFalse(search("unique atomic rollback", None, self.repository))
        self.assertEqual(self.repository.list_documents(), (original,))

    def test_long_search_excerpt_is_contiguous_and_verifiable(self):
        payload = json.loads(BRIEF.read_text())
        payload["sections"][0]["text"] = "filler " * 300 + "rare credential compromise event" + " filler" * 300
        path = self.directory / "long.json"
        path.write_text(json.dumps(payload))
        document = ingest_file(path, self.repository).document
        result = search("rare credential compromise", None, self.repository)[0]
        self.assertIn("rare credential compromise", result.excerpt)
        self.assertLessEqual(len(result.excerpt), 1000)
        self.assertEqual(verify_source(self.repository, document.document_id, section="Identity threats",
                                       excerpt=result.excerpt).excerpt, result.excerpt)

    def test_explicit_id_collision_preserves_original(self):
        first = ingest_file(BRIEF, self.repository)
        changed = json.loads(BRIEF.read_text())
        changed["sections"][0]["text"] = "Different fictional story"
        path = self.directory / "changed.json"
        path.write_text(json.dumps(changed))
        result = ingest_file(path, self.repository)
        self.assertEqual(result.status, "failed")
        self.assertIn("different content", result.detail)
        self.assertEqual(self.repository.list_documents(), (first.document,))
        self.assertIn("stolen employee credentials", verify_source(self.repository, first.document.document_id,
                                                                  section="Identity threats").excerpt)

    def test_search_filters_literal_query_and_empty_results(self):
        ingest_file(BRIEF, self.repository)
        ingest_file(FRAMEWORK, self.repository)
        results = search("identity", SearchFilters(source_type="SYNTHETIC_THREAT_FIXTURE", title="brief",
                                                    date_from="2026-12-12", date_to="2026-12-12"), self.repository)
        self.assertTrue(results)
        self.assertTrue(all(result.document_id == "DEMO-THREAT-001" for result in results))
        self.assertFalse(search("identity", SearchFilters(source_type="synthetic_threat_fixture", date_to="2026-12-11"), self.repository))
        self.assertFalse(search("identity", SearchFilters(date_from="2026-12-13"), self.repository))
        self.assertFalse(search("identity", SearchFilters(source_type="framework_summary", title="brief"), self.repository))
        self.assertFalse(search("zzyzx nonexistent", None, self.repository))
        self.assertFalse(search('("* - + )', None, self.repository))
        self.assertFalse(search('"identity" AND compromise', None, self.repository))
        self.assertEqual(search("PR.AA-03", SearchFilters(source_type="framework_summary"), self.repository)[0].section,
                         "PR.AA-03")
        self.assertEqual(len(search("hypothetical", None, self.repository, limit=1)), 1)
        for kwargs in ({"date_from":"2026-12-16", "date_to":"2026-12-15"}, {"date_from":"20261215"}):
            with self.assertRaises(ValidationError):
                SearchFilters(**kwargs)
        with self.assertRaises(ValidationError):
            search("identity", None, self.repository, limit=0)

    @unittest.skipUnless(POPPLER, "Poppler PDF utilities required")
    def test_blank_partial_and_invalid_pdfs(self):
        blank = self.directory / "blank.pdf"
        _write_pdf(blank, [""])
        result = ingest_file(blank, self.repository)
        self.assertEqual(result.status, "no_text")
        self.assertEqual(result.document.indexed_locators, 0)
        with self.assertRaisesRegex(ValidationError, "no searchable text"):
            verify_source(self.repository, result.document.document_id, page=1)
        partial = self.directory / "partial.pdf"
        _write_pdf(partial, ["", "Identity compromise after a blank page"])
        result = ingest_file(partial, self.repository)
        self.assertEqual(result.status, "partial")
        self.assertEqual((result.document.total_locators, result.document.indexed_locators), (2, 1))
        self.assertEqual(search("identity compromise", None, self.repository)[0].page, 2)
        invalid = self.directory / "invalid.pdf"
        invalid.write_text("Not a PDF")
        result = ingest_file(invalid, self.repository)
        self.assertEqual(result.status, "failed")
        self.assertNotIn(str(self.directory), result.detail)

    @unittest.skipUnless(POPPLER, "Poppler PDF utilities required")
    def test_missing_tool_failure_is_retryable(self):
        with patch("threat2risk.ingestion.subprocess.run", side_effect=FileNotFoundError):
            failed = ingest_file(PDF, self.repository)
        self.assertEqual(failed.status, "failed")
        self.assertEqual(failed.document.indexed_locators, 0)
        good = ingest_file(PDF, self.repository)
        self.assertEqual(good.status, "indexed")
        self.assertEqual(good.document.document_id, failed.document.document_id)
        self.assertEqual(len(self.repository.list_documents()), 1)
        self.assertFalse(good.duplicate)

    def test_unsupported_and_invalid_structured_sources(self):
        unsupported = self.directory / "private.txt"
        unsupported.write_text("illustrative source")
        self.assertEqual(ingest_file(unsupported, self.repository).status, "unsupported")
        self.assertEqual(ingest_file(self.directory / "missing.pdf", self.repository).status, "failed")
        path = self.directory / "invalid.json"
        for raw in ('{', '{"document":{},"document":{}}', '{"document":NaN}', '{"document":{},"sections":[]}'):
            with self.subTest(raw=raw):
                path.write_text(raw)
                result = ingest_file(path, self.repository)
                self.assertEqual(result.status, "failed")
                self.assertNotIn(str(self.directory), result.detail)
        self.assertFalse(search("illustrative", None, self.repository))

    def test_invalid_citation_and_unknown_locations(self):
        doc = ingest_file(BRIEF, self.repository).document
        for kwargs in ({}, {"page": 1, "section": "Identity threats"}, {"page": 0}, {"page": True},
                       {"page": 99999999999999999999999}, {"page": 1}, {"section": "absent"},
                       {"section": "Identity threats", "excerpt": "fabricated quote"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValidationError):
                verify_source(self.repository, doc.document_id, **kwargs)
        with self.assertRaises(ValidationError):
            verify_source(self.repository, "UNKNOWN", section="Identity threats")

    def test_oscal_selection_and_source_metadata(self):
        # Authored minimal OSCAL-shaped data exercises the parser without a network dependency.
        catalog = {"catalog": {"metadata": {"title": "Synthetic CSF parser exercise", "version": "test",
                   "published": "2026-01-01T00:00:00Z", "props": [
                       {"name": "framework-identifier", "value": "CSF"},
                       {"name": "framework-version-identifier", "value": "CSF_2_0_0"},
                   ]}, "groups": [{"controls": [{"id": "category", "controls": [
                       {"id": identifier, "parts": [{"name": "statement", "prose": f"Test outcome {identifier}"},
                                                     {"name": "guidance", "prose": "Excluded implementation example"}]}
                       for identifier in CSF_OUTCOMES
                   ]}]}]}}
        path = self.directory / "catalog.json"
        path.write_text(json.dumps(catalog))
        result = ingest_file(path, self.repository)
        self.assertEqual(result.status, "indexed")
        self.assertEqual(result.document.indexed_locators, len(CSF_OUTCOMES))
        self.assertEqual(result.document.source_type, "framework")
        citation = verify_source(self.repository, result.document.document_id, section="PR.AA-03")
        self.assertEqual(citation.excerpt, "Test outcome PR.AA-03")
        self.assertFalse(search("Excluded implementation example", None, self.repository))
        catalog["catalog"]["groups"][0]["controls"][0]["controls"].pop()
        path.write_text(json.dumps(catalog))
        self.assertEqual(ingest_file(path, self.repository).status, "failed")

    def test_local_configuration_and_discovery(self):
        child = self.directory / "sources"
        child.mkdir()
        shutil.copyfile(BRIEF, child / "brief.json")
        (child / "ignore.txt").write_text("not a supported type")
        config = self.directory / "config.toml"
        config.write_text(f'[knowledge_base]\nsource_directory="{child.as_posix()}"\n')
        self.assertEqual(configured_source_directory(config), child)
        self.assertEqual(discover_sources(child), (child / "brief.json",))
        with self.assertRaises(ValidationError):
            configured_source_directory(self.directory / "missing.toml")


if __name__ == "__main__":
    unittest.main()
