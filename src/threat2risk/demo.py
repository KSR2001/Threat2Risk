"""Load the public synthetic assessment through the normal domain services."""

import json
from pathlib import Path

from threat2risk._validation import ValidationError
from threat2risk.assessment_store import import_assessment, load_assessment_input
from threat2risk.company import load_company
from threat2risk.ingestion import SourceMetadata, ingest_file
from threat2risk.persistence import Repository

DEMO_ASSESSMENT = "DEMO-2026-12-15"


def load_demo(repository: Repository, directory: str | Path = "demo") -> dict:
    """Idempotently load approved demo records in a public/demo database."""
    if any(document.permission == "local_only" for document in repository.list_documents()):
        raise ValidationError("Choose a separate public/demo database before loading the synthetic assessment.")
    snapshots = repository.connection.execute("SELECT context_json FROM assessment_runs")
    if any(not json.loads(row["context_json"])["fictional"] for row in snapshots):
        raise ValidationError("Choose a separate public/demo database before loading the synthetic assessment.")
    directory = Path(directory)
    sources = directory / "sources"
    files = (
        ("synthetic_threat_pages.pdf", SourceMetadata(
            source_type="synthetic_threat_fixture", publisher="Threat2Risk", version="0.1.0",
            published_on="2026-12-12", permission="synthetic",
        )),
        ("synthetic_threat_brief.json", None),
        ("nist_csf_2_reference.json", None),
        ("attack_valid_accounts_reference.json", None),
    )
    for name, metadata in files:
        result = ingest_file(sources / name, repository, metadata)
        if result.status != "indexed":
            raise ValidationError(f"Synthetic source could not be indexed ({result.status}). Check the demo files and PDF utilities.")
    context = load_company(directory / "company.json")
    return import_assessment(load_assessment_input(directory / "assessment.json"), context, repository)
