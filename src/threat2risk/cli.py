"""Company and source inspection, evidence-linked assessment and analyst review commands."""

import argparse
import json
import sqlite3
import sys
from dataclasses import asdict
from datetime import date
from pathlib import Path

from threat2risk._validation import Record, ValidationError, load_json_input, require_date, require_text
from threat2risk.company import CompanyContext, ControlAssessment, load_company, parse_company
from threat2risk.assessment_store import compare_assessment, import_assessment, list_assessments, load_assessment_input
from threat2risk.demo import load_demo
from threat2risk.ingestion import SourceMetadata, configured_source_directory, discover_sources, ingest
from threat2risk.persistence import DEFAULT_DATABASE, SCHEMA_VERSION, initialize
from threat2risk.retrieval import SearchFilters, search, verify_source
from threat2risk.review import review
from threat2risk.revisions import CURRENT_REVISION, revise
from threat2risk.reporting import export_report


def _control_result(assessment: ControlAssessment) -> dict:
    return asdict(assessment) | {"review_required": assessment.review_required}


def _company_result(context: CompanyContext, as_of: date) -> dict:
    methodology = context.methodology
    return {
        "dataset_version": context.dataset_version,
        "fictional": context.fictional,
        "description": context.description,
        "company": asdict(context.company),
        "risk_methodology": {
            "scale": methodology.scale,
            "score_formula": methodology.score_formula,
            "ratings": [{"min": band.min_score, "max": band.max_score, "label": band.label}
                        for band in methodology.ratings],
            "likelihood_criteria": dict(methodology.likelihood_criteria),
            "impact_criteria": dict(methodology.impact_criteria),
            "risk_appetite": methodology.risk_appetite,
            "scoring_note": methodology.scoring_note,
        },
        "assets": [
            asdict(asset) | {
                "control_ids": [control.id for control in context.controls_for_asset(asset.id)]
            }
            for asset in context.assets.values()
        ],
        "controls": [asdict(control) for control in context.controls.values()],
        "evidence": [asdict(item) | {"freshness": item.freshness(as_of)}
                     for item in context.evidence.values()],
        "control_assessments": [_control_result(context.assess_control(control_id, as_of))
                                for control_id in context.controls],
    }


def _register_result(context: CompanyContext, as_of: date) -> dict:
    return {
        "dataset_version": context.dataset_version,
        "fictional": context.fictional,
        "company_id": context.company.id,
        "company_name": context.company.name,
        "baseline_date": context.company.baseline_date,
        "evidence_as_of": as_of,
        "risk_appetite": context.methodology.risk_appetite,
        "baseline_risks": [
            asdict(entry.risk) | {
                "control_assessments": [_control_result(item) for item in entry.control_assessments],
                "evidence_review_required": entry.evidence_review_required,
            }
            for entry in context.inspect_baseline(as_of)
        ],
    }


def _database_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=str(DEFAULT_DATABASE), help="Local SQLite repository")
    parser.add_argument("--format", choices=("json",), default="json", help="Result format (JSON)")


def _add_source_commands(families) -> None:
    init = families.add_parser("init", help="Initialize the local source index")
    _database_option(init)
    ingestion = families.add_parser("ingest", help="Ingest local PDFs or structured JSON")
    _database_option(ingestion)
    sources = ingestion.add_mutually_exclusive_group()
    sources.add_argument("--file", action="append", help="Source file (repeat to select multiple files)")
    sources.add_argument("--source-dir", help="Discover PDFs and JSON in a directory")
    sources.add_argument("--config", help="Local TOML configuration (default local_data/config.toml)")
    for field in SourceMetadata.__dataclass_fields__:
        ingestion.add_argument(f"--{field.replace('_', '-')}", help=f"Source metadata: {field.replace('_', ' ')}")

    retrieval = families.add_parser("search", help="Search indexed source text and locators")
    _database_option(retrieval)
    retrieval.add_argument("--query", required=True)
    retrieval.add_argument("--source-type")
    retrieval.add_argument("--title", help="Title substring")
    retrieval.add_argument("--date-from", metavar="YYYY-MM-DD")
    retrieval.add_argument("--date-to", metavar="YYYY-MM-DD")
    retrieval.add_argument("--limit", type=int, default=10)

    documents = families.add_parser("documents", help="Inspect indexed document metadata")
    listing = documents.add_subparsers(required=True).add_parser("list")
    _database_option(listing)
    source = families.add_parser("source", help="Resolve and verify a source citation")
    source_commands = source.add_subparsers(dest="source_command", required=True)
    for command in ("show", "verify"):
        citation = source_commands.add_parser(command)
        _database_option(citation)
        citation.add_argument("--document-id", required=True)
        locator = citation.add_mutually_exclusive_group(required=True)
        locator.add_argument("--page", type=int)
        locator.add_argument("--section")
        if command == "verify":
            citation.add_argument("--excerpt", help="Exact quoted text to verify")


def _add_assessment_commands(families) -> None:
    assessment = families.add_parser("assessment", help="Import and inspect evidence-linked draft assessments")
    commands = assessment.add_subparsers(dest="assessment_command", required=True)
    importer = commands.add_parser("import", help="Validate and persist an assessment JSON batch")
    _database_option(importer)
    importer.add_argument("--company", required=True, help="Path to the company JSON dataset")
    importer.add_argument("--input", required=True, help="Path to structured assessment JSON")
    listing = commands.add_parser("list", help="List persisted assessments")
    _database_option(listing)
    comparison = commands.add_parser("compare", help="Compare baseline, proposals and reviewed register")
    _database_option(comparison)
    comparison.add_argument("--assessment-id", required=True)
    revision = commands.add_parser("revise", help="Append a pending rating and rationale revision from JSON")
    _database_option(revision)
    revision.add_argument("--proposal-id", required=True)
    revision.add_argument("--input", required=True, help="Revision JSON with ratings, analyst, rationale and expected_revision_id")
    review_parser = families.add_parser("review", help="Record an analyst decision about a draft proposal")
    _database_option(review_parser)
    review_parser.add_argument("--proposal-id", required=True)
    review_parser.add_argument("--decision", choices=("accept", "reject"), required=True)
    review_parser.add_argument("--analyst", required=True, help="Analyst role or approved identifier")
    review_parser.add_argument("--rationale", required=True)
    review_parser.add_argument("--expected-revision-id", help="Version inspected in compare (use 'original' for the original draft)")

    demo = families.add_parser("demo", help="Prepare the public synthetic sources and assessment")
    loader = demo.add_subparsers(required=True).add_parser("load", help="Load the synthetic demo idempotently")
    _database_option(loader)

    report = families.add_parser("report", help="Export local assessment reports")
    exporter = report.add_subparsers(required=True).add_parser("export", help="Export JSON, Excel and Markdown from a persisted assessment")
    _database_option(exporter)
    exporter.add_argument("--assessment-id", required=True)
    exporter.add_argument("--output-dir", default="outputs", help="Directory for a new report bundle (default outputs)")


def _assessment_result(args) -> dict:
    with initialize(args.db) as repository:
        if args.family == "demo":
            result = load_demo(repository)
            comparison = compare_assessment(repository, result["assessment_id"])
            return result | {
                "status": "loaded",
                "document_count": len(repository.list_documents()),
                "observation_count": len(comparison["observations"]),
                "proposal_count": len(comparison["proposals"]),
                "baseline_count": len(comparison["baseline_risks"]),
                "reviewed_count": len(comparison["reviewed_register"]),
            }
        if args.family == "report":
            return export_report(repository, args.assessment_id, args.output_dir)
        if args.family == "review":
            expected = args.expected_revision_id
            if expected == "original":
                expected = None
            elif expected is None:
                expected = CURRENT_REVISION
            return review(args.proposal_id, args.decision, args.analyst, args.rationale, repository,
                          expected_revision_id=expected)
        if args.assessment_command == "list":
            return {"assessments": list_assessments(repository)}
        if args.assessment_command == "compare":
            return compare_assessment(repository, args.assessment_id)
        if args.assessment_command == "revise":
            record = Record(load_json_input(args.input, "revision"), "revision")
            if "expected_revision_id" not in record.value:
                raise ValidationError("revision.expected_revision_id is required (null for the original draft)")
            expected = record.value["expected_revision_id"]
            if expected is not None:
                expected = require_text(expected, "revision.expected_revision_id")
            return revise(args.proposal_id, record.record("ratings").value,
                          record.text("analyst"), record.text("rationale"), repository,
                          expected_revision_id=expected)
        return import_assessment(load_assessment_input(args.input), load_company(args.company), repository)


def _knowledge_result(args) -> tuple[dict, int]:
    with initialize(args.db) as repository:
        if args.family == "init":
            return {"status": "initialized", "schema_version": SCHEMA_VERSION}, 0
        if args.family == "ingest":
            if args.file is not None:
                paths = tuple(Path(path) for path in args.file)
            elif args.source_dir is not None:
                paths = discover_sources(args.source_dir)
            else:
                paths = discover_sources(configured_source_directory(args.config or "local_data/config.toml"))
            if not paths:
                raise ValidationError("No PDF or structured JSON sources were found")
            metadata = SourceMetadata(**{
                field: getattr(args, field) for field in SourceMetadata.__dataclass_fields__
            })
            results = ingest(paths, repository, metadata)
            failed = sum(item.status in {"failed", "unsupported", "no_text"} for item in results)
            return {"results": [asdict(item) for item in results], "failed_count": failed}, int(bool(failed))
        if args.family == "search":
            filters = SearchFilters(args.source_type, args.title, args.date_from, args.date_to)
            return {"results": [asdict(item) for item in search(args.query, filters, repository,
                                                               limit=args.limit)]}, 0
        if args.family == "documents":
            return {"documents": [asdict(item) for item in repository.list_documents()]}, 0
        citation = verify_source(repository, args.document_id, page=args.page, section=args.section,
                                 excerpt=getattr(args, "excerpt", None))
        return {"verified": True, "citation": asdict(citation)}, 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m threat2risk.cli", description=__doc__)
    families = parser.add_subparsers(dest="family", required=True)
    for family, help_text in (("company", "Inspect company context and inventory"),
                              ("register", "Inspect immutable baseline risk ratings and evidence")):
        subcommands = families.add_parser(family, help=help_text).add_subparsers(required=True)
        show = subcommands.add_parser("show", help=help_text)
        context = show.add_mutually_exclusive_group(required=True)
        context.add_argument("--company", help="Path to a company JSON dataset")
        context.add_argument("--assessment-id", help="Inspect the immutable company snapshot of a persisted assessment")
        _database_option(show)
        if family == "register":
            show.add_argument(
                "--evidence-as-of", metavar="YYYY-MM-DD",
                help="Date for evidence inspection (defaults to the original baseline date)",
            )
    _add_source_commands(families)
    _add_assessment_commands(families)
    args = parser.parse_args(argv)

    try:
        status = 0
        if args.family in {"company", "register"}:
            snapshot = None
            if args.company is not None:
                context = load_company(args.company)
            else:
                with initialize(args.db) as repository:
                    snapshot = compare_assessment(repository, args.assessment_id)
                context = parse_company(snapshot["company_context"])
            if args.family == "company":
                as_of = date.fromisoformat(snapshot["assessment_date"]) if snapshot else context.company.assessment_date
                result = _company_result(context, as_of)
            else:
                as_of = context.company.baseline_date
                if args.evidence_as_of is not None:
                    as_of = require_date(args.evidence_as_of, "evidence-as-of")
                result = _register_result(context, as_of)
            if snapshot:
                result.update(assessment_id=snapshot["assessment_id"], assessment_date=snapshot["assessment_date"],
                              company_fingerprint=snapshot["company_fingerprint"])
        elif args.family in {"assessment", "review", "demo", "report"}:
            result = _assessment_result(args)
        else:
            result, status = _knowledge_result(args)
    except ValidationError as error:
        print(f"Validation error: {error}", file=sys.stderr)
        return 2

    except sqlite3.Error:
        print("Database error: local repository operation failed", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, ensure_ascii=False, default=date.isoformat))
    return status


if __name__ == "__main__":
    sys.exit(main())
