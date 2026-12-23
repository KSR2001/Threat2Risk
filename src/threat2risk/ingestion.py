"""Read permitted PDFs and structured sources into the local source index."""

import hashlib
import json
import os
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from threat2risk._validation import Record, ValidationError, require_date, require_text
from threat2risk.persistence import Document, Passage, Repository

CSF_OUTCOMES = (
    "ID.AM-01", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-11",
    "PR.IR-01", "PR.PS-02", "DE.CM-01", "RC.RP-03",
)
CSF_URL = "https://github.com/usnistgov/oscal-content/blob/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json"


@dataclass(frozen=True, slots=True)
class SourceMetadata:
    title: str | None = None
    source_type: str | None = None
    publisher: str | None = None
    version: str | None = None
    published_on: str | None = None
    permission: str | None = None
    source_url: str | None = None

    def __post_init__(self) -> None:
        for field in ("title", "source_type", "publisher", "version", "permission", "source_url"):
            value = getattr(self, field)
            if value is not None:
                require_text(value, field)
        if self.published_on is not None:
            require_date(self.published_on, "published_on")
        if self.permission not in (None, "local_only", "synthetic", "public_information"):
            raise ValidationError("permission must be local_only, synthetic or public_information")


@dataclass(frozen=True, slots=True)
class IngestionResult:
    document: Document | None
    status: str
    duplicate: bool
    detail: str | None


class ExtractionError(Exception):
    """An extraction failed with a sanitized description."""


def configured_source_directory(config_path: str | Path = "local_data/config.toml") -> Path:
    try:
        with Path(config_path).expanduser().open("rb") as source:
            config = tomllib.load(source)
    except (OSError, ValueError):
        raise ValidationError("Could not read the local knowledge base configuration") from None
    knowledge_base = Record(config.get("knowledge_base"), "knowledge_base")
    return source_directory(knowledge_base.text("source_directory"))


def source_directory(path: str | Path) -> Path:
    try:
        directory = Path(path).expanduser().resolve()
    except (OSError, RuntimeError):
        raise ValidationError("The configured source directory is unavailable") from None
    if not directory.is_dir():
        raise ValidationError("The configured source directory is unavailable")
    return directory


def discover_sources(path: str | Path) -> tuple[Path, ...]:
    """Recursively discover PDFs and structured JSON files in a configured collection."""
    directory = source_directory(path)
    return tuple(sorted(item for item in directory.rglob("*")
                        if item.is_file() and item.suffix.lower() in {".pdf", ".json"}))


def fingerprint(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _poppler(command: list[str], timeout: int) -> str:
    try:
        result = subprocess.run(command, capture_output=True, timeout=timeout, check=False,
                                env={**os.environ, "LC_ALL": "C"})
    except FileNotFoundError:
        raise ExtractionError("Poppler utility is unavailable") from None
    except subprocess.TimeoutExpired:
        raise ExtractionError("PDF extraction timed out") from None
    except OSError:
        raise ExtractionError("Could not run the PDF utility") from None
    if result.returncode != 0:
        raise ExtractionError("PDF utility could not read or extract the document (possibly encrypted or invalid)")
    return result.stdout.decode("utf-8", errors="replace")


def _clean_text(text: str) -> str:
    # Retain exact page/section boundaries and readable whitespace in indexed text.
    return text.translate({0: None, 1: None, 2: None}).strip()


def _pdf_passages(path: Path) -> tuple[str | None, tuple[Passage, ...]]:
    info = _poppler(["pdfinfo", "-enc", "UTF-8", str(path)], timeout=30)
    fields = dict(line.split(":", 1) for line in info.splitlines() if ":" in line)
    try:
        page_count = int(fields.get("Pages", "0").strip())
    except ValueError:
        page_count = 0
    if page_count < 1:
        raise ExtractionError("PDF page count is unavailable")
    # Poppler emits a form-feed after each page. Verify the count before assigning locators.
    output = _poppler(["pdftotext", "-enc", "UTF-8", "-f", "1", "-l", str(page_count),
                       str(path), "-"], timeout=120)
    pages = output.split("\f")
    if len(pages) == page_count + 1 and not pages[-1].strip():
        pages.pop()
    if len(pages) != page_count:
        # A parser can omit trailing page breaks. Extract each page explicitly in that case.
        pages = [_poppler(["pdftotext", "-enc", "UTF-8", "-f", str(page), "-l", str(page),
                           str(path), "-"], timeout=30).rstrip("\f")
                 for page in range(1, page_count + 1)]
    title = fields.get("Title", "").strip() or None
    return title, tuple(Passage(page, None, _clean_text(text)) for page, text in enumerate(pages, 1))


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("Structured source contains duplicate object fields")
        result[key] = value
    return result


def _structured_sections(data: object) -> tuple[str | None, SourceMetadata, tuple[Passage, ...]]:
    root = Record(data, "source")
    document = root.record("document")
    document_id = document.value.get("document_id")
    if document_id is not None:
        require_text(document_id, "document.document_id")
    metadata = SourceMetadata(
        title=document.text("title"), source_type=document.text("source_type"),
        publisher=document.value.get("publisher"), version=document.value.get("version"),
        published_on=document.value.get("published_on"), permission=document.text("permission"),
        source_url=document.value.get("source_url"),
    )
    sections = []
    seen = set()
    for record in root.records("sections"):
        section = record.text("section")
        if section in seen:
            raise ValidationError("Structured source contains duplicate section IDs")
        seen.add(section)
        sections.append(Passage(None, section, _clean_text(record.text("text"))))
    if not sections:
        raise ValidationError("Structured source must contain at least one section")
    return document_id, metadata, tuple(sections)


def _oscal_controls(node: dict):
    for control in node.get("controls", []):
        yield control
        yield from _oscal_controls(control)
    for group in node.get("groups", []):
        yield from _oscal_controls(group)


def _csf_sections(data: dict) -> tuple[None, SourceMetadata, tuple[Passage, ...]]:
    """Read only the selected Core outcome statements from the NIST OSCAL catalog."""
    try:
        catalog = data["catalog"]
        meta = catalog["metadata"]
        props = {prop["name"]: prop["value"] for prop in meta["props"]}
        if props.get("framework-identifier") != "CSF" or props.get("framework-version-identifier") != "CSF_2_0_0":
            raise ValidationError("Only the NIST CSF 2.0 OSCAL catalog is supported")
        outcomes = {}
        for control in _oscal_controls(catalog):
            identifier = control["id"]
            if identifier not in CSF_OUTCOMES:
                continue
            if identifier in outcomes:
                raise ValidationError("CSF catalog contains a duplicate selected outcome")
            statements = [part["prose"] for part in control["parts"] if part["name"] == "statement"]
            if len(statements) != 1:
                raise ValidationError("CSF outcome must have one statement")
            outcomes[identifier] = _clean_text(require_text(statements[0], "CSF outcome statement"))
        if set(outcomes) != set(CSF_OUTCOMES):
            raise ValidationError("CSF catalog is missing one or more selected outcomes")
        metadata = SourceMetadata(
            title=meta["title"], source_type="framework", publisher="National Institute of Standards and Technology",
            version=f"CSF 2.0 / OSCAL catalog {require_text(meta['version'], 'catalog.version')}",
            published_on=meta["published"][:10], permission="public_information", source_url=CSF_URL,
        )
    except (KeyError, TypeError, AttributeError, IndexError, RecursionError):
        raise ValidationError("Malformed CSF OSCAL catalog") from None
    passages = tuple(Passage(None, identifier, outcomes[identifier]) for identifier in CSF_OUTCOMES)
    return None, metadata, passages


def _reject_constant(_value: str) -> None:
    raise ValidationError("Structured source contains a non-standard numeric constant")


def _read_structured(path: Path, expected_fingerprint: str):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_fingerprint:
        raise ExtractionError("Source content changed while being ingested; retry ingestion")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValidationError("Structured source is not valid UTF-8 JSON") from None
    if isinstance(data, dict) and "catalog" in data:
        return _csf_sections(data)
    return _structured_sections(data)


def _document(document_id: str, digest: str, path: Path, metadata: SourceMetadata,
              passages: tuple[Passage, ...], status: str, detail: str | None) -> Document:
    return Document(
        document_id=document_id, fingerprint=digest, title=metadata.title or path.stem,
        source_type=metadata.source_type or ("pdf" if path.suffix.lower() == ".pdf" else "unknown"),
        source_format=path.suffix.lower().lstrip(".") or "unknown", publisher=metadata.publisher,
        version=metadata.version, published_on=metadata.published_on,
        permission=metadata.permission or "local_only",
        source_url=metadata.source_url, status=status, detail=detail, total_locators=len(passages),
        indexed_locators=sum(bool(item.text) for item in passages),
    )


def _merge_metadata(original: SourceMetadata, overrides: SourceMetadata) -> SourceMetadata:
    return SourceMetadata(**{
        field: getattr(overrides, field) if getattr(overrides, field) is not None else getattr(original, field)
        for field in SourceMetadata.__dataclass_fields__
    })


def ingest_file(path: str | Path, repository: Repository,
                metadata: SourceMetadata | None = None) -> IngestionResult:
    """Fingerprint, extract and persist a source version without revealing its local path."""
    metadata = metadata or SourceMetadata()
    try:
        source = Path(path).expanduser().resolve()
        if not source.is_file():
            raise OSError
        digest = fingerprint(source)
    except (OSError, RuntimeError):
        return IngestionResult(None, "failed", False, "Could not read the source file")
    previous = repository.find_fingerprint(digest)
    if previous is not None and previous.status != "failed":
        if previous.status != "unsupported" or source.suffix.lower() not in {".pdf", ".json"}:
            return IngestionResult(previous, previous.status, True, previous.detail)

    document_id = f"DOC-{digest}"
    passages = ()
    status = "indexed"
    detail = None
    try:
        if source.suffix.lower() == ".pdf":
            title, passages = _pdf_passages(source)
            metadata = _merge_metadata(SourceMetadata(title=title), metadata)
        elif source.suffix.lower() == ".json":
            explicit_id, declared, passages = _read_structured(source, digest)
            document_id = explicit_id or document_id
            metadata = _merge_metadata(declared, metadata)
        else:
            status, detail = "unsupported", "Supported inputs are PDF and structured JSON"
        if fingerprint(source) != digest:
            return IngestionResult(
                None, "failed", False, "Source content changed during ingestion; retry ingestion",
            )
    except (ExtractionError, ValidationError) as error:
        status, detail, passages = "failed", str(error), ()
    except OSError:
        return IngestionResult(None, "failed", False, "Could not read the source file during ingestion")

    if status == "indexed":
        empty_count = sum(not item.text for item in passages)
        if empty_count == len(passages):
            status, detail = "no_text", "No searchable text was found (OCR may be required)"
        elif empty_count:
            status, detail = "partial", f"{empty_count} locator(s) contain no searchable text"
    document = _document(document_id, digest, source, metadata, passages, status, detail)
    try:
        stored, duplicate = repository.store_document(document, passages, source)
    except ValidationError as error:
        return IngestionResult(None, "failed", False, str(error))
    return IngestionResult(stored, stored.status, duplicate, stored.detail)


def ingest(sources: tuple[Path, ...] | list[Path], repository: Repository,
           metadata: SourceMetadata | None = None) -> tuple[IngestionResult, ...]:
    return tuple(ingest_file(path, repository, metadata) for path in sources)
