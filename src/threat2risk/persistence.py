"""Versioned local SQLite source and assessment repository."""

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from threat2risk._validation import ValidationError

DEFAULT_DATABASE = Path("local_data/threat2risk.sqlite3")
SCHEMA_VERSION = 3


@dataclass(frozen=True, slots=True)
class Document:
    document_id: str
    fingerprint: str
    title: str
    source_type: str
    source_format: str
    publisher: str | None
    version: str | None
    published_on: str | None
    permission: str
    source_url: str | None
    status: str
    detail: str | None
    total_locators: int
    indexed_locators: int


@dataclass(frozen=True, slots=True)
class Passage:
    page: int | None
    section: str | None
    text: str


_SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
    document_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_format TEXT NOT NULL,
    publisher TEXT,
    version TEXT,
    published_on TEXT,
    permission TEXT NOT NULL,
    source_url TEXT,
    status TEXT NOT NULL CHECK(status IN ('indexed', 'partial', 'no_text', 'failed', 'unsupported')),
    detail TEXT,
    total_locators INTEGER NOT NULL CHECK(total_locators >= 0),
    indexed_locators INTEGER NOT NULL CHECK(indexed_locators BETWEEN 0 AND total_locators),
    local_path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source_passages (
    id INTEGER PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(document_id),
    page INTEGER CHECK(page > 0),
    section TEXT,
    text TEXT NOT NULL,
    CHECK((page IS NOT NULL AND section IS NULL) OR (page IS NULL AND section IS NOT NULL)),
    UNIQUE(document_id, page),
    UNIQUE(document_id, section)
);
CREATE VIRTUAL TABLE IF NOT EXISTS source_fts USING fts5(
    text, section, content='source_passages', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS source_passages_insert AFTER INSERT ON source_passages BEGIN
    INSERT INTO source_fts(rowid, text, section) VALUES (new.id, new.text, new.section);
END;
CREATE TRIGGER IF NOT EXISTS source_passages_delete AFTER DELETE ON source_passages BEGIN
    INSERT INTO source_fts(source_fts, rowid, text, section) VALUES ('delete', old.id, old.text, old.section);
END;
CREATE TRIGGER IF NOT EXISTS source_passages_update AFTER UPDATE ON source_passages BEGIN
    INSERT INTO source_fts(source_fts, rowid, text, section) VALUES ('delete', old.id, old.text, old.section);
    INSERT INTO source_fts(rowid, text, section) VALUES (new.id, new.text, new.section);
END;
"""

_ASSESSMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS assessment_runs (
    assessment_id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL,
    company_fingerprint TEXT NOT NULL,
    assessment_date TEXT NOT NULL,
    context_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_proposals (
    proposal_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessment_runs(assessment_id),
    observation_id TEXT NOT NULL,
    risk_id TEXT,
    classification TEXT NOT NULL CHECK(classification IN (
        'new_risk_candidate', 'update_candidate', 'unchanged', 'review_required', 'no_known_exposure'
    )),
    payload_json TEXT NOT NULL,
    UNIQUE(assessment_id, observation_id),
    UNIQUE(assessment_id, proposal_id)
);
CREATE TABLE IF NOT EXISTS assessment_observations (
    assessment_id TEXT NOT NULL REFERENCES assessment_runs(assessment_id),
    observation_id TEXT NOT NULL,
    source_document_id TEXT NOT NULL REFERENCES documents(document_id),
    content_fingerprint TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    proposal_id TEXT NOT NULL,
    duplicate_of TEXT,
    PRIMARY KEY(assessment_id, observation_id),
    FOREIGN KEY(assessment_id, proposal_id) REFERENCES risk_proposals(assessment_id, proposal_id),
    FOREIGN KEY(assessment_id, duplicate_of) REFERENCES assessment_observations(assessment_id, observation_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS canonical_observation_identity
    ON assessment_observations(assessment_id, identity_key) WHERE duplicate_of IS NULL;
CREATE TABLE IF NOT EXISTS review_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    review_id TEXT NOT NULL UNIQUE,
    proposal_id TEXT NOT NULL REFERENCES risk_proposals(proposal_id),
    decision TEXT NOT NULL CHECK(decision IN ('accept', 'reject')),
    previous_status TEXT NOT NULL CHECK(previous_status IN ('pending', 'accepted', 'rejected')),
    analyst TEXT NOT NULL,
    rationale TEXT NOT NULL,
    reviewed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS review_events_proposal ON review_events(proposal_id, sequence);
"""

_REVISION_SCHEMA = """
CREATE TABLE IF NOT EXISTS proposal_revisions (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    revision_id TEXT NOT NULL UNIQUE,
    proposal_id TEXT NOT NULL REFERENCES risk_proposals(proposal_id),
    previous_revision_id TEXT REFERENCES proposal_revisions(revision_id),
    analyst TEXT NOT NULL,
    rationale TEXT NOT NULL,
    revised_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS proposal_revisions_proposal ON proposal_revisions(proposal_id, sequence);
CREATE TABLE IF NOT EXISTS revision_review_links (
    review_id TEXT PRIMARY KEY REFERENCES review_events(review_id),
    revision_id TEXT NOT NULL REFERENCES proposal_revisions(revision_id)
);
"""

_DOCUMENT_COLUMNS = (
    "document_id, fingerprint, title, source_type, source_format, publisher, version, "
    "published_on, permission, source_url, status, detail, total_locators, indexed_locators"
)


def document_from_row(row: sqlite3.Row) -> Document:
    return Document(**{field: row[field] for field in Document.__dataclass_fields__})


class Repository:
    """An open, initialized database connection shared by source and assessment services."""

    def __init__(self, connection: sqlite3.Connection):
        self.connection = connection

    def __enter__(self) -> "Repository":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def close(self) -> None:
        self.connection.close()

    def get_document(self, document_id: str) -> Document | None:
        row = self.connection.execute(
            f"SELECT {_DOCUMENT_COLUMNS} FROM documents WHERE document_id = ?", (document_id,),
        ).fetchone()
        return document_from_row(row) if row is not None else None

    def find_fingerprint(self, fingerprint: str) -> Document | None:
        row = self.connection.execute(
            f"SELECT {_DOCUMENT_COLUMNS} FROM documents WHERE fingerprint = ?", (fingerprint,),
        ).fetchone()
        return document_from_row(row) if row is not None else None

    def list_documents(self) -> tuple[Document, ...]:
        rows = self.connection.execute(
            f"SELECT {_DOCUMENT_COLUMNS} FROM documents ORDER BY title, document_id"
        )
        return tuple(document_from_row(row) for row in rows)

    def store_document(self, document: Document, passages: tuple[Passage, ...], local_path: Path
                       ) -> tuple[Document, bool]:
        """Store document and locators atomically. A failed extraction can be retried."""
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            previous = self.find_fingerprint(document.fingerprint)
            if previous is not None and previous.status != "failed":
                if previous.status != "unsupported" or document.status == "unsupported":
                    return previous, True
            existing = self.get_document(document.document_id)
            if existing is not None and existing.fingerprint != document.fingerprint:
                raise ValidationError("Document ID already identifies different content; use a new version ID")
            if previous is not None:
                self.connection.execute(
                    "DELETE FROM source_passages WHERE document_id = ?", (previous.document_id,),
                )
                self.connection.execute("DELETE FROM documents WHERE document_id = ?", (previous.document_id,))
            values = tuple(getattr(document, field) for field in Document.__dataclass_fields__)
            placeholders = ",".join("?" for _ in range(len(values) + 1))
            self.connection.execute(
                f"INSERT INTO documents ({_DOCUMENT_COLUMNS}, local_path) VALUES ({placeholders})",
                (*values, str(local_path)),
            )
            self.connection.executemany(
                "INSERT INTO source_passages (document_id, page, section, text) VALUES (?, ?, ?, ?)",
                ((document.document_id, item.page, item.section, item.text) for item in passages),
            )
        return document, False


def initialize(database_path: str | Path = DEFAULT_DATABASE) -> Repository:
    """Create or open the versioned source index, with foreign keys enabled."""
    connection = None
    try:
        if str(database_path) != ":memory:":
            path = Path(database_path).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            database_path = path
        connection = sqlite3.connect(database_path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1, 2, SCHEMA_VERSION):
            raise ValidationError("Unsupported database schema version")
        if version < SCHEMA_VERSION:
            initial_schema = _SCHEMA if version == 0 else ""
            assessment_schema = _ASSESSMENT_SCHEMA if version < 2 else ""
            connection.executescript(
                f"BEGIN IMMEDIATE;\n{initial_schema}\n{assessment_schema}\n{_REVISION_SCHEMA}\n"
                f"PRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;"
            )
        return Repository(connection)
    except (OSError, sqlite3.Error):
        if connection is not None:
            connection.close()
        raise ValidationError("Could not initialize the SQLite source index (FTS5 is required)") from None
    except ValidationError:
        if connection is not None:
            connection.close()
        raise
