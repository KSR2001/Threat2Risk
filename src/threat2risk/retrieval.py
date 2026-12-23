"""Ranked FTS5 search and exact page or section citation verification."""

import re
from dataclasses import dataclass

from threat2risk._validation import ValidationError, require_date, require_integer, require_text
from threat2risk.persistence import Repository


@dataclass(frozen=True, slots=True)
class SearchFilters:
    source_type: str | None = None
    title: str | None = None
    date_from: str | None = None
    date_to: str | None = None

    def __post_init__(self) -> None:
        for field in ("source_type", "title"):
            value = getattr(self, field)
            if value is not None:
                require_text(value, field)
        for field in ("date_from", "date_to"):
            value = getattr(self, field)
            if value is not None:
                require_date(value, field)
        if self.date_from is not None and self.date_to is not None and self.date_from > self.date_to:
            raise ValidationError("date_from must be on or before date_to")


@dataclass(frozen=True, slots=True)
class Excerpt:
    document_id: str
    fingerprint: str
    title: str
    source_type: str
    publisher: str | None
    version: str | None
    published_on: str | None
    permission: str
    source_url: str | None
    page: int | None
    section: str | None
    excerpt: str
    rank: float | None = None


_COLUMNS = """
    d.document_id, d.fingerprint, d.title, d.source_type, d.publisher, d.version,
    d.published_on, d.permission, d.source_url, p.page, p.section, p.text
"""


def _reference(row, excerpt: str, rank: float | None = None) -> Excerpt:
    return Excerpt(
        document_id=row["document_id"], fingerprint=row["fingerprint"], title=row["title"],
        source_type=row["source_type"], publisher=row["publisher"], version=row["version"],
        published_on=row["published_on"], permission=row["permission"], source_url=row["source_url"],
        page=row["page"], section=row["section"], excerpt=excerpt, rank=rank,
    )


def search(query: str, filters: SearchFilters | None, repository: Repository,
           *, limit: int = 10) -> tuple[Excerpt, ...]:
    """Search literal terms with AND semantics and return ranked, contiguous excerpts."""
    query = require_text(query, "query")
    require_integer(limit, "limit", 1, 100)
    filters = filters or SearchFilters()
    terms = re.findall(r"[^\W_]+", query, flags=re.UNICODE)
    if not terms:
        return ()
    match = " AND ".join(f'"{term}"' for term in terms)
    conditions = ["source_fts MATCH ?", "length(p.text) > 0"]
    parameters = [match]
    for value, clause in (
        (filters.source_type, "d.source_type = ? COLLATE NOCASE"),
        (filters.title, "instr(lower(d.title), lower(?)) > 0"),
        (filters.date_from, "d.published_on >= ?"),
        (filters.date_to, "d.published_on <= ?"),
    ):
        if value is not None:
            conditions.append(clause)
            parameters.append(value)
    rows = repository.connection.execute(
        f"""SELECT {_COLUMNS}, bm25(source_fts) AS rank,
                   highlight(source_fts, 0, char(1), char(2)) AS marked
            FROM source_fts
            JOIN source_passages p ON p.id = source_fts.rowid
            JOIN documents d ON d.document_id = p.document_id
            WHERE {' AND '.join(conditions)}
            ORDER BY rank, d.document_id, p.id LIMIT ?""",
        (*parameters, limit),
    )
    results = []
    for row in rows:
        # The first highlight marker follows the exact prefix of the indexed text.
        start = max(0, row["marked"].find("\x01") - 200)
        excerpt = row["text"][start:start + 1000]
        results.append(_reference(row, excerpt, row["rank"]))
    return tuple(results)


def verify_source(repository: Repository, document_id: str, *, page: int | None = None,
                  section: str | None = None, excerpt: str | None = None) -> Excerpt:
    """Resolve one text-bearing locator and optionally verify an exact quoted excerpt."""
    require_text(document_id, "document_id")
    if (page is None) == (section is None):
        raise ValidationError("Specify exactly one page or section")
    if page is not None:
        locator = "p.page = ?"
        value = require_integer(page, "page", 1, 2**63 - 1)
    else:
        locator = "p.section = ?"
        value = require_text(section, "section")
    row = repository.connection.execute(
        f"""SELECT {_COLUMNS} FROM source_passages p
            JOIN documents d ON d.document_id = p.document_id
            WHERE p.document_id = ? AND {locator}""",
        (document_id, value),
    ).fetchone()
    if row is None:
        raise ValidationError("Source document or locator was not found")
    text = row["text"]
    if not text:
        raise ValidationError("The source locator contains no searchable text")
    if excerpt is not None:
        require_text(excerpt, "excerpt")
        if excerpt not in text:
            raise ValidationError("Excerpt does not occur in the indexed source locator")
        text = excerpt
    return _reference(row, text)
