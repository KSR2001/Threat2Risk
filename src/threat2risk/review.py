"""Append-only analyst review decisions for original and revised draft proposals."""

from datetime import datetime, timezone
from uuid import uuid4

from threat2risk._validation import ValidationError, require_text
from threat2risk.persistence import Repository
from threat2risk.revisions import CURRENT_REVISION, active_proposal, check_revision


def review_history(repository: Repository, proposal_id: str) -> list[dict]:
    rows = repository.connection.execute(
        """SELECT e.*, l.revision_id FROM review_events e LEFT JOIN revision_review_links l
           ON e.review_id = l.review_id WHERE e.proposal_id = ? ORDER BY e.sequence""", (proposal_id,),
    )
    return [dict(row) for row in rows]


def review_status(history: list[dict], revision_id: str | None = None) -> str:
    relevant = [event for event in history if event.get("revision_id") == revision_id]
    if not relevant:
        return "pending"
    return "accepted" if relevant[-1]["decision"] == "accept" else "rejected"


def review(proposal_id: str, decision: str, analyst: str, rationale: str, repository: Repository,
           *, expected_revision_id: object = CURRENT_REVISION) -> dict:
    """Record an analyst decision about the exact active version of a proposal."""
    require_text(proposal_id, "proposal_id")
    require_text(analyst, "analyst")
    require_text(rationale, "rationale")
    if decision not in ("accept", "reject"):
        raise ValidationError("decision must be accept or reject")
    connection = repository.connection
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        payload, revision_id = active_proposal(repository, proposal_id)
        check_revision(revision_id, expected_revision_id)
        if decision == "accept" and payload["classification"] == "review_required":
            raise ValidationError("Resolve the proposal's review requirements in a revised draft before acceptance")
        history = review_history(repository, proposal_id)
        relevant = [event for event in history if event["revision_id"] == revision_id]
        if relevant and all(relevant[-1][field] == value for field, value in (
            ("decision", decision), ("analyst", analyst), ("rationale", rationale),
        )):
            return relevant[-1] | {"replayed": True, "review_status": review_status(history, revision_id)}
        event_id = f"REVIEW-{uuid4().hex}"
        timestamp = datetime.now(timezone.utc).isoformat()
        connection.execute(
            """INSERT INTO review_events (review_id, proposal_id, decision, previous_status, analyst,
               rationale, reviewed_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (event_id, proposal_id, decision, review_status(history, revision_id), analyst, rationale, timestamp),
        )
        if revision_id is not None:
            connection.execute("INSERT INTO revision_review_links VALUES (?, ?)", (event_id, revision_id))
        history = review_history(repository, proposal_id)
        return history[-1] | {"replayed": False, "review_status": review_status(history, revision_id)}
