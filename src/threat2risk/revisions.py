"""Append-only analyst rating and rationale revisions of canonical draft proposals."""

import json
from dataclasses import asdict
from datetime import date, datetime, timezone
from uuid import uuid4

from threat2risk._validation import ValidationError, require_text
from threat2risk.assessment import assess, Classification
from threat2risk.company import parse_company
from threat2risk.observations import validate_observation
from threat2risk.persistence import Repository

# Callers that have an interactive form pass the exact revision ID (including None).
CURRENT_REVISION = object()


def revision_history(repository: Repository, proposal_id: str) -> list[dict]:
    rows = repository.connection.execute(
        "SELECT * FROM proposal_revisions WHERE proposal_id = ? ORDER BY sequence", (proposal_id,),
    )
    results = []
    for row in rows:
        record = dict(row)
        record["payload"] = json.loads(record.pop("payload_json"))
        results.append(record)
    return results


def active_proposal(repository: Repository, proposal_id: str) -> tuple[dict, str | None]:
    row = repository.connection.execute(
        "SELECT payload_json FROM risk_proposals WHERE proposal_id = ?", (proposal_id,),
    ).fetchone()
    if row is None:
        raise ValidationError("Unknown proposal ID")
    latest = repository.connection.execute(
        "SELECT revision_id, payload_json FROM proposal_revisions WHERE proposal_id = ? ORDER BY sequence DESC LIMIT 1",
        (proposal_id,),
    ).fetchone()
    if latest is not None:
        return json.loads(latest["payload_json"]), latest["revision_id"]
    return json.loads(row["payload_json"]), None


def check_revision(current: str | None, expected: object) -> None:
    if expected is not CURRENT_REVISION and expected != current:
        raise ValidationError("A newer proposal revision exists. Reload the selected proposal before saving.")


def revise(proposal_id: str, ratings: dict, analyst: str, rationale: str, repository: Repository,
           *, expected_revision_id: object = CURRENT_REVISION) -> dict:
    """Revalidate rating edits against the original snapshot and append a pending revision."""
    require_text(proposal_id, "proposal_id")
    require_text(analyst, "analyst")
    require_text(rationale, "rationale")
    if not isinstance(ratings, dict):
        raise ValidationError("ratings must contain all three rating estimates")
    connection = repository.connection
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        current, previous_id = active_proposal(repository, proposal_id)
        check_revision(previous_id, expected_revision_id)
        if current["classification"] == Classification.NO_EXPOSURE or not current["asset_ids"]:
            raise ValidationError("Rating revisions require a mapped risk and asset scope")
        run = connection.execute(
            "SELECT context_json, assessment_date FROM assessment_runs WHERE assessment_id = ?",
            (current["assessment_id"],),
        ).fetchone()
        context = parse_company(json.loads(run["context_json"]))
        as_of = date.fromisoformat(run["assessment_date"])
        raw_observation = current["observation"] | {"ratings": ratings}
        observation = validate_observation(raw_observation, context, repository, as_of)
        draft = assess(observation, context, current["assessment_id"], as_of)
        payload_json = json.dumps(asdict(draft), ensure_ascii=False, sort_keys=True, default=date.isoformat)
        payload = json.loads(payload_json)
        if payload["observation"]["ratings"] == current["observation"]["ratings"]:
            raise ValidationError("Change at least one rating level or rating rationale before saving a revision")
        revision_id = f"REV-{uuid4().hex}"
        timestamp = datetime.now(timezone.utc).isoformat()
        connection.execute(
            """INSERT INTO proposal_revisions (revision_id, proposal_id, previous_revision_id, analyst,
               rationale, revised_at, payload_json) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (revision_id, proposal_id, previous_id, analyst, rationale, timestamp, payload_json),
        )
    return {"revision_id": revision_id, "previous_revision_id": previous_id,
            "proposal_id": proposal_id, "classification": payload["classification"], "review_status": "pending"}
