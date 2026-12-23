"""Transactional assessment imports, duplicate associations and reviewed register projection."""

import hashlib
import json
from dataclasses import asdict
from datetime import date
from pathlib import Path

from threat2risk._validation import Record, ValidationError, load_json_input, require_text
from threat2risk.assessment import Classification, assess, normalize, stable_id
from threat2risk.company import CompanyContext
from threat2risk.observations import ThreatObservation, validate_observation
from threat2risk.persistence import Repository
from threat2risk.review import review_history, review_status
from threat2risk.revisions import active_proposal, revision_history


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=date.isoformat)


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_assessment_input(path: str | Path) -> object:
    return load_json_input(path, "assessment")


def _company_snapshot(context: CompanyContext) -> dict:
    methodology = context.methodology
    return {
        "dataset_version": context.dataset_version, "fictional": context.fictional,
        "description": context.description, "company": asdict(context.company),
        "risk_methodology": {
            "scale": methodology.scale, "score_formula": methodology.score_formula,
            "ratings": [{"min": band.min_score, "max": band.max_score, "label": band.label}
                        for band in methodology.ratings],
            "likelihood_criteria": dict(methodology.likelihood_criteria),
            "impact_criteria": dict(methodology.impact_criteria),
            "risk_appetite": methodology.risk_appetite, "scoring_note": methodology.scoring_note,
        },
        "assets": [asdict(context.assets[key]) for key in sorted(context.assets)],
        "controls": [asdict(context.controls[key]) for key in sorted(context.controls)],
        "evidence": [asdict(context.evidence[key]) for key in sorted(context.evidence)],
        "baseline_risks": [asdict(context.baseline_risks[key]) for key in sorted(context.baseline_risks)],
    }


def _observation_identity(observation: ThreatObservation) -> str:
    source = observation.source
    return stable_id("OBS", source.document_id, source.fingerprint, source.page, source.section,
                     normalize(observation.behavior), normalize(observation.affected_technology),
                     sorted(observation.asset_ids), normalize(observation.risk_name), observation.baseline_risk_id)


def _observation_row(repository: Repository, assessment_id: str, observation_id: str):
    return repository.connection.execute(
        "SELECT * FROM assessment_observations WHERE assessment_id = ? AND observation_id = ?",
        (assessment_id, observation_id),
    ).fetchone()


def _canonical_duplicate(repository: Repository, assessment_id: str, observation: ThreatObservation,
                         identity: str):
    if observation.duplicate_of is None:
        return repository.connection.execute(
            """SELECT * FROM assessment_observations WHERE assessment_id = ?
               AND identity_key = ? AND duplicate_of IS NULL""", (assessment_id, identity),
        ).fetchone()
    row = _observation_row(repository, assessment_id, observation.duplicate_of)
    if row is None:
        raise ValidationError("duplicate_of must identify an earlier observation in the same assessment")
    if row["duplicate_of"] is not None:
        row = _observation_row(repository, assessment_id, row["duplicate_of"])
    original = json.loads(row["payload_json"])
    if (
        original["source"]["document_id"] != observation.source.document_id
        or original["source"]["fingerprint"] != observation.source.fingerprint
        or set(original["asset_ids"]) != set(observation.asset_ids)
        or set(original["control_ids"]) != set(observation.control_ids)
        or set(original["evidence_ids"]) != set(observation.evidence_ids)
        or original["applicability"] != observation.applicability
        or normalize(original["risk_name"]) != normalize(observation.risk_name)
        or original["baseline_risk_id"] != observation.baseline_risk_id
        or (observation.ratings is not None and original["ratings"] != asdict(observation.ratings))
        or (observation.treatment is not None and original["treatment"] != asdict(observation.treatment))
    ):
        raise ValidationError("Explicit duplicate must refer to the same source version, risk and mapped scope")
    return row


def _import_result(repository: Repository, row, replayed: bool) -> dict:
    payload, revision_id = active_proposal(repository, row["proposal_id"])
    baseline = payload["baseline_risk"]
    return {
        "observation_id": row["observation_id"], "proposal_id": row["proposal_id"],
        "classification": Classification.DUPLICATE if row["duplicate_of"] else payload["classification"],
        "canonical_classification": payload["classification"], "risk_id": payload["risk_id"],
        "active_revision_id": revision_id,
        "baseline_risk_id": baseline["id"] if baseline else None,
        "duplicate_of": row["duplicate_of"], "replayed": replayed,
        "reason": "Linked to the existing proposal for the repeated observation." if row["duplicate_of"] else payload["reason"],
        "review_status": review_status(review_history(repository, row["proposal_id"]), revision_id),
    }


def import_assessment(data: object, context: CompanyContext, repository: Repository) -> dict:
    """Validate and persist a complete batch atomically, associating repeated observations."""
    record = Record(data, "assessment")
    assessment_id = record.text("assessment_id")
    if record.text("company_id") != context.company.id or record.text("dataset_version") != context.dataset_version:
        raise ValidationError("Assessment company ID or dataset version does not match the loaded context")
    as_of = record.date("assessment_date")
    if as_of < context.company.baseline_date:
        raise ValidationError("assessment_date must be on or after the baseline date")
    observations = record.records("observations")
    if not observations:
        raise ValidationError("Assessment must contain at least one observation")
    snapshot = _json(_company_snapshot(context))
    snapshot_fingerprint = _fingerprint(snapshot)
    connection = repository.connection
    results = []
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute("SELECT * FROM assessment_runs WHERE assessment_id = ?",
                                      (assessment_id,)).fetchone()
        if existing is None:
            connection.execute(
                "INSERT INTO assessment_runs VALUES (?, ?, ?, ?, ?)",
                (assessment_id, context.company.id, snapshot_fingerprint, as_of.isoformat(), snapshot),
            )
        elif existing["company_fingerprint"] != snapshot_fingerprint or existing["assessment_date"] != as_of.isoformat():
            raise ValidationError("Assessment ID already identifies a different company snapshot or date")
        for item in observations:
            observation = validate_observation(item.value, context, repository, as_of)
            payload = _json(asdict(observation))
            content_fingerprint = _fingerprint(payload)
            previous = _observation_row(repository, assessment_id, observation.id)
            if previous is not None:
                if previous["content_fingerprint"] != content_fingerprint:
                    raise ValidationError("Observation ID already identifies different input; use a new observation or assessment ID")
                results.append(_import_result(repository, previous, True))
                continue
            identity = _observation_identity(observation)
            canonical = _canonical_duplicate(repository, assessment_id, observation, identity)
            duplicate_of = None
            if canonical is not None:
                proposal_id = canonical["proposal_id"]
                duplicate_of = canonical["observation_id"]
            else:
                proposal = assess(observation, context, assessment_id, as_of)
                proposal_id = proposal.proposal_id
                connection.execute(
                    "INSERT INTO risk_proposals VALUES (?, ?, ?, ?, ?, ?)",
                    (proposal_id, assessment_id, observation.id, proposal.risk_id, proposal.classification,
                     _json(asdict(proposal))),
                )
            connection.execute(
                "INSERT INTO assessment_observations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (assessment_id, observation.id, observation.source.document_id, content_fingerprint,
                 identity, payload, proposal_id, duplicate_of),
            )
            results.append(_import_result(repository, _observation_row(repository, assessment_id, observation.id), False))
    return {"assessment_id": assessment_id, "results": results}


def list_assessments(repository: Repository) -> tuple[dict, ...]:
    rows = repository.connection.execute(
        "SELECT assessment_id, company_id, company_fingerprint, assessment_date FROM assessment_runs ORDER BY assessment_date, assessment_id"
    )
    return tuple(dict(row) for row in rows)


def _reviewed_register(baseline: list[dict], proposals: list[dict]) -> list[dict]:
    reviewed = {risk["id"]: risk | {"reviewed_proposal_id": None, "reviewed_revision_id": None}
                for risk in baseline}
    accepted = []
    for proposal in proposals:
        versions = {None: proposal["original_draft"]}
        versions.update({item["revision_id"]: item["payload"] for item in proposal["revision_history"]})
        latest = {event["revision_id"]: event for event in proposal["review_history"]}
        for revision_id, event in latest.items():
            payload = versions[revision_id]
            if event["decision"] == "accept" and payload["risk_id"]:
                accepted.append((event["sequence"], revision_id, payload))
    for _, revision_id, proposal in sorted(accepted, key=lambda item: item[0]):
        observation = proposal["observation"]
        ratings = observation["ratings"]
        current = reviewed.get(proposal["risk_id"], {})
        reviewed[proposal["risk_id"]] = current | {
            "id": proposal["risk_id"], "name": proposal["risk_name"],
            "asset_ids": proposal["asset_ids"], "control_ids": proposal["control_ids"],
            "owner_role": proposal["owner_role"],
            "inherent_rating": ratings["inherent"]["rating"], "current_rating": ratings["current"]["rating"],
            "target_rating": ratings["target"]["rating"],
            "assessment_rationale": {key: value["rationale"] for key, value in ratings.items()},
            "treatment": observation["treatment"], "reviewed_proposal_id": proposal["proposal_id"],
            "reviewed_revision_id": revision_id,
        }
    return list(reviewed.values())


def compare_assessment(repository: Repository, assessment_id: str) -> dict:
    """Return the immutable assessment snapshot, proposal history and accepted register view."""
    require_text(assessment_id, "assessment_id")
    connection = repository.connection
    # Keep one read snapshot across the proposal, review and observation queries.
    with connection:
        connection.execute("BEGIN")
        run = connection.execute("SELECT * FROM assessment_runs WHERE assessment_id = ?",
                                 (assessment_id,)).fetchone()
        if run is None:
            raise ValidationError("Unknown assessment ID")
        context = json.loads(run["context_json"])
        rows = connection.execute(
            "SELECT * FROM risk_proposals WHERE assessment_id = ? ORDER BY rowid", (assessment_id,),
        ).fetchall()
        proposals = []
        for row in rows:
            history = review_history(repository, row["proposal_id"])
            payload, revision_id = active_proposal(repository, row["proposal_id"])
            revisions = revision_history(repository, row["proposal_id"])
            proposals.append(payload | {"review_status": review_status(history, revision_id),
                                        "review_history": history, "active_revision_id": revision_id,
                                        "original_draft": json.loads(row["payload_json"]),
                                        "revision_history": revisions})
        observation_rows = connection.execute(
            "SELECT * FROM assessment_observations WHERE assessment_id = ? ORDER BY rowid", (assessment_id,),
        ).fetchall()
        observations = [
            _import_result(repository, row, False) | {"observation": json.loads(row["payload_json"])}
            for row in observation_rows
        ]
        baseline = context["baseline_risks"]
        return {
            "assessment_id": assessment_id, "company_id": run["company_id"],
            "company_fingerprint": run["company_fingerprint"], "fictional": context["fictional"],
            "baseline_date": context["company"]["baseline_date"], "assessment_date": run["assessment_date"],
            "company_context": context, "baseline_risks": baseline, "observations": observations,
            "proposals": proposals, "reviewed_register": _reviewed_register(baseline, proposals),
        }
