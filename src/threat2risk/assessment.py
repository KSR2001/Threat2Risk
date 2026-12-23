"""Deterministic draft risk matching, classification and evidence assessment."""

import hashlib
import json
from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from threat2risk.company import BaselineRisk, CompanyContext, ControlAssessment, Evidence, Effectiveness
from threat2risk.observations import Applicability, ThreatObservation
from threat2risk._validation import ValidationError


class Classification(StrEnum):
    NEW = "new_risk_candidate"
    UPDATE = "update_candidate"
    UNCHANGED = "unchanged"
    REVIEW = "review_required"
    NO_EXPOSURE = "no_known_exposure"
    DUPLICATE = "duplicate"


@dataclass(frozen=True, slots=True)
class EvidenceRequest:
    control_id: str | None
    owner_role: str | None
    reason: str
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Proposal:
    proposal_id: str
    assessment_id: str
    assessment_date: date
    observation: ThreatObservation
    classification: Classification
    reason: str
    risk_id: str | None
    risk_name: str
    baseline_risk: BaselineRisk | None
    asset_ids: tuple[str, ...]
    control_ids: tuple[str, ...]
    owner_role: str | None
    cited_evidence: tuple[Evidence, ...]
    control_assessments: tuple[ControlAssessment, ...]
    evidence_requests: tuple[EvidenceRequest, ...]
    review_reasons: tuple[str, ...]


def normalize(text: str) -> str:
    return " ".join(text.casefold().split())


def stable_id(prefix: str, *parts: object) -> str:
    payload = json.dumps(parts, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return f"{prefix}-{hashlib.sha256(payload.encode('utf-8')).hexdigest()}"


def _match_baseline(observation: ThreatObservation, context: CompanyContext) -> tuple[BaselineRisk | None, str | None]:
    if observation.baseline_risk_id is not None:
        return context.baseline_risks[observation.baseline_risk_id], None
    matched = tuple(
        risk for risk in context.baseline_risks.values()
        if normalize(risk.name) == normalize(observation.risk_name)
        and set(risk.asset_ids).intersection(observation.asset_ids)
    )
    if len(matched) > 1:
        return None, "Multiple baseline risks match the candidate scenario; confirm the intended association."
    return (matched[0], None) if matched else (None, None)


def assess(observation: ThreatObservation, context: CompanyContext, assessment_id: str,
           as_of: date) -> Proposal:
    """Build a draft from validated inputs without modifying the company baseline."""
    if observation.duplicate_of is not None:
        raise ValidationError("Explicit duplicate observations must be associated by the assessment service")
    baseline, ambiguity = _match_baseline(observation, context)
    if baseline is not None and observation.owner_role not in (None, baseline.owner_role):
        raise ValidationError("The proposed owner does not match the responsible baseline risk owner")
    assets = tuple(dict.fromkeys((*baseline.asset_ids, *observation.asset_ids))) if baseline else observation.asset_ids
    controls = tuple(dict.fromkeys((*baseline.control_ids, *observation.control_ids))) if baseline else observation.control_ids
    owner = baseline.owner_role if baseline else observation.owner_role
    risk_name = baseline.name if baseline else observation.risk_name
    risk_id = baseline.id if baseline else None
    if risk_id is None and assets and ambiguity is None and observation.applicability != Applicability.NO_KNOWN_EXPOSURE:
        risk_id = stable_id("R-NEW", context.company.id, context.fictional, normalize(risk_name), sorted(assets))
    cited_evidence = tuple(context.evidence[item] for item in observation.evidence_ids)
    assessments = tuple(context.assess_control(control, as_of) for control in controls)
    requests = tuple(
        EvidenceRequest(item.control_id, context.controls[item.control_id].owner_role, item.reason,
                        tuple(evidence.id for evidence in item.evidence))
        for item in assessments if item.review_required
    )
    review_reasons = []
    if observation.applicability == Applicability.NO_KNOWN_EXPOSURE:
        classification = Classification.NO_EXPOSURE
        reason = "No mapped asset was identified in the provided inventory; record the inventory limitation."
    else:
        if ambiguity:
            review_reasons.append(ambiguity)
        if observation.applicability == Applicability.UNCERTAIN:
            review_reasons.append("Technology or scenario applicability requires confirmation.")
        if observation.safety_related:
            review_reasons.append("Safety-related consequences require specialist review.")
        if observation.source.source_type in {"framework", "framework_summary", "practitioner_guidance", "attack_technique_reference"}:
            review_reasons.append("Confirm behavioral threat evidence beyond the cited guidance or reference source.")
        if not controls:
            review_reasons.append("No mapped control assessment is available; effectiveness remains unknown.")
            requests += (EvidenceRequest(None, owner, "Identify relevant safeguards and collect control evidence.", ()),)
        for item in assessments:
            if item.effectiveness == Effectiveness.UNKNOWN:
                review_reasons.append(f"Control {item.control_id} effectiveness is unknown ({item.freshness.value} evidence).")
        if observation.ratings is None:
            review_reasons.append("Document likelihood and impact estimates and rationale for all three risk perspectives.")
        if owner is None:
            review_reasons.append("Identify a responsible risk owner.")
        if observation.treatment is None:
            review_reasons.append("Document a treatment decision or proposed action and owner.")
        if review_reasons:
            classification = Classification.REVIEW
            reason = "Review unresolved assessment requirements before adopting a risk change."
        elif baseline is None:
            classification = Classification.NEW
            reason = "The applicable scenario has no matching baseline risk."
        else:
            ratings = observation.ratings
            changed = (
                ratings.inherent.rating != baseline.inherent_rating
                or ratings.current.rating != baseline.current_rating
                or ratings.target.rating != baseline.target_rating
                or set(assets) != set(baseline.asset_ids)
                or set(controls) != set(baseline.control_ids)
            )
            classification = Classification.UPDATE if changed else Classification.UNCHANGED
            reason = ("The draft changes baseline rating inputs or linked scope." if changed else
                      "The draft retains baseline rating inputs and linked scope; evidence and rationale are recorded.")
    return Proposal(
        stable_id("PROP", assessment_id, observation.id), assessment_id, as_of, observation, classification,
        reason, risk_id, risk_name, baseline, assets, controls, owner, cited_evidence, assessments, requests,
        tuple(review_reasons),
    )
