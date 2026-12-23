"""Validate evidence-linked, analyst-authored threat observations."""

import re
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from urllib.parse import urlparse

from threat2risk._validation import Record, ValidationError, require_text
from threat2risk.company import CompanyContext
from threat2risk.persistence import Repository
from threat2risk.retrieval import Excerpt, verify_source
from threat2risk.risk import Rating, RiskMethodology, calculate_rating


class Applicability(StrEnum):
    APPLICABLE = "applicable"
    UNCERTAIN = "uncertain"
    NO_KNOWN_EXPOSURE = "no_known_exposure"


@dataclass(frozen=True, slots=True)
class RatingEstimate:
    rating: Rating
    rationale: str


@dataclass(frozen=True, slots=True)
class ProposedRatings:
    inherent: RatingEstimate
    current: RatingEstimate
    target: RatingEstimate


@dataclass(frozen=True, slots=True)
class Treatment:
    option: str
    action: str
    owner_role: str


@dataclass(frozen=True, slots=True)
class TechniqueReference:
    technique_id: str
    source: Excerpt
    rationale: str


@dataclass(frozen=True, slots=True)
class ThreatObservation:
    id: str
    source: Excerpt
    behavior: str
    affected_technology: str
    risk_name: str
    asset_ids: tuple[str, ...]
    control_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    applicability: Applicability
    mapping_rationale: str
    business_consequence: str
    assumptions: tuple[str, ...]
    uncertainties: tuple[str, ...]
    safety_related: bool
    baseline_risk_id: str | None
    owner_role: str | None
    ratings: ProposedRatings | None
    treatment: Treatment | None
    attack_techniques: tuple[TechniqueReference, ...]
    duplicate_of: str | None


def _optional_text(record: Record, field: str) -> str | None:
    value = record.value.get(field)
    return require_text(value, record.field(field)) if value is not None else None


def _source_reference(record: Record, repository: Repository, as_of: date) -> Excerpt:
    citation = verify_source(
        repository, record.text("document_id"), page=record.value.get("page"),
        section=record.value.get("section"), excerpt=record.text("excerpt"),
    )
    fingerprint = _optional_text(record, "fingerprint")
    if fingerprint is not None and fingerprint != citation.fingerprint:
        raise ValidationError(f"{record.path}.fingerprint does not match the indexed source")
    if citation.published_on is not None and citation.published_on > as_of.isoformat():
        raise ValidationError(f"{record.path} was published after the assessment date")
    return citation


def _technique_reference(record: Record, repository: Repository, as_of: date) -> TechniqueReference:
    technique_id = record.text("technique_id")
    if re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", technique_id) is None:
        raise ValidationError(f"{record.field('technique_id')} is not an ATT&CK technique ID")
    citation = _source_reference(record.record("source"), repository, as_of)
    try:
        url = urlparse(citation.source_url or "")
    except ValueError:
        raise ValidationError("ATT&CK reference has an invalid source URL") from None
    expected_path = "/techniques/" + technique_id.replace(".", "/")
    if (
        citation.source_type != "attack_technique_reference"
        or citation.section != technique_id
        or not citation.version
        or url.scheme != "https"
        or url.netloc != "attack.mitre.org"
        or url.path.rstrip("/") != expected_path
    ):
        raise ValidationError("ATT&CK reference requires a versioned technique record with its official locator")
    return TechniqueReference(technique_id, citation, record.text("rationale"))


def parse_ratings(data: object, methodology: RiskMethodology) -> ProposedRatings:
    record = Record(data, "ratings")
    estimates = {}
    for perspective in ("inherent", "current", "target"):
        values = record.record(perspective)
        estimates[perspective] = RatingEstimate(
            calculate_rating(values.integer("likelihood", 1, 5), values.integer("impact", 1, 5), methodology),
            values.text("rationale"),
        )
    return ProposedRatings(**estimates)


def _treatment(data: object) -> Treatment:
    record = Record(data, "treatment")
    option = record.text("option")
    if option not in {"reduce", "avoid", "transfer", "accept"}:
        raise ValidationError("treatment.option must be reduce, avoid, transfer or accept")
    return Treatment(option, record.text("action"), record.text("owner_role"))


def validate_observation(data: object, context: CompanyContext, repository: Repository,
                         as_of: date | None = None) -> ThreatObservation:
    """Resolve citations and organization references, retaining explicit analyst judgment."""
    if as_of is None:
        as_of = context.company.assessment_date
    if type(as_of) is not date or as_of < context.company.baseline_date:
        raise ValidationError("assessment date must be on or after the baseline date")
    record = Record(data, "observation")
    citation = _source_reference(record.record("source"), repository, as_of)
    try:
        applicability = Applicability(record.text("applicability"))
    except ValueError:
        raise ValidationError("applicability must be applicable, uncertain or no_known_exposure") from None
    asset_ids = record.references("asset_ids", allow_empty=True)
    control_ids = record.references("control_ids", allow_empty=True)
    evidence_ids = record.references("evidence_ids", allow_empty=True)
    for field, identifiers, inventory in (
        ("asset_ids", asset_ids, context.assets), ("control_ids", control_ids, context.controls),
        ("evidence_ids", evidence_ids, context.evidence),
    ):
        if any(identifier not in inventory for identifier in identifiers):
            raise ValidationError(f"observation.{field} contains an unknown company ID")
    for control_id in control_ids:
        if not set(asset_ids).intersection(context.controls[control_id].asset_ids):
            raise ValidationError("A cited control does not apply to any mapped asset")
    for evidence_id in evidence_ids:
        evidence = context.evidence[evidence_id]
        if evidence.control_id not in control_ids:
            raise ValidationError("A cited evidence record does not belong to a mapped control")
        if evidence.collected_on > as_of:
            raise ValidationError("A cited evidence record was collected after the assessment date")
    baseline_risk_id = _optional_text(record, "baseline_risk_id")
    if baseline_risk_id is not None:
        if baseline_risk_id not in context.baseline_risks:
            raise ValidationError("baseline_risk_id does not identify a baseline risk")
        if not set(asset_ids).intersection(context.baseline_risks[baseline_risk_id].asset_ids):
            raise ValidationError("The referenced baseline risk has no mapped asset in common")
    ratings = (parse_ratings(record.value["ratings"], context.methodology)
               if record.value.get("ratings") is not None else None)
    treatment = _treatment(record.value["treatment"]) if record.value.get("treatment") is not None else None
    uncertainties = record.texts("uncertainties")
    if applicability == Applicability.UNCERTAIN and not uncertainties:
        raise ValidationError("Uncertain applicability requires an explicit uncertainty")
    if applicability == Applicability.APPLICABLE and not asset_ids:
        raise ValidationError("Applicable observations require at least one mapped asset")
    if applicability == Applicability.NO_KNOWN_EXPOSURE and asset_ids:
        raise ValidationError("no_known_exposure requires an empty mapped asset list")
    if not asset_ids and (ratings is not None or treatment is not None):
        raise ValidationError("Ratings and treatment require a mapped asset")
    if "attack_techniques" in record.value:
        techniques = tuple(_technique_reference(item, repository, as_of)
                           for item in record.records("attack_techniques"))
    else:
        techniques = ()
    if len({item.technique_id for item in techniques}) != len(techniques):
        raise ValidationError("attack_techniques contains duplicate technique IDs")
    duplicate_of = _optional_text(record, "duplicate_of")
    observation_id = record.text("id")
    if duplicate_of == observation_id:
        raise ValidationError("An observation cannot duplicate itself")
    return ThreatObservation(
        id=observation_id, source=citation, behavior=record.text("behavior"),
        affected_technology=record.text("affected_technology"), risk_name=record.text("risk_name"),
        asset_ids=asset_ids, control_ids=control_ids, evidence_ids=evidence_ids, applicability=applicability,
        mapping_rationale=record.text("mapping_rationale"), business_consequence=record.text("business_consequence"),
        assumptions=record.texts("assumptions"), uncertainties=uncertainties, safety_related=record.boolean("safety_related"),
        baseline_risk_id=baseline_risk_id, owner_role=_optional_text(record, "owner_role"), ratings=ratings,
        treatment=treatment, attack_techniques=techniques, duplicate_of=duplicate_of,
    )
