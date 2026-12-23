"""Validated company inventory, control evidence and immutable baseline risks."""

import json
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Iterable, Mapping, Protocol, TypeVar

from threat2risk._validation import Record, ValidationError, require_text
from threat2risk.risk import Rating, RiskMethodology, calculate_rating, parse_methodology


@dataclass(frozen=True, slots=True)
class Site:
    id: str
    name: str
    employees: int


@dataclass(frozen=True, slots=True)
class CompanyProfile:
    id: str
    name: str
    industry: str
    country: str
    employees: int
    annual_revenue_eur: int
    products: tuple[str, ...]
    sites: tuple[Site, ...]
    business_priorities: tuple[str, ...]
    baseline_date: date
    assessment_date: date


@dataclass(frozen=True, slots=True)
class Asset:
    id: str
    name: str
    type: str
    owner_role: str
    business_process: str
    criticality: int
    data_classification: str
    exposure: str
    dependencies: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Control:
    id: str
    name: str
    owner_role: str
    asset_ids: tuple[str, ...]
    criteria: str


class Effectiveness(StrEnum):
    EFFECTIVE = "effective"
    PARTIAL = "partial"
    INEFFECTIVE = "ineffective"
    UNKNOWN = "unknown"


class Freshness(StrEnum):
    CURRENT = "current"
    STALE = "stale"
    MISSING = "missing"
    NOT_YET_COLLECTED = "not_yet_collected"


def _check_as_of(as_of: date) -> None:
    if type(as_of) is not date:
        raise ValidationError("as_of must be a calendar date")


@dataclass(frozen=True, slots=True)
class Evidence:
    id: str
    control_id: str
    collected_on: date
    valid_until: date
    status: Effectiveness
    observation: str

    def freshness(self, as_of: date) -> Freshness:
        _check_as_of(as_of)
        if as_of < self.collected_on:
            return Freshness.NOT_YET_COLLECTED
        if as_of > self.valid_until:
            return Freshness.STALE
        return Freshness.CURRENT


@dataclass(frozen=True, slots=True)
class BaselineRisk:
    id: str
    name: str
    asset_ids: tuple[str, ...]
    control_ids: tuple[str, ...]
    owner_role: str
    inherent_rating: Rating
    current_rating: Rating
    target_rating: Rating
    baseline_rationale: str


@dataclass(frozen=True, slots=True)
class ControlAssessment:
    control_id: str
    as_of: date
    evidence: tuple[Evidence, ...]
    freshness: Freshness
    effectiveness: Effectiveness
    reason: str

    @property
    def review_required(self) -> bool:
        return self.effectiveness != Effectiveness.EFFECTIVE


@dataclass(frozen=True, slots=True)
class BaselineRiskInspection:
    risk: BaselineRisk
    baseline_date: date
    evidence_as_of: date
    control_assessments: tuple[ControlAssessment, ...]

    @property
    def evidence_review_required(self) -> bool:
        return not self.control_assessments or any(
            assessment.review_required for assessment in self.control_assessments
        )


@dataclass(frozen=True, slots=True)
class CompanyContext:
    dataset_version: str
    fictional: bool
    description: str
    company: CompanyProfile
    methodology: RiskMethodology
    assets: Mapping[str, Asset]
    controls: Mapping[str, Control]
    evidence: Mapping[str, Evidence]
    baseline_risks: Mapping[str, BaselineRisk]

    def controls_for_asset(self, asset_id: str) -> tuple[Control, ...]:
        require_text(asset_id, "asset_id")
        if asset_id not in self.assets:
            raise ValidationError("asset_id does not identify a loaded asset")
        return tuple(control for control in self.controls.values() if asset_id in control.asset_ids)

    def evidence_for_control(self, control_id: str) -> tuple[Evidence, ...]:
        """Return the complete evidence history in collection-date and ID order."""
        require_text(control_id, "control_id")
        if control_id not in self.controls:
            raise ValidationError("control_id does not identify a loaded control")
        records = (item for item in self.evidence.values() if item.control_id == control_id)
        return tuple(sorted(records, key=lambda item: (item.collected_on, item.id)))

    def assess_control(self, control_id: str, as_of: date | None = None) -> ControlAssessment:
        """Derive effectiveness from the latest evidence collected by the selected date."""
        if as_of is None:
            as_of = self.company.assessment_date
        _check_as_of(as_of)
        available = tuple(
            item for item in self.evidence_for_control(control_id) if item.collected_on <= as_of
        )
        if not available:
            return ControlAssessment(
                control_id, as_of, (), Freshness.MISSING, Effectiveness.UNKNOWN,
                "No evidence was collected on or before the assessment date.",
            )

        latest_date = available[-1].collected_on
        latest = tuple(item for item in available if item.collected_on == latest_date)
        if any(item.freshness(as_of) == Freshness.STALE for item in latest):
            return ControlAssessment(
                control_id, as_of, latest, Freshness.STALE, Effectiveness.UNKNOWN,
                "Latest evidence includes expired records. Current effectiveness is unknown.",
            )

        statuses = {item.status for item in latest}
        if len(statuses) != 1:
            return ControlAssessment(
                control_id, as_of, latest, Freshness.CURRENT, Effectiveness.UNKNOWN,
                "Latest evidence records disagree about control effectiveness.",
            )

        status = latest[0].status
        return ControlAssessment(
            control_id, as_of, latest, Freshness.CURRENT, status,
            f"Latest current evidence records the control status as {status.value}.",
        )

    def inspect_baseline(self, as_of: date | None = None) -> tuple[BaselineRiskInspection, ...]:
        """Inspect original dated ratings alongside evidence at a chosen point in time."""
        if as_of is None:
            as_of = self.company.baseline_date
        _check_as_of(as_of)
        return tuple(
            BaselineRiskInspection(
                risk=risk,
                baseline_date=self.company.baseline_date,
                evidence_as_of=as_of,
                control_assessments=tuple(
                    self.assess_control(control_id, as_of) for control_id in risk.control_ids
                ),
            )
            for risk in self.baseline_risks.values()
        )


class _Identified(Protocol):
    @property
    def id(self) -> str: ...


_T = TypeVar("_T", bound=_Identified)


def _index(records: Iterable[_T], path: str) -> Mapping[str, _T]:
    indexed = {}
    for position, record in enumerate(records):
        if record.id in indexed:
            raise ValidationError(f"{path}[{position}].id duplicates an existing ID")
        indexed[record.id] = record
    return MappingProxyType(indexed)


def _check_references(references: Iterable[str], records: Mapping[str, _Identified], path: str) -> None:
    if any(identifier not in records for identifier in references):
        raise ValidationError(f"{path} contains an unknown ID")


def _parse_profile(record: Record) -> CompanyProfile:
    sites = tuple(
        Site(site.text("id"), site.text("name"), site.integer("employees", 0))
        for site in record.records("sites")
    )
    _index(sites, record.field("sites"))
    profile = CompanyProfile(
        id=record.text("id"),
        name=record.text("name"),
        industry=record.text("industry"),
        country=record.text("country"),
        employees=record.integer("employees", 0),
        annual_revenue_eur=record.integer("annual_revenue_eur", 0),
        products=record.texts("products"),
        sites=sites,
        business_priorities=record.texts("business_priorities"),
        baseline_date=record.date("baseline_date"),
        assessment_date=record.date("assessment_date"),
    )
    if sum(site.employees for site in sites) != profile.employees:
        raise ValidationError("company.sites employee counts must sum to company.employees")
    if profile.baseline_date > profile.assessment_date:
        raise ValidationError("company.baseline_date must be on or before company.assessment_date")
    return profile


def _parse_asset(record: Record) -> Asset:
    return Asset(
        id=record.text("id"),
        name=record.text("name"),
        type=record.text("type"),
        owner_role=record.text("owner_role"),
        business_process=record.text("business_process"),
        criticality=record.integer("criticality", 1, 5),
        data_classification=record.text("data_classification"),
        exposure=record.text("exposure"),
        dependencies=record.references("dependencies", allow_empty=True),
    )


def _parse_control(record: Record) -> Control:
    return Control(
        id=record.text("id"),
        name=record.text("name"),
        owner_role=record.text("owner_role"),
        asset_ids=record.references("asset_ids"),
        criteria=record.text("criteria"),
    )


def _parse_evidence(record: Record) -> Evidence:
    status_text = record.text("status")
    try:
        status = Effectiveness(status_text)
    except ValueError:
        raise ValidationError(
            f"{record.field('status')} must be effective, partial, ineffective or unknown"
        ) from None
    evidence = Evidence(
        id=record.text("id"),
        control_id=record.text("control_id"),
        collected_on=record.date("collected_on"),
        valid_until=record.date("valid_until"),
        status=status,
        observation=record.text("observation"),
    )
    if evidence.collected_on > evidence.valid_until:
        raise ValidationError(f"{record.field('valid_until')} must be on or after collected_on")
    return evidence


def _parse_baseline_risk(record: Record, methodology: RiskMethodology) -> BaselineRisk:
    ratings = {}
    for field in ("inherent_rating", "current_rating", "target_rating"):
        rating = record.record(field)
        ratings[field] = calculate_rating(
            rating.integer("likelihood", 1, 5), rating.integer("impact", 1, 5), methodology
        )
    return BaselineRisk(
        id=record.text("id"),
        name=record.text("name"),
        asset_ids=record.references("asset_ids"),
        control_ids=record.references("control_ids", allow_empty=True),
        owner_role=record.text("owner_role"),
        inherent_rating=ratings["inherent_rating"],
        current_rating=ratings["current_rating"],
        target_rating=ratings["target_rating"],
        baseline_rationale=record.text("baseline_rationale"),
    )


def parse_company(data: object) -> CompanyContext:
    """Validate decoded company JSON and build read-only, ID-indexed domain records."""
    record = Record(data, "dataset")
    company = _parse_profile(record.record("company"))
    methodology = parse_methodology(record.value.get("risk_methodology"))
    assets = _index((_parse_asset(item) for item in record.records("assets")), "assets")
    controls = _index((_parse_control(item) for item in record.records("controls")), "controls")
    evidence = _index((_parse_evidence(item) for item in record.records("evidence")), "evidence")
    risks = _index(
        (_parse_baseline_risk(item, methodology) for item in record.records("baseline_risks")),
        "baseline_risks",
    )

    for position, asset in enumerate(assets.values()):
        path = f"assets[{position}].dependencies"
        _check_references(asset.dependencies, assets, path)
        if asset.id in asset.dependencies:
            raise ValidationError(f"{path} must not reference the asset itself")
    for position, control in enumerate(controls.values()):
        _check_references(control.asset_ids, assets, f"controls[{position}].asset_ids")
    for position, item in enumerate(evidence.values()):
        _check_references((item.control_id,), controls, f"evidence[{position}].control_id")
    for position, risk in enumerate(risks.values()):
        path = f"baseline_risks[{position}]"
        _check_references(risk.asset_ids, assets, f"{path}.asset_ids")
        _check_references(risk.control_ids, controls, f"{path}.control_ids")
        for control_id in risk.control_ids:
            if not set(risk.asset_ids).intersection(controls[control_id].asset_ids):
                raise ValidationError(
                    f"{path}.control_ids contains a control unrelated to the risk assets"
                )

    return CompanyContext(
        dataset_version=record.text("dataset_version"),
        fictional=record.boolean("fictional"),
        description=record.text("description"),
        company=company,
        methodology=methodology,
        assets=assets,
        controls=controls,
        evidence=evidence,
        baseline_risks=risks,
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("Company JSON contains duplicate object fields")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValidationError("Company JSON contains a non-standard numeric constant")


def load_company(path: str | Path) -> CompanyContext:
    """Load a UTF-8 company JSON file and validate it without modifying the input."""
    try:
        with Path(path).open(encoding="utf-8") as source:
            data = json.load(source, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (OSError, UnicodeError):
        raise ValidationError("Could not read the company JSON file") from None
    except json.JSONDecodeError as error:
        raise ValidationError(
            f"Invalid company JSON at line {error.lineno}, column {error.colno}"
        ) from None
    return parse_company(data)
