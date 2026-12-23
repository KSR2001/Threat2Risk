"""Configurable five-point ordinal cybersecurity risk scoring."""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from threat2risk._validation import Record, ValidationError, require_integer, require_text


@dataclass(frozen=True, slots=True)
class RatingBand:
    min_score: int
    max_score: int
    label: str

    def __post_init__(self) -> None:
        require_integer(self.min_score, "rating band minimum", 1, 25)
        require_integer(self.max_score, "rating band maximum", self.min_score, 25)
        require_text(self.label, "rating band label")


@dataclass(frozen=True, slots=True)
class RiskMethodology:
    ratings: tuple[RatingBand, ...]
    likelihood_criteria: Mapping[int, str]
    impact_criteria: Mapping[int, str]
    risk_appetite: str
    scoring_note: str
    scale: str = "5 x 5 ordinal matrix"
    score_formula: str = "likelihood multiplied by impact"

    def __post_init__(self) -> None:
        if self.scale != "5 x 5 ordinal matrix":
            raise ValidationError("risk_methodology.scale must be '5 x 5 ordinal matrix'")
        if self.score_formula != "likelihood multiplied by impact":
            raise ValidationError(
                "risk_methodology.score_formula must be 'likelihood multiplied by impact'"
            )
        for field in ("likelihood_criteria", "impact_criteria"):
            criteria = dict(getattr(self, field))
            if set(criteria) != set(range(1, 6)) or any(type(key) is not int for key in criteria):
                raise ValidationError(f"risk_methodology.{field} must have exactly the levels 1–5")
            for level, description in criteria.items():
                require_text(description, f"risk_methodology.{field}.{level}")
            object.__setattr__(self, field, MappingProxyType(criteria))
        bands = tuple(sorted(self.ratings, key=lambda band: band.min_score))
        next_score = 1
        for band in bands:
            if band.min_score != next_score:
                raise ValidationError(
                    "risk_methodology.ratings must cover 1–25 without gaps or overlaps"
                )
            next_score = band.max_score + 1
        if next_score != 26:
            raise ValidationError("risk_methodology.ratings must cover 1–25 without gaps or overlaps")
        if len({band.label for band in bands}) != len(bands):
            raise ValidationError("risk_methodology.ratings must have unique labels")
        object.__setattr__(self, "ratings", bands)
        require_text(self.risk_appetite, "risk_methodology.risk_appetite")
        require_text(self.scoring_note, "risk_methodology.scoring_note")


@dataclass(frozen=True, slots=True)
class Rating:
    likelihood: int
    impact: int
    score: int
    label: str


def parse_methodology(data: object) -> RiskMethodology:
    """Validate the configurable criteria and bands in a company's JSON methodology."""
    record = Record(data, "risk_methodology")
    criteria = {}
    for field in ("likelihood_criteria", "impact_criteria"):
        level_record = record.record(field)
        if set(level_record.value) != {str(level) for level in range(1, 6)}:
            raise ValidationError(f"{level_record.path} must have exactly the levels 1–5")
        criteria[field] = {level: level_record.text(str(level)) for level in range(1, 6)}
    bands = tuple(
        RatingBand(band.integer("min", 1, 25), band.integer("max", 1, 25), band.text("label"))
        for band in record.records("ratings")
    )
    return RiskMethodology(
        ratings=bands,
        likelihood_criteria=criteria["likelihood_criteria"],
        impact_criteria=criteria["impact_criteria"],
        risk_appetite=record.text("risk_appetite"),
        scoring_note=record.text("scoring_note"),
        scale=record.text("scale"),
        score_formula=record.text("score_formula"),
    )


def calculate_rating(likelihood: int, impact: int, methodology: RiskMethodology) -> Rating:
    """Multiply integer levels and resolve the result using the configured bands."""
    require_integer(likelihood, "likelihood", 1, 5)
    require_integer(impact, "impact", 1, 5)
    score = likelihood * impact
    band = next(band for band in methodology.ratings if band.min_score <= score <= band.max_score)
    return Rating(likelihood, impact, score, band.label)
