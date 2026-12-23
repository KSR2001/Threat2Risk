"""Shared validation for structured assessment inputs."""

import json
from datetime import date
from pathlib import Path
from typing import Any


class ValidationError(ValueError):
    """A structured input failed validation."""


def load_json_input(path: str | Path, kind: str) -> object:
    """Read structured input with strict JSON parsing and sanitized diagnostics."""
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValidationError(f"{kind.capitalize()} input contains duplicate object fields")
            result[key] = value
        return result

    def reject_constant(_value: str) -> None:
        raise ValidationError(f"{kind.capitalize()} input contains a non-standard numeric constant")

    try:
        with Path(path).expanduser().open(encoding="utf-8") as source:
            return json.load(source, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (OSError, UnicodeError):
        raise ValidationError(f"Could not read the {kind} JSON file") from None
    except (json.JSONDecodeError, RecursionError):
        raise ValidationError(f"{kind.capitalize()} input is not valid JSON") from None


def require_text(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{path} must be a non-empty string")
    return value


def require_integer(value: Any, path: str, minimum: int, maximum: int | None = None) -> int:
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        bounds = f"between {minimum} and {maximum}" if maximum is not None else f"at least {minimum}"
        raise ValidationError(f"{path} must be an integer {bounds}")
    return value


def require_date(value: Any, path: str) -> date:
    """Read an ISO calendar date without accepting compact or week-date formats."""
    text = require_text(value, path)
    try:
        parsed = date.fromisoformat(text)
    except ValueError:
        raise ValidationError(f"{path} must be an ISO date (YYYY-MM-DD)") from None
    if parsed.isoformat() != text:
        raise ValidationError(f"{path} must be an ISO date (YYYY-MM-DD)")
    return parsed


class Record:
    """Read required JSON fields with errors pointing to their position in the input."""

    def __init__(self, value: Any, path: str):
        if not isinstance(value, dict):
            raise ValidationError(f"{path} must be an object")
        self.value = value
        self.path = path

    def field(self, name: str) -> str:
        return f"{self.path}.{name}"

    def text(self, name: str) -> str:
        return require_text(self.value.get(name), self.field(name))

    def integer(self, name: str, minimum: int, maximum: int | None = None) -> int:
        return require_integer(self.value.get(name), self.field(name), minimum, maximum)

    def boolean(self, name: str) -> bool:
        value = self.value.get(name)
        if type(value) is not bool:
            raise ValidationError(f"{self.field(name)} must be a boolean")
        return value

    def date(self, name: str) -> date:
        return require_date(self.value.get(name), self.field(name))

    def record(self, name: str) -> "Record":
        return Record(self.value.get(name), self.field(name))

    def _array(self, name: str) -> list:
        value = self.value.get(name)
        if not isinstance(value, list):
            raise ValidationError(f"{self.field(name)} must be an array")
        return value

    def records(self, name: str) -> tuple["Record", ...]:
        return tuple(Record(item, f"{self.field(name)}[{index}]")
                     for index, item in enumerate(self._array(name)))

    def texts(self, name: str) -> tuple[str, ...]:
        return tuple(require_text(item, f"{self.field(name)}[{index}]")
                     for index, item in enumerate(self._array(name)))

    def references(self, name: str, *, allow_empty: bool = False) -> tuple[str, ...]:
        items = self.texts(name)
        if not allow_empty and not items:
            raise ValidationError(f"{self.field(name)} must contain at least one ID")
        if len(set(items)) != len(items):
            raise ValidationError(f"{self.field(name)} contains duplicate IDs")
        return items
