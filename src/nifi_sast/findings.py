"""Findings reported by rules."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from nifi_sast.model import Component


class Severity(StrEnum):
    """Severity of a rule. Values are the SARIF result levels."""

    NOTE = "note"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank


@dataclass(frozen=True)
class Location:
    file: Path
    line: int
    description: str = ""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    message: str
    component: Component
    property_name: str | None
    location: Location
    related_locations: tuple[Location, ...] = ()
