"""Findings reported by rules."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from nifi_sast.model import Component, Parameter


class Severity(StrEnum):
    """Severity of a rule. Values are the SARIF result levels."""

    NOTE = "note"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    # StrEnum inherits alphabetical comparisons from str; severities compare by rank instead.
    def __lt__(self, other: object) -> bool:
        return self.rank < other.rank if isinstance(other, Severity) else NotImplemented

    def __le__(self, other: object) -> bool:
        return self.rank <= other.rank if isinstance(other, Severity) else NotImplemented

    def __gt__(self, other: object) -> bool:
        return self.rank > other.rank if isinstance(other, Severity) else NotImplemented

    def __ge__(self, other: object) -> bool:
        return self.rank >= other.rank if isinstance(other, Severity) else NotImplemented


_SEVERITY_ORDER = (Severity.NOTE, Severity.WARNING, Severity.ERROR)


@dataclass(frozen=True)
class Location:
    file: Path
    line: int
    description: str = ""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    message: str
    subject: Component | Parameter
    """What the finding is about (see ADR 0009)."""
    property_name: str | None
    """Affected property, when the subject is a component and the finding is about one."""
    location: Location
    related_locations: tuple[Location, ...] = ()
