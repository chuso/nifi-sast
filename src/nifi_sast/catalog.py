"""Rule catalog: identifier, severity, CWE and texts of each rule (see ADR 0003)."""

from __future__ import annotations

from functools import cache
from pathlib import Path

from pydantic import Field

from nifi_sast._data import PACKAGE_DATA, StrictModel, load_yaml_model
from nifi_sast.findings import Severity


class RuleMetadata(StrictModel):
    id: str = Field(pattern=r"^[A-Z]+-\d{2}$")
    name: str
    title: str
    severity: Severity
    cwe: int
    description: str
    remediation: str


class Catalog(StrictModel):
    rules: tuple[RuleMetadata, ...]

    @classmethod
    def from_file(cls, path: Path) -> Catalog:
        return load_yaml_model(path, cls)

    def get(self, rule_id: str) -> RuleMetadata:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        raise KeyError(f"rule {rule_id} is not in the catalog")


@cache
def load_catalog() -> Catalog:
    return Catalog.from_file(PACKAGE_DATA / "catalog.yaml")
