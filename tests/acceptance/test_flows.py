"""Acceptance tests: every test flow produces exactly the findings declared in expected.yml."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from nifi_sast.config import Config
from nifi_sast.findings import Finding
from nifi_sast.model import Component
from nifi_sast.report.sarif import render_sarif
from nifi_sast.report.text import render_text
from nifi_sast.scan import scan

FLOWS = Path(__file__).parents[1] / "flows"


def _cases() -> list[Any]:
    cases = []
    for expected_file in sorted(FLOWS.glob("*/expected.yml")):
        expected = yaml.safe_load(expected_file.read_text(encoding="utf-8"))["cases"]
        for name, findings in expected.items():
            flow = expected_file.parent / f"{name}.json"
            cases.append(pytest.param(flow, findings or [], id=f"{flow.parent.name}/{name}"))
    return cases


def _describe(finding: Finding) -> dict[str, str]:
    """The finding as written in expected.yml: ``property`` only if it is about a property."""
    kind = "component" if isinstance(finding.subject, Component) else "parameter"
    description = {"rule": finding.rule_id, kind: finding.subject.name}
    if finding.property_name is not None:
        description["property"] = finding.property_name
    return description


@pytest.mark.parametrize(("flow", "expected"), _cases())
def test_flow_produces_expected_findings(flow: Path, expected: list[dict[str, str]]) -> None:
    report = scan([flow], Config())

    actual = [_describe(result.finding) for result in report.results]
    assert sorted(actual, key=str) == sorted(expected, key=str)


@pytest.mark.parametrize("directory", sorted(p.parent for p in FLOWS.glob("*/expected.yml")))
def test_every_flow_has_an_expected_result(directory: Path) -> None:
    expected = yaml.safe_load((directory / "expected.yml").read_text(encoding="utf-8"))["cases"]

    assert sorted(expected) == sorted(p.stem for p in directory.glob("*.json"))


def test_reports_never_show_credentials() -> None:
    report = scan([FLOWS / "SECR-01"], Config())
    output = render_text(report, base=FLOWS) + json.dumps(render_sarif(report, base=FLOWS))

    assert len(report.results) > 1
    for secret in ("Verano2026", "tR7vQ2mZx9Lp4KwB", "b3JkZXJz", "eyJ", "BEGIN PRIVATE KEY"):
        assert secret not in output
