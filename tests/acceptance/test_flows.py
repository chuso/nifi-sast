"""Acceptance tests: every test flow produces exactly the findings declared in expected.yml."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from nifi_sast.config import Config, TlsVersion
from nifi_sast.findings import Finding
from nifi_sast.knowledge import load_knowledge
from nifi_sast.model import Component
from nifi_sast.report.sarif import render_sarif
from nifi_sast.report.text import render_text
from nifi_sast.scan import scan

FLOWS = Path(__file__).parents[1] / "flows"


def _cases() -> list[Any]:
    cases = []
    for expected_file in sorted(FLOWS.glob("*/expected.yml")):
        expected = yaml.safe_load(expected_file.read_text(encoding="utf-8"))
        ignored = set(expected.get("ignored-rules", ()))
        for name, findings in expected["cases"].items():
            flow = expected_file.parent / f"{name}.json"
            case_id = f"{flow.parent.name}/{name}"
            cases.append(pytest.param(flow, findings or [], ignored, id=case_id))
    return cases


def _describe(finding: Finding) -> dict[str, str]:
    """The finding as written in expected.yml: ``property`` only if it is about a property."""
    kind = "component" if isinstance(finding.subject, Component) else "parameter"
    description = {"rule": finding.rule_id, kind: finding.subject.name}
    if finding.property_name is not None:
        description["property"] = finding.property_name
    return description


@pytest.mark.parametrize(("flow", "expected", "ignored_rules"), _cases())
def test_flow_produces_expected_findings(
    flow: Path, expected: list[dict[str, str]], ignored_rules: set[str]
) -> None:
    report = scan([flow], Config())

    findings = [r.finding for r in report.results if r.finding.rule_id not in ignored_rules]
    actual = [_describe(finding) for finding in findings]
    assert sorted(actual, key=str) == sorted(expected, key=str)


@pytest.mark.parametrize(
    "flow",
    [pytest.param(p, id=f"{p.parent.name}/{p.stem}") for p in sorted(FLOWS.glob("*/*.json"))],
)
def test_old_property_names_do_not_change_the_findings(flow: Path, tmp_path: Path) -> None:
    old_flow = tmp_path / flow.name
    old_flow.write_text(_with_old_property_names(flow.read_text("utf-8")), "utf-8")

    old = [_describe(result.finding) for result in scan([old_flow], Config()).results]
    current = [_describe(result.finding) for result in scan([flow], Config()).results]

    assert old == current


def _with_old_property_names(content: str) -> str:
    """The flow as a NiFi version in which the properties had their first name would export it."""
    renamed_properties = load_knowledge().renamed_properties

    def rename(value: dict[str, Any]) -> dict[str, Any]:
        if "propertyDescriptors" in value:
            for current_name, (old_name, *_) in renamed_properties.get(value["type"], {}).items():
                for field in ("properties", "propertyDescriptors"):
                    if current_name in value[field]:
                        value[field][old_name] = value[field].pop(current_name)
        return value

    return json.dumps(json.loads(content, object_hook=rename))


@pytest.mark.parametrize("directory", sorted(p.parent for p in FLOWS.glob("*/expected.yml")))
def test_every_flow_has_an_expected_result(directory: Path) -> None:
    expected = yaml.safe_load((directory / "expected.yml").read_text(encoding="utf-8"))["cases"]

    assert sorted(expected) == sorted(p.stem for p in directory.glob("*.json"))


def test_minimum_tls_version_is_configurable() -> None:
    config = Config(min_tls_version=TlsVersion.TLS_1_3)

    report = scan(
        [FLOWS / "ENC-03/control-tls.json", FLOWS / "ENC-03/control-tls-1-2.json"], config
    )

    assert [result.finding.location.file.stem for result in report.results] == ["control-tls-1-2"]


def test_reports_never_show_credentials() -> None:
    report = scan([FLOWS / "SECR-01"], Config())
    output = render_text(report, base=FLOWS) + json.dumps(render_sarif(report, base=FLOWS))

    assert len(report.results) > 1
    for secret in ("Verano2026", "tR7vQ2mZx9Lp4KwB", "b3JkZXJz", "eyJ", "BEGIN PRIVATE KEY"):
        assert secret not in output
