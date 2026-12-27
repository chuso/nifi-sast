"""Findings about a parameter, from the rule to the reports.

No packaged rule reports parameters yet, so these tests use one that reports all of them.
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from nifi_sast.catalog import Catalog, RuleMetadata
from nifi_sast.config import Config, Silence
from nifi_sast.findings import Finding, Severity
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Flow
from nifi_sast.report.sarif import render_sarif
from nifi_sast.report.text import render_text
from nifi_sast.rules import Rule
from nifi_sast.scan import ScanReport, scan
from nifi_sast.source import load_flow_file

ROOT = Path(__file__).parents[2]
FLOW = ROOT / "tests" / "flows" / "ENC-01" / "http-url-partial-parameter.json"
SCHEMA = json.loads(
    (ROOT / "tests" / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)
CONTEXT = "ENC-01 http-url-partial-parameter"
PARAMETER = "warehouse_base_url"
CATALOG = Catalog(
    rules=(
        RuleMetadata(
            id="TEST-01",
            name="any-parameter",
            title="Any parameter",
            severity=Severity.ERROR,
            cwe=798,
            description="Reports every parameter.",
            remediation="None.",
        ),
    )
)


class AnyParameter(Rule):
    rule_id = "TEST-01"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:  # noqa: ARG002
        for context in flow.parameter_contexts.values():
            for parameter in context.parameters.values():
                yield self.finding_at_parameter(flow, parameter, f"Parameter '{parameter.name}'")


def report(*silence: Silence) -> ScanReport:
    return scan([FLOW], Config(silence=list(silence)), rules=[AnyParameter()], catalog=CATALOG)


def silence(context: str = CONTEXT, parameter: str = PARAMETER) -> Silence:
    return Silence(
        rule="TEST-01", parameter_context=context, parameter=parameter, reason="Accepted risk"
    )


def test_finding_points_to_the_value_of_the_parameter() -> None:
    (result,) = report().results

    expected = load_flow_file(FLOW).lines.line_of(
        ("parameterContexts", CONTEXT, "parameters", 0, "value")
    )
    assert result.finding.location.line == expected
    assert result.finding.property_name is None


def test_text_report_shows_the_parameter_context() -> None:
    output = render_text(report(), base=ROOT)

    assert f"error TEST-01 Parameter '{PARAMETER}'" in output
    assert f"  Parameter Context: {CONTEXT}\n  Parameter: {PARAMETER}\n" in output
    assert "Process Group" not in output
    assert "Component" not in output


class TestSarif:
    @pytest.fixture
    def result(self) -> dict[str, Any]:
        sarif = render_sarif(report(), base=ROOT)
        jsonschema.validate(sarif, SCHEMA)
        (result,) = sarif["runs"][0]["results"]
        assert isinstance(result, dict)
        return result

    def test_names_the_parameter_and_its_context(self, result: dict[str, Any]) -> None:
        (logical,) = result["locations"][0]["logicalLocations"]

        assert logical["name"] == PARAMETER
        assert logical["fullyQualifiedName"] == f"{CONTEXT}/{PARAMETER}"

    def test_fingerprint_identifies_the_parameter(self, result: dict[str, Any]) -> None:
        fingerprints = result["partialFingerprints"]

        assert fingerprints["nifiParameter/v1"] == f"TEST-01:{CONTEXT}:{PARAMETER}"
        assert fingerprints["primaryLocationLineHash"]


class TestSilence:
    def test_matches_context_and_parameter(self) -> None:
        assert report(silence()).active_results == []

    @pytest.mark.parametrize(
        "other",
        [
            silence(context="Other context"),
            silence(parameter="other_parameter"),
            Silence(rule="TEST-01", component=PARAMETER, reason="Not a component"),
        ],
    )
    def test_ignores_other_subjects(self, other: Silence) -> None:
        assert len(report(other).active_results) == 1
