import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from nifi_sast.catalog import load_catalog
from nifi_sast.config import Config, Silence
from nifi_sast.report.sarif import render_sarif
from nifi_sast.report.text import render_text
from nifi_sast.scan import ScanReport, scan

ROOT = Path(__file__).parents[2]
ENC01 = ROOT / "tests" / "flows" / "ENC-01"
SCHEMA = json.loads(
    (ROOT / "tests" / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)
COPIES = ROOT / "tests" / "formats" / "versioned-group-copies.json"
NOTIFY_LOGISTICS = "ae69194f-4d3f-3d76-b681-b4ebffa3fbfd"


def report_for(*names: str, config: Config | None = None) -> ScanReport:
    return scan([ENC01 / f"{name}.json" for name in names], config or Config())


class TestText:
    def test_lists_each_finding_with_location_severity_and_rule(self) -> None:
        output = render_text(report_for("http-url-literal"), base=ROOT)

        first_line = output.splitlines()[0]
        assert first_line.startswith("tests/flows/ENC-01/http-url-literal.json:")
        assert first_line.endswith(
            ": warning ENC-01 InvokeHTTP 'Notify logistics' connects to "
            "http://logistics.example.invalid/notifications without encryption"
        )
        assert "Process Group: ENC-01 http-url-literal" in output

    def test_shows_what_is_needed_to_silence_a_finding_about_a_property(self) -> None:
        lines = render_text(report_for("http-url-literal"), base=ROOT).splitlines()

        assert f"  Component: {NOTIFY_LOGISTICS}" in lines
        assert "  Property: HTTP URL" in lines

    def test_omits_the_property_of_a_finding_about_a_component(self) -> None:
        flow = ROOT / "tests" / "flows" / "EXEC-01" / "execute-stream-command.json"
        output = render_text(scan([flow], Config()), base=ROOT)

        assert "  Component: " in output
        assert "Property" not in output

    def test_shows_where_parameters_are_defined(self) -> None:
        output = render_text(report_for("http-url-partial-parameter"), base=ROOT)

        assert "Value of parameter 'warehouse_base_url'" in output

    def test_summarises_findings_and_files(self) -> None:
        output = render_text(report_for("http-url-literal", "control-https-url-literal"), base=ROOT)

        assert output.rstrip().endswith("1 finding in 2 files.")

    def test_reports_clean_analysis(self) -> None:
        output = render_text(report_for("control-https-url-literal"), base=ROOT)

        assert output.strip() == "No findings in 1 file."

    def test_hides_silenced_findings_but_counts_them(self) -> None:
        silence = Silence(
            rule="ENC-01", component=NOTIFY_LOGISTICS, property_name="HTTP URL", reason="Accepted"
        )
        output = render_text(
            report_for("http-url-literal", config=Config(silence=[silence])), base=ROOT
        )

        assert "Notify logistics" not in output
        assert output.strip() == "No findings in 1 file (1 silenced)."


class TestSarif:
    @pytest.fixture
    def sarif(self) -> dict[str, Any]:
        report = report_for(
            "http-url-literal", "http-url-partial-parameter", "control-https-url-literal"
        )
        return render_sarif(report, base=ROOT)

    def test_is_valid_sarif_2_1_0(self, sarif: dict[str, Any]) -> None:
        jsonschema.validate(sarif, SCHEMA)

    def test_describes_rules(self, sarif: dict[str, Any]) -> None:
        driver = sarif["runs"][0]["tool"]["driver"]
        rules = {rule["id"]: rule for rule in driver["rules"]}
        rule = rules["ENC-01"]

        assert driver["name"] == "nifi-sast"
        assert set(rules) == {rule.id for rule in load_catalog().rules}
        assert rule["defaultConfiguration"]["level"] == "warning"
        assert "external/cwe/cwe-319" in rule["properties"]["tags"]
        assert rule["properties"]["security-severity"] == "5.5"

    def test_locates_results_relative_to_the_base(self, sarif: dict[str, Any]) -> None:
        result = sarif["runs"][0]["results"][1]
        location = result["locations"][0]["physicalLocation"]

        assert location["artifactLocation"] == {
            "uri": "tests/flows/ENC-01/http-url-partial-parameter.json",
            "uriBaseId": "%SRCROOT%",
        }
        assert location["region"]["startLine"] > 1
        assert result["relatedLocations"][0]["message"]["text"] == (
            "Value of parameter 'warehouse_base_url'"
        )
        assert result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == (
            "ENC-01 http-url-partial-parameter/Check stock"
        )

    def test_leaves_out_silenced_results(self) -> None:
        silence = Silence(
            rule="ENC-01", component=NOTIFY_LOGISTICS, property_name="HTTP URL", reason="Accepted"
        )
        report = report_for(
            "http-url-literal", "http-url-partial-parameter", config=Config(silence=[silence])
        )

        (result,) = render_sarif(report, base=ROOT)["runs"][0]["results"]

        assert "Check stock" in result["message"]["text"]

    def test_fingerprints_do_not_depend_on_lines(self, sarif: dict[str, Any]) -> None:
        fingerprints = sarif["runs"][0]["results"][0]["partialFingerprints"]

        assert fingerprints["nifiComponent/v1"] == f"ENC-01:{NOTIFY_LOGISTICS}:HTTP URL"

    def test_github_fingerprint_identifies_the_finding(self) -> None:
        flow = ROOT / "tests" / "flows" / "EXEC-01" / "execute-stream-command.json"
        reports = [report_for("http-url-literal", "http-url-parameter"), scan([flow], Config())]
        hashes = [
            result["partialFingerprints"]["primaryLocationLineHash"]
            for report in reports
            for result in render_sarif(report, base=ROOT)["runs"][0]["results"]
        ]

        assert len(set(hashes)) == 3
        # A changed value would make GitHub forget the alerts that were dismissed.
        assert hashes[0] == "bef6dc87fb9776f1:1"

    def test_copies_of_a_versioned_group_have_different_fingerprints(self) -> None:
        results = render_sarif(scan([COPIES], Config()), base=ROOT)["runs"][0]["results"]
        fingerprints = [result["partialFingerprints"] for result in results]

        query = "f9e92b6c-b2a3-3068-b4cd-fcee736f74b7"
        assert [f["nifiComponent/v1"] for f in fingerprints] == [
            f"INJ-01:b07d3c40-6fb0-3bbd-aefd-17f1b248c8d5/{query}:SQL Query",
            f"INJ-01:febc1606-373a-3195-b558-7d26841106be/{query}:SQL Query",
        ]
        assert len({f["primaryLocationLineHash"] for f in fingerprints}) == 2

    def test_files_outside_the_base_use_absolute_uris(self, tmp_path: Path) -> None:
        sarif = render_sarif(report_for("http-url-literal"), base=tmp_path)
        location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]

        assert location["artifactLocation"]["uri"].startswith("file://")
        assert "uriBaseId" not in location["artifactLocation"]
