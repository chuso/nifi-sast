from pathlib import Path

import pytest

from nifi_sast.config import Config, Silence
from nifi_sast.errors import InvalidFlowFileError, NifiSastError
from nifi_sast.findings import Severity
from nifi_sast.model import Component
from nifi_sast.scan import discover_flow_files, scan

ENC01 = Path(__file__).parents[1] / "flows" / "ENC-01"
EXEC01 = Path(__file__).parents[1] / "flows" / "EXEC-01"
FORMATS = Path(__file__).parents[1] / "formats"
NOTIFY_LOGISTICS = "ae69194f-4d3f-3d76-b681-b4ebffa3fbfd"


class TestDiscovery:
    def test_files_are_taken_as_given(self) -> None:
        path = ENC01 / "http-url-literal.json"

        assert discover_flow_files([path]) == [path]

    def test_directories_contribute_their_json_files_recursively(self, tmp_path: Path) -> None:
        (tmp_path / "bucket").mkdir()
        (tmp_path / "bucket" / "b.json").write_text("{}", encoding="utf-8")
        (tmp_path / "a.json").write_text("{}", encoding="utf-8")
        (tmp_path / "notes.md").write_text("", encoding="utf-8")

        assert discover_flow_files([tmp_path]) == [tmp_path / "a.json", tmp_path / "bucket/b.json"]

    def test_hidden_directories_are_skipped(self, tmp_path: Path) -> None:
        (tmp_path / ".github").mkdir()
        (tmp_path / ".github" / "x.json").write_text("{}", encoding="utf-8")

        assert discover_flow_files([tmp_path]) == []

    def test_files_found_twice_are_analysed_once(self) -> None:
        path = ENC01 / "http-url-literal.json"

        assert discover_flow_files([path, ENC01, path]).count(path) == 1

    def test_missing_path_is_an_error(self, tmp_path: Path) -> None:
        with pytest.raises(NifiSastError, match="does not exist"):
            discover_flow_files([tmp_path / "missing"])


class TestScan:
    def test_reports_findings_with_their_rule_metadata(self) -> None:
        report = scan([ENC01 / "http-url-literal.json"], Config())

        (result,) = report.results
        assert result.rule.id == "ENC-01"
        assert result.rule.severity is Severity.WARNING
        assert result.silenced_by is None

    def test_json_that_is_not_a_flow_is_an_error(self, tmp_path: Path) -> None:
        (tmp_path / "package.json").write_text('{"name": "x"}', encoding="utf-8")

        with pytest.raises(InvalidFlowFileError):
            scan([tmp_path], Config())

    def test_flow_registered_without_a_version_has_no_findings(self) -> None:
        path = FORMATS / "git-snapshot-registered.json"

        report = scan([path], Config())

        assert report.files == [path]
        assert report.results == []

    def test_silenced_findings_are_kept_but_marked(self) -> None:
        silence = Silence(
            rule="ENC-01",
            component=NOTIFY_LOGISTICS,
            property_name="HTTP URL",
            reason="Internal network",
        )
        report = scan([ENC01 / "http-url-literal.json"], Config(silence=[silence]))

        (result,) = report.results
        assert result.silenced_by == silence
        assert report.active_results == []

    def test_silence_requires_rule_and_component_to_match(self) -> None:
        silence = Silence(
            rule="ENC-99", component=NOTIFY_LOGISTICS, property_name="HTTP URL", reason="Other rule"
        )
        report = scan([ENC01 / "http-url-literal.json"], Config(silence=[silence]))

        assert len(report.active_results) == 1


class TestSilenceProperties:
    @pytest.mark.parametrize("property_name", [None, "Request Body"])
    def test_finding_about_a_property_needs_that_property(self, property_name: str | None) -> None:
        silence = Silence(
            rule="ENC-01", component=NOTIFY_LOGISTICS, property_name=property_name, reason="r"
        )
        report = scan([ENC01 / "http-url-literal.json"], Config(silence=[silence]))

        assert len(report.active_results) == 1

    @pytest.mark.parametrize(("property_name", "active"), [(None, 0), ("Command Path", 1)])
    def test_finding_about_a_component_has_no_property(
        self, property_name: str | None, active: int
    ) -> None:
        flow = EXEC01 / "execute-stream-command.json"
        (result,) = scan([flow], Config()).results
        assert isinstance(result.finding.subject, Component)
        silence = Silence(
            rule="EXEC-01",
            component=result.finding.subject.identifier,
            property_name=property_name,
            reason="r",
        )

        assert len(scan([flow], Config(silence=[silence])).active_results) == active


class TestMinimumSeverity:
    def test_findings_below_it_are_hidden_but_kept(self) -> None:
        config = Config(min_severity=Severity.WARNING)
        report = scan([EXEC01 / "execute-stream-command.json"], config)

        assert report.active_results == []
        assert report.hidden_results == list(report.results)
        assert len(report.results) == 1

    def test_findings_at_that_severity_are_shown(self) -> None:
        config = Config(min_severity=Severity.WARNING)
        report = scan([ENC01 / "http-url-literal.json"], config)

        assert len(report.active_results) == 1
        assert report.hidden_results == []

    def test_silenced_findings_are_not_counted_as_hidden(self) -> None:
        silence = Silence(
            rule="ENC-01", component=NOTIFY_LOGISTICS, property_name="HTTP URL", reason="Accepted"
        )
        config = Config(min_severity=Severity.ERROR, silence=[silence])

        assert scan([ENC01 / "http-url-literal.json"], config).hidden_results == []


class TestExitCode:
    def test_zero_when_findings_are_hidden(self) -> None:
        config = Config(min_severity=Severity.ERROR, fail_on=Severity.WARNING)

        assert scan([ENC01 / "http-url-literal.json"], config).exit_code == 0

    def test_zero_without_findings(self) -> None:
        assert scan([ENC01 / "control-https-url-literal.json"], Config()).exit_code == 0

    def test_one_with_a_finding_at_the_default_threshold(self) -> None:
        assert scan([ENC01 / "http-url-literal.json"], Config()).exit_code == 1

    def test_zero_when_findings_are_below_the_threshold(self) -> None:
        config = Config(fail_on=Severity.ERROR)

        assert scan([ENC01 / "http-url-literal.json"], config).exit_code == 0

    def test_zero_when_findings_are_silenced(self) -> None:
        silence = Silence(
            rule="ENC-01", component=NOTIFY_LOGISTICS, property_name="HTTP URL", reason="Accepted"
        )

        assert scan([ENC01 / "http-url-literal.json"], Config(silence=[silence])).exit_code == 0
