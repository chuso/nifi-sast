import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nifi_sast import __version__
from nifi_sast.cli import app

ROOT = Path(__file__).parents[2]
ENC01 = ROOT / "tests" / "flows" / "ENC-01"
runner = CliRunner()


@pytest.fixture(autouse=True)
def in_repository_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)


def test_exit_code_is_zero_without_findings() -> None:
    result = runner.invoke(app, [str(ENC01 / "control-https-url-literal.json")])

    assert result.exit_code == 0
    assert "No findings in 1 file." in result.stdout


def test_exit_code_is_one_with_findings() -> None:
    result = runner.invoke(app, [str(ENC01 / "http-url-literal.json")])

    assert result.exit_code == 1
    assert "ENC-01" in result.stdout


def test_fail_on_overrides_the_threshold() -> None:
    result = runner.invoke(app, ["--fail-on", "error", str(ENC01 / "http-url-literal.json")])

    assert result.exit_code == 0


def test_min_severity_hides_findings_and_says_how_many() -> None:
    flow = ROOT / "tests" / "flows" / "EXEC-01" / "execute-stream-command.json"

    result = runner.invoke(app, ["--min-severity", "warning", str(flow)])

    assert result.exit_code == 0
    assert result.stdout == "No findings in 1 file (1 below warning not shown).\n"


def test_min_severity_applies_to_sarif() -> None:
    flow = ROOT / "tests" / "flows" / "EXEC-01" / "execute-stream-command.json"

    result = runner.invoke(app, ["--format", "sarif", "--min-severity", "warning", str(flow)])

    assert json.loads(result.stdout)["runs"][0]["results"] == []


def test_min_severity_overrides_the_configuration_file(tmp_path: Path) -> None:
    config = tmp_path / "config.yml"
    config.write_text("min-severity: error\n", encoding="utf-8")
    arguments = ["--config", str(config), str(ENC01 / "http-url-literal.json")]

    assert "1 below error not shown" in runner.invoke(app, arguments).stdout
    assert (
        "1 finding in 1 file." in runner.invoke(app, ["--min-severity", "note", *arguments]).stdout
    )


def test_summary_with_silenced_and_hidden_findings(tmp_path: Path) -> None:
    config = tmp_path / "config.yml"
    config.write_text(
        "min-severity: warning\n"
        "silence:\n"
        "  - rule: ENC-01\n"
        "    component: ae69194f-4d3f-3d76-b681-b4ebffa3fbfd\n"
        "    property: HTTP URL\n"
        "    reason: Accepted\n",
        encoding="utf-8",
    )
    flows = [
        str(ENC01 / "http-url-literal.json"),
        str(ROOT / "tests" / "flows" / "EXEC-01" / "execute-stream-command.json"),
    ]

    result = runner.invoke(app, ["--config", str(config), *flows])

    assert "No findings in 2 files (1 silenced, 1 below warning not shown)." in result.stdout


def test_writes_sarif_to_a_file(tmp_path: Path) -> None:
    output = tmp_path / "results.sarif"

    result = runner.invoke(
        app, ["--format", "sarif", "--output", str(output), str(ENC01 / "http-url-literal.json")]
    )

    assert result.exit_code == 1
    assert json.loads(output.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_reads_the_configuration_file_from_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".nifi-sast.yml").write_text("fail-on: error\n", encoding="utf-8")

    result = runner.invoke(app, [str(ENC01 / "http-url-literal.json")])

    assert result.exit_code == 0


def test_explicit_configuration_file(tmp_path: Path) -> None:
    config = tmp_path / "strict.yml"
    config.write_text("fail-on: note\n", encoding="utf-8")

    result = runner.invoke(
        app, ["--config", str(config), str(ENC01 / "control-https-url-literal.json")]
    )

    assert result.exit_code == 0


def test_invalid_flow_file_exits_with_two(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "x"}', encoding="utf-8")

    result = runner.invoke(app, [str(tmp_path)])

    assert result.exit_code == 2
    assert "not a NiFi flow" in result.stderr


def test_invalid_configuration_exits_with_two(tmp_path: Path) -> None:
    config = tmp_path / "bad.yml"
    config.write_text("fail-on: critical\n", encoding="utf-8")

    result = runner.invoke(app, ["--config", str(config), str(ENC01)])

    assert result.exit_code == 2
    assert "bad.yml" in result.stderr


def test_usage_errors_exit_with_two() -> None:
    result = runner.invoke(app, ["--format", "xml", str(ENC01)])

    assert result.exit_code == 2


def test_requires_at_least_one_path() -> None:
    assert runner.invoke(app, []).exit_code == 2


def test_prints_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.stdout.strip() == f"nifi-sast {__version__}"


def test_unwritable_output_exits_with_two(tmp_path: Path) -> None:
    output = tmp_path / "missing-directory" / "results.sarif"

    result = runner.invoke(app, ["--output", str(output), str(ENC01)])

    assert result.exit_code == 2
    assert "results.sarif" in result.stderr
