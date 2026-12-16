from pathlib import Path

import pytest

from nifi_sast.config import Config, load_config
from nifi_sast.errors import ConfigurationError
from nifi_sast.findings import Severity


def test_defaults_fail_on_warning_without_silenced_findings() -> None:
    config = Config()

    assert config.fail_on is Severity.WARNING
    assert config.silence == []


def test_reads_configuration_file(tmp_path: Path) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text(
        "fail-on: error\n"
        "silence:\n"
        "  - rule: ENC-01\n"
        "    component: 3668b481-c5db-3ee7-b4d4-2b5ce2f22dcf\n"
        "    reason: Legacy endpoint inside the internal network\n",
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.fail_on is Severity.ERROR
    assert config.silence[0].component == "3668b481-c5db-3ee7-b4d4-2b5ce2f22dcf"


def test_reason_is_mandatory(tmp_path: Path) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text("silence:\n  - rule: ENC-01\n    component: x\n    reason: ''\n", "utf-8")

    with pytest.raises(ConfigurationError, match="reason"):
        load_config(path)


def test_unknown_keys_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text("fail_on: error\n", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="fail_on"):
        load_config(path)


def test_missing_file_gives_defaults(tmp_path: Path) -> None:
    assert load_config(tmp_path / ".nifi-sast.yml", required=False) == Config()


def test_missing_required_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="cannot be read"):
        load_config(tmp_path / "custom.yml")
