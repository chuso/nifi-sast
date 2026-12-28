from pathlib import Path

import pytest

from nifi_sast.config import Config, TlsVersion, load_config
from nifi_sast.errors import ConfigurationError
from nifi_sast.findings import Severity


def test_defaults_fail_on_warning_without_silenced_findings() -> None:
    config = Config()

    assert config.fail_on is Severity.WARNING
    assert config.silence == []
    assert config.min_tls_version is TlsVersion.TLS_1_2


@pytest.mark.parametrize("value", ["1.3", '"1.3"'])
def test_minimum_tls_version_can_be_written_without_quotes(tmp_path: Path, value: str) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text(f"min-tls-version: {value}\n", encoding="utf-8")

    assert load_config(path).min_tls_version is TlsVersion.TLS_1_3


@pytest.mark.parametrize("value", ["1.1", "TLSv1.3", "1"])
def test_other_minimum_tls_versions_are_rejected(tmp_path: Path, value: str) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text(f"min-tls-version: {value}\n", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="min-tls-version"):
        load_config(path)


def test_reads_configuration_file(tmp_path: Path) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text(
        "fail-on: error\n"
        "silence:\n"
        "  - rule: ENC-01\n"
        "    component: 3668b481-c5db-3ee7-b4d4-2b5ce2f22dcf\n"
        "    property: HTTP URL\n"
        "    reason: Legacy endpoint inside the internal network\n",
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.fail_on is Severity.ERROR
    assert config.silence[0].component == "3668b481-c5db-3ee7-b4d4-2b5ce2f22dcf"
    assert config.silence[0].property_name == "HTTP URL"


def test_reason_is_mandatory(tmp_path: Path) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text("silence:\n  - rule: ENC-01\n    component: x\n    reason: ''\n", "utf-8")

    with pytest.raises(ConfigurationError, match="reason"):
        load_config(path)


def test_silences_a_parameter(tmp_path: Path) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text(
        "silence:\n"
        "  - rule: SECR-01\n"
        "    parameter-context: ERP\n"
        "    parameter: erp_user\n"
        "    reason: Public demo account\n",
        encoding="utf-8",
    )

    (silence,) = load_config(path).silence

    assert silence.parameter_context == "ERP"
    assert silence.parameter == "erp_user"
    assert silence.component is None


@pytest.mark.parametrize(
    "subject",
    [
        "",
        "    parameter: p\n",
        "    parameter-context: c\n",
        "    component: x\n    parameter-context: c\n    parameter: p\n",
        "    component: x\n    parameter: p\n",
        "    property: y\n",
        "    property: y\n    parameter-context: c\n    parameter: p\n",
    ],
)
def test_silence_needs_either_a_component_or_a_parameter(tmp_path: Path, subject: str) -> None:
    path = tmp_path / ".nifi-sast.yml"
    path.write_text(f"silence:\n  - rule: X-01\n    reason: r\n{subject}", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="either 'component' or both"):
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
