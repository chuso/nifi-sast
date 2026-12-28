import pytest

from nifi_sast.config import TlsVersion
from nifi_sast.model import build_flow
from nifi_sast.rules.enc03 import OldTlsVersion
from tests.unit.flow_builders import context, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(tls_version_properties={"Service": "TLS Protocol"})


def messages(
    protocol: str | None, rule: OldTlsVersion | None = None, type_: str = "Service"
) -> list[str]:
    root = group(
        "Root",
        [processor("A", {"TLS Protocol": protocol}, type_=type_)],
        parameter_context="C",
    )
    flow = build_flow(flow_file(root, [context("C", {"old": "TLSv1", "unknown": None})]))
    findings = list((rule or OldTlsVersion()).check(flow, KNOWLEDGE))
    assert all(f.property_name == "TLS Protocol" for f in findings)
    return [f.message for f in findings]


@pytest.mark.parametrize(
    ("protocol", "shown"), [("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1.1"), ("#{old}", "TLSv1")]
)
def test_reports_versions_older_than_tls_1_2_by_default(protocol: str, shown: str) -> None:
    assert messages(protocol) == [f"Service 'A' is set to {shown}, which is older than TLS 1.2"]


@pytest.mark.parametrize("protocol", ["TLSv1.2", "TLSv1.3", "TLS", "SSL", "#{unknown}", None])
def test_ignores_other_values_by_default(protocol: str | None) -> None:
    assert messages(protocol) == []


def test_minimum_version_can_be_raised() -> None:
    rule = OldTlsVersion(TlsVersion.TLS_1_3)

    assert messages("TLSv1.2", rule) == [
        "Service 'A' is set to TLSv1.2, which is older than TLS 1.3"
    ]
    assert messages("TLSv1.3", rule) == []
    assert messages("TLS", rule) == []


def test_ignores_other_components() -> None:
    assert messages("TLSv1", type_="Other") == []
