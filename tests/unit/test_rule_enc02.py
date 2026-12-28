import pytest

from nifi_sast.model import build_flow
from nifi_sast.rules.enc02 import ServerWithoutTls
from tests.unit.flow_builders import context, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(
    tls_servers={
        "Server": {"ssl_property": "SSL"},
        "Syslog": {"ssl_property": "SSL", "requires": {"Protocol": "TCP"}},
    }
)


def messages(type_: str, properties: dict[str, str | None]) -> list[str]:
    root = group("Root", [processor("A", properties, type_=type_)], parameter_context="C")
    flow = build_flow(flow_file(root, [context("C", {"protocol": "TCP", "unknown": None})]))
    findings = list(ServerWithoutTls().check(flow, KNOWLEDGE))
    assert all(f.property_name is None for f in findings)
    return [f.message for f in findings]


@pytest.mark.parametrize("properties", [{}, {"SSL": None}])
def test_reports_server_without_ssl_context_service(properties: dict[str, str | None]) -> None:
    assert messages("Server", properties) == [
        "Server 'A' accepts connections without encryption (it has no SSL)"
    ]


def test_ignores_server_with_ssl_context_service() -> None:
    assert messages("Server", {"SSL": "service-id"}) == []


@pytest.mark.parametrize("protocol", ["TCP", "#{protocol}"])
def test_reports_server_whose_protocol_supports_tls(protocol: str) -> None:
    assert len(messages("Syslog", {"Protocol": protocol})) == 1


@pytest.mark.parametrize("protocol", ["UDP", "#{unknown}", None])
def test_ignores_server_whose_protocol_may_not_support_tls(protocol: str | None) -> None:
    assert messages("Syslog", {"Protocol": protocol}) == []


def test_ignores_other_processors() -> None:
    assert messages("Other", {}) == []
