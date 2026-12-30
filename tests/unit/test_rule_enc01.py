from typing import Any

from nifi_sast.model import build_flow
from nifi_sast.rules.enc01 import PlaintextHttpUrl
from tests.unit.flow_builders import (
    INVOKE_HTTP,
    context,
    flow_file,
    group,
    knowledge,
    processor,
)

KNOWLEDGE = knowledge(client_url_properties={INVOKE_HTTP: ["HTTP URL"]})


def check(root: dict[str, Any], contexts: list[dict[str, Any]] | None = None) -> list[str]:
    flow = build_flow(flow_file(root, contexts))
    return [f.subject.name for f in PlaintextHttpUrl().check(flow, KNOWLEDGE)]


def test_reports_literal_http_url() -> None:
    assert check(group("Root", [processor("A", {"HTTP URL": "http://x/api"})])) == ["A"]


def test_scheme_is_case_insensitive_and_ignores_surrounding_spaces() -> None:
    assert check(group("Root", [processor("A", {"HTTP URL": "  HTTP://x"})])) == ["A"]


def test_ignores_https_url() -> None:
    assert check(group("Root", [processor("A", {"HTTP URL": "https://x"})])) == []


def test_ignores_url_of_the_same_machine() -> None:
    root = group("Root", [processor("A", {"HTTP URL": "#{base}/stock"})], parameter_context="C")
    assert check(root, [context("C", {"base": "http://localhost:8080"})]) == []


def test_ignores_processors_that_are_not_known_clients() -> None:
    other = processor("A", {"HTTP URL": "http://x"}, type_="org.example.Other")
    assert check(group("Root", [other])) == []


def test_ignores_unset_url() -> None:
    assert check(group("Root", [processor("A", {})])) == []


def test_reports_url_built_from_parameters() -> None:
    root = group("Root", [processor("A", {"HTTP URL": "#{base}/stock"})], parameter_context="C")
    assert check(root, [context("C", {"base": "http://w/api"})]) == ["A"]


def test_ignores_url_with_unknown_parameter_value() -> None:
    root = group("Root", [processor("A", {"HTTP URL": "#{base}/stock"})], parameter_context="C")
    assert check(root, [context("C", {"base": None})]) == []


def test_finding_points_to_the_property_and_to_the_parameter() -> None:
    root = group("Root", [processor("A", {"HTTP URL": "#{base}/stock"})], parameter_context="C")
    file = flow_file(root, [context("C", {"base": "http://w/api"})])
    flow = build_flow(file)

    (finding,) = PlaintextHttpUrl().check(flow, KNOWLEDGE)

    assert finding.rule_id == "ENC-01"
    assert finding.property_name == "HTTP URL"
    assert finding.location.line == file.lines.line_of(
        ("flowContents", "processors", 0, "properties", "HTTP URL")
    )
    (related,) = finding.related_locations
    assert related.line == file.lines.line_of(("parameterContexts", "C", "parameters", 0, "value"))
    assert "base" in related.description
    assert "http://w/api/stock" in finding.message


def test_message_does_not_show_credentials_in_the_url() -> None:
    url = "http://user:Verano2026@x/api?token=tR7vQ2mZx9Lp4KwB"
    flow = build_flow(flow_file(group("Root", [processor("A", {"HTTP URL": url})])))

    (finding,) = PlaintextHttpUrl().check(flow, KNOWLEDGE)

    assert "http://user:***@x/api?***" in finding.message
