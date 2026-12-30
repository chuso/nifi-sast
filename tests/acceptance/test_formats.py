"""Both flow formats produce equivalent models, so rules are tested in only one (ADR 0008)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from nifi_sast.config import Config
from nifi_sast.graph import FlowGraph
from nifi_sast.model import Component, Flow, ParameterContext, build_flow
from nifi_sast.scan import scan
from nifi_sast.source import load_flow_file

FORMATS = Path(__file__).parents[1] / "formats"


def test_downloaded_flow_and_git_snapshot_have_equivalent_models() -> None:
    downloaded = build_flow(load_flow_file(FORMATS / "downloaded.json"))
    snapshot = build_flow(load_flow_file(FORMATS / "git-snapshot.json"))

    assert downloaded.components
    assert _comparable(downloaded) == _comparable(snapshot)


def test_order_intake_is_read_as_it_was_designed() -> None:
    flow = build_flow(load_flow_file(FORMATS / "downloaded.json"))
    graph = FlowGraph(flow)
    by_name = {component.name: component for component in flow.components}

    routes = {
        (name, route.relationships, route.destination.name)
        for name, component in by_name.items()
        for route in graph.routes_from(component)
    }
    query = by_name["Find customer"]
    database = flow.controller_service(query, "Database Connection Pooling Service")

    assert routes == {
        ("Receive order", ("success",), "Read customer"),
        ("Read customer", ("matched",), "Find customer"),
        ("Read customer", ("failure", "unmatched"), "Explain error"),
        ("Explain error", ("success",), "Save rejected order"),
        ("Find customer", ("failure",), "Count retry"),
        ("Count retry", ("success",), "Find customer"),
    }
    assert database is by_name["Orders database"]
    url = flow.resolve(database, "Database Connection URL")
    assert url is not None
    assert url.text == "jdbc:postgresql://db.example.invalid:5432/orders"
    assert query.properties["SQL Query"].endswith("'${customer.id}'")


def test_values_removed_from_a_git_snapshot_are_unknown() -> None:
    flow = build_flow(load_flow_file(FORMATS / "git-snapshot-values-removed.json"))
    (processor,) = flow.processors

    url = flow.resolve(processor, "HTTP URL")

    assert url is not None
    assert url.text is None
    assert [parameter.name for parameter in url.parameters] == ["warehouse_base_url"]


def test_old_property_name_is_reported_with_the_current_one() -> None:
    path = FORMATS / "old-property-names.json"

    report = scan([path], Config())

    (finding,) = (r.finding for r in report.results if r.finding.rule_id == "INJ-01")
    assert finding.property_name == "SQL Statement"
    line = path.read_text(encoding="utf-8").splitlines()[finding.location.line - 1]
    assert line.strip().startswith('"putsql-sql-statement": ')


def _comparable(flow: Flow) -> dict[str, Any]:
    """The contents of a flow without what is specific to a file or a format.

    Positions in the file are left out, and so are the identifier and the name of the root
    Process Group, which the Git format changes.
    """
    return {
        "components": {c.identifier: _component(flow, c) for c in flow.components},
        "connections": sorted(
            (c.source.identifier, c.destination.identifier, c.relationships)
            for c in flow.connections
        ),
        "parameter_contexts": {
            name: _context(context) for name, context in flow.parameter_contexts.items()
        },
    }


def _component(flow: Flow, component: Component) -> dict[str, Any]:
    resolved = {name: flow.resolve(component, name) for name in component.properties}
    return {
        "name": component.name,
        "type": component.type,
        "kind": component.kind,
        "properties": component.properties,
        "descriptors": {name: component.descriptor(name) for name in component.properties},
        "resolved": {name: value.text for name, value in resolved.items() if value is not None},
        "controller_services": {
            name: service.identifier
            for name in component.properties
            if (service := flow.controller_service(component, name)) is not None
        },
        "groups_below_root": component.group.names[1:],
        "parameter_context": component.group.parameter_context,
    }


def _context(context: ParameterContext) -> dict[str, Any]:
    return {
        "parameters": {p.name: (p.value, p.sensitive) for p in context.parameters.values()},
        "inherited": context.inherited,
    }
