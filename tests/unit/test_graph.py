from typing import Any

from nifi_sast.graph import FlowGraph
from nifi_sast.model import Component, build_flow
from tests.unit.flow_builders import connection, flow_file, funnel, group, port, processor


def graph_of(root: dict[str, Any]) -> tuple[FlowGraph, dict[str, Component]]:
    flow = build_flow(flow_file(root))
    return FlowGraph(flow), {component.name: component for component in flow.components}


def routes(root: dict[str, Any], start: str) -> list[tuple[tuple[str, ...], str]]:
    graph, components = graph_of(root)
    return [(r.relationships, r.destination.name) for r in graph.routes_from(components[start])]


def downstream(root: dict[str, Any], start: str) -> list[list[str]]:
    graph, components = graph_of(root)
    return [
        [route.destination.name for route in path] for path in graph.downstream(components[start])
    ]


def chain(*connections: dict[str, Any], processors: str = "ABCD", funnels: str = "") -> Any:
    return group(
        "Root",
        [processor(name) for name in processors],
        funnels=[funnel(name) for name in funnels],
        connections=list(connections),
    )


class TestRoutes:
    def test_processor_without_connections(self) -> None:
        assert routes(chain(), "A") == []

    def test_each_relationship_has_its_route(self) -> None:
        root = chain(connection("A", "B", "matched"), connection("A", "C", "failure"))

        assert routes(root, "A") == [(("matched",), "B"), (("failure",), "C")]

    def test_two_relationships_can_reach_the_same_processor(self) -> None:
        root = chain(
            connection("A", "F", "matched"),
            connection("A", "B", "failure"),
            connection("F", "B"),
            funnels="F",
        )

        assert routes(root, "A") == [(("matched",), "B"), (("failure",), "B")]

    def test_stop_at_the_next_processor(self) -> None:
        root = chain(connection("A", "B", "success"), connection("B", "C", "success"))

        assert routes(root, "A") == [(("success",), "B")]

    def test_funnel_with_several_outputs(self) -> None:
        root = chain(
            connection("A", "F", "success"),
            connection("F", "B"),
            connection("F", "C"),
            funnels="F",
        )

        assert [name for _, name in routes(root, "A")] == ["B", "C"]

    def test_cycle_of_funnels_ends(self) -> None:
        root = chain(
            connection("A", "F", "success"),
            connection("F", "G"),
            connection("G", "F"),
            connection("G", "B"),
            funnels="FG",
        )

        assert [name for _, name in routes(root, "A")] == ["B"]

    def test_cross_nested_groups_and_keep_the_connections(self) -> None:
        inner = group(
            "Inner",
            [processor("B")],
            inputPorts=[port("inner in")],
            connections=[connection("inner in", "B")],
        )
        outer = group(
            "Outer",
            groups=[inner],
            inputPorts=[port("outer in")],
            connections=[connection("outer in", "Inner/inner in")],
        )
        root = group(
            "Root",
            [processor("A")],
            [outer],
            connections=[connection("A", "Outer/outer in", "success")],
        )
        graph, components = graph_of(root)

        (route,) = graph.routes_from(components["A"])

        assert route.source is components["A"]
        assert route.destination is components["B"]
        assert len(route.connections) == 3


class TestDownstream:
    def test_shortest_path_to_every_processor(self) -> None:
        root = chain(
            connection("A", "B", "success"),
            connection("B", "C", "success"),
            connection("C", "D", "success"),
            connection("A", "C", "failure"),
        )

        assert downstream(root, "A") == [["B"], ["C"], ["C", "D"]]

    def test_retry_loop_ends(self) -> None:
        root = chain(
            connection("A", "B", "success"),
            connection("B", "C", "failure"),
            connection("C", "B", "success"),
        )

        assert downstream(root, "A") == [["B"], ["B", "C"]]

    def test_a_processor_in_a_loop_is_downstream_of_itself(self) -> None:
        root = chain(connection("A", "A", "failure"))

        assert downstream(root, "A") == [["A"]]
