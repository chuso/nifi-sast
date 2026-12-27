from typing import Any

from nifi_sast.model import Component, Connectable, Flow, Funnel, Port, PortKind, build_flow
from tests.unit.flow_builders import connection, flow_file, funnel, group, port, processor


def flow_with(root: dict[str, Any]) -> Flow:
    return build_flow(flow_file(root))


def label(node: Connectable) -> str:
    return node.identifier if isinstance(node, Funnel) else node.name


def ends(flow: Flow) -> list[tuple[str, str]]:
    return [(label(c.source), label(c.destination)) for c in flow.connections]


class TestConnections:
    def test_join_components_of_the_same_group(self) -> None:
        flow = flow_with(
            group(
                "Root",
                [processor("A"), processor("B")],
                funnels=[funnel("F")],
                connections=[connection("A", "F", "success"), connection("F", "B")],
            )
        )

        assert ends(flow) == [("A", "id-F"), ("id-F", "B")]

    def test_relationships_are_sorted_and_empty_ones_dropped(self) -> None:
        flow = flow_with(
            group(
                "Root",
                [processor("A"), processor("B")],
                funnels=[funnel("F")],
                connections=[connection("A", "F", "unmatched", "failure"), connection("F", "B")],
            )
        )

        assert [c.relationships for c in flow.connections] == [("failure", "unmatched"), ()]

    def test_enter_and_leave_child_groups_through_ports(self) -> None:
        child = group(
            "Child",
            [processor("B")],
            inputPorts=[port("in")],
            outputPorts=[port("out")],
            connections=[connection("in", "B"), connection("B", "out", "success")],
        )
        root = group(
            "Root",
            [processor("A"), processor("C")],
            [child],
            connections=[connection("A", "Child/in", "success"), connection("Child/out", "C")],
        )

        flow = flow_with(root)

        assert sorted(ends(flow)) == [("A", "in"), ("B", "out"), ("in", "B"), ("out", "C")]
        entry = next(c.destination for c in flow.connections if label(c.source) == "A")
        assert isinstance(entry, Port)
        assert entry.kind is PortKind.INPUT
        assert entry.group.names == ("Root", "Child")

    def test_copies_of_a_versioned_group_repeat_identifiers(self) -> None:
        def copy(name: str) -> dict[str, Any]:
            return group(
                name,
                [processor("B")],
                inputPorts=[port("in")],
                connections=[connection("in", "B")],
            )

        root = group(
            "Root",
            [processor("A")],
            [copy("One"), copy("Two")],
            connections=[connection("A", "Two/in", "success")],
        )

        destinations = [c.destination.group.name for c in flow_with(root).connections]

        assert destinations == ["Two", "One", "Two"]

    def test_port_is_found_when_the_group_identifier_is_unknown(self) -> None:
        root = group(
            "Root",
            [processor("A")],
            [group("Child", inputPorts=[port("in")])],
            connections=[connection("A", "Other/in", "success")],
        )

        assert ends(flow_with(root)) == [("A", "in")]

    def test_connections_to_remote_process_groups_are_left_out(self) -> None:
        root = group(
            "Root",
            [processor("A")],
            connections=[connection("A", "Remote/orders", "success")],
        )

        assert flow_with(root).connections == []


class TestControllerServices:
    PROPERTY = "Pool"

    def client(self, value: str = "id-Db") -> dict[str, Any]:
        component = processor("Query", {self.PROPERTY: value})
        component["propertyDescriptors"] = {self.PROPERTY: {"identifiesControllerService": True}}
        return component

    def service_of(self, root: dict[str, Any]) -> Component | None:
        flow = flow_with(root)
        (query,) = flow.processors
        return flow.controller_service(query, self.PROPERTY)

    def test_found_in_the_same_group(self) -> None:
        service = self.service_of(
            group("Root", [self.client()], controller_services=[processor("Db")])
        )

        assert service is not None
        assert service.name == "Db"

    def test_the_closest_ancestor_wins(self) -> None:
        middle = group(
            "Middle",
            groups=[group("Child", [self.client()])],
            controller_services=[processor("Db")],
        )

        service = self.service_of(
            group("Root", groups=[middle], controller_services=[processor("Db")])
        )

        assert service is not None
        assert service.group.name == "Middle"

    def test_services_of_other_groups_are_not_visible(self) -> None:
        sibling = group("Sibling", controller_services=[processor("Db")])

        assert self.service_of(group("Root", [self.client()], [sibling])) is None

    def test_service_outside_the_flow_is_unknown(self) -> None:
        assert self.service_of(group("Root", [self.client("other")])) is None

    def test_other_properties_do_not_refer_to_services(self) -> None:
        root = group(
            "Root", [processor("A", {"Text": "id-Db"})], controller_services=[processor("Db")]
        )
        flow = flow_with(root)

        assert flow.controller_service(flow.processors[0], "Text") is None
        assert flow.controller_service(flow.processors[0], "Missing") is None
