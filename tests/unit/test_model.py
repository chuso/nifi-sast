from pathlib import Path
from typing import Any

import pytest

from nifi_sast.model import Component, ComponentKind, Flow, PropertyDescriptor, build_flow
from nifi_sast.source import load_flow_file
from tests.unit.flow_builders import context, flow_file, group, processor

FORMATS = Path(__file__).parents[1] / "formats"
RENAMED_PROPERTIES = {"PutSQL": {"SQL Statement": ["statement", "putsql-sql-statement"]}}


class TestStructure:
    def test_collects_processors_from_nested_groups(self) -> None:
        root = group("Root", [processor("A")], groups=[group("Child", [processor("B")])])

        flow = build_flow(flow_file(root))

        assert [p.name for p in flow.processors] == ["A", "B"]

    def test_keeps_the_path_of_groups_that_contain_a_component(self) -> None:
        root = group("Root", groups=[group("Orders", groups=[group("Notify", [processor("A")])])])

        (component,) = build_flow(flow_file(root)).processors

        assert component.group.names == ("Root", "Orders", "Notify")

    def test_collects_controller_services(self) -> None:
        service = processor("Pool", type_="org.apache.nifi.dbcp.DBCPConnectionPool")
        service["componentType"] = "CONTROLLER_SERVICE"
        root = group("Root", controller_services=[service])

        (component,) = build_flow(flow_file(root)).components

        assert component.kind is ComponentKind.CONTROLLER_SERVICE
        assert component.short_type == "DBCPConnectionPool"

    def test_component_knows_the_json_path_of_its_properties(self) -> None:
        root = group("Root", groups=[group("Child", [processor("A")])])

        (component,) = build_flow(flow_file(root)).processors

        assert component.property_path("HTTP URL") == (
            "flowContents",
            "processGroups",
            0,
            "processors",
            0,
            "properties",
            "HTTP URL",
        )

    def test_reads_git_registry_snapshots(self) -> None:
        flow = build_flow(load_flow_file(FORMATS / "git-snapshot-values-removed.json"))

        (component,) = flow.processors
        assert component.name == "Check stock"
        assert component.short_type == "InvokeHTTP"


class TestPropertyResolution:
    def test_property_without_parameters(self) -> None:
        root = group("Root", [processor("A", {"HTTP URL": "http://x"})])
        flow = build_flow(flow_file(root))

        value = flow.resolve(flow.processors[0], "HTTP URL")

        assert value is not None
        assert value.text == "http://x"
        assert value.parameters == ()

    def test_missing_and_null_properties_are_not_set(self) -> None:
        root = group("Root", [processor("A", {"SSL Context Service": None})])
        flow = build_flow(flow_file(root))

        assert flow.resolve(flow.processors[0], "SSL Context Service") is None
        assert flow.resolve(flow.processors[0], "HTTP URL") is None

    def test_replaces_a_whole_value_parameter(self) -> None:
        root = group("Root", [processor("A", {"HTTP URL": "#{url}"})], parameter_context="Ctx")
        flow = build_flow(flow_file(root, [context("Ctx", {"url": "http://erp"})]))

        value = flow.resolve(flow.processors[0], "HTTP URL")

        assert value is not None
        assert value.text == "http://erp"
        assert [p.name for p in value.parameters] == ["url"]

    def test_replaces_a_partial_parameter(self) -> None:
        root = group(
            "Root", [processor("A", {"HTTP URL": "#{base}/stock?q=#{q}"})], parameter_context="Ctx"
        )
        flow = build_flow(flow_file(root, [context("Ctx", {"base": "http://w/api", "q": "1"})]))

        value = flow.resolve(flow.processors[0], "HTTP URL")

        assert value is not None
        assert value.text == "http://w/api/stock?q=1"

    def test_supports_quoted_parameter_names(self) -> None:
        root = group(
            "Root", [processor("A", {"HTTP URL": "#{'base url'}/x"})], parameter_context="Ctx"
        )
        flow = build_flow(flow_file(root, [context("Ctx", {"base url": "http://w"})]))

        value = flow.resolve(flow.processors[0], "HTTP URL")

        assert value is not None
        assert value.text == "http://w/x"

    def test_escaped_references_are_literal(self) -> None:
        root = group("Root", [processor("A", {"X": "##{url} and ###{url}"})], parameter_context="C")
        flow = build_flow(flow_file(root, [context("C", {"url": "v"})]))

        value = flow.resolve(flow.processors[0], "X")

        assert value is not None
        assert value.text == "#{url} and #v"

    def test_parameter_without_value_makes_the_value_unknown(self) -> None:
        root = group("Root", [processor("A", {"HTTP URL": "#{url}/x"})], parameter_context="Ctx")
        flow = build_flow(flow_file(root, [context("Ctx", {"url": None})]))

        value = flow.resolve(flow.processors[0], "HTTP URL")

        assert value is not None
        assert value.text is None

    def test_group_without_context_makes_the_value_unknown(self) -> None:
        root = group("Root", [processor("A", {"HTTP URL": "#{url}"})])
        flow = build_flow(flow_file(root, [context("Ctx", {"url": "http://x"})]))

        value = flow.resolve(flow.processors[0], "HTTP URL")

        assert value is not None
        assert value.text is None

    def test_child_groups_use_their_own_context(self) -> None:
        child = group("Child", [processor("A", {"U": "#{url}"})], parameter_context="Child ctx")
        root = group("Root", groups=[child], parameter_context="Root ctx")
        contexts = [context("Root ctx", {"url": "root"}), context("Child ctx", {"url": "child"})]
        flow = build_flow(flow_file(root, contexts))

        value = flow.resolve(flow.processors[0], "U")

        assert value is not None
        assert value.text == "child"

    def test_own_parameters_take_precedence_over_inherited_ones(self) -> None:
        root = group("Root", [processor("A", {"U": "#{a}-#{b}-#{c}"})], parameter_context="Own")
        contexts = [
            context("Own", {"a": "own"}, inherited=["First", "Second"]),
            context("First", {"a": "first", "b": "first"}),
            context("Second", {"b": "second", "c": "second"}),
        ]
        flow = build_flow(flow_file(root, contexts))

        value = flow.resolve(flow.processors[0], "U")

        assert value is not None
        assert value.text == "own-first-second"

    def test_inheritance_cycles_do_not_loop(self) -> None:
        root = group("Root", [processor("A", {"U": "#{missing}"})], parameter_context="A")
        contexts = [context("A", {}, inherited=["B"]), context("B", {}, inherited=["A"])]
        flow = build_flow(flow_file(root, contexts))

        value = flow.resolve(flow.processors[0], "U")

        assert value is not None
        assert value.text is None

    def test_parameter_knows_its_json_path(self) -> None:
        root = group("Root", [processor("A", {"U": "#{url}"})], parameter_context="Ctx")
        flow = build_flow(flow_file(root, [context("Ctx", {"other": "o", "url": "u"})]))

        value = flow.resolve(flow.processors[0], "U")

        assert value is not None
        assert value.parameters[0].path == ("parameterContexts", "Ctx", "parameters", 1, "value")

    def test_parameter_knows_its_context(self) -> None:
        root = group("Root", [processor("A", {"U": "#{url}"})], parameter_context="Child")
        contexts = [context("Child", {}, inherited=["Base"]), context("Base", {"url": "u"})]
        flow = build_flow(flow_file(root, contexts))

        value = flow.resolve(flow.processors[0], "U")

        assert value is not None
        assert value.parameters[0].context == "Base"


def test_hashes_that_do_not_open_a_reference_are_literal() -> None:
    root = group("Root", [processor("A", {"X": "a#b ## #{unclosed"})], parameter_context="C")
    flow = build_flow(flow_file(root, [context("C", {})]))

    value = flow.resolve(flow.processors[0], "X")

    assert value is not None
    assert value.text == "a#b ## #{unclosed"


class TestPropertyDescriptors:
    def test_describe_the_properties_of_a_component(self) -> None:
        raw = processor("A", {"Password": "x"})
        raw["propertyDescriptors"] = {
            "Password": {"sensitive": True, "dynamic": True, "identifiesControllerService": True}
        }

        (component,) = build_flow(flow_file(group("Root", [raw]))).components

        assert component.descriptor("Password") == PropertyDescriptor(
            sensitive=True, dynamic=True, identifies_controller_service=True
        )

    def test_missing_descriptor_has_defaults(self) -> None:
        (component,) = build_flow(flow_file(group("Root", [processor("A")]))).components

        assert component.descriptor("X") == PropertyDescriptor()


class TestUnsetProperties:
    def test_are_not_part_of_the_model(self) -> None:
        root = group("Root", [processor("A", {"HTTP URL": "https://x", "Username": None})])

        (component,) = build_flow(flow_file(root)).components

        assert component.properties == {"HTTP URL": "https://x"}

    def test_empty_values_are_kept(self) -> None:
        root = group("Root", [processor("A", {"Prefix": ""})])

        (component,) = build_flow(flow_file(root)).components

        assert component.properties == {"Prefix": ""}


class TestAttributeUses:
    def names(self, value: str, parameters: dict[str, str | None]) -> list[tuple[str, ...]]:
        root = group("Root", [processor("A", {"Text": value})], parameter_context="C")
        flow = build_flow(flow_file(root, [context("C", parameters)]))
        return [use.names for use in flow.attribute_uses(flow.processors[0], "Text")]

    def test_property_that_is_not_set(self) -> None:
        flow = build_flow(flow_file(group("Root", [processor("A")])))

        assert flow.attribute_uses(flow.processors[0], "Text") == []

    def test_expression_in_the_value_of_a_parameter(self) -> None:
        assert self.names("/data/#{dir}", {"dir": "${customer}"}) == [("customer",)]

    def test_parameter_inside_an_expression_is_not_an_attribute(self) -> None:
        assert self.names("${a:append(#{suffix})}", {"suffix": "b"}) == [("a",)]
        assert self.names("${#{suffix}}", {"suffix": "b"}) == []

    def test_unknown_parameters_do_not_hide_the_attributes(self) -> None:
        assert self.names("#{table} ${a} #{missing}", {"table": None}) == [("a",)]


class TestIdentifierPath:
    def path_of(self, flow: Flow, *names: str) -> str:
        component = next(c for c in flow.components if (*c.container, c.name) == names)
        return flow.identifier_path(component)

    def test_is_the_identifier_if_no_other_component_has_it(self) -> None:
        flow = build_flow(flow_file(group("Root", groups=[group("One", [processor("A")])])))

        assert self.path_of(flow, "Root", "One", "A") == "id-A"

    def test_has_the_groups_below_the_root_if_the_identifier_is_repeated(self) -> None:
        # Each copy of "Shop" has in turn the contents of a versioned group.
        def shop(name: str) -> dict[str, Any]:
            return group(name, groups=[group("Errors", [processor("A")])])

        flow = build_flow(flow_file(group("Root", groups=[shop("One"), shop("Two")])))

        assert self.path_of(flow, "Root", "One", "Errors", "A") == "id-One/id-Errors/id-A"
        assert self.path_of(flow, "Root", "Two", "Errors", "A") == "id-Two/id-Errors/id-A"


class TestRenamedProperties:
    """Flows exported from a NiFi version in which a property had another name."""

    def _component(self, raw: dict[str, Any]) -> Component:
        (component,) = build_flow(flow_file(group("Root", [raw])), RENAMED_PROPERTIES).components
        return component

    @pytest.mark.parametrize("old_name", ["statement", "putsql-sql-statement"])
    def test_have_their_current_name(self, old_name: str) -> None:
        component = self._component(processor("A", {old_name: "SELECT 1"}, "PutSQL"))

        assert component.properties == {"SQL Statement": "SELECT 1"}

    def test_keep_their_descriptor(self) -> None:
        raw = processor("A", {"statement": "SELECT 1"}, "PutSQL")
        raw["propertyDescriptors"] = {"statement": {"sensitive": True}}

        assert self._component(raw).descriptor("SQL Statement").sensitive

    def test_are_located_by_the_name_in_the_file(self) -> None:
        component = self._component(processor("A", {"statement": "SELECT 1"}, "PutSQL"))

        assert component.property_path("SQL Statement")[-2:] == ("properties", "statement")

    def test_current_name_has_preference(self) -> None:
        properties: dict[str, str | None] = {"statement": "old", "SQL Statement": "current"}
        component = self._component(processor("A", properties, "PutSQL"))

        assert component.properties["SQL Statement"] == "current"
        assert component.property_path("SQL Statement")[-1] == "SQL Statement"

    def test_name_chosen_by_the_author_of_the_flow_is_not_changed(self) -> None:
        raw = processor("A", {"statement": "SELECT 1"}, "PutSQL")
        raw["propertyDescriptors"] = {"statement": {"dynamic": True}}

        assert self._component(raw).properties == {"statement": "SELECT 1"}

    def test_other_types_are_not_changed(self) -> None:
        component = self._component(processor("A", {"statement": "SELECT 1"}, "ExecuteSQL"))

        assert component.properties == {"statement": "SELECT 1"}
