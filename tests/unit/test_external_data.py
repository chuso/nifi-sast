from typing import Any

import pytest

from nifi_sast.expression_language import attribute_uses, parse
from nifi_sast.external_data import (
    Attribute,
    AttributesMatching,
    Content,
    ExternalData,
    ExternalDataFlow,
    carries,
)
from nifi_sast.knowledge import load_knowledge
from nifi_sast.model import build_flow
from tests.unit.flow_builders import connection, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(
    external_sources={
        "Listen": {
            "attributes": [r"http\..*"],
            "name_pattern_property": "Headers",
            "name_prefix_property": "Prefix",
        },
    },
    attribute_extractors={
        "Extract": {"relationship": "matched", "requires": {"Destination": "attribute"}}
    },
    attribute_writers={"Update": ["success"]},
    attribute_routers={
        "Route": {
            "strategy_property": "Strategy",
            "strategies": {"Name": "property", "All": "all", "Any": "any"},
            "matched": "matched",
            "unmatched": "unmatched",
        }
    },
    content_writers={
        "Replace": {
            "relationship": "success",
            "cases": [
                {
                    "when": {"Strategy": ["All"]},
                    "properties": ["Value"],
                    "replaces": True,
                    "content_reference": r"\$\d",
                },
                {"when": {"Strategy": ["Append", "Prepend"]}, "properties": ["Value"]},
            ],
        }
    },
    new_content={"Query": ["success"]},
    non_text_functions=["isEmpty", "toNumber"],
)


def dynamic(name: str, type_: str, properties: dict[str, str], *fixed: str) -> dict[str, Any]:
    """A processor whose properties are dynamic, except those in ``fixed``."""
    raw = processor(name, dict(properties), type_=type_)
    raw["propertyDescriptors"] = {key: {"dynamic": key not in fixed} for key in properties}
    return raw


def arriving(
    processors: list[dict[str, Any]], *connections: dict[str, Any], at: str = "End"
) -> set[ExternalData]:
    root = group(
        "Root", [*processors, processor("End", type_="End")], connections=list(connections)
    )
    flow = build_flow(flow_file(root))
    end = next(p for p in flow.processors if p.name == at)
    return {trace.data for trace in ExternalDataFlow(flow, KNOWLEDGE).arriving_at(end)}


LISTEN = processor("Listen", type_="Listen")
HTTP = AttributesMatching(r"http\..*")


class TestSources:
    def test_content_and_attributes(self) -> None:
        assert arriving([LISTEN], connection("Listen", "End", "success")) == {Content(), HTTP}

    def test_attributes_named_by_a_property(self) -> None:
        source = processor("Listen", {"Headers": "a|b", "Prefix": "x."}, type_="Listen")

        data = arriving([source], connection("Listen", "End", "success"))

        assert data == {Content(), HTTP, AttributesMatching(r"x\.(?:a|b)")}

    def test_only_reach_what_is_connected(self) -> None:
        assert arriving([LISTEN]) == set()

    def test_other_processors_are_not_sources(self) -> None:
        assert arriving([processor("A", type_="A")], connection("A", "End", "success")) == set()


class TestExtractors:
    def extract(self, destination: str, relationship: str) -> set[ExternalData]:
        extractor = dynamic(
            "Extract", "Extract", {"id": "$.id", "Destination": destination}, "Destination"
        )
        return arriving(
            [LISTEN, extractor],
            connection("Listen", "Extract", "success"),
            connection("Extract", "End", relationship),
        )

    def test_write_attributes_from_the_content(self) -> None:
        assert {Attribute("id"), AttributesMatching(r"id\..*")} <= self.extract(
            "attribute", "matched"
        )

    @pytest.mark.parametrize(
        ("destination", "relationship"), [("attribute", "unmatched"), ("content", "matched")]
    )
    def test_otherwise_write_nothing(self, destination: str, relationship: str) -> None:
        assert self.extract(destination, relationship) == {Content(), HTTP}

    def test_content_that_is_not_external(self) -> None:
        extractor = dynamic(
            "Extract", "Extract", {"id": "$.id", "Destination": "attribute"}, "Destination"
        )

        data = arriving(
            [LISTEN, processor("Query", type_="Query"), extractor],
            connection("Listen", "Query", "success"),
            connection("Query", "Extract", "success"),
            connection("Extract", "End", "matched"),
        )

        assert data == {HTTP}


class TestWriters:
    def update(self, relationship: str = "success", **values: str) -> set[ExternalData]:
        properties = {name.replace("_", "."): value for name, value in values.items()}
        return arriving(
            [LISTEN, dynamic("Update", "Update", properties)],
            connection("Listen", "Update", "success"),
            connection("Update", "End", relationship),
        )

    def test_copy(self) -> None:
        assert self.update(id="x-${http.id:trim()}") == {Content(), HTTP, Attribute("id")}

    def test_value_that_cannot_contain_text(self) -> None:
        assert self.update(id="${http.id:toNumber()}") == {Content(), HTTP}

    def test_overwritten_attribute_is_no_longer_external(self) -> None:
        assert self.update(http_id="fixed") == {
            Content(),
            AttributesMatching(r"http\..*", frozenset({"http.id"})),
        }

    def test_attribute_overwritten_with_itself(self) -> None:
        assert Attribute("http.id") in self.update(http_id="${http.id:trim()}")

    def test_values_use_the_attributes_as_they_arrived(self) -> None:
        # Both properties are evaluated before writing, so the copy has the original value.
        assert Attribute("copy") in self.update(http_id="fixed", copy="${http.id}")

    def test_named_attribute_is_overwritten(self) -> None:
        data = arriving(
            [
                LISTEN,
                dynamic("Copy", "Update", {"id": "${http.id}"}),
                dynamic("Reset", "Update", {"id": "0"}),
            ],
            connection("Listen", "Copy", "success"),
            connection("Copy", "Reset", "success"),
            connection("Reset", "End", "success"),
        )

        assert data == {Content(), HTTP}

    def test_other_relationships_do_not_write(self) -> None:
        assert self.update("failure", id="${http.id}") == {Content(), HTTP}


class TestRouters:
    def route(self, strategy: str, *relationships: str, **conditions: str) -> set[str]:
        """The attributes, among ``http.a`` and ``http.b``, that are external after a route."""
        router = dynamic("Route", "Route", {"Strategy": strategy, **conditions}, "Strategy")
        data = arriving(
            [LISTEN, router],
            connection("Listen", "Route", "success"),
            connection("Route", "End", *relationships),
        )
        (pattern,) = (d for d in data if isinstance(d, AttributesMatching))
        return {name for name in ("a", "b") if pattern.includes(f"http.{name}")}

    A = "${http.a:equals('1')}"
    A_OR_OTHER = "${http.a:in('2', '3')}"
    B = "${http.b:equals('1')}"

    def test_each_relationship_has_its_own_condition(self) -> None:
        assert self.route("Name", "one", one=self.A, two=self.B) == {"b"}
        assert self.route("Name", "two", one=self.A, two=self.B) == {"a"}

    def test_every_relationship_of_a_connection_has_to_check_it(self) -> None:
        assert self.route("Name", "one", "two", one=self.A, two=self.A_OR_OTHER) == {"b"}
        assert self.route("Name", "one", "two", one=self.A, two=self.B) == {"a", "b"}
        assert self.route("Name", "one", "unmatched", one=self.A) == {"a", "b"}

    def test_all_conditions_are_true(self) -> None:
        assert self.route("All", "matched", one=self.A, two=self.B) == set()

    def test_any_condition_is_true(self) -> None:
        assert self.route("Any", "matched", one=self.A, two=self.A_OR_OTHER) == {"b"}
        assert self.route("Any", "matched", one=self.A, two=self.B) == {"a", "b"}

    @pytest.mark.parametrize("strategy", ["Name", "All", "Any"])
    def test_unmatched_checks_nothing(self, strategy: str) -> None:
        assert self.route(strategy, "unmatched", one=self.A) == {"a", "b"}

    def test_property_called_like_the_unmatched_relationship(self) -> None:
        # NiFi also sends there what does not match, so the condition may be false.
        assert self.route("Name", "unmatched", unmatched=self.A) == {"a", "b"}

    @pytest.mark.parametrize("strategy", ["All", "Any"])
    def test_router_without_conditions(self, strategy: str) -> None:
        assert self.route(strategy, "matched") == {"a", "b"}

    def test_unknown_strategy(self) -> None:
        assert self.route("#{unknown}", "matched", one=self.A) == {"a", "b"}

    def test_copies_made_before_the_check_are_still_external(self) -> None:
        data = arriving(
            [
                LISTEN,
                dynamic("Copy", "Update", {"original": "${http.a}", "copy": "${http.a}"}),
                dynamic(
                    "Route", "Route", {"Strategy": "Name", "ok": "${copy:equals('1')}"}, "Strategy"
                ),
            ],
            connection("Listen", "Copy", "success"),
            connection("Copy", "Route", "success"),
            connection("Route", "End", "ok"),
        )

        assert data == {Content(), HTTP, Attribute("original")}


class TestContentWriters:
    def write(
        self, strategy: str, value: str, relationship: str = "success", source: str = "Listen"
    ) -> set[ExternalData]:
        replace = processor("Replace", {"Strategy": strategy, "Value": value}, type_="Replace")
        return arriving(
            [LISTEN, processor("Query", type_="Query"), replace],
            connection("Listen", "Query", "success"),
            connection(source, "Replace", "success"),
            connection("Replace", "End", relationship),
        )

    def test_fixed_text_replaces_the_content(self) -> None:
        assert self.write("All", "fixed") == {HTTP}

    def test_text_added_to_the_content_keeps_it(self) -> None:
        assert self.write("Prepend", "fixed") == {Content(), HTTP}

    @pytest.mark.parametrize("strategy", ["All", "Append"])
    def test_external_attribute_makes_the_content_external(self, strategy: str) -> None:
        assert self.write(strategy, "x ${http.id}", source="Query") == {Content(), HTTP}

    def test_value_that_cannot_contain_text(self) -> None:
        assert self.write("All", "x ${http.id:toNumber()}", source="Query") == {HTTP}

    def test_reference_to_the_replaced_content(self) -> None:
        assert self.write("All", "x $1") == {Content(), HTTP}
        assert self.write("All", "x $1", source="Query") == {HTTP}

    def test_property_that_is_not_used_by_the_strategy(self) -> None:
        assert self.write("Other", "${http.id}", source="Query") == {HTTP}

    def test_other_relationships_do_not_write(self) -> None:
        assert self.write("All", "fixed", "failure") == {Content(), HTTP}


@pytest.mark.parametrize(
    ("changes", "external"),
    [
        ({}, False),
        ({"Replacement Value": "SELECT '$1'"}, True),
        ({"Replacement Value": "SELECT '${filename}'"}, True),
        ({"Search Value": "[0-9]+"}, True),
        ({"Line-by-Line Evaluation Mode": "First-Line"}, True),
        ({"Replacement Strategy": "Always Replace"}, False),
        ({"Replacement Strategy": "Always Replace", "Replacement Value": "SELECT '$1'"}, False),
        ({"Replacement Strategy": "Literal Replace"}, True),
        ({"Replacement Strategy": "Append"}, True),
        ({"Replacement Strategy": "Surround"}, True),
    ],
)
def test_content_written_by_replace_text(changes: dict[str, str | None], external: bool) -> None:
    """The packaged knowledge of ReplaceText, from its default values."""
    standard = "org.apache.nifi.processors.standard"
    properties: dict[str, str | None] = {
        "Replacement Strategy": "Regex Replace",
        "Search Value": "(?s)(^.*$)",
        "Replacement Value": "SELECT 1",
        "Evaluation Mode": "Line-by-Line",
        "Line-by-Line Evaluation Mode": "All",
    }
    root = group(
        "Root",
        [
            processor("Listen", type_=f"{standard}.ListenHTTP"),
            processor("Replace", properties | changes, type_=f"{standard}.ReplaceText"),
            processor("End", type_="End"),
        ],
        connections=[
            connection("Listen", "Replace", "success"),
            connection("Replace", "End", "success"),
        ],
    )
    flow = build_flow(flow_file(root))

    traces = ExternalDataFlow(flow, load_knowledge()).arriving_at(flow.processors[-1])

    assert (Content() in {trace.data for trace in traces}) is external


def test_new_content_is_not_external() -> None:
    query = processor("Query", type_="Query")
    before = connection("Listen", "Query", "success")

    assert arriving([LISTEN, query], before, connection("Query", "End", "success")) == {HTTP}
    assert Content() in arriving([LISTEN, query], before, connection("Query", "End", "failure"))


def test_loops_end() -> None:
    data = arriving(
        [LISTEN, dynamic("Update", "Update", {"a": "${b}", "b": "${a}${http.x}"})],
        connection("Listen", "Update", "success"),
        connection("Update", "Update", "success"),
        connection("Update", "End", "success"),
    )

    assert data == {Content(), HTTP, Attribute("a"), Attribute("b")}


class TestBranches:
    """Branches that join again, each one overwriting an attribute."""

    def test_attribute_is_external_if_some_branch_does_not_overwrite_it(self) -> None:
        data = arriving(
            [
                LISTEN,
                dynamic("One", "Update", {"http.a": "1", "http.b": "1"}),
                dynamic("Two", "Update", {"http.b": "2", "http.c": "2"}),
            ],
            connection("Listen", "One", "success"),
            connection("Listen", "Two", "success"),
            connection("One", "End", "success"),
            connection("Two", "End", "success"),
        )

        assert data == {Content(), AttributesMatching(r"http\..*", frozenset({"http.b"}))}

    def test_many_branches_do_not_multiply_the_work(self) -> None:
        processors = [LISTEN]
        connections = []
        previous = "Listen"
        for level in range(40):
            join = f"Join {level}"
            processors.append(processor(join, type_="Log"))
            for side in ("left", "right"):
                name = f"{side} {level}"
                processors.append(dynamic(name, "Update", {f"http.{side}{level}": "fixed"}))
                connections.append(connection(previous, name, "success"))
                connections.append(connection(name, join, "success"))
            previous = join
        connections.append(connection(previous, "End", "success"))

        assert arriving(processors, *connections) == {Content(), HTTP}


def test_trace_has_the_steps_where_the_data_changes() -> None:
    extractor = dynamic(
        "Extract", "Extract", {"id": "$.id", "Destination": "attribute"}, "Destination"
    )
    root = group(
        "Root",
        [
            LISTEN,
            processor("Log", type_="Log"),
            extractor,
            dynamic("Update", "Update", {"copy": "${id}"}),
            processor("End", type_="End"),
        ],
        connections=[
            connection("Listen", "Log", "success"),
            connection("Log", "Extract", "success"),
            connection("Extract", "Update", "matched"),
            connection("Update", "End", "success"),
        ],
    )
    flow = build_flow(flow_file(root))

    traces = ExternalDataFlow(flow, KNOWLEDGE).arriving_at(flow.processors[-1])
    trace = next(t for t in traces if t.data == Attribute("copy"))

    assert [(step.processor.name, step.property_name) for step in trace.steps] == [
        ("Listen", None),
        ("Extract", "id"),
        ("Update", "copy"),
    ]


def test_external_attributes_in_a_value() -> None:
    end = processor("End", {"Query": "${http.id} ${other} ${allMatchingAttributes('h.*')}"})
    root = group("Root", [LISTEN, end], connections=[connection("Listen", "End", "success")])
    flow = build_flow(flow_file(root))
    external_data = ExternalDataFlow(flow, KNOWLEDGE)
    end_processor = flow.processors[-1]

    found = external_data.attributes_in(end_processor, flow.expressions(end_processor, "Query"))

    assert {name: trace.data for name, trace in found.items()} == {"http.id": HTTP, "h.*": HTTP}
    assert external_data.attributes_in(end_processor, parse("${other}")) == {}


class TestCarries:
    def carries(self, text: str, data: ExternalData) -> bool:
        (use, *_) = attribute_uses(parse(text))
        return carries(use, data, KNOWLEDGE)

    @pytest.mark.parametrize(
        ("text", "data", "expected"),
        [
            ("${a}", Attribute("a"), True),
            ("${a}", Attribute("b"), False),
            ("${a}", Content(), False),
            ("${http.id}", HTTP, True),
            ("${other}", HTTP, False),
            ("${http.id}", AttributesMatching(r"http\..*", frozenset({"http.id"})), False),
            ("${allMatchingAttributes('h.*'):join(',')}", HTTP, True),
            ("${allMatchingAttributes('h.*'):join(',')}", Attribute("a"), False),
            ("${${name}}", Attribute("a"), True),
            ("${${name}}", HTTP, True),
            ("${a:trim()}", Attribute("a"), True),
            ("${a:trim():toNumber():append('x')}", Attribute("a"), False),
            ("${a:isEmpty():ifElse('1', '2')}", Attribute("a"), False),
            ("${a:ifElse('1', '2')}", Attribute("a"), False),
            ("${literal('x'):ifElse(${a}, '2')}", Attribute("a"), True),
        ],
    )
    def test_whether_the_data_is_in_the_result(
        self, text: str, data: ExternalData, expected: bool
    ) -> None:
        assert self.carries(text, data) is expected
