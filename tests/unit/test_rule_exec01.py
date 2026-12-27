from typing import Any

from nifi_sast.findings import Finding
from nifi_sast.model import build_flow
from nifi_sast.rules.exec01 import ExecuteCodeComponent
from tests.unit.flow_builders import flow_file, group, knowledge, processor

EXECUTE_PROCESS = "org.apache.nifi.processors.standard.ExecuteProcess"
SCRIPTED_READER = "org.apache.nifi.record.script.ScriptedReader"
KNOWLEDGE = knowledge(execute_code_components=[EXECUTE_PROCESS, SCRIPTED_READER])


def check(root: dict[str, Any]) -> list[Finding]:
    return list(ExecuteCodeComponent().check(build_flow(flow_file(root)), KNOWLEDGE))


def test_reports_processor_that_requires_execute_code() -> None:
    (finding,) = check(group("Root", [processor("A", type_=EXECUTE_PROCESS)]))

    assert finding.rule_id == "EXEC-01"
    assert finding.component.name == "A"
    assert "ExecuteProcess 'A'" in finding.message
    assert "execute code" in finding.message


def test_reports_controller_service_that_requires_execute_code() -> None:
    service = processor("Reader", type_=SCRIPTED_READER)

    (finding,) = check(group("Root", controller_services=[service]))

    assert finding.component.name == "Reader"


def test_reports_components_in_nested_groups() -> None:
    child = group("Child", [processor("A", type_=EXECUTE_PROCESS)])

    (finding,) = check(group("Root", groups=[child]))

    assert finding.component.group.names == ("Root", "Child")


def test_ignores_other_components() -> None:
    assert check(group("Root", [processor("A")])) == []


def test_matches_the_fully_qualified_type() -> None:
    assert check(group("Root", [processor("A", type_="org.example.ExecuteProcess")])) == []


def test_finding_points_to_the_component_type_and_has_no_property() -> None:
    root = group("Root", [processor("Other"), processor("A", type_=EXECUTE_PROCESS)])
    file = flow_file(root)

    (finding,) = ExecuteCodeComponent().check(build_flow(file), KNOWLEDGE)

    assert finding.property_name is None
    assert finding.related_locations == ()
    assert finding.location.line == file.lines.line_of(("flowContents", "processors", 1, "type"))
