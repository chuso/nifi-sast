import pytest

from nifi_sast.findings import Finding
from nifi_sast.model import build_flow
from nifi_sast.rules.inj02 import ExternalDataInCommand
from tests.unit.flow_builders import connection, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(
    external_sources={"Listen": {"attributes": ["id"]}},
    command_runners={
        "Run": {
            "path_property": "Path",
            "strategy_property": "Strategy",
            "argument_properties": {"List": "Arguments", "Dynamic": r"argument\.[0-9]+"},
        }
    },
)


def findings(properties: dict[str, str | None], type_: str = "Run") -> list[Finding]:
    root = group(
        "Root",
        [processor("Listen", type_="Listen"), processor("Report", properties, type_=type_)],
        connections=[connection("Listen", "Report", "success")],
    )
    return list(ExternalDataInCommand().check(build_flow(flow_file(root)), KNOWLEDGE))


def test_message() -> None:
    (finding,) = findings({"Path": "report.sh", "Strategy": "List", "Arguments": "-c;${id}"})

    assert finding.message == (
        "Run 'Report' uses external data in 'Arguments', through attribute 'id'"
    )


@pytest.mark.parametrize(
    ("strategy", "expected"),
    [
        ("List", ["Path", "Arguments"]),
        ("Dynamic", ["Path", "argument.1", "argument.10"]),
        (None, ["Path"]),
        ("#{unknown}", ["Path"]),
    ],
)
def test_only_the_arguments_of_the_strategy_are_used(
    strategy: str | None, expected: list[str]
) -> None:
    names = ["Path", "Arguments", "argument.1", "argument.10", "argument.x", "VARIABLE"]
    properties: dict[str, str | None] = dict.fromkeys(names, "${id}")

    assert [
        finding.property_name for finding in findings({**properties, "Strategy": strategy})
    ] == expected


def test_other_processors_do_not_run_commands() -> None:
    assert findings({"Path": "${id}"}, type_="Log") == []
