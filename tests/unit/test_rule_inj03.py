from nifi_sast.findings import Finding
from nifi_sast.model import build_flow
from nifi_sast.rules.inj03 import ExternalDataInPath
from tests.unit.flow_builders import connection, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(
    external_sources={"Listen": {"attributes": ["filename", "id"]}},
    file_path_properties={"Put": ["Directory"], "Fetch": ["File"]},
    file_name_attributes={"Put": "filename"},
)


def findings(type_: str, properties: dict[str, str | None]) -> list[Finding]:
    root = group(
        "Root",
        [processor("Listen", type_="Listen"), processor("Invoice", properties, type_=type_)],
        connections=[connection("Listen", "Invoice", "success")],
    )
    return list(ExternalDataInPath().check(build_flow(flow_file(root)), KNOWLEDGE))


def test_name_of_the_file_in_an_attribute() -> None:
    (finding,) = findings("Put", {"Directory": "/data"})

    assert finding.property_name is None
    assert finding.message == (
        "Put 'Invoice' uses external data as the name of the file, through attribute 'filename'"
    )
    assert [related.description for related in finding.related_locations] == [
        "External data received by Listen 'Listen'"
    ]


def test_directory_and_name_are_different_findings() -> None:
    found = findings("Put", {"Directory": "/data/${id}"})

    assert [finding.property_name for finding in found] == ["Directory", None]


def test_attribute_that_the_processor_does_not_use() -> None:
    assert findings("Fetch", {"File": "/data/file"}) == []


def test_position_in_the_path_does_not_matter() -> None:
    assert len(findings("Fetch", {"File": "/data/${id}/file"})) == 1
