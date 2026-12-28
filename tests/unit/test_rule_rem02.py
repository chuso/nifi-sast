import pytest

from nifi_sast.model import build_flow
from nifi_sast.rules.rem02 import RemoteLibrary
from tests.unit.flow_builders import context, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(library_properties={"Pool": ["Driver"]})


def messages(type_: str, locations: str | None, **parameters: str | None) -> list[str]:
    root = group(
        "Root", [processor("A", {"Driver": locations}, type_=type_)], parameter_context="C"
    )
    flow = build_flow(flow_file(root, [context("C", dict(parameters))]))
    findings = list(RemoteLibrary().check(flow, KNOWLEDGE))
    assert all(f.property_name == "Driver" for f in findings)
    return [f.message for f in findings]


@pytest.mark.parametrize(
    ("locations", "shown"),
    [
        ("https://x/a.jar", "https://x/a.jar"),
        ("/opt/a.jar , http://x/b.jar", "http://x/b.jar"),
        ("#{url}", "https://p/c.jar"),
        ("https://${host}/a.jar", "https://${host}/a.jar"),
        ("http://x/a.jar,https://y/b.jar", "http://x/a.jar, https://y/b.jar"),
        ("https://user:secret@x/a.jar?token=1", "https://user:***@x/a.jar?***"),
    ],
)
def test_reports_remote_urls(locations: str, shown: str) -> None:
    assert messages("Pool", locations, url="https://p/c.jar") == [
        f"Pool 'A' runs code from {shown}"
    ]


@pytest.mark.parametrize(
    "locations",
    ["/opt/a.jar", "file:///opt/a.jar", "/opt/http://x", "${driver}", "#{url}", "", None],
)
def test_ignores_other_locations(locations: str | None) -> None:
    assert messages("Pool", locations, url=None) == []


def test_ignores_other_components() -> None:
    assert messages("Other", "https://x/a.jar") == []
