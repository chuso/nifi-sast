from itertools import pairwise
from typing import Any

import pytest

from nifi_sast.findings import Finding
from nifi_sast.model import build_flow
from nifi_sast.rules.inj04 import ExternalDataInServer
from tests.unit.flow_builders import connection, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(
    external_sources={"Listen": {"attributes": ["ext"]}},
    client_url_properties={"Call": ["URL"]},
    attribute_writers={"Write": ["success"]},
)


def findings(url: str) -> list[Finding]:
    root = group(
        "Root",
        [processor("Listen", type_="Listen"), processor("Notify", {"URL": url}, type_="Call")],
        connections=[connection("Listen", "Notify", "success")],
    )
    return list(ExternalDataInServer().check(build_flow(flow_file(root)), KNOWLEDGE))


def test_message() -> None:
    (finding,) = findings("https://${ext}/api")

    assert finding.message == "Call 'Notify' uses external data in 'URL', through attribute 'ext'"


@pytest.mark.parametrize(
    "url",
    [
        "${ext}",
        "${ext}://host/",
        "https://${ext}",
        "https://a.${ext}.example/api",
        "https://user:${ext}@host/",
        "https://host:${ext}/",
        "https://host${ext}",
        "https://${host}${ext}",
        "${scheme}://${ext}/",
        "https:///${ext}/",
        r"https:\\${ext}/",
        "#{unknown}${ext}",
        "https://${host}.${ext}/${ext}",
    ],
)
def test_data_that_can_change_the_server(url: str) -> None:
    assert len(findings(url)) == 1


@pytest.mark.parametrize(
    "url",
    [
        "https://host/${ext}",
        "https://host:8443/${ext}",
        "https://host?id=${ext}",
        "https://host#${ext}",
        "https://${host}/${ext}",
        "${base}/api/${ext}",
        "#{unknown}/api/${ext}",
        "${base}/api?next=http://${ext}",
        "https://${host}/",
        "https://host/",
    ],
)
def test_data_after_the_server(url: str) -> None:
    assert findings(url) == []


def findings_through_attributes(url: str, *attributes: dict[str, str]) -> list[Finding]:
    """The findings if each of ``attributes`` is written by a Processor before the request."""
    writers = [writer(f"Write{n}", names) for n, names in enumerate(attributes)]
    names = ["Listen", *(w["name"] for w in writers), "Notify"]
    root = group(
        "Root",
        [
            processor("Listen", type_="Listen"),
            *writers,
            processor("Notify", {"URL": url}, type_="Call"),
        ],
        connections=[connection(a, b, "success") for a, b in pairwise(names)],
    )
    return list(ExternalDataInServer().check(build_flow(flow_file(root)), KNOWLEDGE))


def writer(name: str, attributes: dict[str, str]) -> dict[str, Any]:
    raw = processor(name, dict(attributes), type_="Write")
    raw["propertyDescriptors"] = {attribute: {"dynamic": True} for attribute in attributes}
    return raw


@pytest.mark.parametrize("value", ["https://host/${ext}", "host?q=${ext}", "${base}/api/${ext}"])
@pytest.mark.parametrize("url", ["${url}", "${url}&page=1", "https://${url}"])
def test_attribute_with_data_after_the_server(value: str, url: str) -> None:
    assert findings_through_attributes(url, {"url": value}) == []


def test_copy_of_an_attribute_with_data_after_the_server() -> None:
    assert (
        findings_through_attributes(
            "${copy}", {"url": "https://host/${ext}"}, {"copy": "${url}&page=1"}
        )
        == []
    )


@pytest.mark.parametrize(
    ("value", "url"),
    [
        ("${ext}", "${url}"),
        ("https://${ext}/api", "${url}"),
        ("https://${ext}/${ext}", "${url}"),
        # The part of the value with the external data can be used on its own.
        ("https://host/${ext}", "${url:substringAfterLast('/')}"),
        # The client ignores the additional slash, so the server is the external data.
        ("/${ext}", "https://${url}"),
        ("https://host/${ext}", "https://${ext}/${url}"),
    ],
)
def test_attribute_with_data_that_can_change_the_server(value: str, url: str) -> None:
    assert len(findings_through_attributes(url, {"url": value})) == 1


def test_loop_that_adds_text_to_the_url_ends() -> None:
    root = group(
        "Root",
        [
            processor("Listen", type_="Listen"),
            writer("Next", {"ext": "https://host/${ext}"}),
            processor("Notify", {"URL": "${ext}"}, type_="Call"),
        ],
        connections=[
            connection("Listen", "Next", "success"),
            connection("Next", "Next", "success"),
            connection("Next", "Notify", "success"),
        ],
    )

    assert list(ExternalDataInServer().check(build_flow(flow_file(root)), KNOWLEDGE)) == []
