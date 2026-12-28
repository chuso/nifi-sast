import pytest

from nifi_sast.findings import Finding
from nifi_sast.model import build_flow
from nifi_sast.rules.inj04 import ExternalDataInServer
from tests.unit.flow_builders import connection, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(
    external_sources={"Listen": {"attributes": ["ext"]}},
    client_url_properties={"Call": ["URL"]},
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
