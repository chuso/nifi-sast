import pytest

from nifi_sast.model import build_flow
from nifi_sast.rules.rem01 import UnsafeConnectionUrl
from tests.unit.flow_builders import context, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(
    jdbc_url_properties={"Pool": ["URL"]},
    jndi_url_properties={"Jndi": ["URL"]},
    jndi_allowed_schemes=["tcp", "ssl"],
)


def messages(type_: str, url: str | None, **parameters: str | None) -> list[str]:
    root = group("Root", [processor("A", {"URL": url}, type_=type_)], parameter_context="C")
    flow = build_flow(flow_file(root, [context("C", dict(parameters))]))
    findings = list(UnsafeConnectionUrl().check(flow, KNOWLEDGE))
    assert all(f.property_name == "URL" for f in findings)
    return [f.message for f in findings]


@pytest.mark.parametrize("url", ["jdbc:h2:mem:x", " jdbc:h2:tcp://db/x", "jdbc:wrapper:jdbc:h2:x"])
def test_reports_h2(url: str) -> None:
    assert messages("Pool", url) == [
        "Pool 'A' connects to an H2 database, whose URL can run code when the connection opens"
    ]


@pytest.mark.parametrize("url", ["jdbc:postgresql://db/h2", "jdbc:#{x}", "${url}", None])
def test_ignores_other_jdbc_urls(url: str | None) -> None:
    assert messages("Pool", url, x=None) == []


@pytest.mark.parametrize("url", ["ldap://host/o=x", " rmi://host:1099", "#{scheme}://host"])
def test_reports_jndi_schemes_that_are_not_allowed(url: str) -> None:
    (message,) = messages("Jndi", url, scheme="iiop")

    scheme = url.strip().partition("://")[0].replace("#{scheme}", "iiop")
    assert message == (
        f"Jndi 'A' uses the JNDI URL scheme '{scheme}', which NiFi does not allow by default"
    )


@pytest.mark.parametrize(
    "url",
    ["tcp://host:1", "ssl://host:1", "host(1414)", "tcp://a,ldap://b", "${scheme}://host", None],
)
def test_ignores_other_jndi_urls(url: str | None) -> None:
    assert messages("Jndi", url) == []


def test_ignores_other_components() -> None:
    assert messages("Other", "jdbc:h2:mem:x") == []
