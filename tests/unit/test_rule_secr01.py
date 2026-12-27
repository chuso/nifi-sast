from typing import Any

import pytest

from nifi_sast.findings import Finding
from nifi_sast.model import build_flow
from nifi_sast.rules.secr01 import UnprotectedCredential
from tests.unit.flow_builders import INVOKE_HTTP, context, flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(http_header_processors=[INVOKE_HTTP])
RANDOM = "tR7vQ2mZx9Lp4KwB"
WEAK = "Verano2026"


def check(root: dict[str, Any], *contexts: dict[str, Any]) -> list[Finding]:
    flow = build_flow(flow_file(root, list(contexts)))
    return list(UnprotectedCredential().check(flow, KNOWLEDGE))


def one(name: str, value: str, type_: str = INVOKE_HTTP, **descriptor: bool) -> dict[str, Any]:
    """A group with a component that has one property."""
    component = processor("A", {name: value}, type_=type_)
    component["propertyDescriptors"] = {name: {"name": name, **descriptor}}
    return group("Root", [component], parameter_context="C")


class TestAuthorizationHeader:
    @pytest.mark.parametrize(
        "value", [f"Bearer {WEAK}", "Basic dXNlcjpwYXNz", WEAK, f"  Bearer   {WEAK} "]
    )
    def test_reports_literal_values(self, value: str) -> None:
        (finding,) = check(one("Authorization", value, dynamic=True))

        assert finding.property_name == "Authorization"

    @pytest.mark.parametrize(
        "value", ["Bearer ${token}", "${auth}", "Bearer #{unknown}", "Bearer", " "]
    )
    def test_ignores_values_that_are_not_literal(self, value: str) -> None:
        assert check(one("Authorization", value, dynamic=True)) == []

    @pytest.mark.parametrize("name", ["authorization", "Proxy-Authorization"])
    def test_header_names(self, name: str) -> None:
        assert len(check(one(name, f"Bearer {WEAK}", dynamic=True))) == 1

    def test_only_in_processors_that_send_headers(self) -> None:
        root = one("Authorization", f"Bearer {WEAK}", type_="org.example.Other", dynamic=True)

        assert check(root) == []


class TestProperties:
    def test_ignores_sensitive_properties(self) -> None:
        assert check(one("Authorization", f"Bearer {WEAK}", dynamic=True, sensitive=True)) == []

    def test_uses_the_name_of_dynamic_properties_only(self) -> None:
        assert len(check(one("X-Api-Key", RANDOM, dynamic=True))) == 1
        assert check(one("Update Keys", RANDOM, dynamic=False)) == []

    def test_ignores_references_to_controller_services(self) -> None:
        identifier = "0f8fad5b-d9cb-469f-a165-70867728950e"
        name = "token.database"

        assert len(check(one(name, identifier, dynamic=True))) == 1
        assert check(one(name, identifier, dynamic=True, identifiesControllerService=True)) == []

    def test_reports_each_property_once(self) -> None:
        component = processor(
            "A", {"HTTP URL": f"https://u:{WEAK}@h/?token={RANDOM}", "Body": f"password={RANDOM}"}
        )

        findings = check(group("Root", [component]))

        assert sorted(str(f.property_name) for f in findings) == ["Body", "HTTP URL"]

    def test_checks_controller_services(self) -> None:
        service = processor("Db", {"Mongo URI": f"mongodb://u:{WEAK}@h"}, type_="org.example.Db")

        (finding,) = check(group("Root", controller_services=[service]))

        assert finding.subject.name == "Db"


class TestParameters:
    def test_reports_the_parameter_and_not_its_uses(self) -> None:
        root = one("X-Erp-Password", "#{erp_password}", dynamic=True)

        (finding,) = check(root, context("C", {"erp_password": RANDOM}))

        assert finding.subject.name == "erp_password"
        assert finding.property_name is None

    def test_reports_the_property_when_only_its_use_reveals_the_credential(self) -> None:
        root = one("Authorization", "Bearer #{access}", dynamic=True)

        (finding,) = check(root, context("C", {"access": WEAK}))

        assert finding.property_name == "Authorization"
        assert [related.description for related in finding.related_locations] == [
            "Value of parameter 'access'"
        ]

    def test_literal_credential_next_to_a_reported_parameter(self) -> None:
        root = one("HTTP URL", f"https://u:{WEAK}@h/#{{api_token}}")

        findings = check(root, context("C", {"api_token": RANDOM}))

        assert sorted(f.subject.name for f in findings) == ["A", "api_token"]

    def test_reports_urls_with_password(self) -> None:
        (finding,) = check(group("Root"), context("C", {"db": f"mongodb://u:{WEAK}@h"}))

        assert finding.subject.name == "db"

    def test_ignores_sensitive_parameters_and_parameters_without_value(self) -> None:
        sensitive = context("C", {"erp_password": RANDOM, "other_password": None})
        sensitive["parameters"][0]["sensitive"] = True

        assert check(group("Root"), sensitive) == []


@pytest.mark.parametrize("secret", [RANDOM, WEAK])
def test_messages_never_show_the_credential(secret: str) -> None:
    findings = [
        *check(one("Authorization", f"Bearer {secret}", dynamic=True)),
        *check(one("HTTP URL", f"https://u:{secret}@h")),
        *check(group("Root"), context("C", {"url": f"https://u:{secret}@h"})),
    ]

    assert len(findings) == 3
    assert not any(secret in finding.message for finding in findings)
