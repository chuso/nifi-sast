"""SECR-01: credential in a property or a parameter that is not sensitive."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.gitleaks import load_patterns
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow, Parameter
from nifi_sast.rules.base import Rule
from nifi_sast.urls import has_password

AUTHORIZATION_HEADERS = {"authorization", "proxy-authorization"}
AUTHORIZATION_SCHEMES = {"basic", "bearer", "digest", "negotiate"}


class UnprotectedCredential(Rule):
    rule_id = "SECR-01"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        reported: set[tuple[str, str]] = set()
        for context in flow.parameter_contexts.values():
            for parameter in context.parameters.values():
                kind = _credential_in_parameter(parameter)
                if kind is not None:
                    reported.add((parameter.context, parameter.name))
                    message = f"Parameter '{parameter.name}' is not sensitive and contains {kind}"
                    yield self.finding_at_parameter(flow, parameter, message)
        for component in flow.components:
            sends_headers = component.type in knowledge.http_header_processors
            for name in component.properties:
                if not component.descriptor(name).sensitive:
                    yield from self._check_property(flow, component, name, sends_headers, reported)

    def _check_property(
        self,
        flow: Flow,
        component: Component,
        name: str,
        sends_headers: bool,
        reported: set[tuple[str, str]],
    ) -> Iterator[Finding]:
        value = None
        kind = _credential_in_property(component, name, component.properties[name], sends_headers)
        if kind is None:
            # The credential may only be recognisable where the parameter is used.
            value = flow.resolve(component, name)
            if value is None or value.text is None or not value.parameters:
                return
            if any(
                (parameter.context, parameter.name) in reported for parameter in value.parameters
            ):
                return
            kind = _credential_in_property(component, name, value.text, sends_headers)
        if kind is not None:
            message = (
                f"{component.short_type} '{component.name}' has {kind} "
                f"in '{name}', which is not sensitive"
            )
            yield self.finding_at_property(flow, component, name, message, value)


def _credential_in_parameter(parameter: Parameter) -> str | None:
    if parameter.sensitive or parameter.value is None:
        return None
    return _credential(parameter.value, chosen_name=parameter.name)


def _credential_in_property(
    component: Component, name: str, text: str, sends_headers: bool
) -> str | None:
    descriptor = component.descriptor(name)
    if descriptor.identifies_controller_service:
        return None
    is_header = sends_headers and descriptor.dynamic
    if is_header and name.lower() in AUTHORIZATION_HEADERS and _is_literal_authorization(text):
        return "a literal authorization header"
    return _credential(text, chosen_name=name if descriptor.dynamic else None)


def _credential(text: str, chosen_name: str | None) -> str | None:
    """Kind of credential in ``text``, described without showing it.

    Names chosen by the author of the flow say what the value is, so they are analysed with it as
    ``name = "value"``. Whether a property defined by NiFi is sensitive was decided by the author
    of the component, and its name is not used.
    """
    if has_password(text):
        return "a URL with a password"
    patterns = load_patterns()
    pattern = patterns.search(text)
    if pattern is None and chosen_name is not None:
        pattern = patterns.search(f'{chosen_name} = "{text}"')
    return f"a credential (Gitleaks pattern '{pattern}')" if pattern else None


def _is_literal_authorization(text: str) -> bool:
    """Whether the header has a value that does not come from an attribute or a parameter."""
    if "${" in text or "#{" in text:
        return False
    return bool(text.strip()) and text.strip().lower() not in AUTHORIZATION_SCHEMES
