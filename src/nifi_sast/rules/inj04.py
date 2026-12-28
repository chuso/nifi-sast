"""INJ-04: external data in the server of a URL."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast._regex import compile_regex
from nifi_sast.expression_language import Text
from nifi_sast.external_data import ExternalDataFlow
from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.injection import InjectionRule

# The HTTP client of NiFi accepts any number of slashes, and also backslashes.
_SCHEME = r"[^/\\?#]*:[/\\]+"
_END_OF_SERVER = r"[/\\?#]"
_UNKNOWN = "x"
"""Stands for the text that is not in the flow file. It is assumed not to end the server."""


class ExternalDataInServer(InjectionRule):
    rule_id = "INJ-04"

    def check_processor(
        self,
        flow: Flow,
        knowledge: Knowledge,
        processor: Component,
        external_data: ExternalDataFlow,
    ) -> Iterator[Finding]:
        for name in knowledge.client_url_properties.get(processor.type, ()):
            url = flow.expressions(processor, name, unknown_parameter=_UNKNOWN)
            server = _up_to_server(url)
            yield from self.findings_in_value(flow, processor, name, server, external_data)


def _up_to_server(url: Text) -> Text:
    """The parts of a URL that can change its server, which are those before it ends.

    In ``https://${host}/${id}`` they are ``https://``, ``${host}`` and the text with the slash. In
    ``https://host${path}``, the attribute can still change the server: it can be ``.other.com``.
    """
    text = ""
    for position, part in enumerate(url.parts, start=1):
        text += part if isinstance(part, str) else _UNKNOWN
        if _has_whole_server(text):
            return Text(url.parts[:position])
    return url


def _has_whole_server(text: str) -> bool:
    scheme = compile_regex(_SCHEME).match(text)
    return compile_regex(_END_OF_SERVER).search(text[scheme.end() if scheme else 0 :]) is not None
