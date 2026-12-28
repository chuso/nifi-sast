"""ENC-03: *SSL Context Service* with an old TLS version."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.config import TlsVersion
from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Flow
from nifi_sast.rules.base import Rule

_PROTOCOLS = ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")


class OldTlsVersion(Rule):
    """Reports versions written in the flow, not those that a connection negotiates (ADR 0016)."""

    rule_id = "ENC-03"

    def __init__(self, min_version: TlsVersion = TlsVersion.TLS_1_2) -> None:
        self._min_version = min_version
        self._old_protocols = _PROTOCOLS[: _PROTOCOLS.index(f"TLSv{min_version}")]

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for component in flow.components:
            property_name = knowledge.tls_version_properties.get(component.type)
            value = flow.resolve(component, property_name) if property_name else None
            if property_name and value and value.text in self._old_protocols:
                message = (
                    f"{component.short_type} '{component.name}' is set to {value.text}, which is "
                    f"older than TLS {self._min_version}"
                )
                yield self.finding_at_property(flow, component, property_name, message, value)
