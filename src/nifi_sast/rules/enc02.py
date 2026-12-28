"""ENC-02: server without an *SSL Context Service*."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge, TlsServer
from nifi_sast.model import Component, Flow
from nifi_sast.rules.base import Rule


class ServerWithoutTls(Rule):
    rule_id = "ENC-02"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for component in flow.components:
            server = knowledge.tls_servers.get(component.type)
            if (
                server is not None
                and _can_use_tls(flow, component, server)
                and server.ssl_property not in component.properties
            ):
                message = (
                    f"{component.short_type} '{component.name}' accepts connections without "
                    f"encryption (it has no {server.ssl_property})"
                )
                yield self.finding_at_component(flow, component, message)


def _can_use_tls(flow: Flow, component: Component, server: TlsServer) -> bool:
    for name, required in server.requires.items():
        value = flow.resolve(component, name)
        if value is None or value.text != required:
            return False
    return True
