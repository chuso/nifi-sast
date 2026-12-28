"""ENC-02: server Processor without an *SSL Context Service*."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge, TlsServer
from nifi_sast.model import Component, Flow
from nifi_sast.rules.base import Rule


class ServerWithoutTls(Rule):
    rule_id = "ENC-02"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for processor in flow.processors:
            server = knowledge.tls_servers.get(processor.type)
            if (
                server is not None
                and _can_use_tls(flow, processor, server)
                and server.ssl_property not in processor.properties
            ):
                message = (
                    f"{processor.short_type} '{processor.name}' accepts connections without "
                    f"encryption (it has no {server.ssl_property})"
                )
                yield self.finding_at_component(flow, processor, message)


def _can_use_tls(flow: Flow, processor: Component, server: TlsServer) -> bool:
    values = {name: flow.resolve(processor, name) for name in server.requires}
    return all(
        (value := values[name]) is not None and value.text == required
        for name, required in server.requires.items()
    )
