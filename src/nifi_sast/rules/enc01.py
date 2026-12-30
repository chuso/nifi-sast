"""ENC-01: ``http://`` URL of another machine in a client Processor."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Flow
from nifi_sast.rules.base import Rule
from nifi_sast.urls import is_loopback, redact


class PlaintextHttpUrl(Rule):
    rule_id = "ENC-01"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for processor in flow.processors:
            for property_name in knowledge.client_url_properties.get(processor.type, []):
                value = flow.resolve(processor, property_name)
                if value is None or value.text is None:
                    continue
                url = value.text.strip()
                if url.lower().startswith("http://") and not is_loopback(url):
                    message = (
                        f"{processor.short_type} '{processor.name}' connects to {redact(url)} "
                        "without encryption"
                    )
                    yield self.finding_at_property(flow, processor, property_name, message, value)
