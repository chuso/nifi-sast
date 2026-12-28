"""REM-02: library loaded from a remote URL."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Flow
from nifi_sast.rules.base import Rule
from nifi_sast.urls import redact


class RemoteLibrary(Rule):
    rule_id = "REM-02"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for component in flow.components:
            for property_name in knowledge.library_properties.get(component.type, ()):
                value = flow.resolve(component, property_name)
                urls = _remote_urls(value.text) if value and value.text else []
                if urls:
                    message = (
                        f"{component.short_type} '{component.name}' runs code from "
                        f"{', '.join(redact(url) for url in urls)}"
                    )
                    yield self.finding_at_property(flow, component, property_name, message, value)


def _remote_urls(locations: str) -> list[str]:
    """The remote URLs in a list of locations, separated and recognised as NiFi does."""
    return [
        location
        for location in map(str.strip, locations.split(","))
        if location.startswith(("http://", "https://"))
    ]
