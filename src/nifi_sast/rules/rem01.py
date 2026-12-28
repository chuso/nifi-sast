"""REM-01: connection URL that NiFi rejects because it can run code."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Flow
from nifi_sast.rules.base import Rule


class UnsafeConnectionUrl(Rule):
    """Makes the same checks as NiFi when it validates these properties (see ADR 0015)."""

    rule_id = "REM-01"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for component in flow.components:
            who = f"{component.short_type} '{component.name}'"
            for property_name in knowledge.jdbc_url_properties.get(component.type, ()):
                value = flow.resolve(component, property_name)
                if value and value.text and "jdbc:h2" in value.text:
                    message = (
                        f"{who} connects to an H2 database, whose URL can run code when the "
                        "connection opens"
                    )
                    yield self.finding_at_property(flow, component, property_name, message, value)
            for property_name in knowledge.jndi_url_properties.get(component.type, ()):
                value = flow.resolve(component, property_name)
                scheme = _scheme(value.text) if value and value.text else None
                if scheme and scheme not in knowledge.jndi_allowed_schemes:
                    message = (
                        f"{who} uses the JNDI URL scheme '{scheme}', which NiFi does not allow "
                        "by default"
                    )
                    yield self.finding_at_property(flow, component, property_name, message, value)


def _scheme(url: str) -> str | None:
    """Scheme of a URL, or ``None`` if it has none or it depends on Expression Language."""
    scheme, separator, _ = url.strip().partition("://")
    return scheme if separator and "${" not in scheme else None
