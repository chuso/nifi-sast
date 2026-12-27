"""EXEC-01: component that requires the *execute code* permission."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Flow
from nifi_sast.rules.base import Rule


class ExecuteCodeComponent(Rule):
    rule_id = "EXEC-01"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for component in flow.components:
            if component.type in knowledge.execute_code_components:
                message = (
                    f"{component.short_type} '{component.name}' can run arbitrary code "
                    "(it requires the 'execute code' permission)"
                )
                yield self.finding_at_component(flow, component, message)
