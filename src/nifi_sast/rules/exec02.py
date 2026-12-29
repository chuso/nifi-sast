"""EXEC-02: command that downloads code and executes it."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast._regex import matches_name
from nifi_sast.downloaded_code import downloads_and_executes, has_download
from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.base import Rule

_UNKNOWN = "x"
"""Stands for the expressions and parameters whose value is not in the flow file."""


class DownloadedCode(Rule):
    rule_id = "EXEC-02"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for component in flow.components:
            code = _code(flow, component, knowledge)
            # The arguments of a command can be in several properties, and only make sense together.
            if downloads_and_executes(";".join(code.values())):
                # A download could be split between two properties.
                names = [name for name, text in code.items() if has_download(text)] or [*code]
                name = names[0]
                message = (
                    f"{component.short_type} '{component.name}' downloads code and executes it"
                )
                value = flow.resolve(component, name)
                yield self.finding_at_property(flow, component, name, message, value)


def _code(flow: Flow, component: Component, knowledge: Knowledge) -> dict[str, str]:
    """The properties of a component that contain a command or a script, with their text."""
    patterns = knowledge.code_properties.get(component.type, ())
    return {
        name: flow.expressions(component, name, unknown_parameter=_UNKNOWN).fill(_UNKNOWN)
        for name in component.properties
        if any(matches_name(pattern, name) for pattern in patterns)
    }
