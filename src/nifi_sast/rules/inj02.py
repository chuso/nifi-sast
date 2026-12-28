"""INJ-02: external data in the path or the arguments of a command."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast._regex import matches_name
from nifi_sast.external_data import ExternalDataFlow
from nifi_sast.findings import Finding
from nifi_sast.knowledge import CommandRunner, Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.injection import InjectionRule


class ExternalDataInCommand(InjectionRule):
    rule_id = "INJ-02"

    def check_processor(
        self,
        flow: Flow,
        knowledge: Knowledge,
        processor: Component,
        external_data: ExternalDataFlow,
    ) -> Iterator[Finding]:
        runner = knowledge.command_runners.get(processor.type)
        if runner is not None:
            properties = [runner.path_property, *_argument_properties(flow, processor, runner)]
            yield from self.findings_in_properties(flow, processor, properties, external_data)


def _argument_properties(flow: Flow, processor: Component, runner: CommandRunner) -> list[str]:
    """The properties with the arguments that are used, which depend on the strategy."""
    strategy = flow.resolve(processor, runner.strategy_property)
    pattern = runner.argument_properties.get((strategy and strategy.text) or "")
    if pattern is None:
        return []
    return [name for name in processor.properties if matches_name(pattern, name)]
