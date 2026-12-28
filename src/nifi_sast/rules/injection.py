"""Base class of the rules about external data that reaches a dangerous place (see ADR 0014)."""

from __future__ import annotations

from abc import abstractmethod
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import replace

from nifi_sast.expression_language import Text
from nifi_sast.external_data import Content, ExternalDataFlow, Trace, TraceStep
from nifi_sast.findings import Finding, Location
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.base import Rule
from nifi_sast.source import JsonPath


class InjectionRule(Rule):
    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        external_data = ExternalDataFlow(flow, knowledge)
        for processor in flow.processors:
            yield from self.check_processor(flow, knowledge, processor, external_data)

    @abstractmethod
    def check_processor(
        self,
        flow: Flow,
        knowledge: Knowledge,
        processor: Component,
        external_data: ExternalDataFlow,
    ) -> Iterator[Finding]:
        """Yield the findings of a Processor, given where the external data of the flow goes."""

    def findings_in_properties(
        self,
        flow: Flow,
        processor: Component,
        property_names: Iterable[str],
        external_data: ExternalDataFlow,
    ) -> Iterator[Finding]:
        """A finding for each of the properties whose value can contain external data."""
        for property_name in property_names:
            value = flow.expressions(processor, property_name)
            yield from self.findings_in_value(flow, processor, property_name, value, external_data)

    def findings_in_value(
        self,
        flow: Flow,
        processor: Component,
        property_name: str,
        value: Text,
        external_data: ExternalDataFlow,
    ) -> Iterator[Finding]:
        """A finding if ``value``, which is all or part of a property, can contain external data."""
        found = external_data.attributes_in(processor, value)
        if found:
            message = (
                f"{processor.short_type} '{processor.name}' uses external data in "
                f"'{property_name}', through {_describe(list(found))}"
            )
            resolved = flow.resolve(processor, property_name)
            finding = self.finding_at_property(flow, processor, property_name, message, resolved)
            steps = trace_locations(flow, list(found.values()))
            yield replace(finding, related_locations=(*steps, *finding.related_locations))


def _describe(attributes: list[str]) -> str:
    names = ", ".join(f"'{name}'" for name in attributes)
    return f"attribute{'' if len(attributes) == 1 else 's'} {names}"


def trace_locations(flow: Flow, traces: Sequence[Trace]) -> tuple[Location, ...]:
    """Where the data was received and written, in order and without repeated steps."""
    steps = dict.fromkeys(_describe_step(step) for trace in traces for step in trace.steps)
    return tuple(
        Location(flow.file.path, flow.file.lines.line_of(path), description)
        for path, description in steps
    )


def _describe_step(step: TraceStep) -> tuple[JsonPath, str]:
    processor = step.processor
    who = f"{processor.short_type} '{processor.name}'"
    if step.property_name is None:
        return processor.type_path, f"External data received by {who}"
    written = "Content" if isinstance(step.data, Content) else f"Attribute '{step.property_name}'"
    return processor.property_path(step.property_name), f"{written} written by {who}"
