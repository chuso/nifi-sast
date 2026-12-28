"""INJ-01: external data in an SQL statement."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace

from nifi_sast.external_data import ExternalDataFlow, Trace, TraceStep, carries
from nifi_sast.findings import Finding, Location
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.base import Rule
from nifi_sast.source import JsonPath


class ExternalDataInSql(Rule):
    rule_id = "INJ-01"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        external_data = ExternalDataFlow(flow, knowledge)
        for processor in flow.processors:
            traces = external_data.arriving_at(processor)
            for property_name in knowledge.sql_properties.get(processor.type, ()):
                found = _external_attributes(flow, knowledge, processor, property_name, traces)
                if found:
                    message = (
                        f"{processor.short_type} '{processor.name}' uses external data in "
                        f"'{property_name}', through {_describe(list(found))}"
                    )
                    value = flow.resolve(processor, property_name)
                    finding = self.finding_at_property(
                        flow, processor, property_name, message, value
                    )
                    steps = _locations(flow, list(found.values()))
                    yield replace(finding, related_locations=(*steps, *finding.related_locations))


def _external_attributes(
    flow: Flow,
    knowledge: Knowledge,
    processor: Component,
    property_name: str,
    traces: list[Trace],
) -> dict[str, Trace]:
    """External attributes in the value of a property, each with the way it got there."""
    found: dict[str, Trace] = {}
    for use in flow.attribute_uses(processor, property_name):
        trace = next((t for t in traces if carries(use, t.data, knowledge)), None)
        if trace is not None:
            found.setdefault(", ".join(use.names or use.patterns) or "?", trace)
    return found


def _describe(attributes: list[str]) -> str:
    names = ", ".join(f"'{name}'" for name in attributes)
    return f"attribute{'' if len(attributes) == 1 else 's'} {names}"


def _locations(flow: Flow, traces: list[Trace]) -> tuple[Location, ...]:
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
    return (
        processor.property_path(step.property_name),
        f"Attribute '{step.property_name}' written by {who}",
    )
