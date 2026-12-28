"""INJ-01: external data in an SQL statement."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import replace

from nifi_sast.external_data import Content, Trace
from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.injection import InjectionRule, trace_locations


class ExternalDataInSql(InjectionRule):
    rule_id = "INJ-01"

    def check_processor(
        self, flow: Flow, knowledge: Knowledge, processor: Component, traces: Sequence[Trace]
    ) -> Iterator[Finding]:
        properties = knowledge.sql_properties.get(processor.type, ())
        yield from self.findings_in_properties(flow, knowledge, processor, properties, traces)
        yield from self._in_content(flow, knowledge, processor, traces)

    def _in_content(
        self, flow: Flow, knowledge: Knowledge, processor: Component, traces: Sequence[Trace]
    ) -> Iterator[Finding]:
        statement_property = knowledge.sql_from_content.get(processor.type)
        if statement_property is None or statement_property in processor.properties:
            return
        for trace in traces:
            if isinstance(trace.data, Content):
                message = (
                    f"{processor.short_type} '{processor.name}' executes the content of the "
                    "FlowFile, which contains external data"
                )
                finding = self.finding_at_component(flow, processor, message)
                yield replace(finding, related_locations=trace_locations(flow, [trace]))
