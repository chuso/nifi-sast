"""INJ-03: external data in the path of a file."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace

from nifi_sast.expression_language import parse
from nifi_sast.external_data import ExternalDataFlow
from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.injection import InjectionRule, trace_locations


class ExternalDataInPath(InjectionRule):
    rule_id = "INJ-03"

    def check_processor(
        self,
        flow: Flow,
        knowledge: Knowledge,
        processor: Component,
        external_data: ExternalDataFlow,
    ) -> Iterator[Finding]:
        properties = knowledge.file_path_properties.get(processor.type, ())
        yield from self.findings_in_properties(flow, processor, properties, external_data)
        attribute = knowledge.file_name_attributes.get(processor.type)
        if attribute is not None:
            yield from self._in_file_name(flow, processor, attribute, external_data)

    def _in_file_name(
        self, flow: Flow, processor: Component, attribute: str, external_data: ExternalDataFlow
    ) -> Iterator[Finding]:
        """A finding about the component, because no property contains the attribute."""
        found = external_data.attributes_in(processor, parse(f"${{{attribute}}}"))
        if found:
            message = (
                f"{processor.short_type} '{processor.name}' uses external data as the name of the "
                f"file, through attribute '{attribute}'"
            )
            finding = self.finding_at_component(flow, processor, message)
            yield replace(finding, related_locations=trace_locations(flow, list(found.values())))
