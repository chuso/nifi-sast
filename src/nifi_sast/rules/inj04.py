"""INJ-04: external data in the server of a URL."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.external_data import ExternalDataFlow
from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow
from nifi_sast.rules.injection import InjectionRule
from nifi_sast.urls import UNKNOWN


class ExternalDataInServer(InjectionRule):
    rule_id = "INJ-04"

    def check_processor(
        self,
        flow: Flow,
        knowledge: Knowledge,
        processor: Component,
        external_data: ExternalDataFlow,
    ) -> Iterator[Finding]:
        for name in knowledge.client_url_properties.get(processor.type, ()):
            url = flow.expressions(processor, name, unknown_parameter=UNKNOWN)
            found = external_data.attributes_in_server(processor, url)
            yield from self.findings_about(flow, processor, name, found)
