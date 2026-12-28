"""ENC-04: FTP client Processor."""

from __future__ import annotations

from collections.abc import Iterator

from nifi_sast.findings import Finding
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Flow
from nifi_sast.rules.base import Rule


class FtpClient(Rule):
    rule_id = "ENC-04"

    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        for processor in flow.processors:
            if processor.type in knowledge.ftp_client_processors:
                message = (
                    f"{processor.short_type} '{processor.name}' uses FTP, which does not encrypt "
                    "the data or the password"
                )
                yield self.finding_at_component(flow, processor, message)
