"""Plain text report for terminals and CI logs."""

from __future__ import annotations

from pathlib import Path

from nifi_sast.findings import Finding
from nifi_sast.model import Component
from nifi_sast.report import display_path
from nifi_sast.scan import ScanReport


def render_text(report: ScanReport, *, base: Path) -> str:
    lines: list[str] = []
    for result in report.active_results:
        finding = result.finding
        location = finding.location
        lines.append(
            f"{display_path(location.file, base)}:{location.line}: "
            f"{result.rule.severity} {finding.rule_id} {finding.message}"
        )
        lines.extend(f"  {detail}" for detail in _identity(finding))
        lines.extend(
            f"  {related.description}: {display_path(related.file, base)}:{related.line}"
            for related in finding.related_locations
        )
    lines.append(_summary(report))
    return "\n".join(lines) + "\n"


def _identity(finding: Finding) -> list[str]:
    """What the finding is about, with the values a silence entry needs (see ADR 0009)."""
    subject = finding.subject
    if isinstance(subject, Component):
        details = [
            f"Process Group: {' / '.join(subject.container)}",
            f"Component: {subject.identifier}",
        ]
        if finding.property_name is not None:
            details.append(f"Property: {finding.property_name}")
        return details
    return [f"Parameter Context: {subject.context}", f"Parameter: {subject.name}"]


def _summary(report: ScanReport) -> str:
    active = len(report.active_results)
    files = len(report.files)
    findings = f"{active} finding{'' if active == 1 else 's'}" if active else "No findings"
    left_out = []
    if silenced := len(report.silenced_results):
        left_out.append(f"{silenced} silenced")
    if hidden := len(report.hidden_results):
        left_out.append(f"{hidden} below {report.min_severity} not shown")
    suffix = f" ({', '.join(left_out)})" if left_out else ""
    return f"{findings} in {files} file{'' if files == 1 else 's'}{suffix}."
