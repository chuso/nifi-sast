"""Plain text report for terminals and CI logs."""

from __future__ import annotations

from pathlib import Path

from nifi_sast.model import Component, Parameter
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
        lines.append(f"  {_container(finding.subject)}")
        lines.extend(
            f"  {related.description}: {display_path(related.file, base)}:{related.line}"
            for related in finding.related_locations
        )
    lines.append(_summary(report))
    return "\n".join(lines) + "\n"


def _container(subject: Component | Parameter) -> str:
    kind = "Process Group" if isinstance(subject, Component) else "Parameter Context"
    return f"{kind}: {' / '.join(subject.container)}"


def _summary(report: ScanReport) -> str:
    active = len(report.active_results)
    silenced = len(report.results) - active
    files = len(report.files)
    findings = f"{active} finding{'' if active == 1 else 's'}" if active else "No findings"
    suffix = f" ({silenced} silenced)" if silenced else ""
    return f"{findings} in {files} file{'' if files == 1 else 's'}{suffix}."
