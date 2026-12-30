"""SARIF 2.1.0 report, the format GitHub code scanning and other platforms read."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from nifi_sast import __version__
from nifi_sast.catalog import RuleMetadata
from nifi_sast.findings import Location, Severity
from nifi_sast.model import Component
from nifi_sast.report import relative_to_base
from nifi_sast.scan import Result, ScanReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/chuso/nifi-sast"
SOURCE_ROOT = "%SRCROOT%"

# The only fingerprint GitHub code scanning uses to recognise an alert (see ADR 0010).
GITHUB_FINGERPRINT = "primaryLocationLineHash"

# GitHub groups security alerts by this score: low < 4, medium < 7, high < 9, critical.
SECURITY_SEVERITY = {Severity.NOTE: "3.0", Severity.WARNING: "5.5", Severity.ERROR: "8.0"}


def render_sarif(report: ScanReport, *, base: Path) -> dict[str, Any]:
    rules = list(report.rules)
    rule_index = {rule.id: position for position, rule in enumerate(rules)}
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "nifi-sast",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [_rule(rule) for rule in rules],
                    }
                },
                "originalUriBaseIds": {SOURCE_ROOT: {"uri": base.resolve().as_uri() + "/"}},
                "results": [
                    _result(result, rule_index[result.rule.id], base)
                    for result in report.active_results
                ],
            }
        ],
    }


def _rule(rule: RuleMetadata) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": rule.remediation},
        "defaultConfiguration": {"level": rule.severity.value},
        "properties": {
            "tags": ["security", f"external/cwe/cwe-{rule.cwe}"],
            "security-severity": SECURITY_SEVERITY[rule.severity],
        },
    }


def _result(result: Result, rule_index: int, base: Path) -> dict[str, Any]:
    finding = result.finding
    subject = finding.subject
    sarif: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": result.rule.severity.value,
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": _physical_location(finding.location, base),
                "logicalLocations": [
                    {
                        "name": subject.name,
                        "fullyQualifiedName": "/".join((*subject.container, subject.name)),
                        "kind": "member",
                    }
                ],
            }
        ],
        "partialFingerprints": _fingerprints(result),
    }
    if finding.related_locations:
        sarif["relatedLocations"] = [
            {
                "id": position,
                "physicalLocation": _physical_location(related, base),
                "message": {"text": related.description},
            }
            for position, related in enumerate(finding.related_locations)
        ]
    return sarif


def _fingerprints(result: Result) -> dict[str, str]:
    """Identity of a finding between analyses. It does not depend on lines, which change."""
    finding = result.finding
    subject = finding.subject
    if isinstance(subject, Component):
        key = "nifiComponent/v1"
        identity = f"{finding.rule_id}:{result.component_path}:{finding.property_name or ''}"
    else:
        key = "nifiParameter/v1"
        identity = f"{finding.rule_id}:{subject.context}:{subject.name}"
    return {key: identity, GITHUB_FINGERPRINT: _github_hash(identity)}


def _github_hash(identity: str) -> str:
    """The identity in the format GitHub uses: 16 hexadecimal digits and an occurrence number."""
    return f"{hashlib.sha256(identity.encode()).hexdigest()[:16]}:1"


def _physical_location(location: Location, base: Path) -> dict[str, Any]:
    relative = relative_to_base(location.file, base)
    if relative is None:
        artifact = {"uri": location.file.resolve().as_uri()}
    else:
        artifact = {"uri": relative, "uriBaseId": SOURCE_ROOT}
    return {"artifactLocation": artifact, "region": {"startLine": location.line}}
