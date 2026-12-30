"""Running the rules over flow files and deciding the outcome of an analysis."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from nifi_sast.catalog import Catalog, RuleMetadata, load_catalog
from nifi_sast.config import Config, Silence
from nifi_sast.errors import NifiSastError
from nifi_sast.findings import Finding, Severity
from nifi_sast.knowledge import Knowledge, load_knowledge
from nifi_sast.model import Component, build_flow
from nifi_sast.rules import Rule, create_rules
from nifi_sast.source import load_flow_file

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


@dataclass(frozen=True)
class Result:
    finding: Finding
    rule: RuleMetadata
    component_path: str | None = None
    """What identifies the component in the file, if the finding is about one."""
    silenced_by: Silence | None = None


@dataclass(frozen=True)
class ScanReport:
    files: Sequence[Path]
    rules: Sequence[RuleMetadata]
    """Every rule that was run, whether or not it produced results."""
    results: Sequence[Result]
    fail_on: Severity
    min_severity: Severity

    @property
    def active_results(self) -> list[Result]:
        """The results to report, which are also the ones that can fail the analysis."""
        return [result for result in self._not_silenced if not self._is_hidden(result)]

    @property
    def hidden_results(self) -> list[Result]:
        """Results that are not silenced, but are below the minimum severity."""
        return [result for result in self._not_silenced if self._is_hidden(result)]

    @property
    def silenced_results(self) -> list[Result]:
        return [result for result in self.results if result.silenced_by is not None]

    @property
    def exit_code(self) -> int:
        failing = any(self.fail_on <= result.rule.severity for result in self.active_results)
        return EXIT_FINDINGS if failing else EXIT_OK

    @property
    def _not_silenced(self) -> list[Result]:
        return [result for result in self.results if result.silenced_by is None]

    def _is_hidden(self, result: Result) -> bool:
        return result.rule.severity < self.min_severity


def discover_flow_files(paths: Iterable[Path]) -> list[Path]:
    """Files given explicitly, plus every ``.json`` file under the given directories.

    Hidden directories are skipped, as NiFi's Git registry clients do by default (ADR 0006).
    """
    files: dict[Path, None] = {}  # ordered set: a file found twice is analysed once
    for path in paths:
        if path.is_dir():
            for candidate in sorted(path.rglob("*.json")):
                directories = candidate.relative_to(path).parts[:-1]
                if not any(part.startswith(".") for part in directories):
                    files[candidate] = None
        elif path.exists():
            files[path] = None
        else:
            raise NifiSastError(f"{path}: does not exist")
    return list(files)


def scan(
    paths: Iterable[Path],
    config: Config,
    *,
    rules: Sequence[Rule] | None = None,
    knowledge: Knowledge | None = None,
    catalog: Catalog | None = None,
) -> ScanReport:
    rules = create_rules(config) if rules is None else rules
    knowledge = knowledge or load_knowledge()
    catalog = catalog or load_catalog()
    files = discover_flow_files(paths)
    results: list[Result] = []
    for file in files:
        flow = build_flow(load_flow_file(file), knowledge.renamed_properties)
        for rule in rules:
            for finding in rule.check(flow, knowledge):
                subject = finding.subject
                results.append(
                    Result(
                        finding,
                        catalog.get(finding.rule_id),
                        flow.identifier_path(subject) if isinstance(subject, Component) else None,
                        _silence_for(finding, config),
                    )
                )
    return ScanReport(
        files=files,
        rules=[catalog.get(rule.rule_id) for rule in rules],
        results=results,
        fail_on=config.fail_on,
        min_severity=config.min_severity,
    )


def _silence_for(finding: Finding, config: Config) -> Silence | None:
    return next((silence for silence in config.silence if silence.covers(finding)), None)
