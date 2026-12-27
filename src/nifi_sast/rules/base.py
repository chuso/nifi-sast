"""Base class of rules and helpers shared by them."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from typing import ClassVar

from nifi_sast.findings import Finding, Location
from nifi_sast.knowledge import Knowledge
from nifi_sast.model import Component, Flow, Parameter, ResolvedValue


class Rule(ABC):
    """Detection logic of a rule. Its metadata lives in the catalog under ``rule_id``."""

    rule_id: ClassVar[str]

    @abstractmethod
    def check(self, flow: Flow, knowledge: Knowledge) -> Iterator[Finding]:
        """Yield the findings of this rule in ``flow``."""

    def finding_at_component(self, flow: Flow, component: Component, message: str) -> Finding:
        """A finding about a component as a whole, located at the line of its type."""
        return Finding(
            rule_id=self.rule_id,
            message=message,
            subject=component,
            property_name=None,
            location=Location(flow.file.path, flow.file.lines.line_of(component.type_path)),
        )

    def finding_at_parameter(self, flow: Flow, parameter: Parameter, message: str) -> Finding:
        """A finding about a parameter, located at the line of its value."""
        return Finding(
            rule_id=self.rule_id,
            message=message,
            subject=parameter,
            property_name=None,
            location=Location(flow.file.path, flow.file.lines.line_of(parameter.path)),
        )

    def finding_at_property(
        self,
        flow: Flow,
        component: Component,
        property_name: str,
        message: str,
        value: ResolvedValue | None = None,
    ) -> Finding:
        """A finding located at a property, with the parameters its value comes from as related."""
        lines = flow.file.lines
        related = tuple(
            Location(
                file=flow.file.path,
                line=lines.line_of(parameter.path),
                description=f"Value of parameter '{parameter.name}'",
            )
            for parameter in (value.parameters if value else ())
        )
        return Finding(
            rule_id=self.rule_id,
            message=message,
            subject=component,
            property_name=property_name,
            location=Location(
                flow.file.path, lines.line_of(component.property_path(property_name))
            ),
            related_locations=related,
        )
