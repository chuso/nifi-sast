"""User configuration, read from ``.nifi-sast.yml``."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Self

from pydantic import Field, field_validator, model_validator

from nifi_sast._data import StrictModel, load_yaml_model
from nifi_sast.errors import ConfigurationError
from nifi_sast.findings import Finding, Severity
from nifi_sast.model import Component

DEFAULT_CONFIG_FILE = Path(".nifi-sast.yml")


class TlsVersion(StrEnum):
    """TLS versions that can be required. The older ones are always reported."""

    TLS_1_2 = "1.2"
    TLS_1_3 = "1.3"


class Silence(StrictModel):
    """A finding that has been reviewed and accepted, about a component or about a parameter."""

    rule: str
    component: str | None = Field(
        default=None, description="Identifier of the Processor or Controller Service"
    )
    property_name: str | None = Field(
        default=None,
        alias="property",
        description="Property of the component, required if the finding is about a property",
    )
    parameter_context: str | None = Field(default=None, alias="parameter-context")
    parameter: str | None = None
    reason: str = Field(min_length=1)

    @model_validator(mode="after")
    def _has_one_subject(self) -> Self:
        parameter_fields = [self.parameter_context is not None, self.parameter is not None]
        is_component = self.component is not None and not any(parameter_fields)
        is_parameter = (
            self.component is None and self.property_name is None and all(parameter_fields)
        )
        if not (is_component or is_parameter):
            raise ValueError(
                "needs either 'component' or both 'parameter-context' and 'parameter'; "
                "'property' can only be used with 'component'"
            )
        return self

    def covers(self, finding: Finding) -> bool:
        if self.rule != finding.rule_id:
            return False
        subject = finding.subject
        if isinstance(subject, Component):
            # An entry without a property must not hide findings about properties: it would also
            # silence problems added to the component later.
            return (self.component, self.property_name) == (
                subject.identifier,
                finding.property_name,
            )
        return (self.parameter_context, self.parameter) == (subject.context, subject.name)


class Config(StrictModel):
    fail_on: Severity = Field(default=Severity.WARNING, alias="fail-on")
    min_severity: Severity = Field(default=Severity.NOTE, alias="min-severity")
    min_tls_version: TlsVersion = Field(default=TlsVersion.TLS_1_2, alias="min-tls-version")
    silence: list[Silence] = Field(default_factory=list)

    @field_validator("min_tls_version", mode="before")
    @classmethod
    def _accept_unquoted_version(cls, value: Any) -> Any:
        """YAML reads ``1.3`` without quotes as a number."""
        return str(value) if isinstance(value, float) else value


def load_config(path: Path, *, required: bool = True) -> Config:
    """Read the configuration file. A missing optional file gives the default configuration."""
    if not required and not path.exists():
        return Config()
    if not path.is_file():
        raise ConfigurationError(f"{path}: cannot be read: no such file")
    return load_yaml_model(path, Config)
