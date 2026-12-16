"""User configuration, read from ``.nifi-sast.yml``."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field

from nifi_sast._data import StrictModel, load_yaml_model
from nifi_sast.errors import ConfigurationError
from nifi_sast.findings import Severity

DEFAULT_CONFIG_FILE = Path(".nifi-sast.yml")


class Silence(StrictModel):
    """A finding that has been reviewed and accepted."""

    rule: str
    component: str = Field(description="Identifier of the Processor or Controller Service")
    reason: str = Field(min_length=1)


class Config(StrictModel):
    fail_on: Severity = Field(default=Severity.WARNING, alias="fail-on")
    silence: list[Silence] = Field(default_factory=list)


def load_config(path: Path, *, required: bool = True) -> Config:
    """Read the configuration file. A missing optional file gives the default configuration."""
    if not required and not path.exists():
        return Config()
    if not path.is_file():
        raise ConfigurationError(f"{path}: cannot be read: no such file")
    return load_yaml_model(path, Config)
