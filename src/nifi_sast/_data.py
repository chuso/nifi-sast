"""Loading YAML data files validated with Pydantic models."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from nifi_sast.errors import ConfigurationError

PACKAGE_DATA = Path(__file__).parent / "data"


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, validate_by_alias=True, validate_by_name=True
    )


def load_yaml_model[M: BaseModel](path: Path, model: type[M]) -> M:
    try:
        content: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ConfigurationError(f"{path}: cannot be read: {error}") from error
    try:
        # Files must use the documented keys (aliases); Python code may use field names.
        return model.model_validate(content or {}, by_alias=True, by_name=False)
    except ValidationError as error:
        raise ConfigurationError(f"{path}: invalid content:\n{error}") from error
