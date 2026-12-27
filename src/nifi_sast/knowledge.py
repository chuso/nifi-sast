"""Knowledge about NiFi component types, declared as data (see ADR 0003)."""

from __future__ import annotations

from collections.abc import Mapping, Set
from functools import cache

from nifi_sast._data import PACKAGE_DATA, StrictModel, load_yaml_model


class Knowledge(StrictModel):
    client_url_properties: Mapping[str, list[str]]
    """Fully qualified type of each client Processor and the properties that hold a URL."""

    execute_code_components: Set[str]
    """Fully qualified types that require the *execute code* permission (see ADR 0007)."""


@cache
def load_knowledge() -> Knowledge:
    return load_yaml_model(PACKAGE_DATA / "knowledge.yaml", Knowledge)
