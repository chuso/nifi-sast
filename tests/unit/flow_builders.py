"""Helpers to build small flow documents for unit tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from nifi_sast.knowledge import Knowledge
from nifi_sast.source import FlowFile, LineIndex

INVOKE_HTTP = "org.apache.nifi.processors.standard.InvokeHTTP"


def knowledge(**fields: Any) -> Knowledge:
    """Component knowledge with only the given fields; the rest is empty."""
    empty: dict[str, Any] = {
        "client_url_properties": {},
        "tls_servers": {},
        "tls_version_properties": {},
        "ftp_client_processors": [],
        "execute_code_components": [],
        "http_header_processors": [],
        "external_sources": {},
        "attribute_extractors": {},
        "attribute_writers": {},
        "attribute_routers": {},
        "content_writers": {},
        "new_content": {},
        "non_text_functions": [],
        "sql_properties": {},
        "sql_from_content": {},
        "code_properties": {},
        "command_runners": {},
        "file_path_properties": {},
        "file_name_attributes": {},
        "jdbc_url_properties": {},
        "jndi_url_properties": {},
        "jndi_allowed_schemes": [],
        "library_properties": {},
        "renamed_properties": {},
    }
    return Knowledge(**(empty | fields))


def processor(
    name: str,
    properties: dict[str, str | None] | None = None,
    type_: str = INVOKE_HTTP,
    identifier: str | None = None,
) -> dict[str, Any]:
    return {
        "identifier": identifier or f"id-{name}",
        "name": name,
        "type": type_,
        "properties": properties or {},
        "componentType": "PROCESSOR",
    }


def group(
    name: str,
    processors: list[dict[str, Any]] | None = None,
    groups: list[dict[str, Any]] | None = None,
    *,
    parameter_context: str | None = None,
    controller_services: list[dict[str, Any]] | None = None,
    identifier: str | None = None,
    **contents: list[dict[str, Any]],
) -> dict[str, Any]:
    """A Process Group; ``contents`` are its ports, funnels and connections, by JSON key."""
    return {
        "identifier": identifier or f"id-{name}",
        "name": name,
        "processors": processors or [],
        "processGroups": groups or [],
        "controllerServices": controller_services or [],
        "parameterContextName": parameter_context,
        "componentType": "PROCESS_GROUP",
        **contents,
    }


def port(name: str) -> dict[str, Any]:
    return {"identifier": f"id-{name}", "name": name}


def funnel(name: str) -> dict[str, Any]:
    return {"identifier": f"id-{name}"}


def connection(source: str, destination: str, *relationships: str) -> dict[str, Any]:
    """Connect two components by name. A port of a child group is written as ``Group/port``."""

    def endpoint(name: str) -> dict[str, str]:
        group_name, _, component_name = name.rpartition("/")
        return {"id": f"id-{component_name}", "groupId": f"id-{group_name}"}

    return {
        "source": endpoint(source),
        "destination": endpoint(destination),
        "selectedRelationships": list(relationships) or [""],
    }


def context(
    name: str, parameters: dict[str, str | None], inherited: list[str] | None = None
) -> dict[str, Any]:
    return {
        "name": name,
        "parameters": [
            {"name": key, "sensitive": False, "provided": False}
            | ({"value": value} if value is not None else {})
            for key, value in parameters.items()
        ],
        "inheritedParameterContexts": inherited or [],
        "componentType": "PARAMETER_CONTEXT",
    }


def flow_file(root: dict[str, Any], contexts: list[dict[str, Any]] | None = None) -> FlowFile:
    data = {
        "flowContents": root,
        "parameterContexts": {ctx["name"]: ctx for ctx in contexts or []},
    }
    text = json.dumps(data, indent=2)
    return FlowFile(path=Path("flow.json"), data=data, lines=LineIndex.from_text(text))
