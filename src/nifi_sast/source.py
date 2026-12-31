"""Reading flow files: JSON values plus the line where each value appears.

Values are parsed with the standard ``json`` module. Line positions come from a separate syntax
tree built with tree-sitter and indexed by JSON path (see ADR 0002).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tree_sitter_json
from tree_sitter import Language, Node, Parser

from nifi_sast.errors import InvalidFlowFileError

type JsonPath = tuple[str | int, ...]

_PARSER = Parser(Language(tree_sitter_json.language()))


class LineIndex:
    """Maps JSON paths to the 1-based line where the key or array item starts."""

    def __init__(self, lines: Mapping[JsonPath, int]) -> None:
        self._lines = dict(lines)

    @classmethod
    def from_text(cls, text: str) -> LineIndex:
        tree = _PARSER.parse(text.encode("utf-8"))
        lines: dict[JsonPath, int] = {(): 1}
        for child in tree.root_node.named_children:
            _index_value(child, (), lines)
        return cls(lines)

    def line_of(self, path: JsonPath) -> int:
        """Line of ``path``, or of its nearest ancestor present in the file."""
        for end in range(len(path), -1, -1):
            line = self._lines.get(path[:end])
            if line is not None:
                return line
        return 1  # pragma: no cover - the root is always indexed


def _index_value(node: Node, path: JsonPath, lines: dict[JsonPath, int]) -> None:
    if node.type == "object":
        for pair in node.named_children:
            key_node = pair.child_by_field_name("key")
            value_node = pair.child_by_field_name("value")
            if pair.type != "pair" or key_node is None or key_node.text is None:
                continue
            key_path = (*path, json.loads(key_node.text.decode("utf-8")))
            lines[key_path] = key_node.start_point.row + 1
            if value_node is not None:
                _index_value(value_node, key_path, lines)
    elif node.type == "array":
        items = (child for child in node.named_children if child.type != "comment")
        for position, item in enumerate(items):
            item_path = (*path, position)
            lines[item_path] = item.start_point.row + 1
            _index_value(item, item_path, lines)


@dataclass(frozen=True)
class FlowFile:
    """A NiFi flow file: its parsed content and the line index of its values."""

    path: Path
    data: Mapping[str, Any]
    lines: LineIndex


def load_flow_file(path: Path) -> FlowFile:
    """Read a flow file, either a downloaded flow definition or a Git registry snapshot."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise InvalidFlowFileError(f"{path}: cannot be read: {error}") from error
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise InvalidFlowFileError(f"{path}: not valid JSON: {error}") from error
    if _is_registered_only(data):
        data = {**data, "flowContents": {}}
    if not isinstance(data, dict) or not isinstance(data.get("flowContents"), dict):
        raise InvalidFlowFileError(f"{path}: not a NiFi flow (no 'flowContents' object)")
    return FlowFile(path=path, data=data, lines=LineIndex.from_text(text))


def _is_registered_only(data: Any) -> bool:
    """Whether a Git registry client registered the flow but has not saved a version (ADR 0006)."""
    if not isinstance(data, dict) or "flowContents" in data or "snapshotMetadata" in data:
        return False
    flow = data.get("flow")
    return isinstance(flow, dict) and flow.get("versionCount") == 0
