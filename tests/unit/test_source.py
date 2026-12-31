from pathlib import Path

import pytest

from nifi_sast.errors import InvalidFlowFileError
from nifi_sast.source import LineIndex, load_flow_file

FLOWS = Path(__file__).parents[1] / "flows"
FORMATS = Path(__file__).parents[1] / "formats"


class TestLineIndex:
    def test_returns_line_of_object_key(self) -> None:
        index = LineIndex.from_text('{\n  "a": {\n    "b": 1\n  }\n}')

        assert index.line_of(("a",)) == 2
        assert index.line_of(("a", "b")) == 3

    def test_returns_line_of_array_item(self) -> None:
        index = LineIndex.from_text('{"items": [\n  {"x": 1},\n  {"x": 2}\n]}')

        assert index.line_of(("items", 1)) == 3
        assert index.line_of(("items", 1, "x")) == 3

    def test_decodes_escaped_keys(self) -> None:
        index = LineIndex.from_text('{\n"a\\"b": 1}')

        assert index.line_of(('a"b',)) == 2

    def test_falls_back_to_nearest_existing_ancestor(self) -> None:
        index = LineIndex.from_text('{\n  "a": {\n    "b": 1\n  }\n}')

        assert index.line_of(("a", "missing")) == 2

    def test_root_is_line_one(self) -> None:
        index = LineIndex.from_text('\n\n{"a": 1}')

        assert index.line_of(()) == 1


class TestLoadFlowFile:
    def test_loads_downloaded_flow_definition(self) -> None:
        flow_file = load_flow_file(FLOWS / "ENC-01" / "http-url-literal.json")

        processors = flow_file.data["flowContents"]["processors"]
        assert processors[0]["name"] == "Notify logistics"
        assert flow_file.lines.line_of(("flowContents", "processors", 0, "name")) > 1

    def test_loads_git_registry_snapshot(self) -> None:
        flow_file = load_flow_file(FORMATS / "git-snapshot.json")

        assert flow_file.data["flowContents"]["identifier"] == "flow-contents-group"

    def test_flow_registered_without_a_version_is_empty(self) -> None:
        flow_file = load_flow_file(FORMATS / "git-snapshot-registered.json")

        assert flow_file.data["flowContents"] == {}

    def test_ignores_byte_order_mark(self, tmp_path: Path) -> None:
        path = tmp_path / "flow.json"
        path.write_text('{\n  "flowContents": {}\n}', encoding="utf-8-sig")

        flow_file = load_flow_file(path)

        assert flow_file.data == {"flowContents": {}}
        assert flow_file.lines.line_of(("flowContents",)) == 2

    @pytest.mark.parametrize(
        "content",
        [
            '{"flow": {"versionCount": 0}, "snapshotMetadata": {}}',
            '{"flow": {"versionCount": 0}, "flowContents": null}',
            '{"flow": {"versionCount": 1}}',
            '{"flow": {"name": "x"}}',
            '{"flow": "x"}',
        ],
    )
    def test_rejects_versions_without_contents(self, tmp_path: Path, content: str) -> None:
        path = tmp_path / "incomplete.json"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InvalidFlowFileError, match="not a NiFi flow"):
            load_flow_file(path)

    def test_rejects_invalid_json(self, tmp_path: Path) -> None:
        path = tmp_path / "broken.json"
        path.write_text('{"flowContents": ', encoding="utf-8")

        with pytest.raises(InvalidFlowFileError, match="not valid JSON"):
            load_flow_file(path)

    @pytest.mark.parametrize("content", ['{"name": "x"}', "[]", '{"flowContents": []}'])
    def test_rejects_json_that_is_not_a_flow(self, tmp_path: Path, content: str) -> None:
        path = tmp_path / "package.json"
        path.write_text(content, encoding="utf-8")

        with pytest.raises(InvalidFlowFileError, match="not a NiFi flow"):
            load_flow_file(path)

    def test_rejects_unreadable_file(self, tmp_path: Path) -> None:
        with pytest.raises(InvalidFlowFileError, match="cannot be read"):
            load_flow_file(tmp_path / "missing.json")
