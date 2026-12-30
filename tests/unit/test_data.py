from pathlib import Path

import pytest

from nifi_sast.catalog import Catalog, load_catalog
from nifi_sast.errors import ConfigurationError
from nifi_sast.findings import Severity
from nifi_sast.knowledge import load_knowledge


class TestSeverity:
    def test_orders_from_note_to_error(self) -> None:
        assert Severity.NOTE < Severity.WARNING < Severity.ERROR
        assert Severity.ERROR > Severity.WARNING > Severity.NOTE
        assert Severity.WARNING >= Severity.NOTE
        assert Severity.WARNING <= Severity.ERROR
        assert not Severity.WARNING > Severity.ERROR
        assert max(Severity) is Severity.ERROR

    def test_values_are_sarif_levels(self) -> None:
        assert [s.value for s in Severity] == ["note", "warning", "error"]


class TestCatalog:
    def test_packaged_catalog_describes_enc01(self) -> None:
        rule = load_catalog().get("ENC-01")

        assert rule.severity is Severity.WARNING
        assert rule.cwe == 319
        assert rule.description
        assert rule.remediation

    def test_packaged_catalog_describes_exec01(self) -> None:
        rule = load_catalog().get("EXEC-01")

        assert rule.severity is Severity.NOTE
        assert rule.cwe == 749
        assert rule.description
        assert rule.remediation

    def test_packaged_catalog_describes_secr01(self) -> None:
        rule = load_catalog().get("SECR-01")

        assert rule.severity is Severity.ERROR
        assert rule.cwe == 798
        assert rule.description
        assert rule.remediation

    def test_packaged_catalog_describes_rem01(self) -> None:
        rule = load_catalog().get("REM-01")

        assert rule.severity is Severity.WARNING
        assert rule.cwe == 829
        assert rule.description
        assert rule.remediation

    def test_packaged_catalog_describes_rem02(self) -> None:
        rule = load_catalog().get("REM-02")

        assert rule.severity is Severity.ERROR
        assert rule.cwe == 829
        assert rule.description
        assert rule.remediation

    def test_packaged_catalog_describes_inj01(self) -> None:
        rule = load_catalog().get("INJ-01")

        assert rule.severity is Severity.ERROR
        assert rule.cwe == 89
        assert rule.description
        assert rule.remediation

    def test_unknown_rule_is_an_error(self) -> None:
        with pytest.raises(KeyError, match="NOPE-01"):
            load_catalog().get("NOPE-01")

    def test_rejects_invalid_data(self, tmp_path: Path) -> None:
        path = tmp_path / "catalog.yaml"
        path.write_text("rules:\n  - id: X-01\n    severity: critical\n", encoding="utf-8")

        with pytest.raises(ConfigurationError, match=r"catalog\.yaml"):
            Catalog.from_file(path)


class TestKnowledge:
    def test_packaged_knowledge_lists_url_properties_of_client_processors(self) -> None:
        knowledge = load_knowledge()

        assert knowledge.client_url_properties[
            "org.apache.nifi.processors.standard.InvokeHTTP"
        ] == ["HTTP URL"]

    def test_packaged_knowledge_lists_components_that_require_execute_code(self) -> None:
        components = load_knowledge().execute_code_components

        assert "org.apache.nifi.processors.standard.ExecuteProcess" in components
        assert "org.apache.nifi.record.script.ScriptedReader" in components
        assert "org.apache.nifi.processors.standard.PutFile" not in components

    def test_packaged_knowledge_only_renames_properties_that_the_rules_use(self) -> None:
        knowledge = load_knowledge()
        used = str(knowledge.model_dump(exclude={"renamed_properties"}))

        for type_, names in knowledge.renamed_properties.items():
            assert type_ in used
            for current_name in names:
                assert f"'{current_name}'" in used
