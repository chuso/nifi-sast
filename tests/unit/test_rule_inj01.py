from pathlib import Path

from nifi_sast.findings import Finding
from nifi_sast.knowledge import load_knowledge
from nifi_sast.model import build_flow
from nifi_sast.rules.inj01 import ExternalDataInSql
from nifi_sast.source import load_flow_file

FLOWS = Path(__file__).parents[1] / "flows" / "INJ-01"


def finding_in(case: str) -> Finding:
    flow = build_flow(load_flow_file(FLOWS / f"{case}.json"))
    (finding,) = ExternalDataInSql().check(flow, load_knowledge())
    return finding


def test_message_names_the_attributes() -> None:
    assert finding_in("nested-branches").message == (
        "ExecuteSQLRecord 'Find rates' uses external data in 'SQL Query', "
        "through attribute 'target'"
    )


def test_related_locations_follow_the_data() -> None:
    finding = finding_in("json-field")
    lines = (FLOWS / "json-field.json").read_text(encoding="utf-8").splitlines()

    assert [
        (related.description, lines[related.line - 1].strip().rstrip(","))
        for related in finding.related_locations
    ] == [
        (
            "External data received by ListenHTTP 'Receive order'",
            '"type": "org.apache.nifi.processors.standard.ListenHTTP"',
        ),
        (
            "Attribute 'customer' written by EvaluateJsonPath 'Read customer'",
            '"customer": "$.customer"',
        ),
        (
            "Attribute 'customer.id' written by UpdateAttribute 'Clean customer'",
            '"customer.id": "${customer:trim()}"',
        ),
    ]


def test_related_locations_include_the_parameter_with_the_statement() -> None:
    descriptions = [r.description for r in finding_in("query-in-parameter").related_locations]

    assert descriptions == [
        "External data received by HandleHttpRequest 'Receive request'",
        "Value of parameter 'insert_visit'",
    ]


def test_statement_in_the_content() -> None:
    finding = finding_in("query-in-content")

    assert finding.property_name is None
    assert finding.message == (
        "ExecuteSQLRecord 'Find stock' executes the content of the FlowFile, "
        "which contains external data"
    )
    assert [related.description for related in finding.related_locations] == [
        "External data received by ConsumeKafka 'Consume sales'",
        "Attribute 'sku' written by EvaluateJsonPath 'Read product'",
        "Content written by ReplaceText 'Build query'",
    ]
