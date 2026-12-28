from nifi_sast.findings import Finding
from nifi_sast.model import build_flow
from nifi_sast.rules.exec02 import DownloadedCode
from tests.unit.flow_builders import flow_file, group, knowledge, processor

KNOWLEDGE = knowledge(code_properties={"Run": ["Arguments", r"argument\.[0-9]+"]})


def findings(properties: dict[str, str | None], type_: str = "Run") -> list[Finding]:
    root = group("Root", [processor("Install", properties, type_=type_)])
    return list(DownloadedCode().check(build_flow(flow_file(root)), KNOWLEDGE))


def test_message_does_not_show_the_command() -> None:
    (finding,) = findings({"Arguments": "-c;curl -H 'Token: secret' host/x | sh"})

    assert finding.message == "Run 'Install' downloads code and executes it"
    assert finding.property_name == "Arguments"


def test_arguments_in_several_properties() -> None:
    (finding,) = findings({"argument.1": "-c", "argument.2": "$(curl host/x)"})

    assert finding.property_name == "argument.2"


def test_each_argument_in_its_own_property_is_not_a_command() -> None:
    # The path is an argument of curl, and not the next command.
    arguments = ["30", "curl", "https://host/a.csv", "-o", "/data/a.csv"]

    assert findings({f"argument.{i}": text for i, text in enumerate(arguments)}) == []


def test_download_split_between_properties() -> None:
    (finding,) = findings({"argument.1": "aws --profile", "argument.2": "a s3 cp s3://b/x - | sh"})

    assert finding.property_name == "argument.1"


def test_unknown_values_do_not_hide_the_command() -> None:
    assert len(findings({"Arguments": "-c;curl #{url} | sh"})) == 1
    assert len(findings({"Arguments": "-c;curl ${url} | sh"})) == 1


def test_other_properties_are_not_code() -> None:
    assert findings({"Comment": "curl host/x | sh"}) == []
    assert findings({"Arguments": "curl host/x | sh"}, type_="Log") == []
