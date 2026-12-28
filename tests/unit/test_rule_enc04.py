from nifi_sast.model import build_flow
from nifi_sast.rules.enc04 import FtpClient
from tests.unit.flow_builders import flow_file, group, knowledge, processor


def test_reports_only_ftp_clients() -> None:
    root = group("Root", [processor("A", type_="GetFTP"), processor("B", type_="GetSFTP")])

    findings = list(
        FtpClient().check(build_flow(flow_file(root)), knowledge(ftp_client_processors=["GetFTP"]))
    )

    assert [f.message for f in findings] == [
        "GetFTP 'A' uses FTP, which does not encrypt the data or the password"
    ]
