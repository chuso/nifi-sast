"""Rules of the tool. Each rule is registered here and described in the catalog."""

from nifi_sast.config import Config
from nifi_sast.rules.base import Rule
from nifi_sast.rules.enc01 import PlaintextHttpUrl
from nifi_sast.rules.enc02 import ServerWithoutTls
from nifi_sast.rules.enc03 import OldTlsVersion
from nifi_sast.rules.enc04 import FtpClient
from nifi_sast.rules.exec01 import ExecuteCodeComponent
from nifi_sast.rules.exec02 import DownloadedCode
from nifi_sast.rules.inj01 import ExternalDataInSql
from nifi_sast.rules.inj02 import ExternalDataInCommand
from nifi_sast.rules.inj03 import ExternalDataInPath
from nifi_sast.rules.inj04 import ExternalDataInServer
from nifi_sast.rules.rem01 import UnsafeConnectionUrl
from nifi_sast.rules.rem02 import RemoteLibrary
from nifi_sast.rules.secr01 import UnprotectedCredential


def create_rules(config: Config) -> tuple[Rule, ...]:
    """Every rule, with the options that the user has configured."""
    return (
        ExecuteCodeComponent(),
        DownloadedCode(),
        UnprotectedCredential(),
        UnsafeConnectionUrl(),
        RemoteLibrary(),
        PlaintextHttpUrl(),
        ServerWithoutTls(),
        OldTlsVersion(config.min_tls_version),
        FtpClient(),
        ExternalDataInSql(),
        ExternalDataInCommand(),
        ExternalDataInPath(),
        ExternalDataInServer(),
    )


__all__ = ["Rule", "create_rules"]
