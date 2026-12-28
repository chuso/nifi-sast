"""Rules of the tool. Each rule is registered here and described in the catalog."""

from nifi_sast.rules.base import Rule
from nifi_sast.rules.enc01 import PlaintextHttpUrl
from nifi_sast.rules.exec01 import ExecuteCodeComponent
from nifi_sast.rules.inj01 import ExternalDataInSql
from nifi_sast.rules.rem01 import UnsafeConnectionUrl
from nifi_sast.rules.rem02 import RemoteLibrary
from nifi_sast.rules.secr01 import UnprotectedCredential

RULES: tuple[Rule, ...] = (
    ExecuteCodeComponent(),
    UnprotectedCredential(),
    UnsafeConnectionUrl(),
    RemoteLibrary(),
    PlaintextHttpUrl(),
    ExternalDataInSql(),
)

__all__ = ["RULES", "Rule"]
