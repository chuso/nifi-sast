"""Rules of the tool. Each rule is registered here and described in the catalog."""

from nifi_sast.rules.base import Rule
from nifi_sast.rules.enc01 import PlaintextHttpUrl
from nifi_sast.rules.exec01 import ExecuteCodeComponent

RULES: tuple[Rule, ...] = (ExecuteCodeComponent(), PlaintextHttpUrl())

__all__ = ["RULES", "Rule"]
