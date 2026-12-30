import re
import tomllib
from pathlib import Path

import nifi_sast

ROOT = Path(__file__).parents[2]


def test_version_is_the_one_in_pyproject() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

    assert nifi_sast.__version__ == project["version"]


def test_changelog_describes_the_current_version() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert f"\n## [{nifi_sast.__version__}] - " in changelog


def test_readme_uses_the_current_version_of_the_image() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert set(re.findall(r"ghcr\.io/chuso/nifi-sast:(\S+)", readme)) == {nifi_sast.__version__}
