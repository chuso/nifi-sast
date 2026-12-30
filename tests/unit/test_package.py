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


def test_readme_pins_the_image_to_the_current_version_in_ci() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    ci = readme.split("### GitHub Actions")[1]

    assert re.findall(r"ghcr\.io/chuso/nifi-sast:(\S+)", ci) == [nifi_sast.__version__]
