"""Commands that download code and execute it (see ADR 0017)."""

from __future__ import annotations

import re

from nifi_sast._regex import compile_regex

_DOWNLOAD = r"\b(?:curl|wget)\s"
_INTERPRETER = r"(?:/\S*/)?(?:sh|bash|dash|ksh|zsh|python[0-9.]*|perl|ruby|node|php)"
# With other options, such as -c, or the name of a file, an interpreter runs code from elsewhere.
_READS_STANDARD_INPUT = r"""(?:\s+-[a-z]*s\b|(?:\s+-[eux]*)*\s*(?:$|[\n"'`);&|<>\\]))"""

_AROUND_DOWNLOAD = (
    # bash <(curl ...)
    rf"(?:{_INTERPRETER}|source|\.)\s+(?:-\S+\s+)*<\(\s*{_DOWNLOAD}",
    # eval "$(curl ...)", bash -c "$(curl ...)"
    rf"""(?:\beval|(?:^|\s)-c)[\s;]+["'\\]*(?:\$\(|`)\s*{_DOWNLOAD}""",
)
_AFTER_DOWNLOAD = (
    # curl ... | sh
    rf"[^|]\|&?\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?{_INTERPRETER}{_READS_STANDARD_INPUT}",
    # chmod +x file, chmod 755 file
    r"\bchmod\s+(?:-\S+\s+)*(?:[ugoa]*\+[rwst]*x|0?[1357][0-7]{2}\b)",
)
_DOWNLOAD_COMMAND = rf"{_DOWNLOAD}[^;&|\n]*"
# bash file, . file. The group is the file.
_RUN_FILE = (
    rf"""(?:^|[\s;&|("'`])(?:{_INTERPRETER}|source|\.)\s+(?:-[eux]+\s+)*"""
    r"""([^\s"'`);&|<>\\-][^\s"'`);&|<>\\]*)"""
)


def downloads_and_executes(command: str) -> bool:
    """Whether a command, or the commands in a script, execute what they download."""
    if any(compile_regex(pattern).search(command) for pattern in _AROUND_DOWNLOAD):
        return True
    download = compile_regex(_DOWNLOAD).search(command)
    if download is None:
        return False
    rest = command[download.start() :]
    return _runs_downloaded_file(rest) or any(
        compile_regex(pattern).search(rest) for pattern in _AFTER_DOWNLOAD
    )


def has_download(text: str) -> bool:
    """Whether a part of a command, such as one of its arguments, has a download tool."""
    return compile_regex(_DOWNLOAD).search(f"{text}\n") is not None


def _runs_downloaded_file(command: str) -> bool:
    """Whether a file that is run has a name that is also in a download, in its URL or output."""
    downloads = compile_regex(_DOWNLOAD_COMMAND).findall(command)
    names = {name for download in downloads for name in re.split(r"""[\s/"'=?]""", download)}
    files = compile_regex(_RUN_FILE).findall(command)
    return any(file.rsplit("/", 1)[-1] in names - {""} for file in files)
