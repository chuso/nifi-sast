"""Detection of credentials in text with the patterns of Gitleaks (see ADR 0011).

The patterns are the default configuration of Gitleaks, without changes. This module applies them
as Gitleaks does: keywords, regular expression, entropy of the secret and allowlists.
"""

from __future__ import annotations

import math
import tomllib
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cache
from typing import Any, Literal

import re2
from pydantic import Field

from nifi_sast._data import PACKAGE_DATA, StrictModel

CONFIG_FILE = PACKAGE_DATA / "gitleaks" / "gitleaks.toml"
GENERIC_PATTERN = "generic-api-key"


@cache
def compile_regex(pattern: str) -> Any:
    """Compile a regular expression with RE2, whose syntax is the one of Go."""
    options = re2.Options()
    options.log_errors = False
    return re2.compile(pattern, options)


@dataclass(frozen=True)
class _Match:
    line: str
    text: str
    secret: str


class Allowlist(StrictModel):
    """Values that look like a credential but are not one."""

    description: str = ""
    condition: Literal["OR", "AND"] = "OR"
    regex_target: Literal["secret", "match", "line"] = Field(default="secret", alias="regexTarget")
    regexes: Sequence[str] = ()
    stopwords: Sequence[str] = ()
    paths: Sequence[str] = ()

    def allows(self, match: _Match) -> bool:
        target = {"secret": match.secret, "match": match.text, "line": match.line}
        text = target[self.regex_target]
        by_regex = any(compile_regex(regex).search(text) for regex in self.regexes)
        secret = match.secret.lower()
        by_stopword = any(word in secret for word in self.stopwords)
        if self.condition == "OR":
            return by_regex or by_stopword
        # Paths are about the type of file. A value of a flow has none, so they never match.
        return (
            not self.paths
            and (by_regex or not self.regexes)
            and (by_stopword or not self.stopwords)
        )


class Pattern(StrictModel):
    id: str
    description: str
    regex: str | None = None
    secret_group: int = Field(default=0, alias="secretGroup")
    entropy: float = 0
    keywords: Sequence[str] = ()
    path: str | None = None
    allowlists: Sequence[Allowlist] = ()

    def matches(self, text: str, lowercase_text: str, allowlists: Sequence[Allowlist]) -> bool:
        if self.regex is None or not any(word in lowercase_text for word in self.keywords):
            return False
        for found in compile_regex(self.regex).finditer(text):
            match = self._match(text, found.start(), found.group().strip("\n"))
            if self.entropy and shannon_entropy(match.secret) <= self.entropy:
                continue
            if not any(allowlist.allows(match) for allowlist in (*allowlists, *self.allowlists)):
                return True
        return False

    def _match(self, text: str, start: int, matched: str) -> _Match:
        end = start + len(matched)
        line_end = text.find("\n", end)
        line = text[text.rfind("\n", 0, start) + 1 : line_end if line_end != -1 else len(text)]
        return _Match(line=line, text=matched, secret=self._secret(matched))

    def _secret(self, matched: str) -> str:
        """The configured group, the first one that is not empty, or the whole match."""
        found = compile_regex(self.regex).search(matched) if self.regex else None
        if found is None:
            return matched
        if self.secret_group:
            return found.group(self.secret_group) or ""
        return next((group for group in found.groups() if group), matched)


class _GitleaksConfig(StrictModel):
    title: str
    min_version: str = Field(alias="minVersion")
    allowlist: Allowlist
    rules: Sequence[Pattern]


class PatternSet:
    def __init__(self, patterns: Iterable[Pattern], allowlists: Sequence[Allowlist] = ()) -> None:
        # The generic pattern goes last, so that a specific one gives a better description.
        self._patterns = sorted(patterns, key=lambda pattern: pattern.id == GENERIC_PATTERN)
        self._allowlists = allowlists

    def __len__(self) -> int:
        return len(self._patterns)

    def compile_all(self) -> None:
        """Compile every expression. Normally each one is compiled when it is first needed."""
        for pattern in self._patterns:
            if pattern.regex is not None:
                compile_regex(pattern.regex)
            for allowlist in pattern.allowlists:
                for regex in allowlist.regexes:
                    compile_regex(regex)

    def search(self, text: str) -> str | None:
        """Identifier of the first pattern that finds a credential in ``text``."""
        lowercase_text = text.lower()
        for pattern in self._patterns:
            if pattern.matches(text, lowercase_text, self._allowlists):
                return pattern.id
        return None


@cache
def load_patterns() -> PatternSet:
    """The packaged patterns, without those that only apply to some types of file."""
    config = _GitleaksConfig.model_validate(
        tomllib.loads(CONFIG_FILE.read_text(encoding="utf-8")), by_alias=True, by_name=False
    )
    return PatternSet(
        [pattern for pattern in config.rules if pattern.path is None], [config.allowlist]
    )


def shannon_entropy(text: str) -> float:
    """How random a text is, in bits per character."""
    length = len(text)
    return sum(count / length * math.log2(length / count) for count in Counter(text).values())
