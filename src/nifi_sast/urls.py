"""Credentials inside URLs."""

from __future__ import annotations

from nifi_sast.gitleaks import compile_regex

# scheme://user:password@ with an optional user. RE2 keeps the search linear in long scripts.
_USER_INFO = r"""([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/?@:"'<>]*:)([^\s/?@"']+)@"""
# References to attributes, parameters and variables, and placeholders of the documentation.
_NOT_LITERAL = r"\{[^}]*\}|^\$\w+$|^<.*>$|^\*+$"


def has_password(text: str) -> bool:
    """Whether ``text`` contains a URL with a literal password."""
    return any(
        not compile_regex(_NOT_LITERAL).search(found.group(2))
        for found in compile_regex(_USER_INFO).finditer(text)
    )


def redact(url: str) -> str:
    """``url`` without its password or query, which can contain credentials."""
    base, separator, _ = compile_regex(_USER_INFO).sub(r"\1***@", url).partition("?")
    return f"{base}?***" if separator else base
