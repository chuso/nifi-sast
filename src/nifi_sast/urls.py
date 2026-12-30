"""Credentials, hosts and servers of URLs."""

from __future__ import annotations

from nifi_sast._regex import compile_regex
from nifi_sast.expression_language import Text

# scheme://user:password@ with an optional user. RE2 keeps the search linear in long scripts.
_USER_INFO = r"""([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/?@:"'<>]*:)([^\s/?@"']+)@"""
# References to attributes, parameters and variables, and placeholders of the documentation.
_NOT_LITERAL = r"\{[^}]*\}|^\$\w+$|^<.*>$|^\*+$"

# The host must be complete: localhost.example.com is another one, and so is localhost@example.com.
_LOOPBACK = r"""(?i)^[a-z][a-z0-9+.-]*://([^\s/?#@]*@)?(localhost|127(\.\d{1,3}){3}|\[::1\])(:[^/?#@]*)?([/?#]|$)"""

# The HTTP client of NiFi accepts any number of slashes, and also backslashes.
_SCHEME = r"[^/\\?#]*:[/\\]+"
_WHOLE_SERVER = r"[^/\\?#]+[/\\?#]"

UNKNOWN = "x"
"""Stands for the text that is not in the flow file. It is assumed not to end the server."""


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


def is_loopback(url: str) -> bool:
    """Whether the host of ``url`` is the same machine that connects to it."""
    return compile_regex(_LOOPBACK).search(url) is not None


def up_to_server(url: Text) -> Text:
    """The parts of a URL that can change its server, which are those before it ends.

    In ``https://${host}/${id}`` they are ``https://``, ``${host}`` and the text with the slash. In
    ``https://host${path}``, the attribute can still change the server: it can be ``.other.com``.
    """
    text = ""
    for position, part in enumerate(url.parts, start=1):
        text += part if isinstance(part, str) else UNKNOWN
        if _has_whole_server(text):
            return Text(url.parts[:position])
    return url


def _has_whole_server(text: str) -> bool:
    scheme = compile_regex(_SCHEME).match(text)
    return compile_regex(_WHOLE_SERVER).match(text[scheme.end() if scheme else 0 :]) is not None
