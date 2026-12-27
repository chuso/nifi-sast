"""Regular expressions that run in linear time, because the text comes from the analysed files."""

from __future__ import annotations

from functools import cache
from typing import Any

import re2


@cache
def compile_regex(pattern: str) -> Any:
    """Compile a regular expression with RE2, whose syntax is the one of Go."""
    options = re2.Options()
    options.log_errors = False
    return re2.compile(pattern, options)
