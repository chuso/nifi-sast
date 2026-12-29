"""NiFi Expression Language: which attributes a text uses and through which functions.

Expressions are parsed, not evaluated (see ADR 0013). The syntax is the one of the grammar of NiFi,
``AttributeExpressionLexer.g`` and ``AttributeExpressionParser.g``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from nifi_sast._regex import matches_name

MAX_DEPTH = 100
"""Expressions nested deeper are treated as invalid, so that a file cannot exhaust the stack."""

ATTRIBUTES_BY_NAME = {"anyAttribute", "allAttributes"}
ATTRIBUTES_BY_PATTERN = {"anyMatchingAttribute", "allMatchingAttributes"}


@dataclass(frozen=True)
class Text:
    """Text with expressions in it, such as the value of a property or a quoted argument."""

    parts: tuple[str | Expression, ...]

    @property
    def literal(self) -> str | None:
        """The text, or ``None`` if it depends on an expression."""
        literals = [part for part in self.parts if isinstance(part, str)]
        return "".join(literals) if len(literals) == len(self.parts) else None

    def fill(self, value: str) -> str:
        """The text, with ``value`` in the place of each expression."""
        return "".join(part if isinstance(part, str) else value for part in self.parts)


@dataclass(frozen=True)
class Attribute:
    """An attribute, whose name can depend on an expression, as in ``${${name}}``."""

    name: Text


@dataclass(frozen=True)
class ParameterReference:
    name: str


@dataclass(frozen=True)
class FunctionCall:
    name: str
    arguments: tuple[Argument, ...]


@dataclass(frozen=True)
class Expression:
    """``${subject:call():call()}``"""

    subject: Attribute | ParameterReference | FunctionCall
    calls: tuple[FunctionCall, ...]


type Argument = Text | ParameterReference | FunctionCall


@dataclass(frozen=True)
class Step:
    """A function that a value goes through."""

    function: FunctionCall
    argument: int | None = None
    """Position in the arguments, or ``None`` if the function is applied to the value."""


@dataclass(frozen=True)
class AttributeUse:
    """One or several attributes whose value is used, and the functions it goes through.

    Without names or patterns, the attribute is only known when the flow runs.
    """

    names: tuple[str, ...]
    patterns: tuple[str, ...]
    steps: tuple[Step, ...]
    """In the order in which they are applied."""

    def may_read(self, attribute: str) -> bool:
        if not self.names and not self.patterns:
            return True
        return attribute in self.names or any(
            matches_name(pattern, attribute) for pattern in self.patterns
        )


def parse(text: str) -> Text:
    """Parse the value of a property. Expressions that are not valid are kept as text."""
    return _parse_text(text, depth=0)


def attribute_uses(text: Text) -> list[AttributeUse]:
    """Every attribute whose value can be part of the result of ``text``, or decide it.

    An attribute that only gives the name of another one, as in ``${${name}}``, is not included.
    """
    return list(_uses(text, ()))


def attributes_with_fixed_values(condition: Text) -> frozenset[str]:
    """Attributes that can only have values written in the flow if ``condition`` is true.

    Only comparisons of the whole value with ``equals`` and ``in`` are taken into account, and how
    ``and`` and ``or`` combine them.
    """
    match condition.parts:
        case (Expression() as expression,):
            return _fixed_in_expression(expression)
        case _:
            return frozenset()


def split_expressions(text: str) -> Iterator[tuple[str, bool]]:
    """Split a text into fragments, each with whether NiFi evaluates it as an expression."""
    position = 0
    for start, end in _expression_ranges(text):
        if start > position:
            yield text[position:start], False
        yield text[start:end], True
        position = end
    if position < len(text):
        yield text[position:], False


def _expression_ranges(text: str) -> Iterator[tuple[int, int]]:
    """Where expressions start and end.

    It follows ``Query.extractExpressionRanges`` in NiFi step by step, also where it is surprising:
    dollars are only counted from zero again after another character, so in ``${'a'}${b}`` the
    second expression is taken as escaped.
    """
    start = depth = dollars = backslashes = position = 0
    previous = ""
    while position < len(text):
        character = text[position]
        position += 1
        if depth and character in "'\"" and (previous != "\\" or backslashes % 2 == 0):
            closing = _closing_quote(text, position - 1)
            if closing is None:
                return
            position = closing + 1
            continue
        if character == "{":
            if not depth and previous == "$" and dollars % 2 == 1:
                start = position - 2
                depth = 1
            elif depth:
                depth += 1
        elif character == "}":
            if not depth:
                continue  # NiFi does not remember this brace as the previous character.
            depth -= 1
            if not depth:
                yield start, position
        elif character == "$":
            dollars += 1
        elif character == "\\":
            backslashes += 1
        else:
            dollars = 0
        previous = character


def _closing_quote(text: str, opening: int) -> int | None:
    backslashes = 0
    previous = ""
    for position in range(opening + 1, len(text)):
        character = text[position]
        if character == "\\":
            backslashes += 1
        elif character == text[opening] and (backslashes % 2 == 0 or previous != "\\"):
            return position
        previous = character
    return None


def _parse_text(text: str, depth: int) -> Text:
    parts: list[str | Expression] = []
    for fragment, is_expression in split_expressions(text):
        part: str | Expression = fragment
        if is_expression:
            try:
                part = _Parser(fragment, depth).parse()
            except _SyntaxError:
                part = fragment
        if isinstance(part, str) and parts and isinstance(parts[-1], str):
            parts[-1] += part
        else:
            parts.append(part)
    return Text(tuple(parts))


class _SyntaxError(Exception):
    pass


_NAME_CHARACTER = r"[^${}()\[\],:;/*' \t\r\n]"
# Double quotes are valid in a name, so "a"b is a name and not a string.
_TOKEN = re.compile(
    rf"""
      (?P<skip>      [ \t\r\n]+ | \#[^{{][^\n]*\n )
    | (?P<parameter> \#\{{[^}}]+\}} )
    | (?P<string>    "(?:[^"\\\n\r\t]|\\.)*"(?!{_NAME_CHARACTER}) | '(?:[^'\\\n\r\t]|\\.)*' )
    | (?P<number>    [+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)? )
    | (?P<symbol>    [${{}}():,] )
    | (?P<name>      (?![0-9]){_NAME_CHARACTER}+ )
    """,
    re.VERBOSE | re.DOTALL,
)
_ESCAPE = re.compile(r"\\(.?)", re.DOTALL)
# NiFi replaces escape sequences twice: when it reads a string, and later in all strings and names.
# Both times it keeps the two characters of any other sequence.
_ESCAPED_IN_STRING = {'"': '"', "'": "'", "r": "\r", "n": "\n", "t": "\t"}
_ESCAPED_IN_TEXT = {"r": "\r", "n": "\n", "\\": "\\", "": ""}


class _Parser:
    """Recursive descent parser of one expression."""

    def __init__(self, source: str, depth: int) -> None:
        self._tokens = _tokenize(source)
        self._depth = depth
        self._kind = self._value = ""
        self._advance()

    def parse(self) -> Expression:
        expression = self._expression()
        if self._kind != "end":
            raise _SyntaxError
        return expression

    def _advance(self) -> str:
        """Move to the next token and return the value of the current one."""
        value = self._value
        self._kind, self._value = next(self._tokens, ("end", ""))
        return value

    def _accept(self, symbol: str) -> bool:
        if self._kind != "symbol" or self._value != symbol:
            return False
        self._advance()
        return True

    def _expect(self, symbol: str) -> None:
        if not self._accept(symbol):
            raise _SyntaxError

    def _expression(self) -> Expression:
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise _SyntaxError
        self._expect("$")
        self._expect("{")
        subject = self._subject()
        calls = []
        while self._accept(":"):
            calls.append(self._call(self._name()))
        self._expect("}")
        self._depth -= 1
        return Expression(subject, tuple(calls))

    def _subject(self) -> Attribute | ParameterReference | FunctionCall:
        if self._kind == "parameter":
            return ParameterReference(_unquote(self._advance()))
        if self._kind == "string":
            return Attribute(self._string())
        if self._kind == "symbol":
            return Attribute(Text((self._expression(),)))
        name = self._name()
        if self._kind == "symbol" and self._value == "(":
            return self._call(name)
        return Attribute(Text((_unescape_text(name),)))

    def _name(self) -> str:
        if self._kind != "name":
            raise _SyntaxError
        return self._advance()

    def _call(self, name: str) -> FunctionCall:
        self._expect("(")
        arguments: list[Argument] = []
        if not self._accept(")"):
            arguments.append(self._argument())
            while self._accept(","):
                arguments.append(self._argument())
            self._expect(")")
        return FunctionCall(name, tuple(arguments))

    def _argument(self) -> Argument:
        if self._kind == "parameter":
            return ParameterReference(_unquote(self._advance()))
        if self._kind == "string":
            return self._string()
        if self._kind == "number":
            return Text((self._advance(),))
        if self._kind == "symbol":
            return Text((self._expression(),))
        name = self._name()
        if name in {"true", "false", "null"}:
            return Text((name,))
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise _SyntaxError
        call = self._call(name)
        self._depth -= 1
        return call

    def _string(self) -> Text:
        """Quoted text. NiFi evaluates the expressions it contains."""
        text = _parse_text(_unescape(self._advance()[1:-1], _ESCAPED_IN_STRING), self._depth)
        return Text(
            tuple(_unescape_text(part) if isinstance(part, str) else part for part in text.parts)
        )


def _tokenize(source: str) -> Iterator[tuple[str, str]]:
    position = 0
    while position < len(source):
        found = _TOKEN.match(source, position)
        if found is None:
            raise _SyntaxError
        position = found.end()
        if found.lastgroup is not None and found.lastgroup != "skip":
            yield found.lastgroup, found.group()


def _unescape(text: str, characters: Mapping[str, str]) -> str:
    return _ESCAPE.sub(lambda found: characters.get(found[1], found[0]), text)


def _unescape_text(text: str) -> str:
    """Text as NiFi uses it. It drops a backslash at the end that does not escape anything."""
    return _unescape(text, _ESCAPED_IN_TEXT)


def _unquote(reference: str) -> str:
    """Name of the parameter in ``#{name}`` or ``#{'name'}``."""
    name = reference[2:-1]
    if len(name) >= 2 and name[0] == name[-1] and name[0] in "'\"":
        return name[1:-1]
    return name


def _uses(value: Argument, steps: tuple[Step, ...]) -> Iterator[AttributeUse]:
    """Uses in ``value``, which later goes through ``steps``."""
    if isinstance(value, Text):
        for part in value.parts:
            if isinstance(part, Expression):
                yield from _uses_in_expression(part, steps)
    elif isinstance(value, FunctionCall):
        yield from _uses_in_arguments(value, steps)


def _uses_in_expression(expression: Expression, steps: tuple[Step, ...]) -> Iterator[AttributeUse]:
    following = (*(Step(call) for call in expression.calls), *steps)
    subject = expression.subject
    if isinstance(subject, Attribute):
        name = subject.name.literal
        yield AttributeUse((name,) if name is not None else (), (), following)
    elif isinstance(subject, FunctionCall):
        if subject.name in ATTRIBUTES_BY_NAME | ATTRIBUTES_BY_PATTERN:
            yield _use_of_several(subject, following)
        else:
            yield from _uses_in_arguments(subject, following)
    for position, call in enumerate(expression.calls, start=1):
        yield from _uses_in_arguments(call, following[position:])


def _uses_in_arguments(call: FunctionCall, steps: tuple[Step, ...]) -> Iterator[AttributeUse]:
    for position, argument in enumerate(call.arguments):
        yield from _uses(argument, (Step(call, position), *steps))


def _fixed_in_expression(expression: Expression) -> frozenset[str]:
    fixed: frozenset[str] = frozenset()
    for position, call in enumerate(expression.calls):
        match call:
            case FunctionCall("equals" | "in", arguments) if position == 0:
                fixed = _compared_attribute(expression.subject, arguments)
            case FunctionCall("and", (Text() as other,)):
                fixed |= attributes_with_fixed_values(other)
            case FunctionCall("or", (Text() as other,)):
                fixed &= attributes_with_fixed_values(other)
            case _:
                fixed = frozenset()
    return fixed


def _compared_attribute(
    subject: Attribute | ParameterReference | FunctionCall, values: tuple[Argument, ...]
) -> frozenset[str]:
    """The attribute in ``subject``, if it is compared only with values that are fixed."""
    if not isinstance(subject, Attribute) or subject.name.literal is None:
        return frozenset()
    if not all(_is_fixed(value) for value in values):
        return frozenset()
    return frozenset({subject.name.literal})


def _is_fixed(value: Argument) -> bool:
    return isinstance(value, ParameterReference) or (
        isinstance(value, Text) and value.literal is not None
    )


def _use_of_several(call: FunctionCall, steps: tuple[Step, ...]) -> AttributeUse:
    literals = [argument.literal for argument in call.arguments if isinstance(argument, Text)]
    known = tuple(literal for literal in literals if literal is not None)
    if len(known) < len(call.arguments):
        known = ()
    by_name = call.name in ATTRIBUTES_BY_NAME
    return AttributeUse(known if by_name else (), () if by_name else known, (Step(call), *steps))
