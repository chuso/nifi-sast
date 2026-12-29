import pytest

from nifi_sast.expression_language import (
    Attribute,
    AttributeUse,
    Expression,
    FunctionCall,
    ParameterReference,
    Text,
    attribute_uses,
    attributes_with_fixed_values,
    parse,
)


def summary(text: str) -> list[tuple[str, list[str]]]:
    """Each attribute used, with the functions applied to it."""
    return [
        (
            ",".join([*use.names, *(f"/{pattern}/" for pattern in use.patterns)]) or "?",
            [
                step.function.name + ("" if step.argument is None else f"#{step.argument}")
                for step in use.steps
            ],
        )
        for use in attribute_uses(parse(text))
    ]


def names(text: str) -> list[str]:
    return [name for name, _ in summary(text)]


class TestParse:
    def test_text_and_expressions(self) -> None:
        text = parse("/data/${now():format('yyyy')}/${filename}")

        assert text == Text(
            (
                "/data/",
                Expression(FunctionCall("now", ()), (FunctionCall("format", (Text(("yyyy",)),)),)),
                "/",
                Expression(Attribute(Text(("filename",))), ()),
            )
        )

    def test_text_without_expressions(self) -> None:
        assert parse("SELECT 1") == Text(("SELECT 1",))
        assert parse("") == Text(())

    def test_parameter_inside_an_expression(self) -> None:
        text = parse("${#{Batch Size}:append(#{'other'})}")

        assert text.parts == (
            Expression(
                ParameterReference("Batch Size"),
                (FunctionCall("append", (ParameterReference("other"),)),),
            ),
        )

    def test_arguments_that_are_not_text(self) -> None:
        (expression,) = parse("${a:substring(0, -1.5e3):equals(true)}").parts

        assert isinstance(expression, Expression)
        assert expression.calls == (
            FunctionCall("substring", (Text(("0",)), Text(("-1.5e3",)))),
            FunctionCall("equals", (Text(("true",)),)),
        )

    @pytest.mark.parametrize(
        ("source", "value"),
        [
            (r"'it\'s'", "it's"),
            (r"'a\nb'", "a\nb"),
            (r"'\d+'", r"\d+"),
            (r"'\\'", "\\"),
            (r"'\\\\'", r"\\"),
            (r"'\\n'", r"\n"),
            (r"'a\tb'", "a\tb"),
            ('"it\'s"', "it's"),
        ],
    )
    def test_quoted_text(self, source: str, value: str) -> None:
        (expression,) = parse(f"${{a:append({source})}}").parts

        assert isinstance(expression, Expression)
        assert expression.calls[0].arguments == (Text((value,)),)


class TestLocation:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("$${a}", []),
            ("$$${a}", ["a"]),
            ("$$$${a}", []),
            ("{ ${a} }", ["a"]),
            ("${a} costs $5", ["a"]),
            ("${a", []),
            ("${a} ${'b", ["a"]),
            (r"${a:append('\'}')} ${b}", ["a", "b"]),
            ("#{a} {b} $c", []),
            ("${a:append('}')}${b}", ["a", "b"]),
            # NiFi only evaluates the first one: it takes the second dollar as an escape.
            ("${'a'}${b}", ["a"]),
        ],
    )
    def test_expressions_that_nifi_evaluates(self, text: str, expected: list[str]) -> None:
        assert names(text) == expected


class TestAttributeUses:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("${customer.id}", ["customer.id"]),
            ("${'customer id'}", ["customer id"]),
            ('${"customer id"}', ["customer id"]),
            ("${ a }", ["a"]),
            ("${a\n# explained here\n:trim()}", ["a"]),
            ("${now()}", []),
            ("${literal('a')}", []),
            ("'${a}' OR '${b}'", ["a", "b"]),
            ("${count}", ["count"]),
            (r"${a\}", ["a"]),
            (r"${a\:trim()}", ["a"]),
            (r"${a\\b}", [r"a\b"]),
            (r"${a\nb}", ["a\nb"]),
            (r"${a\tb}", [r"a\tb"]),
            (r"${a\.b}", [r"a\.b"]),
            # Quotes are part of the name if something follows them.
            ('${"a"b}', ['"a"b']),
            ('${"a"#:trim()}', ['"a"#']),
            ('${"a"\\}', ['"a"']),
            ('${"a b"c}', []),
        ],
    )
    def test_names(self, text: str, expected: list[str]) -> None:
        assert names(text) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("${a:trim():toUpper()}", [("a", ["trim", "toUpper"])]),
            (
                "${a:trim():append(${b:toLower()}):urlEncode()}",
                [
                    ("a", ["trim", "append", "urlEncode"]),
                    ("b", ["toLower", "append#0", "urlEncode"]),
                ],
            ),
            (
                "${a:isEmpty():ifElse('none', ${b})}",
                [("a", ["isEmpty", "ifElse"]), ("b", ["ifElse#1"])],
            ),
            ("${literal(${a}):trim()}", [("a", ["literal#0", "trim"])]),
            ("${a:append(literal(${b}))}", [("a", ["append"]), ("b", ["literal#0", "append#0"])]),
            ("${literal('id-${a}')}", [("a", ["literal#0"])]),
            (
                "${a:append(\"${b:replace('x', 'y')}\")}",
                [("a", ["append"]), ("b", ["replace", "append#0"])],
            ),
        ],
    )
    def test_functions(self, text: str, expected: list[tuple[str, list[str]]]) -> None:
        assert summary(text) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("${allAttributes('a', 'b'):join(',')}", [("a,b", ["allAttributes", "join"])]),
            (
                "${anyMatchingAttribute('http\\..*'):isNull()}",
                [("/http\\..*/", ["anyMatchingAttribute", "isNull"])],
            ),
            (
                "${anyDelineatedValue(${a}, ','):equals('x')}",
                [("a", ["anyDelineatedValue#0", "equals"])],
            ),
        ],
    )
    def test_several_attributes(self, text: str, expected: list[tuple[str, list[str]]]) -> None:
        assert summary(text) == expected

    @pytest.mark.parametrize(
        "text", ["${${a}}", "${'${a}.id'}", "${allAttributes('${a}'):count()}"]
    )
    def test_name_that_depends_on_the_data(self, text: str) -> None:
        (use,) = attribute_uses(parse(text))

        assert use.names == ()
        assert use.may_read("anything")


class TestMayRead:
    def use(self, text: str) -> AttributeUse:
        (use,) = attribute_uses(parse(text))
        return use

    def test_by_name(self) -> None:
        assert self.use("${a}").may_read("a")
        assert not self.use("${a}").may_read("A")

    def test_pattern_must_match_the_whole_name(self) -> None:
        use = self.use("${allMatchingAttributes('http.*'):count()}")

        assert use.may_read("http.param.id")
        assert not use.may_read("my.http.param")

    def test_unsupported_pattern_may_read_anything(self) -> None:
        assert self.use("${allMatchingAttributes('(?!x).*'):count()}").may_read("a")


class TestInvalidExpressions:
    @pytest.mark.parametrize(
        "text",
        [
            "${}",
            "${a b}",
            "${a:}",
            "${a:trim}",
            "${a:trim(}",
            "${a:append('x' 'y')}",
            "${a:append(b)}",
            "${a:append('x',)}",
            "${5}",
            "${a;b}",
            "${a:append('x\ty')}",
            "${#{}}",
        ],
    )
    def test_are_kept_as_text(self, text: str) -> None:
        assert parse(text) == Text((text,))

    def test_do_not_hide_the_valid_ones(self) -> None:
        assert names("${a b} ${c}") == ["c"]

    @pytest.mark.parametrize(
        ("opening", "closing"),
        [("${a:append(", ")}"), ("${a:append(" + "f(" * 200, ")" * 201 + "}")],
    )
    def test_deep_nesting_does_not_exhaust_the_stack(self, opening: str, closing: str) -> None:
        depth = 50_000 if opening.endswith("append(") else 1
        text = opening * depth + "'x'" + closing * depth

        assert parse(text) == Text((text,))


class TestAttributesWithFixedValues:
    @pytest.mark.parametrize(
        ("condition", "expected"),
        [
            ("${a:equals('1')}", {"a"}),
            ("${a:in('1', '2')}", {"a"}),
            ("${a:in(#{one}, '2')}", {"a"}),
            ("${a:equals('1'):or(${a:equals('2')})}", {"a"}),
            ("${a:equals('1'):or(${b:equals('2')})}", set()),
            ("${a:equals('1'):and(${b:equals('2')})}", {"a", "b"}),
            ("${a:startsWith('1'):and(${b:equals('2')})}", {"b"}),
            ("${a:equals('1'):not()}", set()),
            ("${a:equals('1'):equals('false')}", set()),
            ("${a:equals(${b})}", set()),
            ("${a:in('1', ${b})}", set()),
            ("${a:matches('1')}", set()),
            ("${a:trim():equals('1')}", set()),
            ("${${a}:equals('1')}", set()),
            ("${anyAttribute('a', 'b'):equals('1')}", set()),
            ("${a}", set()),
            ("x${a:equals('1')}", set()),
            ("true", set()),
            ("", set()),
        ],
    )
    def test_when_the_condition_is_true(self, condition: str, expected: set[str]) -> None:
        assert attributes_with_fixed_values(parse(condition)) == expected
