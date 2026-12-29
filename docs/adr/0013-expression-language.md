# 13. Expression Language is parsed with a parser of our own, and not evaluated

## Context

Injection rules need to know which attributes reach a property, and what is done to them on the
way: `'${id}'` and `'${id:toNumber()}'` are not the same in an SQL query. The result of an
expression depends on the data, so it cannot be calculated from the flow file.

Regular expressions are not enough. Attribute names can be quoted, expressions can be nested, some
functions read several attributes, and a quoted argument can contain more expressions.

NiFi publishes the grammar for ANTLR 3, which has no maintained support for Python 3. The syntax is
small: a subject followed by a chain of function calls. Some of its behaviour is not in the grammar
but in Java code, such as how expressions are found in a text and how `$$` escapes them.

## Decision

- A recursive descent parser written by hand: each rule of the grammar is a method. A parser
  library would only replace those methods, which are few. How expressions are found in a text, the
  `$$` escapes, the backslashes in names and the expressions inside quoted text are not in the
  grammar, and would have to be written by hand anyway.
- The result is, for each attribute, the functions its value goes through, in order, and whether
  it is the value they are applied to or one of their arguments. `replaceAll` cleans the first but
  not the second.
- Functions are not checked. The parser accepts names that NiFi does not know, wrong arguments and
  reserved words used as attributes, so it does not depend on the functions of each version.
- An expression with invalid syntax is text. NiFi does not run a component that contains one.
- If the name of an attribute depends on the data, as in `${${name}}`, it can be any attribute.
- Parameters outside an expression are replaced before parsing, because NiFi evaluates the
  expressions in their value. Inside an expression, the value of a parameter is only text.
- Expressions nested more than 100 levels deep are treated as invalid, and patterns run on RE2,
  because the text comes from the analysed files.

## Consequences

- What each function means for a vulnerability, such as `toNumber` for SQL, is knowledge of the
  rules and not of the parser.
- The flow file does not say whether a property supports Expression Language. The rules have to
  know it.
- The result was compared with the parser of NiFi 2.8.0. In the 848 valid expressions of its tests
  and documentation, and in 33 255 more generated at random, both find the same attributes. Many of
  the random ones have characters out of place, such as `${id\}`, which NiFi reads as `id`. The
  comparison should be repeated if the grammar changes.
