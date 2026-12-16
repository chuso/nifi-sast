# 2. Read values with `json` and line positions with tree-sitter

## Context

Every finding must point to the line of the flow file where the affected property is, so that
SARIF consumers such as GitHub show it next to that line in a pull request. The standard `json`
module does not report positions.

Candidates were measured on a synthetic 19 MB flow with 1,500 Processors:

| Option | Time |
|---|---|
| `json.loads` (no positions) | 0.07 s |
| tree-sitter with the JSON grammar, indexing every key and array item | 1.6 s |
| json-source-map | 8.1 s |
| Lark, LALR parser with positions | 17.7 s |

## Decision

Values are read with `json.loads`, which is fast and strict. Positions come from a separate
syntax tree built by tree-sitter (`tree-sitter` and `tree-sitter-json`), indexed by JSON path.
tree-sitter is mature and widely used (GitHub, Neovim, Zed) and is the fastest option with
positions.

## Consequences

The data model and the location index are independent: rules work on plain values and ask the
index for the line of a path when they report a finding. Lark remains a candidate for parsing
NiFi Expression Language, whose inputs are short strings.
