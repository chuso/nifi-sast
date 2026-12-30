# Architecture decision records

Each record describes one significant decision: its context, the decision and its consequences.
Each topic has a single record, which is updated when the decision changes.

| # | Decision |
|---|---|
| [0001](0001-python-toolchain.md) | Python 3.12+ with uv, Ruff, mypy and pytest |
| [0002](0002-json-line-positions.md) | Read values with `json` and line positions with tree-sitter |
| [0003](0003-nifi-knowledge-as-data.md) | NiFi knowledge and rule metadata as data, rule logic as code |
| [0004](0004-unknown-parameter-values.md) | Parameters without a value are unknown and never reported |
| [0005](0005-exit-codes.md) | Exit codes 0, 1 and 2 |
| [0006](0006-input-files.md) | Supported input files and what is not a flow |
| [0007](0007-execute-code-components.md) | Components that require *execute code* are listed by type |
| [0008](0008-one-model-for-both-formats.md) | Both flow formats produce the same model, and rules are tested in one |
| [0009](0009-finding-subjects.md) | A finding is about a component or about a parameter |
| [0010](0010-github-code-scanning.md) | SARIF results that GitHub code scanning can track |
| [0011](0011-credential-detection.md) | Credentials are detected with the patterns of Gitleaks and checks for NiFi |
| [0012](0012-flow-graph.md) | Connections form a graph between Processors |
| [0013](0013-expression-language.md) | Expression Language is parsed with a parser of our own, and not evaluated |
| [0014](0014-external-data.md) | External data is followed one piece at a time |
| [0015](0015-remote-resources.md) | REM rules follow the checks of NiFi |
| [0016](0016-encryption.md) | ENC rules check what the flow sets, not what is negotiated |
| [0017](0017-downloaded-code.md) | Downloaded code is detected by the form of the command |
| [0018](0018-releases.md) | Versions, changelog and releases |
