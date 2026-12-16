# 1. Python 3.12+ with uv, Ruff, mypy and pytest

## Context

Rules must be easy to read and review, also by people who do not develop static analysis tools.
Analysing a flow is cheap: an exported flow is at most a few megabytes of JSON, and in CI most of
the time is spent installing the tool, not running it. A compiled language would not make a
noticeable difference.

## Decision

- Python, with 3.12 as the minimum version (the version shipped by Ubuntu 24.04 LTS).
- uv to manage the environment, dependencies, lock file and build (`uv_build` backend).
- Ruff for linting and formatting, mypy in strict mode, pytest with branch coverage and a 90 %
  threshold enforced in CI.
- Typer for the command line interface and Pydantic to validate YAML data and configuration.
- External libraries only when they are mature, widely used and a clear gain over own code. Each
  dependency adds supply-chain risk, but own code is reviewed by fewer people.

## Consequences

The tool is distributed as a Python package and as a Docker image. Contributors only need uv.
