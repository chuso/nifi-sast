# Changelog

Changes that matter to users of `nifi-sast`. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) as described in
[ADR 0018](docs/adr/0018-releases.md).

## [Unreleased]

## [0.1.0] - 2026-12-30

First version.

### Added

- Analysis of Apache NiFi 2 flows, either downloaded from NiFi or versioned in Git by a flow
  registry client.
- 13 rules about code execution (EXEC-01, EXEC-02), injection (INJ-01 to INJ-04), exposed
  credentials (SECR-01), remote resources (REM-01, REM-02) and encryption (ENC-01 to ENC-04).
- Text and SARIF reports. GitHub code scanning recognises the findings between analyses.
- Exit code for CI, with a configurable severity threshold.
- Configuration file to silence findings that have been reviewed, with a reason.
- Docker image.
