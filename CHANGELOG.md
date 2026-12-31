# Changelog

Changes that matter to users of `nifi-sast`. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) as described in
[ADR 0018](docs/adr/0018-releases.md).

## [Unreleased]

### Fixed

- Flow files that start with a UTF-8 byte order mark are analysed. They were rejected as invalid
  JSON.
- INJ-04 no longer reports a URL that is prepared in an attribute, if the external data is after the
  server, as in `https://example.com/${id}`.
- ENC-01 no longer reports `http://` URLs of the machine itself, such as `http://localhost:8080`.
- Flows exported from NiFi versions before 2.7 are analysed correctly. NiFi has renamed properties
  such as `putsql-sql-statement`, now `SQL Statement`, and the old names were not recognised, which
  caused missed findings and false positives. Reports show the current name. An entry that
  silences a finding about one of these properties with its old name has to be updated.
- Findings in copies of the same versioned Process Group have different fingerprints. After
  dismissing one in GitHub code scanning and removing that copy, the finding of another copy
  inherited the dismissal. Dismissed alerts about components with copies in the same file are
  shown again; the others are not affected.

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
