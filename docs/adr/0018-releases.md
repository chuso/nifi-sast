# 18. Versions, changelog and releases

## Context

Users run the tool in CI, where an unexpected change can block their work. They need to choose a
version, and to know what changes when they move to another one. In a security analyser a new rule
is an improvement that can also make a build fail, although nothing changed in the flows.

There will be few releases, prepared by one person.

## Decision

- Versions follow Semantic Versioning. What users depend on is the command line, the exit codes,
  the configuration file and the identity of the findings (ADR 0009, ADR 0010), not the Python
  modules.
- While the version is `0.x`, a minor version can contain incompatible changes.
- A minor version is needed for new rules and for rules that report more. A patch version is for
  corrections, including false positives that are no longer reported.
- The version is only written in `pyproject.toml`.
- `CHANGELOG.md` is written by hand, for users of the tool. A pull request that changes something
  for them adds it under *Unreleased*. Tools that generate it from the commits, such as
  release-please, need commit messages with a fixed format, and commits are written for developers.
- Pushing the tag `vX.Y.Z` makes the release: a workflow checks that the tag matches the version and
  that the changelog describes it, runs CI, publishes the Docker image in the GitHub registry and
  creates the GitHub release with the text of the changelog.

## Consequences

- CI pipelines should use a specific version of the image. `latest` is meant for trying the tool.
- The image is only built for `linux/amd64`.
- The package is not in PyPI. It is installed from the repository, where a tag can also be given.
