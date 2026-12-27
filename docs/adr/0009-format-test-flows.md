# 9. Format test flows are separate from rule test flows

Supersedes the part of [ADR 0008](0008-one-model-for-both-formats.md) that kept Git registry
snapshots among the ENC-01 test flows.

## Context

The test that compares both formats used ENC-01 flows, and ENC-01 was the only rule with flows in
two formats. A change in the flows of a rule could break a test that has nothing to do with it.

## Decision

- `tests/flows/<RULE>` only contains downloaded flow definitions.
- `tests/formats` contains the same flow in every supported format, including a Git snapshot
  without parameter values. It is used by the tests of reading and building the model.

## Consequences

Rules are not run end to end on Git snapshots. They only see the model, and the equivalence test
covers the step from file to model.
