# 8. Both flow formats produce the same model, and rules are tested in one

## Context

The tool reads downloaded flow definitions and Git registry snapshots (ADR 0006), and rules only
see the flow model. The formats differ in how they represent a property without a value: a
downloaded flow lists it as `null`, and a Git snapshot omits it. A rule that checks whether a
property is present would behave differently in each format.

Testing every rule in both formats would catch such differences, but it would mostly test the
reader again, and every snapshot has to be committed by NiFi to a Git provider.

## Decision

- The model only keeps the properties that have a value, so "not set" has one representation. An
  empty string is a value.
- `tests/flows/<RULE>` contains the test flows of each rule, only as downloaded flow definitions.
- `tests/formats` contains the same flow in every supported format, including a Git snapshot
  without parameter values. These flows test how files are read and do not belong to any rule.
- An acceptance test checks that the downloaded flow and the Git snapshot produce equivalent
  models. It ignores positions in the file, the order of lists, and the identifier and name of the
  root Process Group, which the Git format changes.

## Consequences

- Rules cannot tell a property without a value from one that the component does not have. The Git
  format does not allow it either.
- A finding about a property that is not set has no line of its own and is located at the
  component.
- Rules are not run end to end on Git snapshots: the equivalence test covers the step from file to
  model, and rules only see the model.
- The equivalence test covers what its flow contains: nested Process Groups, ports, a funnel, a
  loop, a Controller Service and inherited parameters. When the model gains another kind of
  element, the flow needs it too, and both files have to be exported again from NiFi.
