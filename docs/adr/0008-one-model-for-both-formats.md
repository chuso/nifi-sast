# 8. Both flow formats produce the same model, and rules are tested in one

## Context

The tool reads downloaded flow definitions and Git registry snapshots (ADR 0006), and rules only
see the flow model. The formats differ in one detail that reached the properties of components:
a downloaded flow lists the properties without a value as `null`, and a Git snapshot omits them.
A rule that checked whether a property is present would behave differently in each format.

Testing every rule in both formats would catch such differences, but it would mostly test the
reader again, and every snapshot has to be committed by NiFi to a Git provider.

## Decision

- The model only keeps the properties that have a value, so "not set" has one representation. An
  empty string is a value.
- An acceptance test loads the same flow in both formats and checks that the models are
  equivalent. It ignores positions in the file and the identifier and name of the root Process
  Group, which the Git format changes.
- Rule test flows use the downloaded format. The existing ENC-01 Git snapshots are kept as
  end-to-end tests, including the one without parameter values, where information is missing and
  not just written differently.

## Consequences

- Rules cannot tell a property without a value from one that the component does not have. The Git
  format does not allow it either.
- A finding about a property that is not set has no line of its own and is located at the
  component.
- The equivalence test covers what its flow contains: one Processor and one parameter. When the
  model gains connections, ports and funnels, it needs a flow that uses them.
