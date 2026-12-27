# 7. Components that require *execute code* are listed by type

## Context

NiFi marks some components as restricted and declares which permission each one requires. EXEC-01
reports those that require *execute code*. Exported flows and Git registry snapshots contain the
type of each component but not its restrictions, so the tool must know them beforehand.

Three sources were considered:

- **The NiFi documentation.** Meant for people, and hard to compare between versions.
- **The source code.** Searching for `RequiredPermission.EXECUTE_CODE` misses components that
  inherit the annotation, such as `ScriptedFilterRecord` and `ScriptedValidateRecord`.
- **The REST API of a running NiFi.** `/nifi-api/flow/processor-types` and
  `/nifi-api/flow/controller-service-types` return the restrictions NiFi enforces, inherited ones
  included.

## Decision

- The types are listed in `knowledge.yaml`, taken from the REST API of NiFi 2.8.0: those whose
  `explicitRestrictions` include the `execute-code` permission.
- Types are matched by their fully qualified name.
- The rule covers Processors and Controller Services. `ScriptedReportingTask` also requires the
  permission, but Reporting Tasks belong to the NiFi instance and are not part of a flow.
- Components are reported whatever their configuration or state: a disabled component can be
  enabled, and a property changed, without adding a new component.
- The finding is located at the line of the component's `type`, because it is not about any
  property.

## Consequences

The list must be compared with the REST API when a new NiFi version is supported. Restricted
components from third-party or in-house NARs are not in the list and are not reported.
