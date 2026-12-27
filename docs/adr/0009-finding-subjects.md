# 9. A finding is about a component or about a parameter

## Context

Some problems are in a parameter and not in the components that use it, such as a credential in a
parameter that is not sensitive. Reporting them at the components would repeat the finding for
each one, and would miss parameters that no component in the file uses.

Components have an identifier that is stable between versions of a flow. Parameters do not: NiFi
identifies them by name within their Parameter Context, and exported flows contain no identifier.

## Decision

- Each finding has one subject: a component (Processor or Controller Service) or a parameter.
- A problem in a parameter value is reported once, at the line of the value. When the problem is
  in how a component uses it, the subject is the component and the parameter is a related
  location, as in ENC-01.
- A parameter is identified by its Parameter Context and its name, both to silence findings
  (`parameter-context` and `parameter`) and in SARIF fingerprints.
- A finding about a component can also be about one of its properties. An entry that silences it
  must name the `property`; an entry without it only covers findings about the component as a
  whole, such as those of EXEC-01. Otherwise, accepting a problem in one property would also hide
  those added later to other properties of the same component.

## Consequences

- Each affected property is a separate finding, with its own line, fingerprint and silence entry.
- Renaming a parameter or its context makes its findings new and stops silencing them.
- A Parameter Context used by several flows is exported with each of them, so a finding about it
  appears once per file. A single `silence` entry covers all of them.
