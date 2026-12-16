# 4. Parameters without a value are unknown and never reported

## Context

A flow file may not contain the value of a parameter: sensitive parameters are exported without
it, parameter providers supply values when the flow is deployed, and the NiFi Git registry
clients can be configured to remove every parameter value (*Parameter Context Values* = Remove),
which is common when the same flow is deployed to several environments.

## Decision

A property that depends on a parameter without a value has an unknown value, and rules do not
report anything about it. The value belongs to each environment's configuration, not to the
flow, and is outside the analysis.

## Consequences

No finding is ever based on guesses. Analysing a flow together with each environment's parameter
values is possible future work.
