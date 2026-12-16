# 5. Exit codes 0, 1 and 2

## Context

CI uses the exit code to decide whether a change is blocked. A failed analysis must not be
mistaken for a clean one or for one with findings.

## Decision

| Code | Meaning |
|---|---|
| 0 | No finding at or above the severity threshold |
| 1 | At least one finding at or above the threshold |
| 2 | The tool failed: invalid arguments, unreadable file, file that is not a NiFi flow |

The default threshold is `warning` (medium severity): low severity findings, which flag
components worth reviewing rather than defects, are reported but do not fail the build. The
threshold can be changed in the configuration file or on the command line. Silenced findings
never count.

## Consequences

This is the convention of other analysers such as Semgrep, so CI pipelines can treat the tool
like them.
