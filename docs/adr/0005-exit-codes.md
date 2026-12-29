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

A separate setting, `min-severity`, chooses which findings are reported, in the text report and in
SARIF:

- By default all of them are. Most problems inside a script are not detected, and EXEC-01 is the rule
  that says that it has to be reviewed, so leaving it out has to be a choice of the user.
- Findings below it do not count for the exit code, even if `fail-on` is lower: the analysis never
  fails because of something that is not shown.
- The text report says how many were left out, so that the result is not mistaken for a clean one.

It is preferred to an option that turns rules off. That would allow turning off an important rule
and forgetting it, and EXEC-01 is the only rule of low severity.

## Consequences

This is the convention of other analysers such as Semgrep, so CI pipelines can treat the tool
like them.
