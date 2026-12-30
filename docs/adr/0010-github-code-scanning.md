# 10. SARIF results that GitHub code scanning can track

## Context

GitHub keeps the state of each alert, such as whether it was dismissed, and matches the results of
each upload to the existing alerts. Uploads from a repository with test flows showed that:

- GitHub only uses the `primaryLocationLineHash` fingerprint. If the report does not include it,
  the `upload-sarif` action computes it from the first 100 characters after the start of the line,
  without spaces or tabs. This does not suit flow files, where components of the same type have
  almost the same text. After dismissing the alert of an `ExecuteStreamCommand` and removing that
  component, another one in the same file inherited the dismissal. Editing the line after a finding
  brought back an alert that had been dismissed.
- Two results with the same fingerprint in one file are two alerts, but GitHub does not tell them
  apart later. This happened with two copies of a versioned Process Group, which repeat the
  identifiers of their contents (ADR 0012). After dismissing the alert of one copy and removing
  it, the other copy inherited the dismissal.
- GitHub ignores `suppressions`: results with that property appear as open alerts.

## Decision

- `primaryLocationLineHash` is a hash of the identity of the finding (ADR 0009): the rule, the
  component and the property, or the rule, the Parameter Context and the parameter. The readable
  identity is also included, as `nifiComponent/v1` or `nifiParameter/v1`.
- If the identifier of the component is repeated in the file, the identifiers of the Process Groups
  that contain it are added, except the root. NiFi gives a different one to each copy. Names and
  positions are not used because they can change, as line numbers do.
- Findings silenced in `.nifi-sast.yml` are left out of the SARIF report, as in the text report.
  The configuration file is the record of what was accepted and why.

## Consequences

- An alert keeps its state when the component moves within the file or the text around it changes.
- A dismissed alert stays dismissed if the value of the property changes, for example to another
  `http://` URL. The entries of `.nifi-sast.yml` work in the same way.
- The same component in two files gives two alerts.
- Adding a second copy of a Process Group, or removing it, makes the alerts of the other one new.
  In exchange, the fingerprints of components without copies do not depend on their Process Group.
- An entry of `.nifi-sast.yml` still silences the component in every copy.
- Changing how the hash is computed would make GitHub forget the dismissed alerts.
- The action keeps the fingerprint of the report, but logs a warning for each result because it
  differs from the one it computes.
