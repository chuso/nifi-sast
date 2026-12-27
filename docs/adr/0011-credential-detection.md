# 11. Credentials are detected with the patterns of Gitleaks and checks for NiFi

## Context

SECR-01 looks for credentials in values that NiFi stores in the flow file because they are not
sensitive. Writing and maintaining patterns for hundreds of services is not reasonable, and
Gitleaks publishes its own under the MIT license. Running Gitleaks on the flow file is not enough:
in NiFi the name and the value of a parameter are separate, headers are properties, and a value
can be split between a property and a parameter. On the SECR-01 test flows, Gitleaks 8.30.1 finds
three of the nine credentials.

The patterns are written for the regular expressions of Go. Of the 221, 25 do not compile with
the `re` module of Python 3.12 and 3.13, and 22 with 3.14.

## Decision

- The default configuration of Gitleaks 8.30.1 is shipped without changes, with its license. The
  tool does not need Gitleaks to be installed. The file is kept in the repository, and not
  downloaded when building, so that a commit always gives the same findings and changes in the
  patterns are reviewed. A test checks its SHA-256.
- The expressions run on RE2 (`google-re2`), which accepts all of them. It also guarantees linear
  time, which matters because the text comes from the analysed files.
- Keywords, entropy and allowlists are applied as Gitleaks does. Patterns for specific types of
  file are left out, and encoded values are not decoded.
- Names chosen by the author of the flow, those of parameters and dynamic properties, are analysed
  with their value as `name = "value"`. The names of the other properties are not used: whether
  they are sensitive was decided by the author of the component.
- Two checks are specific to NiFi: an `Authorization` header with a literal value, and a URL with
  a password.
- A credential in a parameter is reported at the parameter. The property is reported only if the
  parameter does not look like a credential until it is used, as in `Bearer #{access}`.
- There is one finding for each property or parameter, even if it contains several credentials.
- Messages never contain the credential, because they end up in CI logs. ENC-01 also hides the
  password and the query of the URLs it shows.

## Consequences

- A weak password in a property or parameter without a recognisable format is not detected.
- Credentials built with Expression Language, such as `${literal('user:password')}`, are not
  detected in an `Authorization` header.
- The patterns are updated by hand, following
  [these steps](../../src/nifi_sast/data/gitleaks/README.md). Fields that the tool does not know are
  an error, so changes in the format are noticed.
- The implementation was compared with Gitleaks 8.30.1 on 12 813 text files of the NiFi source
  code: both report the same 25 files. The comparison should be repeated when updating.
