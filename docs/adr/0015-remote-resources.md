# 15. REM rules follow the checks of NiFi

## Context

Three vulnerabilities of NiFi had their origin in URLs written in a flow. NiFi solved two of them
by validating a property: a connection pool rejects JDBC URLs with `jdbc:h2` (CVE-2023-34468), and
the JNDI provider of JMS only accepts some URL schemes (CVE-2023-40037). The third one, loading a
database driver from a remote URL (CVE-2023-36542), is still possible for users with the
*reference remote resources* permission.

## Decision

**REM-01** makes the same two checks as NiFi 2.8.0, so that the problem is found before the flow
is deployed.

- The JNDI schemes are those NiFi allows by default. An administrator can allow others with a
  system property, but it is not in the flow file.
- A scheme that comes from an environment variable, as in `${scheme}://host`, is not reported.

**REM-02** reports every property that loads Java libraries and accepts URLs, and not only those of
database drivers: the libraries of a JMS client are also code that runs inside NiFi.

- As in NiFi, locations are separated by commas, and only those that start with `http://` or
  `https://` are remote.
- Properties that read remote data but do not run it, such as the schema of `ValidateXml`, are not
  included.

Both rules use CWE-829, inclusion of functionality from an untrusted control sphere: the flow
connects to something that can make NiFi run code. The CVE of H2 has CWE-94, code injection, but it
classifies the vulnerability of NiFi, which did not validate the URL. In the flow, the URL is
written by its author, and no external data is mixed with code. CWE-829 is less exact when the code
is in the H2 URL itself.

## Consequences

- REM-01 was compared with the validation of a NiFi 2.8.0 instance. With 18 URLs, both give the
  same result.
- If an instance allows more JNDI schemes, its findings have to be silenced.
- The properties are in `knowledge.yaml`. To update them, look in the source of NiFi for
  descriptors with `ResourceType.URL` and `dynamicallyModifiesClasspath(true)`, and for the uses of
  `ConnectionUrlValidator` and `JNDI_PROVIDER_URL`.
