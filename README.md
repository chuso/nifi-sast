# nifi-sast

Static application security testing (SAST) for [Apache NiFi](https://nifi.apache.org/) 2 flow
definitions.

`nifi-sast` reads the JSON files that describe NiFi flows, either downloaded from NiFi with
*Download flow definition* or versioned in Git by a NiFi flow registry client, and reports
security issues such as unencrypted connections. It is meant to run in CI on every pull request
that changes a flow, and locally before opening one.

> Work in progress.
