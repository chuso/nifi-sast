# 6. Supported input files and what is not a flow

## Context

Flows reach a repository in two ways: downloaded from NiFi (*Download flow definition*) or
committed by a NiFi 2 Git registry client. Both contain `flowContents` and `parameterContexts`,
but the Git format sorts keys, omits properties without a value and adds registry metadata.

When a flow is versioned for the first time, the Git client makes two commits. The first one
registers the flow: its file has the name and the description, but no `flowContents`. The second
one adds the contents. CI can run on the first commit.

NiFi 1 differs in components and properties and is not covered by test flows.

## Decision

- Only NiFi 2 flows are supported, in both formats.
- The tool accepts files and directories. In a directory it analyses every `.json` file, skipping
  hidden directories as NiFi's Git clients do by default.
- A file that is not valid JSON or does not have the structure of a flow is an error (exit code
  2), never silently skipped: a flow that cannot be analysed must not pass as clean.
- A UTF-8 byte order mark at the start of a file is ignored. NiFi does not write it, but some
  editors and tools add it when they save the file, mainly on Windows.
- A flow that is registered but has no version yet is an empty flow, not an error: it has nothing
  to analyse. It is recognised by a `versionCount` of 0 and the absence of both `flowContents` and
  `snapshotMetadata`, which every saved version has. Any other file without contents is an error.
- A property that is missing and a property whose value is `null` mean the same.

## Consequences

Repositories that keep other JSON files next to flows must point the tool at the flow
directories only.
