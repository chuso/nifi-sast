# Flow formats

The same flow in every format the tool reads, created in NiFi 2.8.0. These files test how flows are
read, not a rule: rule test flows are in [`tests/flows`](../flows). The flow contains one
`InvokeHTTP`, "Check stock", whose *HTTP URL* is `#{warehouse_base_url}/stock`.

| File | Origin |
|---|---|
| `downloaded.json` | *Download flow definition* |
| `git-snapshot.json` | Committed by the GitHub flow registry client, with *Parameter Context Values* = Retain |
| `git-snapshot-values-removed.json` | The same, with *Parameter Context Values* = Remove |

In the Git format keys are sorted, the root Process Group identifier is always
`flow-contents-group` and properties without a value are omitted.
