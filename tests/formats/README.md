# Flow formats

Flows created in NiFi 2.8.0 to test how files are read, not a rule: rule test flows are in
[`tests/flows`](../flows).

| File | Origin |
|---|---|
| `downloaded.json` | *Download flow definition*, with the JSON indented afterwards |
| `git-snapshot.json` | The same flow, committed by the GitHub flow registry client with *Parameter Context Values* = Retain |
| `git-snapshot-values-removed.json` | A smaller flow, committed with *Parameter Context Values* = Remove |
| `git-snapshot-registered.json` | A flow as the client commits it before its first version, without contents |
| `versioned-group-copies.json` | *Download flow definition* of a flow that imports the same versioned Process Group twice |
| `old-property-names.json` | A copy of [`INJ-01/query-in-parameter`](../flows/INJ-01), edited by hand: *SQL Statement* of `PutSQL` has the name it had before NiFi 2.7, `putsql-sql-statement` |

In the Git format keys are sorted, the root Process Group identifier is always
`flow-contents-group`, also in the connections, and properties without a value are omitted. Some
lists have a different order.

## Order intake

`downloaded.json` and `git-snapshot.json` contain this flow. It is not meant to be run.

```mermaid
flowchart TB
    receive[Receive order] -- success --> orders
    subgraph Validate
        orders([orders]) --> read[Read customer]
        read -- matched --> valid([valid orders])
        read -- "unmatched, failure" --> failed
        subgraph Errors
            failed([failed]) --> explain[Explain error]
            explain -- success --> explained([explained])
        end
        explained --> rejected([rejected orders])
    end
    valid --> funnel((funnel))
    funnel --> find[Find customer]
    find -- failure --> retry[Count retry]
    retry -- success --> funnel
    rejected --> save[Save rejected order]
    find -. uses .-> database[(Orders database)]
```

- **Controller Service:** *Find customer* uses *Orders database*.
- **Inherited parameters:** the Parameter Context `Order intake` inherits from
  `Order intake environment` and `Order intake defaults`, in that order. Both define `db_host`, so
  the value of the first one applies.
- **Expression Language:** some properties contain expressions, which must be read unchanged.

## Smaller flow

`git-snapshot-values-removed.json` contains one `InvokeHTTP`, "Check stock", whose *HTTP URL* is
`#{warehouse_base_url}/stock`. The parameter has no value in the file.
