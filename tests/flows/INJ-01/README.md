# INJ-01: external data in an SQL statement

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
They are not meant to be run: they have no database connection. The expected result of each case is
declared in [`expected.yml`](expected.yml), which leaves out the ENC-02 findings of the Processors that
receive the data: they have no *SSL Context Service*.

| Case | How the data reaches the statement | Expected result |
|---|---|---|
| `request-parameter` | A parameter of the URL, used directly | Finding in *SQL Query* |
| `json-field` | A field of the JSON received, copied to another attribute with `trim()` | Finding in *SQL Query* |
| `nested-branches` | See below | Finding in *SQL Query*, only because of `target` |
| `query-in-parameter` | An HTTP header, used by a statement stored in a NiFi parameter | Finding in *SQL Statement* |
| `pre-query` | An HTTP header, used in the statement that runs before the query | Finding in *SQL Pre-Query* |
| `statement-in-content` | A parameter of the URL, in a statement that `ReplaceText` writes to the content | Finding in `PutSQL` |
| `query-in-content` | A field of a Kafka message, in a query written to the content with the default strategy of `ReplaceText` | Finding in `ExecuteSQLRecord` |
| `received-statement` | The whole statement is received, and executed as it is | Finding in `PutSQL` |
| `validated-with-if-else` | A parameter of the URL that is only used if it is a number | Finding. **Known false positive** |
| `route-regular-expression` | A parameter of the URL that `RouteOnAttribute` checks with `matches` | Finding. **Known false positive** |
| `route-starts-with` | The same, but it only checks how the value starts | Finding in *SQL Query* |
| `route-unmatched` | The relationship *unmatched* of `RouteOnAttribute`, with the values that are not the expected one | Finding in *SQL Query* |
| `missed-script-attribute` | A parameter of the URL that a script copies to another attribute | Only EXEC-01, for the script. **Known false negative** |
| `missed-advanced-rule` | A parameter of the URL that an advanced rule of `UpdateAttribute` copies over a fixed value | No findings. **Known false negative** |
| `control-sql-parameters` | As the value of a `?` marker, in `sql.args.1.value` | No findings |
| `control-markers-in-content` | The same, with the statement in the content | No findings |
| `control-content-not-executed` | It does not: `PutSQL` ignores the content if it has a statement | No findings |
| `control-number` | Converted with `toNumber()` | No findings |
| `control-overwritten` | It does not: the attribute is overwritten with a fixed value | No findings |
| `control-condition-only` | It does not: it only chooses between two fixed values with `ifElse` | No findings |
| `control-route-allowed-values` | As the name of a column, after `RouteOnAttribute` checks that it is one of two values with `in` | No findings |
| `control-route-any-match` | The same, with an `equals` in each property and the strategy *Route to 'matched' if any matches* | No findings |
| `control-not-connected` | It does not: the request and the query are not connected | No findings |
| `control-database-value` | It does not: the value comes from the result of another query | No findings |

In the two cases with `?` markers, `sql.args.1.type` is `12`, the JDBC code of `VARCHAR` in
`java.sql.Types`.

## Nested branches

```mermaid
flowchart TB
    consume[Consume shipments] --> shipments
    subgraph Classify
        shipments([shipments]) --> read[Read shipment]
        read -- matched --> split[Split by priority]
        split -- urgent --> urgent["Choose urgent carrier<br/>target = ifElse('default', carrier)"]
        split -- unmatched --> standard["Use standard carrier<br/>target = standard"]
        urgent --> classified([classified])
        standard --> classified
    end
    classified --> funnel((funnel)) --> rates["Find rates<br/>uses target and level"]
```

`target` contains external data only in the urgent branch. `level` is always 1 or 2: the priority
that was received decides which one, but it is never part of the statement.
