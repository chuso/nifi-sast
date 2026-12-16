# ENC-01: `http://` URL in a client Processor

Flows created in NiFi 2.8.0. Each file contains a Process Group with a single `InvokeHTTP`.
The expected result of each case is declared in [`expected.yml`](expected.yml).

## Flow definitions

Downloaded from NiFi with *Download flow definition*.

| Case | Processor | *HTTP URL* property | Expected result |
|---|---|---|---|
| `http-url-literal` | Notify logistics | `http://logistics.example.invalid/notifications` | ENC-01 reports "Notify logistics" |
| `http-url-parameter` | Notify ERP | `#{erp_url}` = `http://erp.example.invalid/api/orders` | ENC-01 reports "Notify ERP" |
| `http-url-partial-parameter` | Check stock | `#{warehouse_base_url}/stock`, with `warehouse_base_url` = `http://warehouse.example.invalid/api` | ENC-01 reports "Check stock" |
| `control-https-url-literal` | Publish report | `https://reports.example.invalid/api` | No findings |
| `control-https-url-parameter` | Send invoice | `#{billing_url}` = `https://billing.example.invalid/api` | No findings |

## Git registry snapshots

Versions of the `http-url-partial-parameter` flow committed by NiFi through the GitHub flow
registry client. The format differs from a downloaded definition: keys are sorted, the root
Process Group identifier is always `flow-contents-group` and properties without a value are
omitted.

| Case | *Parameter Context Values* | *HTTP URL* property | Expected result |
|---|---|---|---|
| `git-http-url-partial-parameter` | Retain | `#{warehouse_base_url}/stock`, with `warehouse_base_url` = `http://warehouse.example.invalid/api` | ENC-01 reports "Check stock" |
| `git-http-url-partial-parameter-values-removed` | Remove | `#{warehouse_base_url}/stock`, with no value for `warehouse_base_url` | No findings: the value is not in the file |
| `git-http-url-literal` | Retain | `http://warehouse-v2.example.invalid/api/stock` | ENC-01 reports "Check stock" |
| `git-control-https-url-literal` | Retain | `https://warehouse.example.invalid/api/stock` | No findings |
