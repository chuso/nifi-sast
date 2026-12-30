# ENC-01: `http://` URL in a client Processor

Flows created in NiFi 2.8.0. Each file contains a Process Group with a single `InvokeHTTP`.
The expected result of each case is declared in [`expected.yml`](expected.yml).

Downloaded from NiFi with *Download flow definition*.

| Case | Processor | *HTTP URL* property | Expected result |
|---|---|---|---|
| `http-url-literal` | Notify logistics | `http://logistics.example.invalid/notifications` | ENC-01 reports "Notify logistics" |
| `http-url-parameter` | Notify ERP | `#{erp_url}` = `http://erp.example.invalid/api/orders` | ENC-01 reports "Notify ERP" |
| `http-url-partial-parameter` | Check stock | `#{warehouse_base_url}/stock`, with `warehouse_base_url` = `http://warehouse.example.invalid/api` | ENC-01 reports "Check stock" |
| `control-https-url-literal` | Publish report | `https://reports.example.invalid/api` | No findings |
| `control-https-url-parameter` | Send invoice | `#{billing_url}` = `https://billing.example.invalid/api` | No findings |
| `control-localhost` | Convert document | `http://localhost:3000/convert` | No findings: the data does not leave the machine |
