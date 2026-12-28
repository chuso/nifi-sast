# ENC-03: SSL Context Service with an old TLS version

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
The expected result of each case is declared in [`expected.yml`](expected.yml).
Each file contains a Process Group with a single `StandardSSLContextService`.

| Case | *TLS Protocol* | Expected result |
|---|---|---|
| `tls-1-0` | `TLSv1` | Finding in *TLS Protocol* |
| `tls-1-1-parameter` | `#{tls_version}` = `TLSv1.1` | Finding in *TLS Protocol* |
| `control-tls` | `TLS`, which negotiates the version | No findings |
| `control-tls-1-2` | `TLSv1.2` | No findings, unless `min-tls-version` is `1.3` |
