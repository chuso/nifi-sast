# ENC-04: FTP client Processor

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
The expected result of each case is declared in [`expected.yml`](expected.yml).

| Case | Processors | Expected result |
|---|---|---|
| `get-ftp` | `GetFTP` | Finding in "Collect invoices" |
| `list-and-fetch-ftp` | `ListFTP`, `FetchFTP` | Finding in both |
| `put-ftp` | `PutFTP` | Finding in "Send report" |
| `control-sftp` | `PutSFTP` | No findings |
