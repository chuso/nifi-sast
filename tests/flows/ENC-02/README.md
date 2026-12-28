# ENC-02: server Processor without an SSL Context Service

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
The expected result of each case is declared in [`expected.yml`](expected.yml).

| Case | Processors | *SSL Context Service* | Expected result |
|---|---|---|---|
| `listen-http` | `ListenHTTP` | Not set | Finding in "Receive orders" |
| `handle-http-request` | `HandleHttpRequest` | Not set | Finding in "Orders API" |
| `listen-tcp-and-ftp` | `ListenTCP`, `ListenFTP` | Not set | Finding in both |
| `listen-syslog-tcp` | `ListenSyslog` over TCP | Not set | Finding in "Receive logs" |
| `control-listen-http-tls` | `ListenHTTP` | "Server TLS" | No findings |
| `control-listen-syslog-udp` | `ListenSyslog` over UDP | Not available with UDP | No findings |
