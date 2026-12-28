# ENC-02: server without an SSL Context Service

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
The expected result of each case is declared in [`expected.yml`](expected.yml).

| Case | Components | *SSL Context Service* | Expected result |
|---|---|---|---|
| `listen-http` | `ListenHTTP` | Not set | Finding in "Receive orders" |
| `handle-http-request` | `HandleHttpRequest` | Not set | Finding in "Orders API" |
| `listen-tcp-and-ftp` | `ListenTCP`, `ListenFTP` | Not set | Finding in both |
| `listen-syslog-tcp` | `ListenSyslog` over TCP | Not set | Finding in "Receive logs" |
| `web-socket-server` | `JettyWebSocketServer` | Not set | Finding in "Live orders server" |
| `control-listen-http-tls` | `ListenHTTP` | "Server TLS" | No findings |
| `control-listen-syslog-udp` | `ListenSyslog` over UDP | Not available with UDP | No findings |
