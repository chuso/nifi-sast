# INJ-04: external data in the server of a URL

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
They are not meant to be run: the servers do not exist. The expected result of each case is declared
in [`expected.yml`](expected.yml), which leaves out the ENC-02 findings of the Processors that
receive the data: they have no *SSL Context Service*.

| Case | Where the external data is in the URL | Expected result |
|---|---|---|
| `whole-url` | It is the whole URL, a field of the JSON received | Finding in *HTTP URL* |
| `subdomain` | In the name of the server: `https://${store}.example.invalid/stock`. With `evil.example/`, the server is another one | Finding in *HTTP URL* |
| `path-without-slash` | After a server with no `/`: `#{erp_url}${document}`. With `.evil.example`, the server is another one | Finding in *HTTP URL* |
| `control-path` | In the path | No findings |
| `control-query` | In the query | No findings |
| `control-server-in-parameter` | In the path, after a server that is in a NiFi parameter | No findings |
| `control-fixed-server` | In the path, after a server in an attribute with a fixed value | No findings |
| `control-allowed-values` | In the name of the server, after `RouteOnAttribute` checks that it is one of two values | No findings |
| `control-url-in-attribute` | In the query of a URL that `UpdateAttribute` writes to an attribute | No findings |
