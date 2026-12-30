# 16. ENC rules check what the flow sets, not what is negotiated

## Context

Whether a connection is encrypted, and with which version of TLS, depends on the flow, on the Java
version of NiFi and on the other end. Only the flow is available to the tool.

The property *TLS Protocol* of an *SSL Context Service* does not always mean the same. In NiFi
2.8.0 with Java 21:

- For the clients that use the `SSLContext` as it is, such as `InvokeHTTP`, it is the **latest**
  version they accept. Even with `TLSv1.3` they can fall back to TLS 1.2.
- For `CaptureChangeMySQL` it is the only version accepted.
- `ListenFTP` and the MQTT 5 client ignore it.

The property also accepts the value `TLS`, which does not set a version: both ends negotiate it.
Java 21 disables TLS 1.0 and TLS 1.1 by default.

What is considered secure also changes. TLS 1.0 and 1.1 are deprecated (RFC 8996). TLS 1.2 is still
secure if it is well configured, but it will not get post-quantum cryptography (RFC 9851), and some
organizations already ask for TLS 1.3.

## Decision

- **ENC-01** reports `http://` URLs, except those of the machine itself: `localhost`, `127.0.0.0/8`
  and `[::1]`. Their data does not go through the network.
- **ENC-02** reports components that accept connections and can use TLS, but have no *SSL Context
  Service*. They are the same as in `RequireServerSSLContextService`, a rule that NiFi can apply to
  the flows of an instance. If TLS depends on another property, as in `ListenSyslog`, which only supports it over
  TCP, that property is also checked.
- **ENC-03** reports services set to a version older than a minimum. It is TLS 1.2 by default, and
  `min-tls-version` can raise it to TLS 1.3. It cannot be lowered: an old version that is needed is
  silenced service by service, with a reason.
- **ENC-04** reports every FTP client, because none of them supports encryption.

Options of the user reach a rule through its constructor (`create_rules`), so that the other rules
do not depend on the configuration.

## Consequences

- ENC-01 reports the URLs of other containers, such as `http://converter:3000` or
  `http://host.docker.internal:3000`, even if they run on the same machine. The flow does not say
  where they run, and it can be another one.
- With `min-tls-version: "1.3"`, the value `TLS` is not reported, although the connection can use
  TLS 1.2. Changing it to `TLSv1.3` would not prevent that in most Processors. The real minimum is
  set in Java or at the other end.
- The value `SSL` is not reported either: it does not set a version.
- The rule of NiFi also reports `ListenSyslog` over UDP, where TLS is not available. ENC-02 does not.
- To update the lists in `knowledge.yaml`, look in the source of NiFi for the uses of
  `SSLContextProvider` in components that listen on a port, and for the property `TLS Protocol`.
