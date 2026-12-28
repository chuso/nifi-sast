# SECR-01: credential in a property or parameter that is not sensitive

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
Each file contains a Process Group with a single component. The expected result of each case is
declared in [`expected.yml`](expected.yml).

**Every credential is made up.** None of them has ever been valid, and the hosts use the reserved
`.invalid` domain.

| Case | Where the credential is | Expected result |
|---|---|---|
| `header-literals` | `Authorization` and `X-Api-Key` headers of an `InvokeHTTP` | Two findings, one for each property |
| `header-weak-parameter` | `Bearer #{erp_access}`, with a parameter that does not look like a credential | The `Authorization` property |
| `url-credentials` | User and password in *HTTP URL* | The *HTTP URL* property |
| `parameter-password` | `erp_password` parameter, used in a header | The parameter, only once |
| `parameter-private-key` | Private key in the `signing_material` parameter, not used by any component | The parameter |
| `script-password` | Token in the *Script Body* of an `ExecuteScript` | The *Script Body* property, plus EXEC-01 |
| `text-token` | JWT in the *Replacement Value* of a `ReplaceText` | The *Replacement Value* property |
| `controller-service-uri` | User and password in the *Mongo URI* of a Controller Service | The *Mongo URI* property |
| `missed-weak-password` | Password `orders2024` in an `X-Password` header of an `InvokeHTTP` | No findings. **Known false negative** |
| `control-sensitive-values` | Sensitive parameter, and an `Authorization` property marked as sensitive | No findings |
| `control-expression-language` | Headers whose value comes from attributes | No findings |
| `control-lookalikes` | UUID, SHA-256 checksum, topic and parameters with *key* or *token* in their name | No findings |
