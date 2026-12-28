# REM-01: H2 database URL, or JNDI URL with a scheme that is not allowed by default

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
Each file contains a Process Group with a single component. The expected result of each case is
declared in [`expected.yml`](expected.yml).

NiFi lets a flow be saved and versioned with one of these URLs, but the component is not valid and
cannot run.

| Case | Component | URL | Expected result |
|---|---|---|---|
| `jdbc-h2` | `DBCPConnectionPool` | `jdbc:h2:mem:test` | Finding in *Database Connection URL* |
| `jdbc-h2-parameter` | `HikariCPConnectionPool` | `jdbc:#{database}` = `jdbc:h2:file:/data/orders` | Finding in *Database Connection URL* |
| `jndi-ldap-service` | `JndiJmsConnectionFactoryProvider` | `ldap://directory.example.invalid:389/o=jms` | Finding in *JNDI Provider URL* |
| `jndi-rmi-processor` | `ConsumeJMS` | `rmi://broker.example.invalid:1099` | Finding in *JNDI Provider URL* |
| `control-jdbc-postgresql` | `DBCPConnectionPool` | `jdbc:postgresql://db.example.invalid:5432/orders` | No findings |
| `control-jndi-tcp` | `JndiJmsConnectionFactoryProvider` | `tcp://broker.example.invalid:61616` | No findings |
