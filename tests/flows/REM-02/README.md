# REM-02: library loaded from a remote URL

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
Each file contains a Process Group with a single component. The expected result of each case is
declared in [`expected.yml`](expected.yml).

| Case | Component | Where the library is | Expected result |
|---|---|---|---|
| `database-driver` | `DBCPConnectionPool` | An `https://` URL | Finding in *Database Driver Locations* |
| `driver-in-list` | `HikariCPConnectionPool` | A local directory and an `http://` URL that comes from a parameter | Finding in *Database Driver Locations* |
| `jms-libraries` | `PublishJMS` | An `https://` URL | Finding in *JMS Client Libraries* |
| `control-local-driver` | `DBCPConnectionPool` | A local path and a `file:///` URL | No findings |
| `control-remote-database` | `DBCPConnectionPool` | A local path. Only the database is remote, with `https://` in its URL | No findings |
