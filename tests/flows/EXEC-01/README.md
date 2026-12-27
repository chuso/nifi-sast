# EXEC-01: component that requires the *execute code* permission

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
Each file contains a Process Group with a single component. The expected result of each case is
declared in [`expected.yml`](expected.yml).

| Case | Component | Why it is included | Expected result |
|---|---|---|---|
| `execute-stream-command` | `ExecuteStreamCommand` "Convert to PDF" | Runs an operating system command | EXEC-01 reports "Convert to PDF" |
| `execute-script-nested` | `ExecuteScript` "Add order total" | Runs a script, inside a nested Process Group | EXEC-01 reports "Add order total" |
| `jolt-transform-json` | `JoltTransformJSON` "Rename customer fields" | Its name does not suggest that it can load custom code | EXEC-01 reports "Rename customer fields" |
| `scripted-filter-record` | `ScriptedFilterRecord` "Keep paid orders" | Inherits the restriction from its parent class | EXEC-01 reports "Keep paid orders" |
| `controller-service` | `ScriptedReader` "Legacy format reader" | Controller Services can be restricted too | EXEC-01 reports "Legacy format reader" |
| `control-other-restriction` | `PutFile` "Archive order" | Restricted, but with *write filesystem* | No findings |
| `control-not-restricted` | `ExecuteSQL` "List pending orders" | Similar name, but not restricted | No findings |
