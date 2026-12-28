# INJ-02: external data in a command

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
They are not meant to be run: the scripts do not exist. The expected result of each case is declared
in [`expected.yml`](expected.yml), which leaves out the findings of two other rules: ENC-02, for the
Processors that receive the data, and EXEC-01, for `ExecuteStreamCommand`.

| Case | How the data reaches the command | Expected result |
|---|---|---|
| `command-arguments` | A parameter of the URL, as an argument in the list separated by `;` | Finding in *Command Arguments* |
| `argument-in-dynamic-property` | The same, with a dynamic property for each argument | Finding in *command.argument.2* |
| `command-path` | A header of a Kafka message, as the name of the script | Finding in *Command Path* |
| `shell-command` | A field of the JSON received, inside a command run by `bash -c` | Finding in *Command Arguments* |
| `missed-standard-input` | The content received is the standard input of `bash`, which executes it | No findings. **Known false negative** |
| `control-standard-input` | The content received is the standard input of a script with fixed arguments | No findings |
| `control-number` | Converted with `toNumber()` | No findings |
| `control-allowed-values` | After `RouteOnAttribute` checks that it is one of two values | No findings |
| `control-unused-arguments` | It does not: *Command Arguments* is not used with the strategy *Dynamic Property Arguments* | No findings |
