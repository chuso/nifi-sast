# EXEC-02: command that downloads code and executes it

Flows created in NiFi 2.8.0 and exported as flow definitions, with the JSON indented afterwards.
They are not meant to be run: the servers do not exist. The expected result of each case is declared
in [`expected.yml`](expected.yml), which leaves out the findings of EXEC-01, because all the
components can run arbitrary code.

| Case | What the command does | Expected result |
|---|---|---|
| `pipe-to-shell` | Pipes what `curl` or `wget` download to `sh`, with the same form as an attack observed by the SANS Internet Storm Center | Finding in *Command Arguments* |
| `saved-and-executed` | Saves a script to a file and runs it with `bash` | Finding in *Command Arguments* |
| `execute-permission` | Saves a program to a file and makes it executable, with a dynamic property for each argument | Finding in *command.argument.2* |
| `command-substitution` | `eval "$(curl ...)"` | Finding in *Command Arguments* |
| `process-substitution` | `bash <(curl ...)` | Finding in *Command Arguments* |
| `url-in-parameter` | Pipes to `sudo bash -s` a script whose URL is in a parameter | Finding in *Command Arguments* |
| `saved-in-variable` | Saves the download in a variable and runs it with `eval` | Finding in *Command Arguments* |
| `run-directly` | Copies a program from Amazon S3 with `aws s3 cp` and runs it | Finding in *Command Arguments* |
| `script-body` | Runs `curl ... \| bash` from a Groovy script | Finding in *Script Body* |
| `verified-with-hash` | As `saved-and-executed`, but it checks the file with `sha256sum` before | Finding. **Known false positive** |
| `missed-script-download` | Downloads and evaluates code with functions of Groovy | No findings. **Known false negative** |
| `control-download-only` | Saves a data file | No findings |
| `control-download-and-parse` | Pipes the data to `python3 -c`, which runs the code in its argument | No findings |
| `control-other-script` | Saves a data file, and runs a script that was already in the server | No findings |
| `control-local-script` | Runs a script that was already in the server | No findings |
