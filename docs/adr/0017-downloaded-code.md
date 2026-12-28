# 17. Downloaded code is detected by the form of the command

## Context

EXEC-01 reports every component that can run code, with a low severity because many are legitimate.
A command that downloads code and executes it is much more serious: it is what the attack described
by the SANS Internet Storm Center in 2023 did, with an `ExecuteProcess` that ran
`bash -c "(curl -s host/ni.sh||wget -q -O- host/ni.sh)|sh"`.

Downloading a file is common and not enough for a finding. What the downloaded file contains is not
in the flow.

## Decision

The rule looks for a download with `curl` or `wget` that is executed in one of these ways:

- It is piped to an interpreter that reads the code from its standard input, such as `| sh` or
  `| sudo bash -s`. With `python3 -c` or the name of a script, the download is only data.
- It is the code itself, as in `bash <(curl ...)`, `eval "$(curl ...)"` or `bash -c "$(curl ...)"`.
- It is followed by `chmod +x`, or a numeric mode in which the owner can execute the file.
- An interpreter runs a file with the same name as the one downloaded.

Regular expressions are used instead of a parser of shell commands. A parser would not understand
the commands inside a script in Groovy or Python, where the same expressions work.

The arguments of a command are analysed together, because they can be in several properties. The URL
does not need to have a scheme, which `curl` does not require. Parameters without a known value and
expressions are replaced with a fixed text, so that they do not hide the rest of the command.

## Consequences

- Code that is verified with a hash before executing it is reported. Whether the verification is
  correct is not judged, as in ADR 0014. It is a known false positive, and can be silenced.
- Downloads made with the functions of a language, such as `new URL(...).text` in Groovy, or with
  PowerShell, are not detected. Neither are commands that are hidden on purpose, for example encoded
  in Base64. EXEC-01 still reports the component.
- A script outside the flow, in *Script File* or in the command, is not analysed.
- `chmod +x` after an unrelated download in the same command is reported.
