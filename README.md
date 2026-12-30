# nifi-sast

Static application security testing (SAST) for [Apache NiFi](https://nifi.apache.org/) 2 flow
definitions.

`nifi-sast` reads the JSON files that describe NiFi flows, either downloaded from NiFi with
*Download flow definition* or versioned in Git by a NiFi flow registry client, and reports
security issues such as unencrypted connections. It is meant to run in CI on every pull request
that changes a flow, and locally before opening one. It understands NiFi: it resolves parameters,
including inherited parameter contexts and partial references such as `#{base_url}/stock`, and
reports the line of the affected property so that review tools show it next to the change.

> Work in progress: the first rules are available and more are being added.

## Rules

| Rule | Detects | Severity | CWE |
|---|---|---|---|
| EXEC-01 | Processor or Controller Service that requires the *execute code* permission | note | CWE-749 |
| EXEC-02 | Command or script that downloads code with tools such as `curl` and executes it | error | CWE-494 |
| SECR-01 | Credential in a property or parameter that is not sensitive | error | CWE-798 |
| REM-01 | H2 database URL, or JNDI URL with a scheme that NiFi does not allow by default | warning | CWE-829 |
| REM-02 | Library, such as a database driver, loaded from a remote URL | error | CWE-829 |
| ENC-01 | `http://` URL of another machine in a client Processor, literal or built from parameters | warning | CWE-319 |
| ENC-02 | Server, such as `ListenHTTP`, without an *SSL Context Service* | warning | CWE-319 |
| ENC-03 | *SSL Context Service* set to a TLS version older than the minimum (TLS 1.2 by default) | warning | CWE-327 |
| ENC-04 | FTP client Processor, such as `GetFTP` | warning | CWE-319 |
| INJ-01 | External data in an SQL statement | error | CWE-89 |
| INJ-02 | External data in the path or the arguments of a command | error | CWE-78 |
| INJ-03 | External data in the path of a local file, including the attribute `filename` used by `PutFile` | error | CWE-22 |
| INJ-04 | External data that can change the server of a URL in a client Processor | warning | CWE-918 |

## Usage

```console
$ nifi-sast flows/
flows/orders/notify.json:69: warning ENC-01 InvokeHTTP 'Check stock' connects to http://warehouse.example.invalid/api/stock without encryption
  Process Group: Orders / Notifications
  Component: 3668b481-c5db-3ee7-b4d4-2b5ce2f22dcf
  Property: HTTP URL
  Value of parameter 'warehouse_base_url': flows/orders/notify.json:365
1 finding in 3 files.
```

Paths can be flow files or directories; directories contribute every `.json` file outside hidden
directories, and a file that is not a NiFi flow is an error.

| Option | Description |
|---|---|
| `-f`, `--format text\|sarif` | Report format (default `text`) |
| `-o`, `--output FILE` | Write the report to a file instead of stdout |
| `--fail-on note\|warning\|error` | Lowest severity that fails the analysis |
| `--min-severity note\|warning\|error` | Lowest severity that is reported (default `note`) |
| `--config FILE` | Configuration file (default `.nifi-sast.yml` if it exists) |

`note` findings, such as those of EXEC-01, point to components worth reviewing. They are reported
but do not fail the analysis unless `--fail-on note` is used.

`--min-severity warning` leaves them out of the text and SARIF reports. Findings left out never fail
the analysis, and the text report says how many there are. Results missing from a new SARIF report
are closed as fixed by GitHub code scanning.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above the severity threshold |
| 1 | At least one finding at or above the threshold |
| 2 | The analysis could not be completed (invalid arguments, configuration or flow file) |

### Configuration

`.nifi-sast.yml` in the working directory, or the file given with `--config`:

```yaml
# Lowest severity that fails the analysis: note, warning (default) or error.
fail-on: warning

# Lowest severity that is reported: note (default), warning or error.
min-severity: note

# Oldest TLS version that ENC-03 accepts: "1.2" (default) or "1.3".
min-tls-version: "1.2"

# Findings that have been reviewed and accepted. They are left out of the reports.
silence:
  - rule: ENC-01
    component: 3668b481-c5db-3ee7-b4d4-2b5ce2f22dcf  # identifier of the Processor
    property: HTTP URL  # required if the finding is about a property
    reason: Legacy endpoint only reachable inside the internal network
  - rule: SECR-01
    parameter-context: ERP  # findings about a parameter use its context and its name
    parameter: demo_password
    reason: Public demo account
```

The text report shows the values an entry needs under each finding.

`min-tls-version` applies to versions set in the flow, such as `TLSv1.2`. It does not guarantee
that every connection uses that version: with the value `TLS`, it is negotiated within the limits
of Java and the other end ([ADR 0016](docs/adr/0016-encryption.md)).

Parameter values that are not in the flow file, such as sensitive parameters or values removed by
the Git registry client, are not checked: they belong to each environment's configuration.

## Installation

With [uv](https://docs.astral.sh/uv/):

```console
uv tool install git+https://github.com/chuso/nifi-sast
```

Or with Docker. The image runs on the files mounted at `/src`:

```console
docker run --rm -v "$PWD:/src:ro" ghcr.io/chuso/nifi-sast:latest flows/
```

The [changelog](CHANGELOG.md) describes each version. A new minor version can report more findings,
so use a specific version in CI.

### GitHub Actions

```yaml
- uses: actions/checkout@v7
- run: >
    docker run --rm -v "$PWD:/src:ro" ghcr.io/chuso/nifi-sast:0.1.0
    --format sarif flows/ > nifi-sast.sarif
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: nifi-sast.sarif
```

The upload step logs a warning about an inconsistent fingerprint for each finding. It is expected:
`nifi-sast` identifies findings by component and not by the text of the line, so that alerts are
recognised when the flow changes ([ADR 0010](docs/adr/0010-github-code-scanning.md)).

Dismissing an alert in GitHub does not change the exit code of `nifi-sast`. To accept a finding in
CI, silence it in `.nifi-sast.yml`.

## Development

Requires [uv](https://docs.astral.sh/uv/).

```console
uv sync
uv run pytest --cov      # unit and acceptance tests, with coverage
uv run ruff check .      # lint
uv run ruff format .     # format
uv run mypy              # type check
```

Each rule is specified by test flows exported from a real NiFi instance and the findings they must
produce, under [`tests/flows`](tests/flows). Rule test flows use the *Download flow definition*
format; [`tests/formats`](tests/formats) checks that both formats produce equivalent models. Design decisions are recorded in
[`docs/adr`](docs/adr).

### Releases

1. In a pull request, set the version with `uv version X.Y.Z`, move the *Unreleased* changes of
   `CHANGELOG.md` to a section for it, and update the version of the image in this file.
2. After merging it, push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z`.

The [release workflow](.github/workflows/release.yml) publishes the image and the GitHub release.

## License

[Apache License 2.0](LICENSE).

SECR-01 uses the patterns of [Gitleaks](https://github.com/gitleaks/gitleaks), distributed under
the [MIT License](src/nifi_sast/data/gitleaks/LICENSE).
