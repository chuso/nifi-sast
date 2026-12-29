"""Command line interface: ``nifi-sast [OPTIONS] PATHS...``."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from nifi_sast import __version__
from nifi_sast.config import DEFAULT_CONFIG_FILE, load_config
from nifi_sast.errors import NifiSastError
from nifi_sast.findings import Severity
from nifi_sast.report.sarif import render_sarif
from nifi_sast.report.text import render_text
from nifi_sast.scan import EXIT_ERROR, scan


class OutputFormat(StrEnum):
    TEXT = "text"
    SARIF = "sarif"


app = typer.Typer(add_completion=False, rich_markup_mode=None)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"nifi-sast {__version__}")
        raise typer.Exit


@app.command(help="Analyse NiFi flow files and report security issues.")
def main(  # noqa: PLR0913, PLR0917 - Typer maps one parameter to each option
    paths: Annotated[
        list[Path],
        typer.Argument(help="Flow files or directories with flow files.", show_default=False),
    ],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Report format.")
    ] = OutputFormat.TEXT,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report to a file instead of stdout."),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            help="Lowest severity that makes the exit code 1. Overrides the configuration file."
        ),
    ] = None,
    min_severity: Annotated[
        Severity | None,
        typer.Option(
            help="Lowest severity that is reported. Overrides the configuration file.",
        ),
    ] = None,
    config_file: Annotated[
        Path | None,
        typer.Option(
            "--config", help=f"Configuration file. Default: {DEFAULT_CONFIG_FILE} if it exists."
        ),
    ] = None,
    version: Annotated[  # noqa: ARG001 - handled by the callback
        bool,
        typer.Option("--version", callback=_print_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    try:
        if config_file is None:
            config = load_config(DEFAULT_CONFIG_FILE, required=False)
        else:
            config = load_config(config_file)
        overrides = {"fail_on": fail_on, "min_severity": min_severity}
        config = config.model_copy(
            update={name: value for name, value in overrides.items() if value is not None}
        )
        report = scan(paths, config)
    except NifiSastError as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(EXIT_ERROR) from error

    base = Path.cwd()
    if output_format is OutputFormat.SARIF:
        rendered = json.dumps(render_sarif(report, base=base), indent=2) + "\n"
    else:
        rendered = render_text(report, base=base)
    if output is None:
        typer.echo(rendered, nl=False)
    else:
        try:
            output.write_text(rendered, encoding="utf-8")
        except OSError as error:
            typer.echo(f"error: {output}: cannot be written: {error}", err=True)
            raise typer.Exit(EXIT_ERROR) from error
    raise typer.Exit(report.exit_code)
