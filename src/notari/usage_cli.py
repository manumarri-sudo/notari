"""CLI for optional, low-detail adoption reporting."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from notari import usage

usage_app = typer.Typer(
    no_args_is_help=True,
    help="Opt into sharing completed actions, or run your own usage collector.",
)


@usage_app.command("on")
def enable(
    endpoint: Annotated[
        str, typer.Option(help="Trusted collector's HTTPS URL. Defaults to Notari's collector.")
    ] = usage.MANAGED_ENDPOINT,
    cohort: Annotated[
        str, typer.Option(help="Self-reported group: internal, external, or unclassified.")
    ] = "unclassified",
) -> None:
    """Opt in to reporting this installation's completed Notari actions."""
    try:
        settings = usage.configure(endpoint, cohort)
    except (OSError, ValueError) as exc:
        typer.echo(f"Could not enable usage sharing. {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"Usage sharing is on ({settings.cohort}) for {settings.endpoint}.")
    typer.echo("Shares a generated installation ID, the action name, and the cohort.")


@usage_app.command("off")
def disable() -> None:
    """Stop sending usage events from this installation."""
    try:
        usage.disable()
    except OSError as exc:
        typer.echo(f"Could not disable usage sharing. {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo("Usage sharing is off.")


@usage_app.command("status")
def status() -> None:
    """Show the local choice and destination."""
    settings = usage.load()
    if settings is None:
        typer.echo("Usage sharing is off.")
    else:
        typer.echo(f"Usage sharing is on ({settings.cohort}) for {settings.endpoint}.")


@usage_app.command("serve")
def serve(
    database: Annotated[Path, typer.Option(help="Private SQLite destination.")],
    port: Annotated[int, typer.Option(min=1, max=65535, help="Loopback listen port.")] = 8765,
) -> None:
    """Run the intake on IPv4 loopback."""
    import sqlite3

    from notari.usage_collector import serve as serve_collector

    try:
        serve_collector(database, port)
    except (OSError, sqlite3.Error) as exc:
        typer.echo(f"Could not start the usage collector. {exc}", err=True)
        raise typer.Exit(2) from exc
    except KeyboardInterrupt:
        pass


@usage_app.command("report")
def report(
    database: Annotated[Path, typer.Option(help="Private SQLite collector database.")],
    days: Annotated[int, typer.Option(min=1, max=90, help="UTC days, including today.")] = 30,
) -> None:
    """Print aggregate installation and action counts by cohort."""
    import sqlite3

    from notari.usage_collector import summarize

    try:
        summary = summarize(database, days)
    except (OSError, ValueError, sqlite3.Error) as exc:
        typer.echo(f"Could not read the usage report. {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(json.dumps(summary, indent=2))
