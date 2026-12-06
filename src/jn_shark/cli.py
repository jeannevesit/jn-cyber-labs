"""Command-line interface for JN Shark."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from jn_shark import __version__
from jn_shark.parser import analyze_pcap

app = typer.Typer(
    name="jn-shark",
    help="JN Shark — AI-Powered Network Packet Analyzer (JN Cyber Labs).",
    no_args_is_help=True,
)
console = Console()


@app.command()
def info() -> None:
    """Display JN Shark version, active modules, and lab safety banner."""
    banner = (
        f"[bold cyan]JN SHARK[/bold cyan] [dim]v{__version__}[/dim]\n"
        "[white]AI-Powered Network Intelligence · JN Cyber Labs[/white]\n"
        "[dim]Authorized lab environments & educational security research only.[/dim]"
    )
    console.print(Panel(banner, border_style="cyan", expand=False))


@app.command()
def read(
    pcap_path: Annotated[
        Path,
        typer.Argument(
            exists=True,
            readable=True,
            help="Path to a .pcap or .pcapng capture file.",
        ),
    ],
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", min=1, help="Maximum packets to display."),
    ] = 50,
) -> None:
    """Inspect packets and security findings from a saved PCAP file."""
    report = analyze_pcap(pcap_path, limit=limit)

    table = Table(
        title=f"JN Shark — {report.filename} ({len(report.packets)} packets · {len(report.hosts)} hosts · {len(report.findings)} findings)",
        border_style="cyan",
    )
    table.add_column("#", style="dim", justify="right")
    table.add_column("Source", style="white")
    table.add_column("Destination", style="white")
    table.add_column("Protocol", style="bold cyan")
    table.add_column("Length", justify="right")
    table.add_column("Info", style="white")
    table.add_column("Status", style="yellow")

    for summary in report.packets:
        status_cell = (
            f"[bold yellow]{summary.status}[/bold yellow]"
            if summary.status == "Review"
            else f"[green]{summary.status}[/green]"
        )
        table.add_row(
            str(summary.index),
            summary.source,
            summary.destination,
            summary.protocol,
            str(summary.length),
            summary.info,
            status_cell,
        )

    console.print(table)

    for finding in report.findings:
        console.print(
            Panel(
                f"[bold yellow]{finding.title}[/bold yellow] "
                f"[dim]({finding.severity.value.upper()})[/dim]\n"
                f"{finding.description}\n"
                f"[cyan]Flow:[/cyan] {finding.source} -> {finding.destination}\n"
                f"[cyan]Recommendation:[/cyan] {finding.recommendation}",
                title="JN Security Alert",
                border_style="yellow",
                expand=False,
            )
        )


if __name__ == "__main__":
    app()
