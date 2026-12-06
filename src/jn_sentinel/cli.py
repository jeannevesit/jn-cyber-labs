"""CLI for JN Sentinel — Host Vulnerability & Patch Management Agent."""

from __future__ import annotations

from typing import Annotated

import httpx
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from jn_sentinel import __version__
from jn_sentinel.patcher import execute_remediation
from jn_sentinel.scanner import scan_local_host

app = typer.Typer(
    name="jn-sentinel",
    help="JN Sentinel — Cross-Platform Host Posture, CVE & Patch Agent (JN Cyber Labs).",
    no_args_is_help=True,
)
console = Console()


@app.command()
def info() -> None:
    """Display JN Sentinel version and capabilities."""
    console.print(
        Panel(
            f"[bold cyan]JN SENTINEL AGENT[/bold cyan] [dim]v{__version__}[/dim]\n"
            "[white]Defensive Host Posture, OSV.dev CVE Audit & Approved Patching[/white]\n"
            "[dim]Supports macOS, Windows, and Linux endpoints · JN Cyber Labs[/dim]",
            border_style="cyan",
            expand=False,
        )
    )


@app.command()
def scan(
    check_cves: Annotated[
        bool,
        typer.Option("--cves/--no-cves", help="Query OSV.dev for known Python CVEs."),
    ] = True,
    push_url: Annotated[
        str | None,
        typer.Option("--push", help="Optional JN Nexus AI base URL to report results (e.g. http://192.168.1.10:8000)."),
    ] = None,
) -> None:
    """Scan the current macOS, Windows, or Linux machine for defensive posture & CVEs."""
    console.print("[cyan]Running local defensive host scan...[/cyan]")
    report = scan_local_host(check_cves=check_cves)

    console.print(
        Panel(
            f"[bold white]{report.host.hostname}[/bold white] · "
            f"[cyan]{report.host.os_name} {report.host.os_release} ({report.host.architecture})[/cyan]\n"
            f"IP: {report.host.local_ip} · Python Packages Checked: {report.checked_python_packages} · "
            f"OS Packages Flagged: {report.checked_os_packages} · "
            f"Findings: [bold yellow]{len(report.findings)}[/bold yellow] · "
            f"Patch Actions: [bold green]{len(report.remediations)}[/bold green]",
            title="Host Profile",
            border_style="cyan",
            expand=False,
        )
    )

    if report.findings:
        table = Table(title="JN Sentinel Findings", border_style="cyan")
        table.add_column("Severity", style="bold yellow")
        table.add_column("Title", style="white")
        table.add_column("Recommendation", style="dim")
        for item in report.findings:
            table.add_row(item.severity.value.upper(), item.title, item.recommendation or "-")
        console.print(table)
    else:
        console.print("[bold green]No issues detected by local checks![/bold green]")

    if report.remediations:
        rem_table = Table(title="Proposed Patch / Remediation Plan (Dry-Run)", border_style="yellow")
        rem_table.add_column("ID", style="cyan")
        rem_table.add_column("Command", style="white")
        rem_table.add_column("Auto-Apply", style="green")
        for rem in report.remediations:
            rem_table.add_row(rem.id, rem.display_command, "Yes" if rem.auto_applicable else "Manual")
        console.print(rem_table)

    if push_url:
        endpoint = f"{push_url.rstrip('/')}/api/sentinel/ingest"
        try:
            resp = httpx.post(endpoint, json=report.model_dump(mode="json"), timeout=15.0)
            resp.raise_for_status()
            console.print(f"[bold green]Reported host scan to JN Nexus AI:[/bold green] {endpoint}")
        except httpx.HTTPError as exc:
            console.print(f"[bold red]Failed to push report to {endpoint}:[/bold red] {exc}")


@app.command()
def patch(
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Execute allowlisted patches after explicit interactive approval."),
    ] = False,
    check_cves: Annotated[
        bool,
        typer.Option("--cves/--no-cves", help="Include OSV.dev Python CVE patches."),
    ] = True,
) -> None:
    """Preview (dry-run) or apply approved patches with human-in-the-loop confirmation."""
    report = scan_local_host(check_cves=check_cves)
    applicable = [r for r in report.remediations if r.auto_applicable]

    if not applicable:
        console.print("[green]No auto-applicable package patches pending.[/green]")
        return

    for action in applicable:
        if not apply:
            res = execute_remediation(action, dry_run=True)
            console.print(f"[cyan]{res.output}[/cyan]")
            continue

        console.print(
            Panel(
                f"[bold white]{action.title}[/bold white]\n"
                f"Command: [cyan]{action.display_command}[/cyan]\n"
                f"Note: [dim]{action.risk_note}[/dim]",
                title="Approval Required",
                border_style="yellow",
                expand=False,
            )
        )
        if typer.confirm("Approve and execute this patch?", default=False):
            res = execute_remediation(action, dry_run=False)
            status_color = "green" if res.success else "red"
            console.print(f"[{status_color}]Exit {res.return_code}: {res.output[:300]}[/{status_color}]")
        else:
            console.print(f"[dim]Skipped {action.id}.[/dim]")


if __name__ == "__main__":
    app()
