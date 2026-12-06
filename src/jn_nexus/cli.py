"""CLI launcher for the JN Nexus AI web dashboard."""

from __future__ import annotations

from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel

from jn_nexus import __version__

app = typer.Typer(
    name="jn-nexus",
    help="JN Nexus AI — Local Academy & Offensive Security Dashboard.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def info() -> None:
    """Display JN Nexus AI version and endpoints."""
    console.print(
        Panel(
            f"[bold cyan]JN NEXUS AI[/bold cyan] [dim]v{__version__}[/dim]\n"
            "[white]Unified Offensive Security & Academy Dashboard[/white]\n"
            "[dim]Run 'jn-nexus serve' to launch on http://127.0.0.1:8000[/dim]",
            border_style="cyan",
            expand=False,
        )
    )


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Host interface to bind.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port to serve dashboard on.")] = 8000,
    reload: Annotated[bool, typer.Option(help="Enable auto-reload during development.")] = False,
) -> None:
    """Start the local JN Nexus AI dashboard server."""
    console.print(
        Panel(
            f"[bold cyan]JN NEXUS AI[/bold cyan] [dim]v{__version__}[/dim]\n"
            f"[white]Dashboard URL:[/white] [bold cyan]http://{host}:{port}[/bold cyan]\n"
            "[dim]Press CTRL+C to stop the server.[/dim]",
            border_style="cyan",
            expand=False,
        )
    )
    uvicorn.run("jn_nexus.app:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    app()
