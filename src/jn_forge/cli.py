"""Command-line interface for JN Forge."""

import typer
from rich.console import Console
from rich.panel import Panel

from jn_forge import __version__

app = typer.Typer(
    name="jn-forge",
    help="JN Forge — Offensive Security CLI Toolkit (JN Cyber Labs).",
    no_args_is_help=True,
)
console = Console()


@app.command()
def info() -> None:
    """Display JN Forge status."""
    console.print(
        Panel(
            f"[bold cyan]JN FORGE[/bold cyan] [dim]v{__version__}[/dim]\n"
            "[white]Automation & CLI Utilities · JN Cyber Labs[/white]",
            border_style="cyan",
            expand=False,
        )
    )


if __name__ == "__main__":
    app()
