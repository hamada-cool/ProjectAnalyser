"""Command-line interface."""
 
# Ruff cannot infer Typer's intentional call-in-argument-default pattern.
# ruff: noqa: B008

from pathlib import Path

import typer
from rich.console import Console

from projectanalyser import __version__
from projectanalyser.core.orchestrator import analyze_project
from projectanalyser.reports.html_report import write_html_report
from projectanalyser.reports.json_report import write_json_report
from projectanalyser.reports.terminal import display_findings

app = typer.Typer(
    name="projectanalyser",
    help="Universal Code Quality and Security Scanner.",
    no_args_is_help=True,
)

console = Console()


@app.command()
def version():
    """Display current version."""
    console.print(f"ProjectAnalyser v{__version__}")


@app.command()
def scan(
    path: Path = typer.Argument(
        Path("."),
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        help="Project directory to analyze.",
    ),
    languages: str | None = typer.Option(None, "--language", "--languages", help="Comma-separated languages."),
    analyzer: list[str] | None = typer.Option(None, "--analyzer", help="Analyzer name; repeat to select multiple."),
    security_only: bool = typer.Option(False, "--security-only", help="Run security analyzers only."),
    quality_only: bool = typer.Option(False, "--quality-only", help="Run code-quality analyzers only."),
    json_output: Path | None = typer.Option(None, "--json", help="Write a JSON report."),
    html_output: Path | None = typer.Option(None, "--html", help="Write an HTML report."),
    enable_rule: list[str] | None = typer.Option(None, "--enable-rule", help="Include only this rule; repeatable."),
    disable_rule: list[str] | None = typer.Option(None, "--disable-rule", help="Suppress this rule; repeatable."),
    exclude: list[str] | None = typer.Option(None, "--exclude", help="Exclude a relative path/glob; repeatable."),
    config: Path | None = typer.Option(None, "--config", help="Load rule settings from a JSON config file."),
    osv: bool = typer.Option(
        False,
        "--osv",
        help="Enable online OSV.dev lookups; sends package names and versions only.",
    ),
):
    """Analyze project structure and detect technologies."""

    try:
        if security_only and quality_only:
            raise ValueError("--security-only and --quality-only cannot be combined.")
        language_list = [item.strip() for item in languages.split(",")] if languages else None
        result = analyze_project(
            path,
            languages=language_list,
            analyzers=analyzer,
            security_only=security_only,
            quality_only=quality_only,
            enabled_rules=enable_rule,
            disabled_rules=disable_rule,
            extra_exclusions=exclude,
            config_path=config,
            enable_osv=osv,
        )
        
        console.print(f"\nProject: {result['path']}")
        console.print(f"Frameworks: {', '.join(result['frameworks'])}")
        console.print(f"Languages: {', '.join(result['languages']) or 'None detected'}")
        console.print(f"Total files: {result['total_files']}\n")
        console.print(f"\nProject: {result['metadata']['name']}")
        console.print(f"Version: {result['metadata']['version']}")
        console.print(f"Package Manager: {result['metadata']['package_manager']}")
        console.print(f"Python Target: {result['metadata']['python_target']}")
        dependency_files = result['metadata']['dependency_files']
        console.print(f"Dependency Files: {', '.join(dependency_files) if dependency_files else 'None detected'}")

        display_findings(result['findings'])
        for status in result["analyzer_statuses"]:
            if status["status"] == "error":
                console.print(
                    f"[red]Analyzer failed:[/red] {status['analyzer']} "
                    f"({status['error']}) {status.get('message') or ''}"
                )
            elif status.get("engine"):
                console.print(
                    f"[dim]Engine: {status['analyzer']} — "
                    f"{status['engine']} {status.get('version') or ''}[/dim]"
                )
        if json_output:
            written = write_json_report(result, json_output)
            console.print(f"[green]JSON report:[/green] {written}")
        if html_output:
            written = write_html_report(result, html_output)
            console.print(f"[green]HTML report:[/green] {written}")
        if any(status["status"] == "error" for status in result["analyzer_statuses"]):
            raise typer.Exit(code=2)

    except PermissionError:
        console.print("[red]Permission denied while accessing project.[/red]")
        raise typer.Exit(code=1)
    except ValueError as error:
        console.print(f"[red]{error}[/red]")
        raise typer.Exit(code=2) from error


if __name__ == "__main__":
    app()