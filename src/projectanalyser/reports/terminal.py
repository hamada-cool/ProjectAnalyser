"""Terminal report rendering."""

from collections import Counter

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from projectanalyser.findings.models import Finding, Severity

console = Console()


def display_findings(findings: list[Finding]) -> None:
    """Display analysis findings in the terminal."""

    if not findings:
        console.print(
            Panel(
                "[bold green]No issues found![/bold green]",
                title="Analysis Results",
            )
        )
        return

    severity_counts = Counter(
        finding.severity for finding in findings
    )

    console.print(
        f"\n[bold]Total Findings:[/bold] {len(findings)}"
    )

    summary = Table(title="Findings Summary")
    summary.add_column("Severity")
    summary.add_column("Count", justify="right")

    for severity in Severity:
        count = severity_counts.get(severity, 0)
        summary.add_row(
            severity.value.upper(),
            str(count),
        )

    console.print(summary)

    details = Table(title="Detected Issues")
    details.add_column("Severity")
    details.add_column("Rule ID")
    details.add_column("File")
    details.add_column("Line", justify="right")
    details.add_column("Issue")

    for finding in findings:
        details.add_row(
            finding.severity.value.upper(),
            finding.rule_id,
            finding.file,
            str(finding.line or "-"),
            finding.title,
        )

    console.print(details)

    for finding in findings:
        console.print(
            Panel(
                f"[bold]Description:[/bold] {finding.description}\n"
                f"[bold]Recommendation:[/bold] {finding.recommendation}",
                title=f"{finding.rule_id} - {finding.title}",
                subtitle=f"{finding.file}:{finding.line or '-'}",
            )
        )