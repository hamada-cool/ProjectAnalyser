"""Python syntax analysis engine."""

from pathlib import Path

from projectanalyser.analyzers.parse_service import (
    ParseResult,
    get_parse_service,
)
from projectanalyser.core.discovery import discover_files
from projectanalyser.findings.models import Finding, Severity


def analyze_python_syntax(
    project_path: Path,
    *,
    rule_id: str = "PY-SYN-001",
) -> list[Finding]:
    """Detect Python syntax errors without executing project code."""

    findings = []

    project_path = project_path.resolve()
    parse_service = get_parse_service(project_path)

    for file_path in discover_files(project_path):
        if file_path.suffix.lower() != ".py":
            continue

        findings.extend(
            analyze_python_syntax_result(
                parse_service.parse_file(file_path, "Python"),
                rule_id=rule_id,
            )
        )

    return findings


def analyze_python_syntax_result(
    parsed: ParseResult,
    *,
    rule_id: str = "PY-SYN-001",
) -> list[Finding]:
    """Convert Python parser diagnostics from one shared result."""
    return [
        Finding(
            rule_id=rule_id,
            title="Python Syntax Error",
            category="code_quality",
            severity=Severity.HIGH,
            confidence="high",
            file=parsed.relative_path,
            line=error.line,
            column=error.column,
            description=error.message,
            recommendation="Fix the syntax error before running the code.",
            source=parsed.parser,
            evidence="<syntax diagnostic; source text omitted>",
        )
        for error in parsed.syntax_errors
    ]