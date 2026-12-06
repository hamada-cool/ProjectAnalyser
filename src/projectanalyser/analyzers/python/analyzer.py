"""Unified Python analyzer."""

import platform
from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.analyzers.parse_service import ParseResult, get_parse_service
from projectanalyser.analyzers.python.ast_analyzer import analyze_python_ast_result
from projectanalyser.analyzers.python.syntax_analyzer import (
    analyze_python_syntax_result,
)
from projectanalyser.core.discovery import discover_files
from projectanalyser.findings.models import Finding


class PythonAnalyzer(BaseAnalyzer):
    """Run all Python-specific analysis engines."""

    name = "Python Analyzer"
    supported_languages = ("Python",)
    engine = "Python AST"

    @staticmethod
    def engine_version() -> str:
        return platform.python_version()

    def analyze(self, project_path: Path) -> list[Finding]:
        project_path = project_path.resolve()
        parse_service = get_parse_service(project_path)
        findings = []
        for file_path in discover_files(project_path):
            if file_path.suffix.lower() == ".py":
                findings.extend(
                    self.analyze_parse_result(
                        parse_service.parse_file(file_path, "Python")
                    )
                )
        return findings

    def analyze_parse_result(self, parsed: ParseResult) -> list[Finding]:
        if parsed.language != "Python":
            return []
        findings = analyze_python_syntax_result(parsed, rule_id="LANG-SYN-001")
        findings.extend(analyze_python_ast_result(parsed))
        return findings