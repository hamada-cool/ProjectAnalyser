"""Parser-backed syntax and structural quality analysis for supported languages."""

from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.analyzers.parse_service import (
    ParseResult,
    current_parse_service,
)
from projectanalyser.analyzers.quality.adapters import (
    DEFAULT_ADAPTER_REGISTRY,
    FUNCTION_NODES,
    TreeSitterLanguageAdapter,
)
from projectanalyser.analyzers.tree_sitter_support import (
    EXTENSION_LANGUAGES,
    MAX_SOURCE_FILE_BYTES,
    is_language_selected,
    parse_source,
    walk_named,
)
from projectanalyser.core.discovery import discover_files
from projectanalyser.core.rule_registry import DEFAULT_RULE_REGISTRY
from projectanalyser.findings.models import Finding


class TreeSitterQualityAnalyzer(BaseAnalyzer):
    """Run Tree-sitter parsing and normalized structural quality rules."""

    name = "Tree-sitter Multi-language Quality Analyzer"
    category = "code_quality"
    supported_languages = tuple(
        language for language in FUNCTION_NODES if language != "Python"
    )
    engine = "Tree-sitter language pack"

    @staticmethod
    def engine_version() -> str | None:
        try:
            return version("tree-sitter-language-pack")
        except PackageNotFoundError:
            return None

    def analyze(self, project_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        project_path = project_path.resolve()
        parse_service = current_parse_service()

        for file_path in discover_files(project_path):
            language = EXTENSION_LANGUAGES.get(file_path.suffix.lower())
            if language is None or not is_language_selected(language):
                continue
            if parse_service is not None and language == "Python":
                continue
            if parse_service is None:
                parsed = self._parse_directly(file_path, project_path, language)
            else:
                parsed = parse_service.parse_file(file_path, language)
            findings.extend(self.analyze_parse_result(parsed))

        return findings

    def analyze_parse_result(self, parsed: ParseResult) -> list[Finding]:
        if parsed.status in {"error", "skipped"} or parsed.tree is None:
            return []
        findings = self._syntax_findings(parsed)
        findings.extend(self._quality_findings(parsed))
        return findings

    @staticmethod
    def _parse_directly(file_path: Path, project_path: Path, language: str) -> ParseResult:
        try:
            if file_path.stat().st_size > MAX_SOURCE_FILE_BYTES:
                return ParseResult(
                    path=file_path,
                    relative_path=str(file_path.relative_to(project_path)),
                    language=language,
                    parser="Tree-sitter language pack",
                    parser_version=TreeSitterQualityAnalyzer.engine_version() or "unknown",
                    source=b"",
                    tree=None,
                    status="skipped",
                    error="file exceeds parser size limit",
                )
            source = file_path.read_bytes()
        except OSError as error:
            return ParseResult(
                path=file_path,
                relative_path=str(file_path.relative_to(project_path)),
                language=language,
                parser="Tree-sitter language pack",
                parser_version=TreeSitterQualityAnalyzer.engine_version() or "unknown",
                source=b"",
                tree=None,
                status="error",
                error=type(error).__name__,
            )
        if b"\x00" in source:
            return ParseResult(
                path=file_path,
                relative_path=str(file_path.relative_to(project_path)),
                language=language,
                parser="Tree-sitter language pack",
                parser_version=TreeSitterQualityAnalyzer.engine_version() or "unknown",
                source=b"",
                tree=None,
                source_size=len(source),
                status="skipped",
                error="binary file",
            )
        tree = parse_source(language, source)
        return ParseResult(
            path=file_path.resolve(),
            relative_path=str(file_path.relative_to(project_path)),
            language=language,
            parser="Tree-sitter language pack",
            parser_version=TreeSitterQualityAnalyzer.engine_version() or "unknown",
            source=source,
            tree=tree,
            source_size=len(source),
            status="syntax_error" if tree.root_node.has_error else "parsed",
        )

    def _syntax_findings(self, parsed: ParseResult) -> list[Finding]:
        if parsed.language == "Python" and parsed.parser == "Python AST":
            return [
                self._finding(
                    "LANG-SYN-001",
                    parsed.relative_path,
                    issue.line,
                    issue.column,
                    f"Python AST reported a syntax error: {issue.message}",
                    "Correct the syntax error and re-run analysis.",
                    confidence="high",
                    evidence="<syntax diagnostic; source text omitted>",
                )
                for issue in parsed.syntax_errors
            ]

        findings = []
        for node in walk_named(parsed.tree.root_node):
            if node.type != "ERROR" and not node.is_missing:
                continue
            findings.append(
                self._finding(
                    "LANG-SYN-001",
                    parsed.relative_path,
                    node.start_point.row + 1,
                    node.start_point.column + 1,
                    f"Tree-sitter reported a syntax error in a {node.type} syntax node.",
                    "Correct the syntax error and re-run analysis.",
                    confidence="high",
                    evidence=f"<syntax node: {node.type}>",
                )
            )
        return findings

    def _quality_findings(self, parsed: ParseResult) -> list[Finding]:
        adapter = (
            TreeSitterLanguageAdapter("Python")
            if parsed.language == "Python" and parsed.parser != "Python AST"
            else DEFAULT_ADAPTER_REGISTRY.get(parsed.language)
        )
        program = adapter.extract(parsed)
        findings = []
        for function in program.functions:
            if function.branch_count > 15:
                findings.append(
                    self._finding(
                        "LANG-QUAL-COMPLEXITY",
                        parsed.relative_path,
                        function.start_line,
                        function.start_column,
                        f"A {parsed.language} function contains {function.branch_count} branch/loop syntax nodes.",
                        "Split the function into smaller units and simplify conditional flow.",
                    )
                )
            if function.line_count > 100:
                findings.append(
                    self._finding(
                        "LANG-QUAL-LENGTH",
                        parsed.relative_path,
                        function.start_line,
                        function.start_column,
                        f"A {parsed.language} function spans {function.line_count} lines.",
                        "Extract cohesive operations into smaller functions.",
                    )
                )
            if function.parameter_count is not None and function.parameter_count > 7:
                findings.append(
                    self._finding(
                        "LANG-QUAL-PARAMETERS",
                        parsed.relative_path,
                        function.start_line,
                        function.start_column,
                        f"A {parsed.language} function has {function.parameter_count} parameters.",
                        "Group related parameters or introduce a domain object.",
                    )
                )

        deepest_function = max(
            program.functions,
            key=lambda function: function.nesting_depth,
            default=None,
        )
        if deepest_function is not None and deepest_function.nesting_depth > 5:
            findings.append(
                self._finding(
                    "LANG-QUAL-NESTING",
                    parsed.relative_path,
                    deepest_function.nesting_line,
                    deepest_function.start_column,
                    f"Control flow reaches nesting depth {deepest_function.nesting_depth}.",
                    "Use guard clauses or extract nested logic into helper functions.",
                )
            )

        for class_info in program.classes:
            if class_info.method_count is not None and class_info.method_count > 20:
                findings.append(
                    self._finding(
                        "LANG-QUAL-CLASS-METHODS",
                        parsed.relative_path,
                        class_info.start_line,
                        1,
                        f"A {parsed.language} class declares {class_info.method_count} methods.",
                        "Split responsibilities into smaller, cohesive types.",
                    )
                )
        for call in program.calls:
            if call.argument_count is not None and call.argument_count > 7:
                findings.append(
                    self._finding(
                        "LANG-QUAL-CALL-ARGS",
                        parsed.relative_path,
                        call.line,
                        call.column,
                        f"A {parsed.language} call passes {call.argument_count} arguments.",
                        "Group related values or introduce a named options object.",
                    )
                )
        return findings

    @staticmethod
    def _finding(
        rule_id: str,
        file: str,
        line: int,
        column: int | None,
        description: str,
        recommendation: str,
        *,
        confidence: str = "medium",
        evidence: str | None = None,
    ) -> Finding:
        definition = DEFAULT_RULE_REGISTRY.get(rule_id)
        return Finding(
            rule_id=definition.rule_id,
            title=definition.title,
            category=definition.category,
            severity=definition.severity,
            confidence=confidence,
            file=file,
            line=line,
            column=column,
            description=description,
            recommendation=recommendation,
            source="Tree-sitter Multi-language Quality Analyzer",
            evidence=evidence,
        )
