"""Python AST-based code quality analyzer."""

import ast
from pathlib import Path

from projectanalyser.analyzers.parse_service import ParseResult, get_parse_service
from projectanalyser.analyzers.quality.adapters import DEFAULT_ADAPTER_REGISTRY
from projectanalyser.core.discovery import discover_files
from projectanalyser.core.rule_registry import DEFAULT_RULE_REGISTRY
from projectanalyser.findings.models import Finding


class PythonQualityVisitor(ast.NodeVisitor):
    """Inspect Python AST nodes for code quality issues."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.findings: list[Finding] = []

    def add_finding(
        self,
        rule_id: str,
        title: str,
        line: int,
        description: str,
        recommendation: str,
        column: int | None = None,
    ) -> None:
        definition = DEFAULT_RULE_REGISTRY.get(rule_id)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=definition.title or title,
                category=definition.category,
                severity=definition.severity,
                file=self.file_path,
                line=line,
                column=column,
                description=description,
                recommendation=recommendation,
                source="ProjectAnalyser",
            )
        )

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        """Detect bare except statements."""

        if node.type is None:
            self.add_finding(
                rule_id="PY-QUAL-001",
                title="Bare Except Clause",
                line=node.lineno,
                description="A bare except clause catches all exceptions.",
                recommendation="Catch specific exception types instead.",
            )

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Inspect function definitions."""

        defaults = node.args.defaults

        mutable_defaults = (
            ast.List,
            ast.Dict,
            ast.Set,
        )

        for default in defaults:
            if isinstance(default, mutable_defaults):
                self.add_finding(
                    rule_id="PY-QUAL-002",
                    title="Mutable Default Argument",
                    line=default.lineno,
                    description=(
                        f"Function '{node.name}' uses a mutable "
                        "default argument."
                    ),
                    recommendation=(
                        "Use None as the default and create the "
                        "mutable object inside the function."
                    ),
                    column=default.col_offset + 1,
                )

        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef


def analyze_python_ast(project_path: Path) -> list[Finding]:
    """Analyze Python source files using AST."""

    findings = []
    project_path = project_path.resolve()
    parse_service = get_parse_service(project_path)

    for file_path in discover_files(project_path):
        if file_path.suffix.lower() != ".py":
            continue
        findings.extend(
            analyze_python_ast_result(parse_service.parse_file(file_path, "Python"))
        )

    return findings


def analyze_python_ast_result(parsed: ParseResult) -> list[Finding]:
    """Apply Python quality rules to one shared parse result."""
    if parsed.status != "parsed" or not isinstance(parsed.tree, ast.Module):
        return []

    visitor = PythonQualityVisitor(parsed.relative_path)
    visitor.visit(parsed.tree)
    program = DEFAULT_ADAPTER_REGISTRY.get("Python").extract(parsed)
    for function in program.functions:
        if function.parameter_count is not None and function.parameter_count > 7:
            visitor.add_finding(
                rule_id="PY-QUAL-003",
                title="Too Many Function Arguments",
                line=function.start_line,
                description=(
                    f"Function '{function.name}' has "
                    f"{function.parameter_count} positional arguments."
                ),
                recommendation=(
                    "Consider grouping related arguments or simplifying the "
                    "function interface."
                ),
                column=function.start_column,
            )
        if function.branch_count > 15:
            visitor.add_finding(
                rule_id="PY-QUAL-004",
                title="Excessive Function Complexity",
                line=function.start_line,
                description=(
                    f"Function '{function.name}' contains {function.branch_count} "
                    "decision or loop structures."
                ),
                recommendation=(
                    "Split the function into smaller functions with single "
                    "responsibilities."
                ),
                column=function.start_column,
            )
        if function.line_count > 100:
            visitor.add_finding(
                rule_id="PY-QUAL-005",
                title="Excessive Function Length",
                line=function.start_line,
                description=(
                    f"Function '{function.name}' is {function.line_count} "
                    "lines long."
                ),
                recommendation="Extract cohesive blocks into smaller helper functions.",
                column=function.start_column,
            )

    deepest_function = max(
        program.functions,
        key=lambda function: function.nesting_depth,
        default=None,
    )
    if deepest_function is not None and deepest_function.nesting_depth > 5:
        visitor.add_finding(
            rule_id="LANG-QUAL-NESTING",
            title="Deeply Nested Control Flow",
            line=deepest_function.nesting_line,
            description=(
                f"Control flow reaches nesting depth "
                f"{deepest_function.nesting_depth}."
            ),
            recommendation="Use guard clauses or extract nested logic into helper functions.",
        )

    for class_info in program.classes:
        if class_info.method_count is not None and class_info.method_count > 20:
            visitor.add_finding(
                rule_id="LANG-QUAL-CLASS-METHODS",
                title="Class Has Too Many Methods",
                line=class_info.start_line,
                description=(
                    f"Python class '{class_info.name}' declares "
                    f"{class_info.method_count} methods."
                ),
                recommendation="Split responsibilities into smaller, cohesive types.",
                column=1,
            )
    for call in program.calls:
        if call.argument_count is not None and call.argument_count > 7:
            visitor.add_finding(
                rule_id="LANG-QUAL-CALL-ARGS",
                title="Excessive Call Arguments",
                line=call.line,
                description=(
                    f"Call '{call.name}' passes {call.argument_count} arguments."
                ),
                recommendation=(
                    "Group related values or introduce a named options object."
                ),
                column=call.column,
            )

    return visitor.findings