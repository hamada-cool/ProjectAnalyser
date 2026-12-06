"""Parser-aware, language-neutral quality checks."""

import io
import re
import tokenize
from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.analyzers.parse_service import (
    ParseResult,
    get_parse_service,
)
from projectanalyser.analyzers.tree_sitter_support import (
    EXTENSION_LANGUAGES,
    is_language_selected,
    node_text,
    walk_named,
)
from projectanalyser.core.discovery import discover_files
from projectanalyser.core.rule_registry import DEFAULT_RULE_REGISTRY
from projectanalyser.findings.models import Finding

MAX_LINE_LENGTH = 300
COMMENT_NODE_TYPES = {"comment", "line_comment", "block_comment"}
TODO_PATTERN = re.compile(r"\b(?:TODO|FIXME)\b", re.IGNORECASE)
SUPPORTED_LANGUAGES = tuple(dict.fromkeys(EXTENSION_LANGUAGES.values()))


class GenericQualityAnalyzer(BaseAnalyzer):
    """Report language-independent line length and comment-marker findings."""

    name = "Multi-language Quality Analyzer"
    category = "code_quality"
    supported_languages = SUPPORTED_LANGUAGES

    def analyze(self, project_path: Path) -> list[Finding]:
        project_path = project_path.resolve()
        parse_service = get_parse_service(project_path)
        findings: list[Finding] = []

        for file_path in discover_files(project_path):
            language = EXTENSION_LANGUAGES.get(file_path.suffix.lower())
            if language not in self.supported_languages or not is_language_selected(language):
                continue
            parsed = parse_service.parse_file(file_path, language)
            findings.extend(self.analyze_parse_result(parsed))
            parse_service.discard(file_path)

        return findings

    def analyze_parse_result(self, parsed: ParseResult) -> list[Finding]:
        if (
            parsed.language not in self.supported_languages
            or not is_language_selected(parsed.language)
            or parsed.status in {"error", "skipped"}
        ):
            return []

        try:
            text = parsed.source.decode("utf-8-sig")
        except UnicodeDecodeError:
            return []

        findings: list[Finding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if len(line) > MAX_LINE_LENGTH:
                findings.append(
                    self._finding(
                        "LANG-QUAL-LINE-LENGTH",
                        parsed.relative_path,
                        line_number,
                        MAX_LINE_LENGTH + 1,
                    )
                )

        for line, column, comment in self._comments(parsed, text):
            for match in TODO_PATTERN.finditer(comment):
                prefix = comment[: match.start()]
                marker_line = line + prefix.count("\n")
                marker_column = (
                    column
                    if "\n" not in prefix
                    else 0
                ) + len(prefix.rsplit("\n", 1)[-1].encode("utf-8")) + 1
                findings.append(
                    self._finding(
                        "LANG-QUAL-TODO",
                        parsed.relative_path,
                        marker_line,
                        marker_column,
                        marker=match.group().upper(),
                    )
                )
        return findings

    @staticmethod
    def _comments(
        parsed: ParseResult,
        text: str,
    ) -> list[tuple[int, int, str]]:
        if parsed.language == "Python":
            comments: list[tuple[int, int, str]] = []
            try:
                tokens = tokenize.tokenize(io.BytesIO(parsed.source).readline)
                for token in tokens:
                    if token.type == tokenize.COMMENT:
                        comments.append((token.start[0], token.start[1], token.string))
            except (IndentationError, SyntaxError, tokenize.TokenError):
                pass
            return comments

        if parsed.tree is None:
            return []
        return [
            (
                node.start_point.row + 1,
                node.start_point.column,
                node_text(node, parsed.source),
            )
            for node in walk_named(parsed.tree.root_node)
            if node.type in COMMENT_NODE_TYPES
        ]

    @staticmethod
    def _finding(
        rule_id: str,
        file: str,
        line: int,
        column: int,
        *,
        marker: str | None = None,
    ) -> Finding:
        definition = DEFAULT_RULE_REGISTRY.get(rule_id)
        if marker is None:
            description = (
                f"The line exceeds the configured {MAX_LINE_LENGTH}-character "
                "maintainability threshold."
            )
            recommendation = "Wrap the line or extract the expression into smaller parts."
            evidence = f"<line length exceeds {MAX_LINE_LENGTH} characters>"
        else:
            description = f"A {marker} marker remains in a source comment."
            recommendation = "Resolve the marker or track the work in an issue."
            evidence = f"<comment marker: {marker}>"
        return Finding(
            rule_id=definition.rule_id,
            title=definition.title,
            category=definition.category,
            severity=definition.severity,
            confidence="high",
            file=file,
            line=line,
            column=column,
            description=description,
            recommendation=recommendation,
            source="ProjectAnalyser Multi-language Quality Analyzer",
            evidence=evidence,
        )
