"""Scan-scoped parsing with one cached parse result per source file."""

import ast
import platform
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from projectanalyser.analyzers.tree_sitter_support import (
    EXTENSION_LANGUAGES,
    MAX_SOURCE_FILE_BYTES,
    parse_source,
    walk_named,
)
from projectanalyser.core.discovery import MAX_DISCOVERY_FILE_SIZE


@dataclass(frozen=True)
class ParseIssue:
    """A syntax diagnostic normalized to one-based source coordinates."""

    line: int
    column: int
    message: str
    node_type: str


@dataclass(frozen=True)
class ParseResult:
    """Parsed source and diagnostics shared by analyzers in one scan."""

    path: Path
    relative_path: str
    language: str
    parser: str
    parser_version: str
    source: bytes
    tree: Any | None
    source_size: int = 0
    syntax_errors: tuple[ParseIssue, ...] = ()
    status: str = "parsed"
    error: str | None = None

    @property
    def file_size(self) -> int:
        return self.source_size or len(self.source)

    @property
    def has_syntax_errors(self) -> bool:
        return bool(self.syntax_errors)


class ParseService:
    """Cache source reads and parse trees for a single project scan."""

    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root.resolve()
        self._results: dict[Path, ParseResult] = {}
        self.parse_count = 0
        self.cache_hits = 0

    def parse_file(
        self,
        file_path: Path,
        language: str | None = None,
    ) -> ParseResult:
        path = file_path.resolve()
        language = language or EXTENSION_LANGUAGES.get(path.suffix.lower())
        if language is None:
            raise ValueError(f"No parser language is configured for {path.suffix!r}.")

        cached = self._results.get(path)
        if cached is not None:
            if cached.language != language:
                raise ValueError(
                    f"{path} was already parsed as {cached.language}, not {language}."
                )
            self.cache_hits += 1
            return cached

        try:
            relative_path = str(path.relative_to(self.project_root))
            file_size = path.stat().st_size
        except (OSError, ValueError) as error:
            return self._cache_result(
                path,
                ParseResult(
                    path=path,
                    relative_path=path.name,
                    language=language,
                    parser=self._parser_name(language),
                    parser_version=self._parser_version(language),
                    source=b"",
                    tree=None,
                    status="error",
                    error=type(error).__name__,
                ),
            )

        maximum_size = (
            MAX_DISCOVERY_FILE_SIZE
            if language == "Python"
            else MAX_SOURCE_FILE_BYTES
        )
        if file_size > maximum_size:
            return self._cache_result(
                path,
                ParseResult(
                    path=path,
                    relative_path=relative_path,
                    language=language,
                    parser=self._parser_name(language),
                    parser_version=self._parser_version(language),
                    source=b"",
                    tree=None,
                    source_size=file_size,
                    status="skipped",
                    error="file exceeds parser size limit",
                ),
            )

        try:
            source = path.read_bytes()
        except OSError as error:
            return self._cache_result(
                path,
                ParseResult(
                    path=path,
                    relative_path=relative_path,
                    language=language,
                    parser=self._parser_name(language),
                    parser_version=self._parser_version(language),
                    source=b"",
                    tree=None,
                    status="error",
                    error=type(error).__name__,
                ),
            )

        if len(source) > maximum_size:
            return self._cache_result(
                path,
                ParseResult(
                    path=path,
                    relative_path=relative_path,
                    language=language,
                    parser=self._parser_name(language),
                    parser_version=self._parser_version(language),
                    source=b"",
                    tree=None,
                    source_size=len(source),
                    status="skipped",
                    error="file exceeds parser size limit",
                ),
            )

        if b"\x00" in source:
            return self._cache_result(
                path,
                ParseResult(
                    path=path,
                    relative_path=relative_path,
                    language=language,
                    parser=self._parser_name(language),
                    parser_version=self._parser_version(language),
                    source=b"",
                    tree=None,
                    source_size=len(source),
                    status="skipped",
                    error="binary file",
                ),
            )

        if language != "Python":
            try:
                source.decode("utf-8-sig")
            except UnicodeDecodeError:
                return self._cache_result(
                    path,
                    ParseResult(
                        path=path,
                        relative_path=relative_path,
                        language=language,
                        parser=self._parser_name(language),
                        parser_version=self._parser_version(language),
                        source=b"",
                        tree=None,
                        source_size=len(source),
                        status="skipped",
                        error="invalid UTF-8",
                    ),
                )

        if language == "Python":
            result = self._parse_python(path, relative_path, source)
        else:
            result = self._parse_tree_sitter(path, relative_path, language, source)
        return self._cache_result(path, result)

    def _parse_python(
        self,
        path: Path,
        relative_path: str,
        source: bytes,
    ) -> ParseResult:
        try:
            text = source.decode("utf-8-sig")
        except UnicodeDecodeError:
            return ParseResult(
                path=path,
                relative_path=relative_path,
                language="Python",
                parser="Python AST",
                parser_version=platform.python_version(),
                source=source,
                tree=None,
                source_size=len(source),
                status="skipped",
                error="invalid UTF-8",
            )
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError as error:
            self.parse_count += 1
            issue = ParseIssue(
                line=error.lineno or 1,
                column=error.offset or 1,
                message=error.msg,
                node_type="SyntaxError",
            )
            return ParseResult(
                path=path,
                relative_path=relative_path,
                language="Python",
                parser="Python AST",
                parser_version=platform.python_version(),
                source=source,
                tree=None,
                source_size=len(source),
                syntax_errors=(issue,),
                status="syntax_error",
            )
        self.parse_count += 1
        return ParseResult(
            path=path,
            relative_path=relative_path,
            language="Python",
            parser="Python AST",
            parser_version=platform.python_version(),
            source=source,
            tree=tree,
            source_size=len(source),
        )

    def _parse_tree_sitter(
        self,
        path: Path,
        relative_path: str,
        language: str,
        source: bytes,
    ) -> ParseResult:
        tree = parse_source(language, source)
        issues = tuple(
            ParseIssue(
                line=node.start_point.row + 1,
                column=node.start_point.column + 1,
                message=f"Tree-sitter reported a {node.type} syntax node.",
                node_type=node.type,
            )
            for node in walk_named(tree.root_node)
            if node.type == "ERROR" or node.is_missing
        )
        self.parse_count += 1
        return ParseResult(
            path=path,
            relative_path=relative_path,
            language=language,
            parser="Tree-sitter language pack",
            parser_version=self._tree_sitter_version(),
            source=source,
            tree=tree,
            source_size=len(source),
            syntax_errors=issues,
            status="syntax_error" if issues else "parsed",
        )

    def _cache_result(self, path: Path, result: ParseResult) -> ParseResult:
        self._results[path] = result
        return result

    def discard(self, file_path: Path) -> None:
        """Release one parsed source after all scan analyzers have consumed it."""
        self._results.pop(file_path.resolve(), None)

    @property
    def cached_file_count(self) -> int:
        return len(self._results)

    @staticmethod
    def _parser_name(language: str) -> str:
        return "Python AST" if language == "Python" else "Tree-sitter language pack"

    @staticmethod
    def _parser_version(language: str) -> str:
        return platform.python_version() if language == "Python" else "unknown"

    @staticmethod
    @lru_cache(maxsize=1)
    def _tree_sitter_version() -> str:
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("tree-sitter-language-pack")
        except PackageNotFoundError:
            return "unknown"


_active_parse_service: ContextVar[ParseService | None] = ContextVar(
    "projectanalyser_parse_service",
    default=None,
)


def current_parse_service() -> ParseService | None:
    return _active_parse_service.get()


@contextmanager
def parse_service_context(service: ParseService) -> Iterator[ParseService]:
    token = _active_parse_service.set(service)
    try:
        yield service
    finally:
        _active_parse_service.reset(token)


def get_parse_service(project_root: Path) -> ParseService:
    active = current_parse_service()
    resolved_root = project_root.resolve()
    if active is not None and active.project_root == resolved_root:
        return active
    return ParseService(resolved_root)
