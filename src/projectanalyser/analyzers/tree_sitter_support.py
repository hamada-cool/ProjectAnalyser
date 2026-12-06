"""Shared Tree-sitter grammar and parsing helpers."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache


class AnalyzerUnavailableError(RuntimeError):
    """Raised when a required parser package or grammar is unavailable."""


LANGUAGE_GRAMMARS = {
    "Python": "python",
    "JavaScript": "javascript",
    "TypeScript": "typescript",
    "Java": "java",
    "PHP": "php",
    "Go": "go",
    "C": "c",
    "C++": "cpp",
    "C#": "csharp",
    "Rust": "rust",
    "Ruby": "ruby",
    "Kotlin": "kotlin",
    "Swift": "swift",
    "Dart": "dart",
}

EXTENSION_LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".php": "PHP",
    ".go": "Go",
    ".h": "C",
    ".c": "C",
    ".hh": "C++",
    ".hpp": "C++",
    ".hxx": "C++",
    ".cc": "C++",
    ".cpp": "C++",
    ".cs": "C#",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".swift": "Swift",
    ".dart": "Dart",
}

MAX_SOURCE_FILE_BYTES = 2_000_000
_active_languages: ContextVar[frozenset[str] | None] = ContextVar(
    "projectanalyser_active_languages",
    default=None,
)


@contextmanager
def language_context(languages: list[str]) -> Iterator[None]:
    token = _active_languages.set(frozenset(languages))
    try:
        yield
    finally:
        _active_languages.reset(token)


def is_language_selected(language: str) -> bool:
    selected = _active_languages.get()
    return selected is None or language in selected


@lru_cache(maxsize=len(LANGUAGE_GRAMMARS))
def parser_for(language: str):
    """Return a cached parser for a supported language."""
    try:
        grammar = LANGUAGE_GRAMMARS[language]
    except KeyError as error:
        raise ValueError(f"No Tree-sitter grammar configured for {language!r}.") from error
    try:
        from tree_sitter_language_pack import get_parser

        return get_parser(grammar)
    except ImportError as error:
        raise AnalyzerUnavailableError(
            "Tree-sitter parsers are unavailable; install ProjectAnalyser "
            "with its declared runtime dependencies."
        ) from error
    except (LookupError, ValueError, OSError, RuntimeError) as error:
        raise AnalyzerUnavailableError(
            f"The bundled Tree-sitter grammar for {language} is unavailable."
        ) from error


def parse_source(language: str, source: bytes):
    """Parse source bytes without executing or modifying project files."""
    return parser_for(language).parse(source)


def walk_named(node):
    """Yield syntax-tree nodes iteratively, including missing-token nodes."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def node_text(node, source: bytes) -> str:
    """Decode a node's source span without exposing it in a report."""
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
