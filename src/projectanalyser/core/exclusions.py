"""Project-wide file exclusion management."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from fnmatch import fnmatch
from pathlib import Path

DEFAULT_EXCLUDED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".idea",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".gradle",
    "dist",
    "build",
    "out",
    "bin",
    "obj",
    "coverage",
    ".tox",
    ".nox",
    "vendor",
    "target",
    ".dart_tool",
    "bower_components",
    "pods",
    "deriveddata",
    ".build",
}


IGNORE_FILE = ".projectanalyserignore"
_extra_patterns: ContextVar[tuple[str, ...]] = ContextVar(
    "projectanalyser_extra_exclusions",
    default=(),
)


class ExclusionError(ValueError):
    """Raised when the project's ignore policy cannot be read."""


@contextmanager
def exclusion_context(patterns: list[str]) -> Iterator[None]:
    """Apply per-scan exclusion patterns without modifying project files."""
    token = _extra_patterns.set(tuple(patterns))
    try:
        yield
    finally:
        _extra_patterns.reset(token)


def extra_exclusion_patterns() -> tuple[str, ...]:
    """Return additional patterns active in the current scan context."""
    return _extra_patterns.get()


def load_exclusion_patterns(project_path: Path) -> list[str]:
    """Load custom exclusion patterns from the project ignore file."""

    ignore_path = project_path / IGNORE_FILE

    if not ignore_path.is_file():
        return []

    try:
        lines = ignore_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise ExclusionError(
            f"Unable to read {IGNORE_FILE} ({type(error).__name__})."
        ) from error

    return [
        line.strip().replace("\\", "/")
        for line in lines
        if line.strip() and not line.lstrip().startswith("#")
    ]


def is_excluded(
    file_path: Path,
    project_path: Path,
    patterns: list[str] | None = None,
) -> bool:
    """Check whether a file should be excluded from analysis."""

    relative_path = file_path.relative_to(project_path)
    path_parts = relative_path.parts

    if any(
        part.casefold() in DEFAULT_EXCLUDED_DIRECTORIES
        for part in path_parts
    ):
        return True

    normalized_path = relative_path.as_posix().casefold()

    for pattern in patterns or []:
        normalized_pattern = pattern.replace("\\", "/").strip("/").casefold()
        subtree_pattern = (
            normalized_pattern[:-3].rstrip("/")
            if normalized_pattern.endswith("/**")
            else None
        )

        if (
            fnmatch(normalized_path, normalized_pattern)
            or normalized_path == normalized_pattern
            or normalized_path.startswith(normalized_pattern + "/")
            or (
                subtree_pattern is not None
                and (
                    normalized_path == subtree_pattern
                    or fnmatch(normalized_path, subtree_pattern)
                )
            )
        ):
            return True

    return False