"""Project file and language discovery."""

import os
from pathlib import Path

from projectanalyser.core.exclusions import (
    extra_exclusion_patterns,
    is_excluded,
    load_exclusion_patterns,
)

LANGUAGE_EXTENSIONS = {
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
    ".rs": "Rust",
    ".cs": "C#",
    ".cpp": "C++",
    ".cc": "C++",
    ".hh": "C++",
    ".hpp": "C++",
    ".hxx": "C++",
    ".c": "C",
    ".h": "C",
    ".rb": "Ruby",
    ".swift": "Swift",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".dart": "Dart",
}

MAX_DISCOVERY_FILE_SIZE = 5_000_000


def discover_files(project_path: Path) -> list[Path]:
    """Discover project files while respecting exclusion rules."""

    project_path = project_path.resolve()
    patterns = load_exclusion_patterns(project_path)
    patterns.extend(extra_exclusion_patterns())

    files = []

    def raise_walk_error(error: OSError) -> None:
        raise error

    for root, directories, filenames in os.walk(
        project_path,
        topdown=True,
        onerror=raise_walk_error,
        followlinks=False,
    ):
        current_path = Path(root)
        directories[:] = [
            name
            for name in directories
            if not (current_path / name).is_symlink()
            and not is_excluded(current_path / name, project_path, patterns)
        ]
        for name in filenames:
            file_path = current_path / name
            if file_path.is_symlink() or is_excluded(file_path, project_path, patterns):
                continue
            if file_path.is_file():
                files.append(file_path)

    return sorted(files)


def discover_languages(project_path: Path) -> list[str]:
    """Detect programming languages used in the project."""

    languages = set()

    for file_path in discover_files(project_path):
        language = LANGUAGE_EXTENSIONS.get(file_path.suffix.lower())

        if language:
            languages.add(language)

    return sorted(languages)


def count_project_files(project_path: Path) -> int:
    """Count non-excluded project files."""

    return len(discover_files(project_path))