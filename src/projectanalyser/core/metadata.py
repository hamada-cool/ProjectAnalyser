"""Project metadata detection and extraction."""

import json
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore


def read_pyproject(project_path: Path) -> dict:
    """Read metadata from pyproject.toml."""

    file_path = project_path / "pyproject.toml"

    if not file_path.is_file():
        return {}

    try:
        with file_path.open("rb") as file:
            data = tomllib.load(file)

        return data.get("project", {})

    except (OSError, tomllib.TOMLDecodeError):
        return {}


def read_package_json(project_path: Path) -> dict:
    """Read metadata from package.json."""

    file_path = project_path / "package.json"

    if not file_path.is_file():
        return {}

    try:
        with file_path.open(encoding="utf-8") as file:
            return json.load(file)

    except (OSError, json.JSONDecodeError):
        return {}


def detect_dependency_files(project_path: Path) -> list[str]:
    """Detect dependency management files."""

    candidates = [
        "requirements.txt",
        "requirements-dev.txt",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "composer.json",
        "composer.lock",
        "Cargo.toml",
        "Cargo.lock",
        "go.mod",
        "go.sum",
        "Gemfile",
        "Gemfile.lock",
    ]

    return [
        name for name in candidates
        if (project_path / name).is_file()
    ]


def detect_package_manager(files: list[str]) -> str:
    """Detect the package manager from lockfiles."""

    managers = {
        "uv.lock": "uv",
        "poetry.lock": "Poetry",
        "Pipfile.lock": "Pipenv",
        "package-lock.json": "npm",
        "yarn.lock": "Yarn",
        "pnpm-lock.yaml": "pnpm",
        "composer.lock": "Composer",
        "Cargo.lock": "Cargo",
        "go.sum": "Go Modules",
        "Gemfile.lock": "Bundler",
    }

    detected = [
        manager
        for filename, manager in managers.items()
        if filename in files
    ]

    return ", ".join(detected) if detected else "Unknown"


def detect_python_target(project_data: dict) -> str:
    """Extract the supported Python version requirement."""

    requires_python = project_data.get("requires-python")

    if requires_python:
        return requires_python

    return "Not specified"


def extract_metadata(project_path: Path) -> dict:
    """Extract basic project metadata."""

    project_path = project_path.resolve()

    pyproject = read_pyproject(project_path)
    package_json = read_package_json(project_path)

    dependency_files = detect_dependency_files(project_path)

    name = (
        pyproject.get("name")
        or package_json.get("name")
        or project_path.name
    )

    version = (
        pyproject.get("version")
        or package_json.get("version")
        or "Not specified"
    )

    python_target = detect_python_target(pyproject)

    package_manager = detect_package_manager(dependency_files)

    return {
        "name": name,
        "version": version,
        "python_target": python_target,
        "package_manager": package_manager,
        "dependency_files": dependency_files,
    }