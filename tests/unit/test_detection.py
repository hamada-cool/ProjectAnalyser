from pathlib import Path

from projectanalyser.core.detector import detect_project_type
from projectanalyser.core.discovery import (
    count_project_files,
    discover_files,
    discover_languages,
)


def test_detect_django(tmp_path: Path):
    (tmp_path / "manage.py").touch()

    result = detect_project_type(tmp_path)

    assert "Django" in result


def test_detect_python_language(tmp_path: Path):
    (tmp_path / "main.py").touch()

    result = discover_languages(tmp_path)

    assert "Python" in result

def test_discover_files(tmp_path):
    (tmp_path / "main.py").touch()
    (tmp_path / "app.js").touch()

    files = discover_files(tmp_path)
    assert len(files) == 2

def test_ignore_venv(tmp_path):
    (tmp_path / "main.py").touch()

    vene = tmp_path / ".venv"
    vene.mkdir()
    (vene / "ignore.py").touch()

    files = discover_files(tmp_path)
    assert len(files) == 1

def test_count_project_files(tmp_path):
    (tmp_path / "main.py").touch()
    (tmp_path / "app.js").touch()

    assert count_project_files(tmp_path) == 2