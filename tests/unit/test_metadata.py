import json

from projectanalyser.core.metadata import (
    detect_dependency_files,
    detect_package_manager,
    extract_metadata,
    read_package_json,
)


def test_read_package_json(tmp_path):
    data = {
        "name": "test-project",
        "version": "1.0.0"
    }

    (tmp_path / "package.json").write_text(
        json.dumps(data),
        encoding="utf-8"
    )

    result = read_package_json(tmp_path)

    assert result["name"] == "test-project"


def test_detect_dependency_files(tmp_path):
    (tmp_path / "requirements.txt").touch()
    (tmp_path / "pyproject.toml").touch()

    result = detect_dependency_files(tmp_path)

    assert "requirements.txt" in result
    assert "pyproject.toml" in result


def test_detect_package_manager():
    files = ["package.json", "package-lock.json"]

    assert detect_package_manager(files) == "npm"


def test_extract_metadata(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({
            "name": "my-project",
            "version": "1.2.0"
        }),
        encoding="utf-8"
    )

    result = extract_metadata(tmp_path)

    assert result["name"] == "my-project"
    assert result["version"] == "1.2.0"