import pytest

from projectanalyser.core.discovery import discover_files
from projectanalyser.core.exclusions import (
    ExclusionError,
    is_excluded,
    load_exclusion_patterns,
)


def test_exclude_default_directories(tmp_path):
    project = tmp_path
    file_path = project / ".venv" / "lib" / "module.py"

    assert is_excluded(file_path, project)


def test_allow_normal_files(tmp_path):
    project = tmp_path
    file_path = project / "src" / "main.py"

    assert not is_excluded(file_path, project)


def test_load_custom_exclusion_patterns(tmp_path):
    ignore_file = tmp_path / ".projectanalyserignore"
    ignore_file.write_text(
        "tests/\n*.log\n# ignored comment\n\n.env.local\n",
        encoding="utf-8",
    )

    patterns = load_exclusion_patterns(tmp_path)

    assert patterns == ["tests/", "*.log", ".env.local"]


def test_exclude_custom_directory(tmp_path):
    project = tmp_path
    file_path = project / "tests" / "unit" / "test_app.py"

    assert is_excluded(
        file_path,
        project,
        patterns=["tests/"],
    )


def test_exclude_custom_file_pattern(tmp_path):
    project = tmp_path
    file_path = project / "debug.log"

    assert is_excluded(
        file_path,
        project,
        patterns=["*.log"],
    )


def test_allow_file_not_matching_pattern(tmp_path):
    project = tmp_path
    file_path = project / "src" / "main.py"

    assert not is_excluded(
        file_path,
        project,
        patterns=["*.log"],
    )


def test_missing_ignore_file_returns_empty_list(tmp_path):
    assert load_exclusion_patterns(tmp_path) == []


@pytest.mark.parametrize("directory", ("Pods", "DerivedData"))
def test_default_generated_directories_are_case_insensitive(tmp_path, directory):
    nested_file = tmp_path / directory / "generated.txt"
    nested_file.parent.mkdir()
    nested_file.write_text("ignored", encoding="utf-8")

    assert nested_file not in discover_files(tmp_path)


def test_unreadable_ignore_file_is_not_silently_ignored(tmp_path):
    (tmp_path / ".projectanalyserignore").write_bytes(b"\xff")

    with pytest.raises(ExclusionError, match="Unable to read"):
        load_exclusion_patterns(tmp_path)


def test_discovery_does_not_follow_symlinked_directories(tmp_path):
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    outside_file = outside / "secret.py"
    outside_file.write_text("value = 1", encoding="utf-8")
    link = tmp_path / "linked"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"Symlink creation is unavailable: {error}")

    try:
        assert outside_file not in discover_files(tmp_path)
    finally:
        link.unlink()
        outside_file.unlink()
        outside.rmdir()


def test_discovery_prunes_symlinked_paths_without_platform_privileges(
    tmp_path,
    monkeypatch,
):
    linked_directory = tmp_path / "linked"
    linked_directory.mkdir()
    nested_file = linked_directory / "source.py"
    nested_file.write_text("value = 1", encoding="utf-8")
    linked_file = tmp_path / "linked-file.py"
    linked_file.write_text("value = 2", encoding="utf-8")
    original_is_symlink = type(linked_directory).is_symlink

    def marked_as_symlink(path):
        return path in {linked_directory, linked_file} or original_is_symlink(path)

    monkeypatch.setattr(type(linked_directory), "is_symlink", marked_as_symlink)

    files = discover_files(tmp_path)

    assert nested_file not in files
    assert linked_file not in files