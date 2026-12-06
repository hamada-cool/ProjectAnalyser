from projectanalyser.analyzers.python.syntax_analyzer import (
    analyze_python_syntax,
)


def test_valid_python_file(tmp_path):
    (tmp_path / "main.py").write_text(
        "print('Hello World')",
        encoding="utf-8",
    )

    findings = analyze_python_syntax(tmp_path)

    assert len(findings) == 0


def test_invalid_python_syntax(tmp_path):
    (tmp_path / "broken.py").write_text(
        "def hello(\n    print('Hello')",
        encoding="utf-8",
    )

    findings = analyze_python_syntax(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "PY-SYN-001"
    assert findings[0].severity.value == "high"


def test_ignore_non_python_files(tmp_path):
    (tmp_path / "app.js").write_text(
        "const app = true;",
        encoding="utf-8",
    )

    findings = analyze_python_syntax(tmp_path)

    assert len(findings) == 0