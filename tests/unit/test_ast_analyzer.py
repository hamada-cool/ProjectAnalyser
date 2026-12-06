from projectanalyser.analyzers.python.ast_analyzer import (
    analyze_python_ast,
)


def test_detect_bare_except(tmp_path):
    (tmp_path / "main.py").write_text(
        "try:\n"
        "    risky_operation()\n"
        "except:\n"
        "    pass\n",
        encoding="utf-8",
    )

    findings = analyze_python_ast(tmp_path)

    assert any(
        finding.rule_id == "PY-QUAL-001"
        for finding in findings
    )


def test_detect_mutable_default(tmp_path):
    (tmp_path / "main.py").write_text(
        "def process(items=[]):\n"
        "    return items\n",
        encoding="utf-8",
    )

    findings = analyze_python_ast(tmp_path)

    assert any(
        finding.rule_id == "PY-QUAL-002"
        for finding in findings
    )


def test_detect_too_many_arguments(tmp_path):
    (tmp_path / "main.py").write_text(
        "def process(a, b, c, d, e, f, g, h):\n"
        "    pass\n",
        encoding="utf-8",
    )

    findings = analyze_python_ast(tmp_path)

    assert any(
        finding.rule_id == "PY-QUAL-003"
        for finding in findings
    )


def test_clean_python_file(tmp_path):
    (tmp_path / "main.py").write_text(
        "def greet(name):\n"
        "    return f'Hello {name}'\n",
        encoding="utf-8",
    )

    findings = analyze_python_ast(tmp_path)

    assert findings == []


def test_nested_function_branches_do_not_inflate_outer_complexity(tmp_path):
    branches = "\n".join(
        f"        if value == {index}:\n            pass"
        for index in range(16)
    )
    (tmp_path / "main.py").write_text(
        "def outer(value):\n"
        "    def helper(value):\n"
        f"{branches}\n"
        "    return helper(value)\n",
        encoding="utf-8",
    )

    findings = analyze_python_ast(tmp_path)
    complexity_findings = [
        finding for finding in findings if finding.rule_id == "PY-QUAL-004"
    ]

    assert len(complexity_findings) == 1
    assert complexity_findings[0].line == 2