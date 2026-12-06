import pytest

from projectanalyser.analyzers.quality.tree_sitter_analyzer import (
    TreeSitterQualityAnalyzer,
)
from projectanalyser.analyzers.security.secrets_analyzer import SecretsAnalyzer
from projectanalyser.analyzers.security.tree_sitter_vulnerability_analyzer import (
    TreeSitterVulnerabilityAnalyzer,
)
from projectanalyser.analyzers.security.vulnerability_analyzer import (
    VulnerabilityAnalyzer,
)
from projectanalyser.core.discovery import discover_languages
from projectanalyser.core.orchestrator import analyze_project

LANGUAGE_FIXTURES = [
    (
        "Python", "case.py",
        "def f(a,b,c,d,e,f,g,h):\n return 1\n",
        "def broken(:\n pass\n",
        'eval("x")\n',
    ),
    (
        "JavaScript", "case.js",
        "function f(a,b,c,d,e,f,g,h) { return 1; }",
        "function broken( {",
        'eval("x");',
    ),
    (
        "TypeScript", "case.ts",
        "function f(a:number,b:number,c:number,d:number,e:number,f:number,g:number,h:number) { return 1; }",
        "function broken( {",
        'eval("x");',
    ),
    (
        "Java", "case.java",
        "class C { int f(int a,int b,int c,int d,int e,int f,int g,int h) { return 1; } }",
        "class Broken { void f( { } }",
        'class C { void f() { eval("x"); } }',
    ),
    (
        "PHP", "case.php",
        "<?php function f($a,$b,$c,$d,$e,$f,$g,$h) { return 1; }",
        "<?php function broken( {",
        '<?php eval("$x");',
    ),
    (
        "Go", "case.go",
        "package main\nfunc f(a,b,c,d,e,f,g,h int) int { return 1 }",
        "package main\nfunc broken( {",
        'package main\nfunc f() { eval("x") }',
    ),
    (
        "C", "case.c",
        "int f(int a,int b,int c,int d,int e,int f,int g,int h) { return 1; }",
        "int broken( {",
        'void f() { eval("x"); }',
    ),
    (
        "C++", "case.cpp",
        "int f(int a,int b,int c,int d,int e,int f,int g,int h) { return 1; }",
        "int broken( {",
        'void f() { eval("x"); }',
    ),
    (
        "C#", "case.cs",
        "class C { int F(int a,int b,int c,int d,int e,int f,int g,int h) { return 1; } }",
        "class Broken { void F( { } }",
        'class C { void F() { eval("x"); } }',
    ),
    (
        "Rust", "case.rs",
        "fn f(a:i32,b:i32,c:i32,d:i32,e:i32,f:i32,g:i32,h:i32) -> i32 { 1 }",
        "fn broken( {",
        'fn f() { eval("x"); }',
    ),
    (
        "Ruby", "case.rb",
        "def f(a,b,c,d,e,f,g,h)\n 1\nend",
        "def broken(\n",
        'eval("x")',
    ),
    (
        "Kotlin", "case.kt",
        "fun f(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int,g:Int,h:Int): Int = 1",
        "fun broken( {",
        'fun f() { eval("x") }',
    ),
    (
        "Swift", "case.swift",
        "func f(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int,g:Int,h:Int) -> Int { return 1 }",
        "func broken( {",
        'func f() { eval("x") }',
    ),
    (
        "Dart", "case.dart",
        "int f(int a,int b,int c,int d,int e,int f,int g,int h) => 1;",
        "void broken( {",
        'void f() { eval("x"); }',
    ),
]

SYNTAX_ERROR_LOCATIONS = {
    "Python": (2, 12),
    "JavaScript": (2, 1),
    "TypeScript": (2, 1),
    "Java": (2, 23),
    "PHP": (2, 7),
    "Go": (3, 1),
    "C": (2, 1),
    "C++": (2, 1),
    "C#": (2, 22),
    "Rust": (2, 1),
    "Ruby": (2, 1),
    "Kotlin": (2, 1),
    "Swift": (2, 1),
    "Dart": (2, 1),
}


@pytest.mark.parametrize(
    ("language", "filename", "valid_source", "invalid_source", "sink_source"),
    LANGUAGE_FIXTURES,
    ids=[fixture[0] for fixture in LANGUAGE_FIXTURES],
)
def test_real_parser_accepts_valid_and_reports_invalid_syntax(
    tmp_path,
    language,
    filename,
    valid_source,
    invalid_source,
    sink_source,
):
    source = tmp_path / filename
    source.write_text(valid_source, encoding="utf-8")
    analyzer = TreeSitterQualityAnalyzer()

    valid_findings = analyzer.analyze(tmp_path)
    assert not any(f.rule_id == "LANG-SYN-001" for f in valid_findings)

    source.write_text(f"\n{invalid_source}", encoding="utf-8")
    invalid_findings = analyzer.analyze(tmp_path)
    syntax_findings = [f for f in invalid_findings if f.rule_id == "LANG-SYN-001"]
    assert syntax_findings, f"{language} invalid syntax was not reported"
    assert syntax_findings[0].file == filename
    assert (syntax_findings[0].line, syntax_findings[0].column) == (
        SYNTAX_ERROR_LOCATIONS[language]
    )


@pytest.mark.parametrize(
    ("language", "filename", "valid_source", "invalid_source", "sink_source"),
    LANGUAGE_FIXTURES,
    ids=[fixture[0] for fixture in LANGUAGE_FIXTURES],
)
def test_independent_project_is_detected_and_parser_runs(
    tmp_path,
    language,
    filename,
    valid_source,
    invalid_source,
    sink_source,
):
    (tmp_path / filename).write_text(valid_source, encoding="utf-8")

    assert discover_languages(tmp_path) == [language]
    result = analyze_project(tmp_path)
    assert result["languages"] == [language]
    expected_analyzer = (
        "Python Analyzer"
        if language == "Python"
        else "Tree-sitter Multi-language Quality Analyzer"
    )
    quality_status = next(
        status
        for status in result["analyzer_statuses"]
        if status["analyzer"] == expected_analyzer
    )
    assert quality_status["status"] == "ok"
    expected_engine = "Python AST" if language == "Python" else "Tree-sitter language pack"
    assert quality_status["engine"] == expected_engine
    assert quality_status["version"]

    security_analyzer = (
        VulnerabilityAnalyzer()
        if language == "Python"
        else TreeSitterVulnerabilityAnalyzer()
    )
    assert security_analyzer.analyze(tmp_path) == []


@pytest.mark.parametrize(
    ("language", "filename", "valid_source", "invalid_source", "sink_source"),
    LANGUAGE_FIXTURES,
    ids=[fixture[0] for fixture in LANGUAGE_FIXTURES],
)
def test_parser_ast_flags_excessive_parameters(
    tmp_path,
    language,
    filename,
    valid_source,
    invalid_source,
    sink_source,
):
    (tmp_path / filename).write_text(f"\n{valid_source}", encoding="utf-8")
    findings = TreeSitterQualityAnalyzer().analyze(tmp_path)
    finding = next(
        f for f in findings if f.rule_id == "LANG-QUAL-PARAMETERS"
    )
    expected_line = 3 if language == "Go" else 2
    assert finding.file == filename
    assert finding.line == expected_line


@pytest.mark.parametrize(
    ("language", "filename", "valid_source", "invalid_source", "sink_source"),
    LANGUAGE_FIXTURES,
    ids=[fixture[0] for fixture in LANGUAGE_FIXTURES],
)
def test_ast_security_rule_finds_dynamic_execution_calls(
    tmp_path,
    language,
    filename,
    valid_source,
    invalid_source,
    sink_source,
):
    (tmp_path / filename).write_text(sink_source, encoding="utf-8")
    analyzer = (
        VulnerabilityAnalyzer()
        if language == "Python"
        else TreeSitterVulnerabilityAnalyzer()
    )
    findings = analyzer.analyze(tmp_path)
    assert any(f.rule_id == "SEC-CODE-001" for f in findings), language
    finding = next(f for f in findings if f.rule_id == "SEC-CODE-001")
    assert finding.confidence in {"medium", "high"}
    assert finding.file == filename
    assert finding.line == sink_source[:sink_source.index("eval")].count("\n") + 1
    assert "eval" not in (finding.evidence or "")


def test_security_ast_ignores_dynamic_execution_in_comments(tmp_path):
    (tmp_path / "comment.js").write_text(
        '// eval("do not call this")\nconst result = 1;\n',
        encoding="utf-8",
    )
    findings = TreeSitterVulnerabilityAnalyzer().analyze(tmp_path)
    assert not any(f.rule_id == "SEC-CODE-001" for f in findings)


def test_ast_security_detects_interpolated_query_but_not_constant_query(tmp_path):
    source = tmp_path / "db.js"
    source.write_text(
        'db.execute(`SELECT * FROM users WHERE id=${userId}`);\n'
        'db.execute("SELECT * FROM users");\n',
        encoding="utf-8",
    )
    findings = TreeSitterVulnerabilityAnalyzer().analyze(tmp_path)

    sql_findings = [f for f in findings if f.rule_id == "SEC-SQL-001"]
    assert len(sql_findings) == 1
    assert sql_findings[0].confidence == "low"
    assert sql_findings[0].line == 1


def test_ast_security_detects_weak_hash_selection(tmp_path):
    (tmp_path / "crypto.js").write_text(
        'crypto.createHash("md5");\n',
        encoding="utf-8",
    )
    findings = TreeSitterVulnerabilityAnalyzer().analyze(tmp_path)
    assert any(f.rule_id == "SEC-HASH-001" for f in findings)


@pytest.mark.parametrize(
    ("language", "filename"),
    [(fixture[0], fixture[1]) for fixture in LANGUAGE_FIXTURES],
    ids=[fixture[0] for fixture in LANGUAGE_FIXTURES],
)
def test_secrets_are_redacted_for_every_language_extension(
    tmp_path,
    language,
    filename,
):
    secret = "NotARealCredentialValue_7284"
    (tmp_path / filename).write_text(
        f'api_key = "{secret}"\n',
        encoding="utf-8",
    )

    findings = SecretsAnalyzer().analyze(tmp_path)

    assert findings, language
    assert all(secret not in finding.model_dump_json() for finding in findings)


def test_ast_quality_reports_long_and_complex_javascript_functions(tmp_path):
    source = tmp_path / "complex.js"
    branches = "\n".join(f"if (value === {index}) {{ value++; }}" for index in range(16))
    long_body = "\n".join("  value++;" for _ in range(101))
    source.write_text(
        f"function complex(value) {{\n{branches}\n}}\n"
        f"function longFunction(value) {{\n{long_body}\n}}\n",
        encoding="utf-8",
    )

    findings = TreeSitterQualityAnalyzer().analyze(tmp_path)

    assert any(f.rule_id == "LANG-QUAL-COMPLEXITY" for f in findings)
    assert any(f.rule_id == "LANG-QUAL-LENGTH" for f in findings)


def test_parser_skips_binary_and_oversized_files(tmp_path):
    binary = tmp_path / "binary.rs"
    binary.write_bytes(b"fn f() {}\x00invalid")
    large = tmp_path / "large.rs"
    large.write_bytes(b" " * 2_000_001)

    assert TreeSitterQualityAnalyzer().analyze(tmp_path) == []
