from collections import defaultdict

from projectanalyser.analyzers.parse_service import (
    ParseResult,
    ParseService,
    parse_service_context,
)
from projectanalyser.analyzers.python.analyzer import PythonAnalyzer
from projectanalyser.analyzers.quality.generic_analyzer import (
    GenericQualityAnalyzer,
)
from projectanalyser.analyzers.quality.tree_sitter_analyzer import (
    TreeSitterQualityAnalyzer,
)
from projectanalyser.analyzers.security.taint_analyzer import TaintAnalyzer
from projectanalyser.analyzers.security.tree_sitter_vulnerability_analyzer import (
    TreeSitterVulnerabilityAnalyzer,
)
from projectanalyser.analyzers.security.vulnerability_analyzer import (
    VulnerabilityAnalyzer,
)
from projectanalyser.core.orchestrator import analyze_project


def test_parse_service_caches_one_parse_result_per_file(tmp_path):
    source = tmp_path / "main.js"
    source.write_text("const value = 1;\n", encoding="utf-8")
    service = ParseService(tmp_path)

    first = service.parse_file(source, "JavaScript")
    second = service.parse_file(source, "JavaScript")

    assert first is second
    assert first.language == "JavaScript"
    assert first.parser == "Tree-sitter language pack"
    assert first.status == "parsed"
    assert service.parse_count == 1
    assert service.cache_hits == 1


def test_parse_service_normalizes_syntax_errors_and_python_ast(tmp_path):
    python_source = tmp_path / "broken.py"
    python_source.write_text("value = 1\nif:\n", encoding="utf-8")
    javascript_source = tmp_path / "broken.js"
    javascript_source.write_text("const value = ;\n", encoding="utf-8")
    service = ParseService(tmp_path)

    python_result = service.parse_file(python_source)
    javascript_result = service.parse_file(javascript_source)

    assert python_result.parser == "Python AST"
    assert python_result.tree is None
    assert python_result.syntax_errors[0].node_type == "SyntaxError"
    assert (python_result.syntax_errors[0].line, python_result.syntax_errors[0].column) == (2, 3)
    assert javascript_result.parser == "Tree-sitter language pack"
    assert javascript_result.syntax_errors
    assert all(
        issue.line >= 1 and issue.column >= 1
        for issue in javascript_result.syntax_errors
    )
    assert service.parse_count == 2


def test_python_ast_accepts_utf8_bom(tmp_path):
    source = tmp_path / "bom.py"
    source.write_bytes(b"\xef\xbb\xbfvalue = 1\n")

    result = ParseService(tmp_path).parse_file(source)

    assert result.status == "parsed"
    assert result.syntax_errors == ()


def test_parse_service_skips_binary_and_oversized_sources(tmp_path):
    binary = tmp_path / "binary.js"
    binary.write_bytes(b"const value = 1;\x00")
    invalid_encoding = tmp_path / "invalid_encoding.js"
    invalid_encoding.write_bytes(b"const value = '\xff';")
    oversized = tmp_path / "large.rs"
    oversized.write_bytes(b" " * 2_000_001)
    service = ParseService(tmp_path)

    binary_result = service.parse_file(binary)
    encoding_result = service.parse_file(invalid_encoding)
    large_result = service.parse_file(oversized)

    assert binary_result.status == "skipped"
    assert binary_result.error == "binary file"
    assert encoding_result.status == "skipped"
    assert encoding_result.error == "invalid UTF-8"
    assert large_result.status == "skipped"
    assert large_result.error == "file exceeds parser size limit"
    assert service.parse_count == 0


def test_orchestrator_reuses_parse_results_across_analyzers(tmp_path, monkeypatch):
    (tmp_path / "main.py").write_text("value = input()\n", encoding="utf-8")
    (tmp_path / "main.js").write_text(
        "const value = req.query.value;\n"
        "db.query(`SELECT ${value}`);\n",
        encoding="utf-8",
    )
    service = ParseService(tmp_path)
    consumed_results = defaultdict(set)
    analyzer_types = (
        PythonAnalyzer,
        GenericQualityAnalyzer,
        VulnerabilityAnalyzer,
        TreeSitterQualityAnalyzer,
        TreeSitterVulnerabilityAnalyzer,
        TaintAnalyzer,
    )
    for analyzer_type in analyzer_types:
        original = analyzer_type.analyze_parse_result

        def capture(self, parsed, analyze=original):
            consumed_results[parsed.path.name].add(id(parsed))
            return analyze(self, parsed)

        monkeypatch.setattr(analyzer_type, "analyze_parse_result", capture)

    with parse_service_context(service):
        result = analyze_project(tmp_path)

    assert service.parse_count == 2
    assert consumed_results["main.py"]
    assert consumed_results["main.js"]
    assert all(len(identities) == 1 for identities in consumed_results.values())
    assert service.cached_file_count == 0
    assert any(finding.rule_id == "SEC-SQL-001" for finding in result["findings"])


def test_orchestrator_uses_shared_syntax_diagnostics(tmp_path):
    (tmp_path / "broken.py").write_text("value = 1\nif:\n", encoding="utf-8")
    (tmp_path / "broken.js").write_text("const value = ;\n", encoding="utf-8")
    service = ParseService(tmp_path)

    with parse_service_context(service):
        result = analyze_project(tmp_path)

    syntax_findings = [
        finding
        for finding in result["findings"]
        if finding.rule_id == "LANG-SYN-001"
    ]
    assert {finding.file for finding in syntax_findings} == {
        "broken.py",
        "broken.js",
    }
    assert next(finding for finding in syntax_findings if finding.file == "broken.py").line == 2
    assert service.parse_count == 2


def test_orchestrator_reports_source_read_failures(tmp_path, monkeypatch):
    source = tmp_path / "unavailable.js"
    source.write_text("const value = 1;\n", encoding="utf-8")
    service = ParseService(tmp_path)
    failed_result = ParseResult(
        path=source,
        relative_path=source.name,
        language="JavaScript",
        parser="Tree-sitter language pack",
        parser_version="unknown",
        source=b"",
        tree=None,
        status="error",
        error="PermissionError",
    )
    monkeypatch.setattr(service, "parse_file", lambda *args: failed_result)

    with parse_service_context(service):
        result = analyze_project(tmp_path)

    statuses = {
        item["analyzer"]: item["status"]
        for item in result["analyzer_statuses"]
    }
    assert statuses["Tree-sitter Multi-language Quality Analyzer"] == "error"
    assert statuses["Tree-sitter Multi-language Security Analyzer"] == "error"


def test_python_ast_quality_remains_available_in_orchestrated_scans(tmp_path):
    nested_body = "\n".join(
        f"{'    ' * depth}if condition:"
        for depth in range(1, 7)
    )
    (tmp_path / "nested.py").write_text(
        f"def nested():\n{nested_body}\n{'    ' * 7}return True\n",
        encoding="utf-8",
    )

    result = analyze_project(tmp_path, quality_only=True)

    assert any(
        finding.rule_id == "LANG-QUAL-NESTING"
        for finding in result["findings"]
    )
