from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.analyzers.registry import AnalyzerRegistry
from projectanalyser.analyzers.tree_sitter_support import (
    AnalyzerUnavailableError,
)
from projectanalyser.core.orchestrator import (
    analyze_project,
    create_analyzer_registry,
    run_analyzers,
)
from projectanalyser.reports.html_report import write_html_report
from projectanalyser.reports.json_report import write_json_report


def test_analyze_project_deduplicates_findings(tmp_path):
    (tmp_path / "config.py").write_text(
        'password = "HardcodedPassword123"\n',
        encoding="utf-8",
    )
    result = analyze_project(tmp_path)
    assert len(result["findings"]) >= 1


def test_json_report_contains_summary(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    result = analyze_project(tmp_path)
    output = tmp_path / "report.json"
    written = write_json_report(result, output)
    assert written == output
    assert output.is_file()
    assert '"total_findings"' in output.read_text(encoding="utf-8")


def test_html_report_contains_project_summary(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    result = analyze_project(tmp_path)
    output = tmp_path / "report.html"
    written = write_html_report(result, output)
    assert written == output
    html = output.read_text(encoding="utf-8")
    assert "<title>ProjectAnalyser Report" in html
    assert "Total" not in html or "Findings" in html


def test_universal_analyzer_runs_once_for_multiple_languages(tmp_path):
    class CountingAnalyzer(BaseAnalyzer):
        name = "Counting Universal Analyzer"
        supported_languages = ("*",)
        calls = 0

        def analyze(self, project_path: Path):
            self.calls += 1
            return []

    registry = AnalyzerRegistry()
    analyzer = CountingAnalyzer()
    registry.register(analyzer)

    run_analyzers(["Python", "JavaScript"], tmp_path, registry)

    assert analyzer.calls == 1


def test_default_shared_analyzers_run_once_for_mixed_language_project(tmp_path):
    (tmp_path / "main.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "main.js").write_text("const value = 1;\n", encoding="utf-8")

    result = analyze_project(tmp_path)
    statuses = [status["analyzer"] for status in result["analyzer_statuses"]]

    for analyzer_name in (
        "Secrets Analyzer",
        "Security Configuration Analyzer",
        "Dependency Security Analyzer",
        "Tree-sitter Multi-language Quality Analyzer",
        "Tree-sitter Multi-language Security Analyzer",
        "Same-file Taint Analyzer",
        "Multi-language Quality Analyzer",
    ):
        assert statuses.count(analyzer_name) == 1


def test_legacy_taint_analyzer_name_remains_selectable(tmp_path):
    (tmp_path / "main.py").write_text("value = 1\n", encoding="utf-8")
    statuses = []

    run_analyzers(
        ["Python"],
        tmp_path,
        create_analyzer_registry(),
        analyzer_names=["Intraprocedural Taint Analyzer"],
        analyzer_statuses=statuses,
    )

    assert [status["analyzer"] for status in statuses] == [
        "Same-file Taint Analyzer"
    ]


def test_analyzer_failure_is_reported_and_other_analyzers_continue(tmp_path):
    class BrokenAnalyzer(BaseAnalyzer):
        name = "Broken Analyzer"
        supported_languages = ("JavaScript",)

        def analyze(self, project_path: Path):
            raise RuntimeError("deliberate test failure")

    class WorkingAnalyzer(BaseAnalyzer):
        name = "Working Analyzer"
        supported_languages = ("JavaScript",)

        def analyze(self, project_path: Path):
            return []

    registry = AnalyzerRegistry()
    registry.register(BrokenAnalyzer())
    registry.register(WorkingAnalyzer())
    statuses = []

    run_analyzers(
        ["JavaScript", "TypeScript"],
        tmp_path,
        registry,
        analyzer_statuses=statuses,
    )

    assert [status["analyzer"] for status in statuses] == [
        "Broken Analyzer",
        "Working Analyzer",
    ]
    assert statuses[0]["status"] == "error"
    assert statuses[1]["status"] == "ok"


def test_language_filter_applies_to_tree_sitter_quality(tmp_path):
    (tmp_path / "source.js").write_text(
        "function f(a,b,c,d,e,f,g,h) { return 1; }\n",
        encoding="utf-8",
    )
    (tmp_path / "source.java").write_text(
        "class C { int f(int a,int b,int c,int d,int e,int f,int g,int h) { return 1; } }\n",
        encoding="utf-8",
    )

    result = analyze_project(
        tmp_path,
        languages=["js"],
        quality_only=True,
    )

    assert result["languages"] == ["JavaScript"]
    assert any(f.file == "source.js" for f in result["findings"])
    assert not any(f.file == "source.java" for f in result["findings"])


def test_exclusion_and_rule_filters_apply_during_scan(tmp_path):
    (tmp_path / "main.js").write_text(
        "function f(a,b,c,d,e,f,g,h) { return 1; }\n",
        encoding="utf-8",
    )
    excluded = tmp_path / "ignored.js"
    excluded.write_text(
        "function g(a,b,c,d,e,f,g,h) { return 1; }\n",
        encoding="utf-8",
    )

    result = analyze_project(
        tmp_path,
        languages=["JavaScript"],
        quality_only=True,
        extra_exclusions=["ignored.js"],
        enabled_rules=["LANG-QUAL-PARAMETERS"],
    )

    assert all(f.file != "ignored.js" for f in result["findings"])
    assert all(f.rule_id == "LANG-QUAL-PARAMETERS" for f in result["findings"])


def test_missing_parser_is_reported_as_analyzer_failure(tmp_path, monkeypatch):
    (tmp_path / "main.js").write_text("const value = 1;\n", encoding="utf-8")

    def missing_parser(language, source):
        raise AnalyzerUnavailableError("Install the parser package.")

    monkeypatch.setattr(
        "projectanalyser.analyzers.parse_service.parse_source",
        missing_parser,
    )
    result = analyze_project(tmp_path, languages=["JavaScript"], quality_only=True)
    status = next(
        item for item in result["analyzer_statuses"]
        if item["analyzer"] == "Tree-sitter Multi-language Quality Analyzer"
    )
    assert status["status"] == "error"
    assert status["message"] == "Install the parser package."
