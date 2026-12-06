from pathlib import Path

import pytest

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.analyzers.registry import AnalyzerRegistry


class MockPythonAnalyzer(BaseAnalyzer):
    name = "Python Analyzer"
    supported_languages = ("Python",)

    def analyze(self, project_path: Path):
        return []


class MockJavaScriptAnalyzer(BaseAnalyzer):
    name = "JavaScript Analyzer"
    supported_languages = ("JavaScript",)

    def analyze(self, project_path: Path):
        return []


def test_register_analyzer():
    registry = AnalyzerRegistry()
    analyzer = MockPythonAnalyzer()

    registry.register(analyzer)

    assert len(registry.get_all()) == 1


def test_get_analyzers_by_language():
    registry = AnalyzerRegistry()
    python_analyzer = MockPythonAnalyzer()
    javascript_analyzer = MockJavaScriptAnalyzer()

    registry.register(python_analyzer)
    registry.register(javascript_analyzer)

    result = registry.get_analyzers("Python")

    assert len(result) == 1
    assert result[0] is python_analyzer


def test_get_analyzers_returns_empty_for_unsupported_language():
    registry = AnalyzerRegistry()

    result = registry.get_analyzers("Rust")

    assert result == []


def test_get_all_returns_copy():
    registry = AnalyzerRegistry()
    registry.register(MockPythonAnalyzer())

    analyzers = registry.get_all()
    analyzers.clear()

    assert len(registry.get_all()) == 1

def test_register_rejects_invalid_analyzer():
    registry = AnalyzerRegistry()

    with pytest.raises(TypeError):
        registry.register("not an analyzer")
def test_register_rejects_duplicate_analyzer():
    registry = AnalyzerRegistry()

    registry.register(MockPythonAnalyzer())

    with pytest.raises(ValueError):
        registry.register(MockPythonAnalyzer())