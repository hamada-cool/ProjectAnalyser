import json

import pytest

from projectanalyser.analyzers.security import osv_analyzer
from projectanalyser.analyzers.security.osv_analyzer import (
    OsvDependencyAnalyzer,
    OsvLookupError,
)
from projectanalyser.core.orchestrator import analyze_project


class MockResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size=-1):
        return self.payload[:size]


def _advisory_response():
    return {
        "results": [
            {
                "vulns": [
                    {
                        "id": "GHSA-test-1234",
                        "summary": "A test advisory",
                        "modified": "2025-01-02T03:04:05Z",
                        "affected": [
                            {
                                "ranges": [
                                    {"events": [{"introduced": "0"}, {"fixed": "1.2.4"}]}
                                ]
                            }
                        ],
                        "database_specific": {
                            "severity": "HIGH",
                            "cwe_ids": ["CWE-79"],
                        },
                    }
                ]
            }
        ]
    }


def test_collects_only_pinned_versions_from_supported_lockfiles(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.31.0\nflask>=3.0\n", encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "sample"},
                    "node_modules/lodash": {"version": "4.17.21"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text(
        "module example.test/app\nrequire (\n example.test/lib v1.2.3\n)\n",
        encoding="utf-8",
    )

    dependencies = OsvDependencyAnalyzer()._collect_dependencies(tmp_path)

    coordinates = {(dep.ecosystem, dep.name, dep.version) for dep in dependencies}
    assert ("PyPI", "requests", "2.31.0") in coordinates
    assert ("npm", "lodash", "4.17.21") in coordinates
    assert ("Go", "example.test/lib", "v1.2.3") in coordinates
    assert not any(dep.name == "flask" for dep in dependencies)


@pytest.mark.parametrize(
    ("filename", "content", "ecosystem", "package_name", "version"),
    [
        ("requirements-dev.txt", "requests==2.31.0\n", "PyPI", "requests", "2.31.0"),
        (
            "pyproject.toml",
            '[project]\ndependencies = ["requests==2.31.0"]\n',
            "PyPI",
            "requests",
            "2.31.0",
        ),
        (
            "poetry.lock",
            '[[package]]\nname = "requests"\nversion = "2.31.0"\n',
            "PyPI",
            "requests",
            "2.31.0",
        ),
        (
            "Cargo.toml",
            '[dependencies]\nserde = "1.0.0"\n',
            "crates.io",
            "serde",
            "1.0.0",
        ),
        (
            "Cargo.lock",
            '[[package]]\nname = "serde"\nversion = "1.0.0"\n',
            "crates.io",
            "serde",
            "1.0.0",
        ),
        (
            "go.mod",
            "module example.test/app\nrequire example.test/lib v1.2.3\n",
            "Go",
            "example.test/lib",
            "v1.2.3",
        ),
        (
            "go.sum",
            "example.test/lib v1.2.3 h1:checksum\n",
            "Go",
            "example.test/lib",
            "v1.2.3",
        ),
        (
            "Gemfile.lock",
            "GEM\n  specs:\n    nokogiri (1.16.0)\nPLATFORMS\n",
            "RubyGems",
            "nokogiri",
            "1.16.0",
        ),
        (
            "composer.lock",
            json.dumps({"packages": [{"name": "vendor/lib", "version": "1.0.0"}]}),
            "Packagist",
            "vendor/lib",
            "1.0.0",
        ),
        (
            "pom.xml",
            (
                "<project><dependencies><dependency><groupId>org.example</groupId>"
                "<artifactId>demo</artifactId><version>1.0.0</version></dependency>"
                "</dependencies></project>"
            ),
            "Maven",
            "org.example:demo",
            "1.0.0",
        ),
        (
            "packages.lock.json",
            json.dumps(
                {
                    "dependencies": {
                        "net8.0": {
                            "newtonsoft.json": {
                                "type": "Direct",
                                "requested": "1.0.0",
                                "resolved": "1.0.0",
                            }
                        }
                    }
                }
            ),
            "NuGet",
            "newtonsoft.json",
            "1.0.0",
        ),
        (
            "gradle.lockfile",
            "org.example:demo:1.0.0=runtimeClasspath\n",
            "Maven",
            "org.example:demo",
            "1.0.0",
        ),
    ],
)
def test_supported_dependency_formats_extract_exact_coordinates(
    filename,
    content,
    ecosystem,
    package_name,
    version,
):
    dependencies = OsvDependencyAnalyzer()._parse_file(filename.lower(), content, filename)

    assert (ecosystem, package_name, version) in {
        (dependency.ecosystem, dependency.name, dependency.version)
        for dependency in dependencies
    }


def test_maven_parser_rejects_doctype_and_entity_declarations():
    source = (
        '<!DOCTYPE project [<!ENTITY package "demo">]>'
        "<project><dependencies><dependency><groupId>org.example</groupId>"
        "<artifactId>&package;</artifactId><version>1.0.0</version>"
        "</dependency></dependencies></project>"
    )

    assert OsvDependencyAnalyzer()._parse_file("pom.xml", source, "pom.xml") == []


def test_osv_request_uses_only_coordinates_and_reports_verified_advisory(tmp_path, monkeypatch):
    osv_analyzer._cache.clear()
    (tmp_path / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )
    requests = []

    def fake_urlopen(request, timeout):
        requests.append((request, timeout))
        return MockResponse(_advisory_response())

    monkeypatch.setattr(osv_analyzer.urllib.request, "urlopen", fake_urlopen)

    findings = OsvDependencyAnalyzer().analyze(tmp_path)

    assert len(requests) == 1
    request, timeout = requests[0]
    query = json.loads(request.data)
    assert query == {
        "queries": [
            {"package": {"ecosystem": "PyPI", "name": "requests"}, "version": "2.31.0"}
        ]
    }
    assert str(tmp_path).encode() not in request.data
    assert timeout == osv_analyzer.REQUEST_TIMEOUT_SECONDS
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-OSV-001"
    assert findings[0].severity.value == "high"
    assert findings[0].recommendation == "Upgrade to a fixed version: 1.2.4."
    assert findings[0].cwe == "CWE-79"
    assert findings[0].source == "OSV.dev"


def test_osv_memory_cache_avoids_repeating_same_query(tmp_path, monkeypatch):
    osv_analyzer._cache.clear()
    (tmp_path / "requirements.txt").write_text(
        "cache-check-projectanalyser==1.0.0\n", encoding="utf-8"
    )
    calls = []

    def fake_urlopen(request, timeout):
        calls.append(request)
        return MockResponse({"results": [{"vulns": []}]})

    monkeypatch.setattr(osv_analyzer.urllib.request, "urlopen", fake_urlopen)
    analyzer = OsvDependencyAnalyzer()

    assert analyzer.analyze(tmp_path) == []
    assert analyzer.analyze(tmp_path) == []
    assert len(calls) == 1


def test_osv_network_failure_is_an_analyzer_error_not_a_clean_result(tmp_path, monkeypatch):
    osv_analyzer._cache.clear()
    (tmp_path / "requirements.txt").write_text(
        "network-failure-check==1.0.0\n", encoding="utf-8"
    )

    def fail_urlopen(request, timeout):
        raise TimeoutError("offline")

    monkeypatch.setattr(osv_analyzer.urllib.request, "urlopen", fail_urlopen)

    with pytest.raises(OsvLookupError, match="no vulnerability results were assumed"):
        OsvDependencyAnalyzer().analyze(tmp_path)


def test_osv_is_not_registered_or_contacted_by_default(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8"
    )

    def unexpected_network(request, timeout):
        raise AssertionError("ordinary scans must not make network requests")

    monkeypatch.setattr(osv_analyzer.urllib.request, "urlopen", unexpected_network)

    result = analyze_project(tmp_path)

    assert not any(
        status["analyzer"] == "OSV Dependency Vulnerability Analyzer"
        for status in result["analyzer_statuses"]
    )


def test_disabling_osv_rule_prevents_network_lookup(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text(
        "disabled-osv-check==1.0.0\n", encoding="utf-8"
    )

    def unexpected_network(request, timeout):
        raise AssertionError("disabled OSV rules must not make network requests")

    monkeypatch.setattr(osv_analyzer.urllib.request, "urlopen", unexpected_network)

    result = analyze_project(
        tmp_path,
        enable_osv=True,
        disabled_rules=["SEC-OSV-001"],
    )

    assert not any(
        status["analyzer"] == "OSV Dependency Vulnerability Analyzer"
        for status in result["analyzer_statuses"]
    )


def test_explicit_osv_cli_flag_surfaces_network_failure(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from projectanalyser.cli.app import app

    (tmp_path / "requirements.txt").write_text(
        "cli-network-failure-check==1.0.0\n", encoding="utf-8"
    )

    def fail_urlopen(request, timeout):
        raise TimeoutError("offline")

    monkeypatch.setattr(osv_analyzer.urllib.request, "urlopen", fail_urlopen)
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--osv"])

    assert result.exit_code == 2
    assert "OSV lookup failed" in " ".join(result.stdout.split())
