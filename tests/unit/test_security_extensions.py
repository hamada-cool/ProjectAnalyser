from projectanalyser.analyzers.security.configuration_analyzer import (
    ConfigurationAnalyzer,
)
from projectanalyser.analyzers.security.dependency_analyzer import (
    DependencyAnalyzer,
)
from projectanalyser.analyzers.security.vulnerability_analyzer import (
    VulnerabilityAnalyzer,
)


def test_detect_dynamic_execution(tmp_path):
    (tmp_path / "app.py").write_text(
        "payload = input()\nexec(payload)\n",
        encoding="utf-8",
    )
    findings = VulnerabilityAnalyzer().analyze(tmp_path)
    assert any(f.rule_id == "SEC-CODE-001" for f in findings)


def test_detect_weak_hash(tmp_path):
    (tmp_path / "crypto.py").write_text(
        "import hashlib\nhashlib.md5(b'data')\n",
        encoding="utf-8",
    )
    findings = VulnerabilityAnalyzer().analyze(tmp_path)
    assert any(f.rule_id == "SEC-HASH-001" for f in findings)


def test_avoid_dynamic_execution_false_positive_in_comment(tmp_path):
    (tmp_path / "app.py").write_text(
        "# eval is avoided in this implementation\nvalue = 1\n",
        encoding="utf-8",
    )
    findings = VulnerabilityAnalyzer().analyze(tmp_path)
    assert not any(f.rule_id == "SEC-CODE-001" for f in findings)


def test_detect_docker_root(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12\nUSER root\n",
        encoding="utf-8",
    )
    findings = ConfigurationAnalyzer().analyze(tmp_path)
    assert any(f.rule_id == "SEC-CFG-002" for f in findings)


def test_detect_kubernetes_privilege_escalation(tmp_path):
    (tmp_path / "deployment.yaml").write_text(
        "allowPrivilegeEscalation: true\n",
        encoding="utf-8",
    )
    findings = ConfigurationAnalyzer().analyze(tmp_path)
    assert any(f.rule_id == "SEC-CFG-005" for f in findings)


def test_detect_unpinned_requirements(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests\nflask==3.0.0\n",
        encoding="utf-8",
    )
    findings = DependencyAnalyzer().analyze(tmp_path)
    assert any(f.rule_id == "SEC-DEP-001" for f in findings)


def test_dependency_analyzer_does_not_make_network_requests(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"demo": "1.2.3"}}',
        encoding="utf-8",
    )
    findings = DependencyAnalyzer().analyze(tmp_path)
    assert findings == []
