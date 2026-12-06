from projectanalyser.core.orchestrator import analyze_project, deduplicate_findings
from projectanalyser.findings.models import Finding, Severity


def _finding(
    *,
    rule_id="SEC-SQL-001",
    file="app.py",
    line=2,
    column=None,
    confidence="low",
    evidence="<finding>",
    source="legacy analyzer",
):
    return Finding(
        rule_id=rule_id,
        title="Potential issue",
        category="security",
        severity=Severity.HIGH,
        confidence=confidence,
        file=file,
        line=line,
        column=column,
        description="A potential issue was detected.",
        recommendation="Review the data flow.",
        source=source,
        evidence=evidence,
    )


def test_deduplication_prefers_taint_evidence_over_pattern_only_match():
    pattern = _finding()
    taint = _finding(
        column=8,
        confidence="medium",
        evidence="<untrusted source-to-sink flow>",
        source="Same-file Taint Analyzer",
    )

    findings = deduplicate_findings([pattern, taint])

    assert findings == [taint]


def test_deduplication_keeps_distinct_osv_advisories_without_source_lines():
    first = _finding(
        rule_id="SEC-OSV-001",
        file="package-lock.json",
        line=None,
        evidence="<OSV advisory GHSA-one>",
        source="OSV.dev",
    )
    second = _finding(
        rule_id="SEC-OSV-001",
        file="package-lock.json",
        line=None,
        evidence="<OSV advisory GHSA-two>",
        source="OSV.dev",
    )

    assert deduplicate_findings([first, second, first]) == [first, second]


def test_project_scan_merges_legacy_sql_pattern_with_taint_finding(tmp_path):
    (tmp_path / "app.py").write_text(
        "def route(request):\n"
        "    value = request.args.get('id')\n"
        '    cursor.execute(f"SELECT * FROM users WHERE id={value}")\n',
        encoding="utf-8",
    )

    result = analyze_project(tmp_path)

    sql_findings = [
        finding for finding in result["findings"] if finding.rule_id == "SEC-SQL-001"
    ]
    assert len(sql_findings) == 1
    assert sql_findings[0].source == "Same-file Taint Analyzer"
