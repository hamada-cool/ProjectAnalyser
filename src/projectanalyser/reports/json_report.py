"""Machine-readable JSON report generation."""

import json
from collections import Counter
from pathlib import Path

from projectanalyser.findings.models import Finding


def build_report(result: dict) -> dict:
    findings: list[Finding] = result["findings"]
    return {
        "project": {
            "path": result["path"],
            "name": result["metadata"]["name"],
            "version": result["metadata"]["version"],
            "frameworks": result["frameworks"],
            "languages": result["languages"],
            "total_files": result["total_files"],
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": dict(Counter(finding.severity.value for finding in findings)),
            "by_category": dict(Counter(finding.category for finding in findings)),
        },
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "analyzers": result.get("analyzer_statuses", []),
    }


def write_json_report(result: dict, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(build_report(result), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return output_path
