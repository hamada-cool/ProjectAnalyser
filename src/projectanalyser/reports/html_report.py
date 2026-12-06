"""Standalone HTML report generation."""

import html
from pathlib import Path

from projectanalyser.reports.json_report import build_report


def write_html_report(result: dict, output_path: Path) -> Path:
    report = build_report(result)
    findings = report["findings"]
    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            f"<td>{html.escape(finding['severity'])}</td>"
            f"<td>{html.escape(finding['rule_id'])}</td>"
            f"<td>{html.escape(finding['file'])}</td>"
            f"<td>{html.escape(str(finding.get('line') or '-'))}</td>"
            f"<td>{html.escape(finding['title'])}</td>"
            f"<td>{html.escape(finding['recommendation'])}</td>"
            "</tr>"
        )

    project = report["project"]
    summary = report["summary"]
    analyzer_status = "".join(
        f"<li>{html.escape(analyzer['analyzer'])}: "
        f"{html.escape(analyzer['status'])}</li>"
        for analyzer in report.get("analyzers", [])
    )
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProjectAnalyser Report - {html.escape(project['name'])}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #172033; }}
.summary {{ display: flex; gap: 1rem; flex-wrap: wrap; }}
.card {{ border: 1px solid #ddd; border-radius: 8px; padding: 1rem; min-width: 10rem; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1.5rem; }}
th, td {{ border: 1px solid #ddd; padding: .55rem; text-align: left; vertical-align: top; }}
th {{ background: #f4f6f8; }} .critical {{ color: #a40000; }}
</style></head><body>
<h1>ProjectAnalyser Report</h1>
<p><strong>Project:</strong> {html.escape(project['name'])}</p>
<div class="summary">
<div class="card"><strong>{project['total_files']}</strong><br>Files</div>
<div class="card"><strong>{summary['total_findings']}</strong><br>Findings</div>
<div class="card"><strong>{html.escape(', '.join(project['languages']) or 'None')}</strong><br>Languages</div>
</div>
<h2>Analyzer status</h2><ul>{analyzer_status or '<li>No analyzers selected</li>'}</ul>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Rule</th><th>File</th><th>Line</th><th>Issue</th><th>Recommendation</th></tr></thead>
<tbody>{''.join(rows) if rows else '<tr><td colspan="6">No issues found</td></tr>'}</tbody></table>
</body></html>"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path
