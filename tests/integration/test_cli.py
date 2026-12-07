import json
import re

from typer.testing import CliRunner

from projectanalyser.cli.app import app

runner = CliRunner()


def test_version_command():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "ProjectAnalyser v" in result.stdout


def test_scan_json_and_html_reports(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    json_output = tmp_path / "report.json"
    html_output = tmp_path / "report.html"

    result = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--json",
            str(json_output),
            "--html",
            str(html_output),
        ],
    )

    assert result.exit_code == 0
    assert json_output.is_file()
    assert html_output.is_file()


def test_secret_value_is_redacted_in_terminal_and_reports(tmp_path):
    secret = "redact-this-secret-value-9283"
    (tmp_path / "settings.py").write_text(
        f'password = "{secret}"\n',
        encoding="utf-8",
    )
    json_output = tmp_path / "report.json"
    html_output = tmp_path / "report.html"

    result = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--security-only",
            "--json",
            str(json_output),
            "--html",
            str(html_output),
        ],
    )

    assert result.exit_code == 0
    assert secret not in result.stdout
    assert secret not in json_output.read_text(encoding="utf-8")
    assert secret not in html_output.read_text(encoding="utf-8")


def test_scan_accepts_language_exclusion_and_rule_options(tmp_path):
    (tmp_path / "source.js").write_text(
        "function f(a,b,c,d,e,f,g,h) { return 1; }\n",
        encoding="utf-8",
    )
    (tmp_path / "ignored.js").write_text(
        "function g(a,b,c,d,e,f,g,h) { return 1; }\n",
        encoding="utf-8",
    )
    output = tmp_path / "scan.json"

    result = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--language",
            "JavaScript",
            "--quality-only",
            "--exclude",
            "ignored.js",
            "--enable-rule",
            "LANG-QUAL-PARAMETERS",
            "--json",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.stdout
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["project"]["languages"] == ["JavaScript"]
    assert [finding["file"] for finding in data["findings"]] == ["source.js"]


def test_scan_exclude_accepts_windows_separators(tmp_path):
    generated = tmp_path / "generated"
    generated.mkdir()
    (generated / "settings.py").write_text(
        'password = "NotARealCredentialValue_7284"\n',
        encoding="utf-8",
    )
    output = tmp_path / "scan.json"

    result = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--security-only",
            "--exclude",
            "generated\\**",
            "--json",
            str(output),
        ],
    )

    assert result.exit_code == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert all(finding["file"] != "generated/settings.py" for finding in data["findings"])


def test_scan_rejects_conflicting_modes(tmp_path):
    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--quality-only", "--security-only"],
    )
    assert result.exit_code == 2
    assert "cannot be combined" in result.stdout


def test_scan_help_exposes_analysis_controls():
    result = runner.invoke(app, ["scan", "--help"], color=False)

    assert result.exit_code == 0

    output = re.sub(
        r"\x1b\[[0-?]*[ -/]*[@-~]",
        "",
        result.output,
    )

    for option in (
        "--language",
        "--security-only",
        "--quality-only",
        "--exclude",
        "--enable-rule",
        "--disable-rule",
        "--config",
        "--osv",
    ):
        assert option in output

def test_scanner_never_executes_project_source(tmp_path):
    marker = tmp_path / "executed.txt"
    source = tmp_path / "main.py"
    source.write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('executed')\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["scan", str(tmp_path), "--quality-only"])

    assert result.exit_code == 0
    assert not marker.exists()


def test_cli_returns_failure_when_analyzer_crashes(tmp_path, monkeypatch):
    (tmp_path / "main.js").write_text("const value = 1;\n", encoding="utf-8")

    def fail_parser(language, source):
        raise RuntimeError("test parser failure")

    monkeypatch.setattr(
        "projectanalyser.analyzers.parse_service.parse_source",
        fail_parser,
    )
    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--language", "JavaScript", "--quality-only"],
    )

    assert result.exit_code == 2
    assert "Analyzer failed" in result.stdout
