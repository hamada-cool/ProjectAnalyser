import pytest

from projectanalyser.analyzers.security.taint_analyzer import TaintAnalyzer

PYTHON_FLOWS = [
    ("SEC-SQL-001", "query = request.args.get('q')\ncursor.execute(query)\n"),
    ("SEC-XSS-001", "value = request.form.get('name')\nrender_template_string(value)\n"),
    ("SEC-SSRF-001", "url = request.args.get('url')\nrequests.get(url)\n"),
    ("SEC-PATH-001", "path = request.args.get('path')\nopen(path)\n"),
    (
        "SEC-PATH-001",
        "path = Path(request.args.get('path'))\npath.read_text()\n",
    ),
    ("SEC-CMD-001", "command = request.args.get('cmd')\nsubprocess.run(command, shell=True)\n"),
]
JAVASCRIPT_FLOWS = [
    ("SEC-SQL-001", "const value = req.query.value; db.query(value);\n"),
    ("SEC-XSS-001", "const value = req.body.value; res.send(value);\n"),
    ("SEC-SSRF-001", "const value = req.query.url; fetch(value);\n"),
    ("SEC-PATH-001", "const value = req.params.path; fs.readFile(value, callback);\n"),
    ("SEC-CMD-001", "const value = req.body.command; exec(value);\n"),
]


@pytest.mark.parametrize(("rule_id", "source"), PYTHON_FLOWS)
def test_python_taint_flows_reach_expected_sinks(tmp_path, rule_id, source):
    (tmp_path / "app.py").write_text(source, encoding="utf-8")

    findings = TaintAnalyzer().analyze(tmp_path)

    matches = [finding for finding in findings if finding.rule_id == rule_id]
    assert len(matches) == 1
    assert matches[0].confidence == "medium"
    assert matches[0].line == 2
    assert "source text omitted" in matches[0].evidence


@pytest.mark.parametrize(("rule_id", "source"), JAVASCRIPT_FLOWS)
@pytest.mark.parametrize(("filename",), [("app.js",), ("app.ts",)])
def test_js_and_ts_taint_flows_reach_expected_sinks(tmp_path, rule_id, source, filename):
    (tmp_path / filename).write_text(source, encoding="utf-8")

    findings = TaintAnalyzer().analyze(tmp_path)

    matches = [finding for finding in findings if finding.rule_id == rule_id]
    assert len(matches) == 1
    assert matches[0].confidence == "medium"
    assert matches[0].line == 1


@pytest.mark.parametrize(
    "source",
    [
        "cursor.execute('SELECT * FROM users WHERE id = ?', (request.args.get('id'),))\n",
        "requests.get('https://example.test/resource')\n",
        "open('/tmp/fixed-name')\n",
        "render_template('page.html', name=request.args.get('name'))\n",
        "render_template_string(html.escape(request.args.get('name')))\n",
        "subprocess.run(['tool', request.args.get('value')])\n",
        (
            "def source(request):\n return request.args.get('id')\n"
            "def sink(value):\n cursor.execute(value)\n"
        ),
    ],
)
def test_python_taint_analyzer_ignores_parameterized_or_non_sink_flows(tmp_path, source):
    (tmp_path / "safe.py").write_text(source, encoding="utf-8")

    assert TaintAnalyzer().analyze(tmp_path) == []


@pytest.mark.parametrize(
    "source",
    [
        'db.query("SELECT * FROM users WHERE id = ?", [req.query.id]);\n',
        'res.send(escapeHtml(req.body.value));\n',
        'fetch("https://example.test");\n',
        'fs.readFile("/tmp/fixed-name", callback);\n',
        'spawn("tool", [req.body.value]);\n',
    ],
)
def test_javascript_taint_analyzer_ignores_safe_or_non_tainted_flows(tmp_path, source):
    (tmp_path / "safe.js").write_text(source, encoding="utf-8")

    assert TaintAnalyzer().analyze(tmp_path) == []


def test_python_taint_flows_through_same_file_helper_calls(tmp_path):
    source = (
        "def execute_query(query):\n"
        "    cursor.execute(query)\n"
        "def relay(value):\n"
        "    execute_query(value)\n"
        "def route(request):\n"
        "    value = request.args.get('id')\n"
        "    relay(value)\n"
    )
    (tmp_path / "app.py").write_text(source, encoding="utf-8")

    findings = TaintAnalyzer().analyze(tmp_path)

    sql_findings = [finding for finding in findings if finding.rule_id == "SEC-SQL-001"]
    assert len(sql_findings) == 1
    assert sql_findings[0].file == "app.py"
    assert sql_findings[0].line == 2
    assert "same file" in sql_findings[0].description


def test_python_taint_does_not_mark_helper_called_with_constant_input(tmp_path):
    source = (
        "def execute_query(query):\n"
        "    cursor.execute(query)\n"
        "def route():\n"
        "    execute_query('SELECT 1')\n"
    )
    (tmp_path / "safe.py").write_text(source, encoding="utf-8")

    assert TaintAnalyzer().analyze(tmp_path) == []


def test_python_taint_flows_through_keyword_argument_to_local_helper(tmp_path):
    source = (
        "def execute_query(query):\n"
        "    cursor.execute(query)\n"
        "def route(request):\n"
        "    value = request.args.get('id')\n"
        "    execute_query(query=value)\n"
    )
    (tmp_path / "app.py").write_text(source, encoding="utf-8")

    findings = TaintAnalyzer().analyze(tmp_path)

    assert sum(f.rule_id == "SEC-SQL-001" for f in findings) == 1


def test_python_taint_does_not_misassign_varargs_to_keyword_only_parameter(
    tmp_path,
):
    source = (
        "def execute_query(*values, query):\n"
        "    cursor.execute(query)\n"
        "def route(request):\n"
        "    value = request.args.get('id')\n"
        "    execute_query(value, query='SELECT 1')\n"
    )
    (tmp_path / "safe.py").write_text(source, encoding="utf-8")

    assert TaintAnalyzer().analyze(tmp_path) == []


def test_python_taint_skips_unknown_starred_argument_positions(tmp_path):
    source = (
        "def execute_query(*values, query):\n"
        "    cursor.execute(query)\n"
        "def route(request):\n"
        "    values = [request.args.get('id')]\n"
        "    execute_query(*values, query='SELECT 1')\n"
    )
    (tmp_path / "safe.py").write_text(source, encoding="utf-8")

    assert TaintAnalyzer().analyze(tmp_path) == []


@pytest.mark.parametrize("filename", ("app.js", "app.ts"))
def test_js_and_ts_taint_flows_through_same_file_helper_calls(
    tmp_path,
    filename,
):
    source = (
        "function executeQuery(query) { db.query(query); }\n"
        "function relay(value) { executeQuery(value); }\n"
        "function route(req) { const value = req.query.id; relay(value); }\n"
    )
    (tmp_path / filename).write_text(source, encoding="utf-8")

    findings = TaintAnalyzer().analyze(tmp_path)

    sql_findings = [finding for finding in findings if finding.rule_id == "SEC-SQL-001"]
    assert len(sql_findings) == 1
    assert sql_findings[0].file == filename
    assert sql_findings[0].line == 1


@pytest.mark.parametrize("filename", ("app.js", "app.ts"))
def test_js_and_ts_taint_does_not_mark_helper_called_with_constant(
    tmp_path,
    filename,
):
    source = (
        "function executeQuery(query) { db.query(query); }\n"
        'function route() { executeQuery("SELECT 1"); }\n'
    )
    (tmp_path / filename).write_text(source, encoding="utf-8")

    assert TaintAnalyzer().analyze(tmp_path) == []


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        (
            "app.js",
            (
                "const runQuery = (query) => db.query(query);\n"
                "function route(req) { const value = req.query.id; runQuery(value); }\n"
            ),
        ),
        (
            "app.ts",
            (
                "const runQuery = (query: string) => db.query(query);\n"
                "function route(req: any) { const value = req.query.id; runQuery(value); }\n"
            ),
        ),
    ],
)
def test_js_and_ts_taint_flows_into_top_level_arrow_helpers(
    tmp_path,
    filename,
    source,
):
    (tmp_path / filename).write_text(source, encoding="utf-8")

    findings = TaintAnalyzer().analyze(tmp_path)

    assert sum(f.rule_id == "SEC-SQL-001" for f in findings) == 1
