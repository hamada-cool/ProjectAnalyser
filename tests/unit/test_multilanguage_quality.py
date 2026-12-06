"""Behavioral quality-rule coverage for the supported Tree-sitter grammars."""

import json

import pytest

from projectanalyser.analyzers.parse_service import ParseService
from projectanalyser.analyzers.python.ast_analyzer import analyze_python_ast
from projectanalyser.analyzers.quality.adapters import DEFAULT_ADAPTER_REGISTRY
from projectanalyser.analyzers.quality.tree_sitter_analyzer import (
    FUNCTION_NODES,
    TreeSitterQualityAnalyzer,
)
from projectanalyser.analyzers.tree_sitter_support import (
    parse_source,
    walk_named,
)
from projectanalyser.core.orchestrator import analyze_project

LANGUAGE_EXTENSIONS = {
    "Python": ".py",
    "JavaScript": ".js",
    "TypeScript": ".ts",
    "Java": ".java",
    "PHP": ".php",
    "Go": ".go",
    "C": ".c",
    "C++": ".cpp",
    "C#": ".cs",
    "Rust": ".rs",
    "Ruby": ".rb",
    "Kotlin": ".kt",
    "Swift": ".swift",
    "Dart": ".dart",
}

CLASS_CALL_SAMPLES = {
    "Python": (
        "class C:\n    def m(self, p0, p1, p2, p3, p4, p5, p6):\n        target()\n",
        "class_definition",
        "call",
    ),
    "JavaScript": (
        "class C { m(p0,p1,p2,p3,p4,p5,p6,p7) { target(); } }\n",
        "class_declaration",
        "call_expression",
    ),
    "TypeScript": (
        "class C { m(p0:number,p1:number,p2:number,p3:number,p4:number,p5:number,p6:number,p7:number) { target(); } }\n",
        "class_declaration",
        "call_expression",
    ),
    "Java": (
        "class C { void m(int p0,int p1,int p2,int p3,int p4,int p5,int p6,int p7) { target(); } }\n",
        "class_declaration",
        "method_invocation",
    ),
    "PHP": (
        "<?php class C { function m($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7) { target(); } }\n",
        "class_declaration",
        "function_call_expression",
    ),
    "Go": (
        "package p\ntype C struct { x int }\nfunc (c C) m(p0 int,p1 int,p2 int,p3 int,p4 int,p5 int,p6 int,p7 int) { target() }\n",
        "type_declaration",
        "call_expression",
    ),
    "C": (
        "struct C { int x; }; void m(int p0,int p1,int p2,int p3,int p4,int p5,int p6,int p7) { target(); }\n",
        "struct_specifier",
        "call_expression",
    ),
    "C++": (
        "class C { public: void m(int p0,int p1,int p2,int p3,int p4,int p5,int p6,int p7) { target(); } };\n",
        "class_specifier",
        "call_expression",
    ),
    "C#": (
        "class C { void M(int p0,int p1,int p2,int p3,int p4,int p5,int p6,int p7) { Target(); } }\n",
        "class_declaration",
        "invocation_expression",
    ),
    "Rust": (
        "struct C { x: i32 }\nimpl C { fn m(&self,p0:i32,p1:i32,p2:i32,p3:i32,p4:i32,p5:i32,p6:i32) { target(); } }\n",
        "struct_item",
        "call_expression",
    ),
    "Ruby": (
        "class C\n  def m(p0,p1,p2,p3,p4,p5,p6,p7)\n    target()\n  end\nend\n",
        "class",
        "call",
    ),
    "Kotlin": (
        "class C {\n fun m(p0:Int,p1:Int,p2:Int,p3:Int,p4:Int,p5:Int,p6:Int,p7:Int) {\n target()\n }\n}\n",
        "class_declaration",
        "call_expression",
    ),
    "Swift": (
        "class C { func m(p0:Int,p1:Int,p2:Int,p3:Int,p4:Int,p5:Int,p6:Int,p7:Int) { target() } }\n",
        "class_declaration",
        "call_expression",
    ),
    "Dart": (
        "class C { void m(int p0,int p1,int p2,int p3,int p4,int p5,int p6,int p7) { target(); } }\n",
        "class_definition",
        "selector",
    ),
}

PARAMETER_FORMATS = {
    "Python": lambda name: name,
    "JavaScript": lambda name: name,
    "TypeScript": lambda name: f"{name}: number",
    "Java": lambda name: f"int {name}",
    "PHP": lambda name: f"${name}",
    "Go": lambda name: f"{name} int",
    "C": lambda name: f"int {name}",
    "C++": lambda name: f"int {name}",
    "C#": lambda name: f"int {name}",
    "Rust": lambda name: f"{name}: i32",
    "Ruby": lambda name: name,
    "Kotlin": lambda name: f"{name}: Int",
    "Swift": lambda name: f"{name}: Int",
    "Dart": lambda name: f"int {name}",
}

FUNCTION_WRAPPERS = {
    "Python": lambda params, body: f"def f({params}):\n{body}\n",
    "JavaScript": lambda params, body: f"function f({params}) {{\n{body}\n}}\n",
    "TypeScript": lambda params, body: f"function f({params}) {{\n{body}\n}}\n",
    "Java": lambda params, body: f"class C {{\n  int f({params}) {{\n{body}\n  }}\n}}\n",
    "PHP": lambda params, body: f"<?php\nfunction f({params}) {{\n{body}\n}}\n",
    "Go": lambda params, body: f"package p\nfunc f({params}) {{\n{body}\n}}\n",
    "C": lambda params, body: f"void f({params}) {{\n{body}\n}}\n",
    "C++": lambda params, body: f"void f({params}) {{\n{body}\n}}\n",
    "C#": lambda params, body: f"class C {{\n  void F({params}) {{\n{body}\n  }}\n}}\n",
    "Rust": lambda params, body: f"fn f({params}) {{\n{body}\n}}\n",
    "Ruby": lambda params, body: f"def f({params})\n{body}\nend\n",
    "Kotlin": lambda params, body: f"fun f({params}) {{\n{body}\n}}\n",
    "Swift": lambda params, body: f"func f({params}) {{\n{body}\n}}\n",
    "Dart": lambda params, body: f"int f({params}) {{\n{body}\n}}\n",
}


def _function_source(language: str, body: str, parameter_count: int = 1) -> str:
    names = [f"p{index}" for index in range(parameter_count)]
    parameters = ", ".join(PARAMETER_FORMATS[language](name) for name in names)
    return FUNCTION_WRAPPERS[language](parameters, body)


def _if_branch(language: str, index: int, indentation: int) -> str:
    space = " " * indentation
    inner = " " * (indentation + 4)
    if language == "Python":
        return f"{space}if p0 == {index}:\n{inner}pass"
    if language == "Ruby":
        return f"{space}if p0 == {index}\n{inner}nil\n{space}end"
    if language == "Go":
        return f"{space}if p0 == {index} {{}}"
    if language == "Rust":
        return f"{space}if p0 == {index} {{}}"
    if language == "Swift":
        return f"{space}if p0 == {index} {{}}"
    if language in {"Kotlin", "Dart"}:
        return f"{space}if (p0 == {index}) {{}}"
    value = "$p0" if language == "PHP" else "p0"
    comparison = "===" if language in {"JavaScript", "TypeScript"} else "=="
    return f"{space}if ({value} {comparison} {index}) {{}}"


def _if_branches(language: str, count: int) -> str:
    return "\n".join(
        _if_branch(language, index, 4)
        for index in range(count)
    )


def _nested_if(language: str, depth: int, indentation: int = 4) -> str:
    space = " " * indentation
    if depth == 0:
        return f"{space}pass" if language == "Python" else (
            f"{space}nil" if language == "Ruby" else f"{space};"
        )
    if language == "Python":
        return (
            f"{space}if p0:\n"
            f"{_nested_if(language, depth - 1, indentation + 4)}"
        )
    if language == "Ruby":
        return (
            f"{space}if p0\n"
            f"{_nested_if(language, depth - 1, indentation + 4)}\n"
            f"{space}end"
        )
    if language == "Go" or language == "Rust" or language == "Swift":
        condition = "p0"
    elif language in {"Kotlin", "Dart"}:
        condition = "(p0)"
    else:
        value = "$p0" if language == "PHP" else "p0"
        condition = f"({value})"
    return (
        f"{space}if {condition} {{\n"
        f"{_nested_if(language, depth - 1, indentation + 4)}\n"
        f"{space}}}"
    )


def _length_source(language: str, total_function_lines: int) -> str:
    statements = {
        "Python": "p0 = p0",
        "JavaScript": "p0 = p0;",
        "TypeScript": "p0 = p0;",
        "Java": "p0 = p0;",
        "PHP": "$p0 = $p0;",
        "Go": "p0 = p0",
        "C": "p0 = p0;",
        "C++": "p0 = p0;",
        "C#": "p0 = p0;",
        "Rust": "let _ = p0;",
        "Ruby": "p0 = p0",
        "Kotlin": "p0 = p0",
        "Swift": "_ = p0",
        "Dart": "p0 = p0;",
    }
    overhead = 1 if language == "Python" else 2
    if language == "Dart":
        overhead = 2
    body_line_count = total_function_lines - overhead
    body = "\n".join(
        f"    {statements[language]}"
        for _ in range(body_line_count)
    )
    return _function_source(language, body)


def _quality_findings(language: str, source: str, tmp_path):
    source_path = tmp_path / f"case{LANGUAGE_EXTENSIONS[language]}"
    source_path.write_text(source, encoding="utf-8")
    if language == "Python":
        return analyze_python_ast(tmp_path)
    return TreeSitterQualityAnalyzer().analyze(tmp_path)


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_real_grammar_exposes_class_function_and_call_nodes(language):
    source, class_node_type, call_node_type = CLASS_CALL_SAMPLES[language]
    tree = parse_source(language, source.encode("utf-8"))
    node_types = {node.type for node in walk_named(tree.root_node)}

    assert not tree.root_node.has_error
    assert class_node_type in node_types
    assert call_node_type in node_types
    assert node_types.intersection(FUNCTION_NODES[language])


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_quality_analyzer_counts_parameters_in_class_methods(language, tmp_path):
    source, _, _ = CLASS_CALL_SAMPLES[language]
    source_path = tmp_path / f"case{LANGUAGE_EXTENSIONS[language]}"
    source_path.write_text(source, encoding="utf-8")
    if language == "Python":
        findings = analyze_python_ast(tmp_path)
        rule_id = "PY-QUAL-003"
    else:
        findings = TreeSitterQualityAnalyzer().analyze(tmp_path)
        rule_id = "LANG-QUAL-PARAMETERS"

    assert sum(finding.rule_id == rule_id for finding in findings) == 1, language


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_language_adapter_normalizes_functions_classes_and_calls(language, tmp_path):
    source, _, _ = CLASS_CALL_SAMPLES[language]
    source_path = tmp_path / f"case{LANGUAGE_EXTENSIONS[language]}"
    source_path.write_text(source, encoding="utf-8")
    parsed = ParseService(tmp_path).parse_file(source_path, language)
    program = DEFAULT_ADAPTER_REGISTRY.get(language).extract(parsed)

    assert parsed.status == "parsed"
    assert program.language == language
    assert len(program.functions) == 1
    assert program.functions[0].name == ("M" if language == "C#" else "m")
    assert program.functions[0].parameter_count == 8
    assert program.functions[0].line_count >= 1
    assert len(program.classes) == 1
    assert program.classes[0].name == "C"
    expected_methods = None if language in {"Go", "C", "Rust"} else 1
    assert program.classes[0].method_count == expected_methods
    assert len(program.calls) == 1
    assert program.calls[0].name == ("Target" if language == "C#" else "target")
    assert program.calls[0].argument_count == 0
    assert program.calls[0].line >= 1
    assert program.calls[0].column >= 1


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_call_argument_rule_has_safe_and_positive_boundaries(language, tmp_path):
    source, _, _ = CLASS_CALL_SAMPLES[language]
    name = "Target" if language == "C#" else "target"

    for argument_count, expected in ((7, False), (8, True)):
        arguments = ",".join(f"a{index}" for index in range(argument_count))
        case = source.replace(f"{name}()", f"{name}({arguments})")
        findings = _quality_findings(language, case, tmp_path)
        matches = [
            finding
            for finding in findings
            if finding.rule_id == "LANG-QUAL-CALL-ARGS"
        ]
        assert bool(matches) is expected, (language, argument_count)
        if matches:
            assert matches[0].line >= 1
            assert matches[0].column >= 1


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_parameter_count_boundary_is_negative_at_seven_and_positive_at_eight(
    language,
    tmp_path,
):
    expected_rule = "PY-QUAL-003" if language == "Python" else "LANG-QUAL-PARAMETERS"

    for parameter_count, expected in ((7, False), (8, True)):
        findings = _quality_findings(
            language,
            _function_source(language, "    pass" if language == "Python" else "    ;", parameter_count),
            tmp_path,
        )
        matches = [finding for finding in findings if finding.rule_id == expected_rule]
        assert bool(matches) is expected, (language, parameter_count)
        if matches:
            assert matches[0].file == f"case{LANGUAGE_EXTENSIONS[language]}"


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_complexity_boundary_is_negative_at_fifteen_and_positive_at_sixteen(
    language,
    tmp_path,
):
    expected_rule = "PY-QUAL-004" if language == "Python" else "LANG-QUAL-COMPLEXITY"

    for branch_count, expected in ((15, False), (16, True)):
        findings = _quality_findings(
            language,
            _function_source(language, _if_branches(language, branch_count), 1),
            tmp_path,
        )
        assert any(f.rule_id == "LANG-SYN-001" for f in findings) is False, language
        assert any(f.rule_id == expected_rule for f in findings) is expected, (
            language,
            branch_count,
        )


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_branch_like_comments_do_not_trigger_complexity(language, tmp_path):
    comment = "#" if language in {"Python", "Ruby"} else "//"
    body = "\n".join(
        f"    {comment} if p0 == {index}"
        for index in range(16)
    )
    if language == "Python":
        body = f"{body}\n    pass"
    findings = _quality_findings(
        language,
        _function_source(language, body, 1),
        tmp_path,
    )
    rule_id = "PY-QUAL-004" if language == "Python" else "LANG-QUAL-COMPLEXITY"

    assert not any(finding.rule_id == rule_id for finding in findings), language


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_nesting_boundary_is_negative_at_five_and_positive_at_six(language, tmp_path):
    for depth, expected in ((5, False), (6, True)):
        source_path = tmp_path / f"case{LANGUAGE_EXTENSIONS[language]}"
        source_path.write_text(
            _function_source(language, _nested_if(language, depth), 1),
            encoding="utf-8",
        )
        findings = TreeSitterQualityAnalyzer().analyze(tmp_path)
        assert any(f.rule_id == "LANG-QUAL-NESTING" for f in findings) is expected, (
            language,
            depth,
        )


@pytest.mark.parametrize("language", FUNCTION_NODES)
def test_function_length_boundary_is_negative_at_one_hundred_and_positive_at_one_hundred_one(
    language,
    tmp_path,
):
    expected_rule = "PY-QUAL-005" if language == "Python" else "LANG-QUAL-LENGTH"

    for line_count, expected in ((100, False), (101, True)):
        findings = _quality_findings(
            language,
            _length_source(language, line_count),
            tmp_path,
        )
        matches = [finding for finding in findings if finding.rule_id == expected_rule]
        assert bool(matches) is expected, (language, line_count)


def test_python_quality_overlap_is_deduplicated_and_rule_aliases_work(tmp_path):
    source = _function_source(
        "Python",
        "\n".join(
            [
                _if_branches("Python", 16),
                *("    p0 = p0" for _ in range(100)),
            ]
        ),
        8,
    )
    (tmp_path / "case.py").write_text(source, encoding="utf-8")

    result = analyze_project(tmp_path)
    findings = result["findings"]
    expected_ids = (
        ("PY-QUAL-003", "LANG-QUAL-PARAMETERS"),
        ("PY-QUAL-004", "LANG-QUAL-COMPLEXITY"),
        ("PY-QUAL-005", "LANG-QUAL-LENGTH"),
    )
    for equivalent_ids in expected_ids:
        matches = [finding for finding in findings if finding.rule_id in equivalent_ids]
        assert len(matches) == 1
        assert matches[0].rule_id == equivalent_ids[0]

    selected = analyze_project(
        tmp_path,
        enabled_rules=["LANG-QUAL-PARAMETERS"],
    )
    assert [
        finding.rule_id
        for finding in selected["findings"]
        if finding.rule_id in expected_ids[0]
    ] == ["LANG-QUAL-PARAMETERS"]

    disabled = analyze_project(
        tmp_path,
        disabled_rules=["LANG-QUAL-PARAMETERS"],
    )
    assert not any(
        finding.rule_id in expected_ids[0]
        for finding in disabled["findings"]
    )

    config_path = tmp_path / "quality-rules.json"
    config_path.write_text(
        json.dumps({"rules": {"LANG-QUAL-PARAMETERS": {"severity": "high"}}}),
        encoding="utf-8",
    )
    configured = analyze_project(tmp_path, config_path=config_path)
    parameter_finding = next(
        finding
        for finding in configured["findings"]
        if finding.rule_id == "PY-QUAL-003"
    )
    assert parameter_finding.severity.value == "high"


def test_python_rule_alias_does_not_apply_to_javascript(tmp_path):
    (tmp_path / "case.js").write_text(
        "function f(a,b,c,d,e,f,g,h) { return 1; }\n",
        encoding="utf-8",
    )

    result = analyze_project(tmp_path, enabled_rules=["PY-QUAL-003"])

    assert result["findings"] == []


@pytest.mark.parametrize("language", ("Python", "JavaScript"))
def test_class_method_count_rule_detects_only_overlarge_classes(language, tmp_path):
    if language == "Python":
        def make_class(count):
            methods = "\n".join(
                f"    def method_{index}(self):\n        pass"
                for index in range(count)
            )
            return f"class Large:\n{methods}\n"
    else:
        def make_class(count):
            methods = " ".join(
                f"method_{index}() {{}}" for index in range(count)
            )
            return f"class Large {{ {methods} }}\n"

    for method_count, expected in ((20, False), (21, True)):
        findings = _quality_findings(language, make_class(method_count), tmp_path)
        matches = [
            finding
            for finding in findings
            if finding.rule_id == "LANG-QUAL-CLASS-METHODS"
        ]
        assert bool(matches) is expected, (language, method_count)


def test_arrow_function_adapter_uses_its_variable_name(tmp_path):
    source_path = tmp_path / "arrow.js"
    source_path.write_text("const calculate = (value) => value;\n", encoding="utf-8")
    parsed = ParseService(tmp_path).parse_file(source_path, "JavaScript")
    program = DEFAULT_ADAPTER_REGISTRY.get("JavaScript").extract(parsed)

    assert len(program.functions) == 1
    assert program.functions[0].name == "calculate"
    assert program.functions[0].parameter_count == 1
