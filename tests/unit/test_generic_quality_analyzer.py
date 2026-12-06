import pytest

from projectanalyser.core.orchestrator import analyze_project

COMMENT_FIXTURES = (
    ("Python", "sample.py", "# TODO review"),
    ("JavaScript", "sample.js", "// TODO review"),
    ("TypeScript", "sample.ts", "// TODO review"),
    ("Java", "sample.java", "// TODO review\nclass Sample {}"),
    ("PHP", "sample.php", "<?php // TODO review\n$value = 1;"),
    ("Go", "sample.go", "// TODO review\npackage sample"),
    ("C", "sample.c", "// TODO review\nint sample(void) { return 1; }"),
    ("C++", "sample.cpp", "// TODO review\nint sample() { return 1; }"),
    ("C#", "sample.cs", "// TODO review\nclass Sample {}"),
    ("Rust", "sample.rs", "// TODO review\nfn sample() {}"),
    ("Ruby", "sample.rb", "# TODO review\nclass Sample\nend"),
    ("Kotlin", "sample.kt", "// TODO review\nfun sample() {}"),
    ("Swift", "sample.swift", "// TODO review\nfunc sample() {}"),
    ("Dart", "sample.dart", "// TODO review\nvoid sample() {}"),
)


@pytest.mark.parametrize(
    ("language", "filename", "source"),
    COMMENT_FIXTURES,
    ids=[fixture[0] for fixture in COMMENT_FIXTURES],
)
def test_default_scan_reports_generic_comment_and_line_quality(
    tmp_path,
    language,
    filename,
    source,
):
    long_comment = source.splitlines()[0] + " " + ("x" * 301)
    remaining_source = "\n".join(source.splitlines()[1:])
    (tmp_path / filename).write_text(
        f"{long_comment}\n{remaining_source}".rstrip() + "\n",
        encoding="utf-8",
    )

    result = analyze_project(tmp_path, quality_only=True)

    findings = result["findings"]
    todo = next(item for item in findings if item.rule_id == "LANG-QUAL-TODO")
    long_line = next(
        item for item in findings if item.rule_id == "LANG-QUAL-LINE-LENGTH"
    )
    status = next(
        item
        for item in result["analyzer_statuses"]
        if item["analyzer"] == "Multi-language Quality Analyzer"
    )

    assert result["languages"] == [language]
    assert status["status"] == "ok"
    assert (todo.file, todo.line) == (filename, 1)
    assert long_line.file == filename
    assert (long_line.line, long_line.column) == (1, 301)


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        ("safe.py", 'value = "TODO: not a comment"\n'),
        ("safe.js", 'const value = "FIXME: not a comment";\n'),
    ],
)
def test_todo_markers_inside_string_literals_are_not_reported(
    tmp_path,
    filename,
    source,
):
    (tmp_path / filename).write_text(source, encoding="utf-8")

    result = analyze_project(tmp_path, quality_only=True)

    assert not any(
        finding.rule_id == "LANG-QUAL-TODO" for finding in result["findings"]
    )


def test_todo_marker_in_multiline_comment_has_precise_location(tmp_path):
    (tmp_path / "comment.js").write_text(
        "/*\n * FIXME: handle this\n */\nconst value = 1;\n",
        encoding="utf-8",
    )

    result = analyze_project(tmp_path, quality_only=True)
    finding = next(
        item for item in result["findings"] if item.rule_id == "LANG-QUAL-TODO"
    )

    assert (finding.line, finding.column) == (2, 4)
