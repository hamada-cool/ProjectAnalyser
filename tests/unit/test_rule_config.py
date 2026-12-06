import json

import pytest

from projectanalyser.core.orchestrator import analyze_project
from projectanalyser.core.rule_config import (
    ConfigurationError,
    ProjectRuleConfig,
    apply_rule_config,
    load_rule_config,
)
from projectanalyser.findings.models import Finding, Severity


def _finding(file="app.py"):
    return Finding(
        rule_id="SEC-CODE-001",
        title="Unsafe execution",
        category="security",
        severity=Severity.HIGH,
        confidence="high",
        file=file,
        line=3,
        description="A dangerous call was detected.",
        recommendation="Use a safe alternative.",
        source="test",
        evidence="<redacted>",
    )


def test_loads_global_language_overrides_and_exclusions(tmp_path):
    config_path = tmp_path / ".projectanalyser.json"
    config_path.write_text(
        json.dumps(
            {
                "rules": {"SEC-CODE-001": {"enabled": False}},
                "languages": {
                    "js": {"SEC-CODE-001": {"enabled": True, "severity": "medium"}}
                },
                "exclude": ["generated/**"],
            }
        ),
        encoding="utf-8",
    )

    config = load_rule_config(tmp_path)

    assert config.languages["JavaScript"]["SEC-CODE-001"].enabled is True
    assert config.exclude == ["generated/**"]
    assert apply_rule_config([_finding("app.js")], config)[0].severity == Severity.MEDIUM
    assert apply_rule_config([_finding()], config) == []


@pytest.mark.parametrize(
    "payload",
    [
        {"unknown": True},
        {"rules": {"NOT-A-RULE": {"enabled": False}}},
        {"languages": {"Elixir": {"SEC-CODE-001": {"enabled": False}}}},
        {"rules": {"SEC-CODE-001": {"enabled": "sometimes"}}},
        {"exclude": ["../outside.py"]},
        {"rules": {"SEC-CODE-001": {}}},
    ],
)
def test_rejects_invalid_configuration(tmp_path, payload):
    config_path = tmp_path / "invalid.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ConfigurationError):
        load_rule_config(tmp_path, config_path)


def test_missing_explicit_configuration_is_an_error(tmp_path):
    with pytest.raises(ConfigurationError, match="not found"):
        load_rule_config(tmp_path, tmp_path / "missing.json")


def test_unknown_cli_rule_id_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown rule ID"):
        analyze_project(tmp_path, enabled_rules=["SEC-NOT-A-REAL-RULE"])


def test_project_configuration_is_applied_and_excludes_paths(tmp_path):
    (tmp_path / "app.py").write_text(
        "value = request.args.get('code')\neval(value)\n",
        encoding="utf-8",
    )
    (tmp_path / "ignored.py").write_text(
        "value = request.args.get('code')\neval(value)\n",
        encoding="utf-8",
    )
    (tmp_path / ".projectanalyser.json").write_text(
        json.dumps(
            {
                "rules": {"SEC-CODE-001": {"enabled": False}},
                "exclude": ["ignored.py"],
            }
        ),
        encoding="utf-8",
    )

    result = analyze_project(tmp_path)

    assert not any(f.rule_id == "SEC-CODE-001" for f in result["findings"])
    assert not any(f.file == "ignored.py" for f in result["findings"])


def test_cli_disable_rule_overrides_enabled_config(tmp_path):
    (tmp_path / "app.py").write_text("eval('literal')\n", encoding="utf-8")
    (tmp_path / ".projectanalyser.json").write_text(
        json.dumps({"rules": {"SEC-CODE-001": {"enabled": True}}}),
        encoding="utf-8",
    )
    config = ProjectRuleConfig.model_validate(
        {"rules": {"SEC-CODE-001": {"enabled": True}}}
    )

    assert apply_rule_config(
        [_finding()],
        config,
        disabled_rules=["SEC-CODE-001"],
    ) == []
