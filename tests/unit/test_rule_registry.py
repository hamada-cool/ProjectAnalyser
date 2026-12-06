import pytest

from projectanalyser.core.rule_config import KNOWN_RULE_IDS, equivalent_rule_ids
from projectanalyser.core.rule_registry import (
    DEFAULT_RULE_REGISTRY,
    RuleDefinition,
    RuleRegistry,
)
from projectanalyser.findings.models import Severity


def test_default_rule_registry_is_the_configuration_source_of_truth():
    assert KNOWN_RULE_IDS == DEFAULT_RULE_REGISTRY.rule_ids
    assert "LANG-QUAL-CALL-ARGS" in KNOWN_RULE_IDS
    assert "LANG-QUAL-CLASS-METHODS" in KNOWN_RULE_IDS
    assert "LANG-QUAL-LINE-LENGTH" in KNOWN_RULE_IDS
    assert "LANG-QUAL-TODO" in KNOWN_RULE_IDS
    assert DEFAULT_RULE_REGISTRY.get("LANG-QUAL-CALL-ARGS").category == "code_quality"
    class_rule = DEFAULT_RULE_REGISTRY.get("LANG-QUAL-CLASS-METHODS")
    assert "Python" in class_rule.languages
    assert not {"Go", "C", "Rust"}.intersection(class_rule.languages)


def test_rule_registry_exposes_python_quality_aliases_symmetrically():
    assert equivalent_rule_ids("PY-QUAL-004", "module.py") == (
        "PY-QUAL-004",
        "LANG-QUAL-COMPLEXITY",
    )
    assert equivalent_rule_ids("LANG-QUAL-COMPLEXITY", "module.py") == (
        "LANG-QUAL-COMPLEXITY",
        "PY-QUAL-004",
    )
    assert equivalent_rule_ids("PY-QUAL-004", "module.js") == ("PY-QUAL-004",)


def test_rule_registry_rejects_duplicate_and_unknown_rules():
    registry = RuleRegistry()
    definition = RuleDefinition(
        rule_id="EXAMPLE-001",
        title="Example",
        category="code_quality",
        severity=Severity.INFO,
    )
    registry.register(definition)

    with pytest.raises(ValueError, match="already registered"):
        registry.register(definition)
    with pytest.raises(ValueError, match="Unknown rule ID"):
        registry.get("MISSING-001")
