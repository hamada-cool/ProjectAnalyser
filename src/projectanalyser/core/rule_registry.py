"""Canonical metadata and aliases for built-in analysis rules."""

from dataclasses import dataclass

from projectanalyser.findings.models import Severity


@dataclass(frozen=True)
class RuleDefinition:
    rule_id: str
    title: str
    category: str
    severity: Severity
    aliases: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()


class RuleRegistry:
    """Store validated rule metadata and equivalent rule identifiers."""

    def __init__(self) -> None:
        self._rules: dict[str, RuleDefinition] = {}

    def register(self, definition: RuleDefinition) -> None:
        if definition.rule_id in self._rules:
            raise ValueError(f"Rule {definition.rule_id} is already registered.")
        self._rules[definition.rule_id] = definition

    def get(self, rule_id: str) -> RuleDefinition:
        try:
            return self._rules[rule_id]
        except KeyError as error:
            raise ValueError(f"Unknown rule ID: {rule_id}") from error

    @property
    def rule_ids(self) -> frozenset[str]:
        return frozenset(self._rules)

    def equivalent_ids(self, rule_id: str) -> tuple[str, ...]:
        definition = self._rules.get(rule_id)
        if definition is None:
            return (rule_id,)
        equivalents = [rule_id, *definition.aliases]
        for candidate in self._rules.values():
            if rule_id in candidate.aliases and candidate.rule_id not in equivalents:
                equivalents.append(candidate.rule_id)
        return tuple(equivalents)

    def all(self) -> tuple[RuleDefinition, ...]:
        return tuple(self._rules.values())


_RULE_TITLES = {
    "PY-SYN-001": "Python Syntax Error",
    "PY-QUAL-001": "Bare Except Clause",
    "PY-QUAL-002": "Mutable Default Argument",
    "PY-QUAL-003": "Too Many Function Arguments",
    "PY-QUAL-004": "Excessive Function Complexity",
    "PY-QUAL-005": "Excessive Function Length",
    "LANG-SYN-001": "Syntax Error",
    "LANG-QUAL-COMPLEXITY": "Excessive Function Complexity",
    "LANG-QUAL-LENGTH": "Excessive Function Length",
    "LANG-QUAL-PARAMETERS": "Excessive Function Parameters",
    "LANG-QUAL-NESTING": "Deeply Nested Control Flow",
    "LANG-QUAL-CLASS-METHODS": "Class Has Too Many Methods",
    "LANG-QUAL-CALL-ARGS": "Excessive Call Arguments",
    "LANG-QUAL-LINE-LENGTH": "Extremely Long Line",
    "LANG-QUAL-TODO": "Unresolved TODO Marker",
    "SEC-SECRET-001": "Hardcoded Secret",
    "SEC-SECRET-002": "Potential Secret",
    "SEC-CODE-001": "Unsafe Dynamic Code Execution",
    "SEC-DESER-001": "Unsafe YAML Deserialization",
    "SEC-DESER-002": "Unsafe Deserialization",
    "SEC-CMD-001": "Potential Command Injection",
    "SEC-RANDOM-001": "Insecure Random Number Usage",
    "SEC-HASH-001": "Potential Weak Cryptographic Hash",
    "SEC-TLS-001": "TLS Certificate Verification Disabled",
    "SEC-SQL-001": "Potential SQL Injection",
    "SEC-XSS-001": "Potential Cross-Site Scripting",
    "SEC-SSRF-001": "Potential Server-Side Request Forgery",
    "SEC-PATH-001": "Potential Path Traversal",
    "SEC-OSV-001": "Known Vulnerable Dependency",
    "SEC-DEP-001": "Unpinned Dependency",
    "SEC-DEP-002": "Untrusted Dependency Source",
    "SEC-DEP-003": "Dependency Manifest Risk",
    "SEC-CFG-001": "Insecure Container Configuration",
    "SEC-CFG-002": "Insecure Kubernetes Configuration",
    "SEC-CFG-003": "Insecure Workflow Configuration",
    "SEC-CFG-004": "Insecure Environment Configuration",
    "SEC-CFG-005": "Insecure TLS Configuration",
    "SEC-CFG-006": "Insecure Application Configuration",
    "SEC-CFG-007": "Insecure Network Configuration",
    "SEC-CFG-008": "Insecure Permissions Configuration",
}
_RULE_SEVERITIES = {
    "PY-SYN-001": Severity.HIGH,
    "LANG-SYN-001": Severity.HIGH,
    "SEC-CODE-001": Severity.CRITICAL,
    "SEC-DESER-001": Severity.HIGH,
    "SEC-DESER-002": Severity.HIGH,
    "SEC-CMD-001": Severity.HIGH,
    "SEC-TLS-001": Severity.HIGH,
    "SEC-SQL-001": Severity.HIGH,
    "SEC-XSS-001": Severity.HIGH,
    "SEC-SSRF-001": Severity.HIGH,
    "SEC-PATH-001": Severity.HIGH,
    "SEC-OSV-001": Severity.HIGH,
}
_RULE_ALIASES = {
    "PY-QUAL-003": ("LANG-QUAL-PARAMETERS",),
    "PY-QUAL-004": ("LANG-QUAL-COMPLEXITY",),
    "PY-QUAL-005": ("LANG-QUAL-LENGTH",),
}
_SUPPORTED_LANGUAGES = (
    "Python", "JavaScript", "TypeScript", "Java", "PHP", "Go", "C", "C++",
    "C#", "Rust", "Ruby", "Kotlin", "Swift", "Dart",
)
_CLASS_METHOD_LANGUAGES = tuple(
    language
    for language in _SUPPORTED_LANGUAGES
    if language not in {"Go", "C", "Rust"}
)


def create_default_rule_registry() -> RuleRegistry:
    registry = RuleRegistry()
    for rule_id, title in _RULE_TITLES.items():
        registry.register(
            RuleDefinition(
                rule_id=rule_id,
                title=title,
                category=(
                    "security"
                    if rule_id.startswith("SEC-")
                    else "code_quality"
                ),
                severity=_RULE_SEVERITIES.get(rule_id, Severity.MEDIUM),
                aliases=_RULE_ALIASES.get(rule_id, ()),
                languages=(
                    ("Python",)
                    if rule_id.startswith("PY-")
                    else _CLASS_METHOD_LANGUAGES
                    if rule_id == "LANG-QUAL-CLASS-METHODS"
                    else _SUPPORTED_LANGUAGES
                    if rule_id.startswith("LANG-")
                    else ()
                ),
            )
        )
    return registry


DEFAULT_RULE_REGISTRY = create_default_rule_registry()
