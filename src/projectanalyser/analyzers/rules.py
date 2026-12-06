"""Rule registry and metadata for extensible analyzers."""

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleMetadata:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str = "medium"
    cwe: str | None = None
    owasp: str | None = None
    remediation: str = ""
    enabled: bool = True


class RuleRegistry:
    """In-memory registry used to register and configure analysis rules."""

    def __init__(self) -> None:
        self._rules: dict[str, RuleMetadata] = {}
        self.disabled: set[str] = set()

    def register(self, rule: RuleMetadata) -> None:
        if rule.rule_id in self._rules:
            raise ValueError(f"Rule '{rule.rule_id}' is already registered.")
        self._rules[rule.rule_id] = rule

    def disable(self, rule_id: str) -> None:
        self.disabled.add(rule_id)

    def enable(self, rule_id: str) -> None:
        self.disabled.discard(rule_id)

    def get(self, rule_id: str) -> RuleMetadata | None:
        rule = self._rules.get(rule_id)
        if rule is None or rule.rule_id in self.disabled:
            return None
        return rule

    def get_all(self) -> list[RuleMetadata]:
        return [
            rule
            for rule in self._rules.values()
            if rule.rule_id not in self.disabled
        ]
