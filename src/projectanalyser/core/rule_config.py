"""Validated, local rule configuration."""

import json
import re
from pathlib import Path, PurePosixPath, PureWindowsPath

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from projectanalyser.analyzers.tree_sitter_support import EXTENSION_LANGUAGES
from projectanalyser.core.rule_registry import DEFAULT_RULE_REGISTRY
from projectanalyser.findings.models import Finding, Severity

DEFAULT_CONFIG_NAME = ".projectanalyser.json"
KNOWN_RULE_IDS = DEFAULT_RULE_REGISTRY.rule_ids
LANGUAGE_ALIASES = {
    "python": "Python",
    "javascript": "JavaScript",
    "js": "JavaScript",
    "typescript": "TypeScript",
    "ts": "TypeScript",
    "java": "Java",
    "php": "PHP",
    "go": "Go",
    "c": "C",
    "c++": "C++",
    "cpp": "C++",
    "c#": "C#",
    "csharp": "C#",
    "rust": "Rust",
    "ruby": "Ruby",
    "kotlin": "Kotlin",
    "swift": "Swift",
    "dart": "Dart",
}


class ConfigurationError(ValueError):
    """Raised when a rule configuration is missing or invalid."""


def equivalent_rule_ids(rule_id: str, file: str) -> tuple[str, ...]:
    """Return rule IDs that represent the same Python quality check."""
    if Path(file).suffix.lower() != ".py":
        return (rule_id,)
    return DEFAULT_RULE_REGISTRY.equivalent_ids(rule_id)


class RuleOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    severity: Severity | None = None


class ProjectRuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: dict[str, RuleOverride] = Field(default_factory=dict)
    languages: dict[str, dict[str, RuleOverride]] = Field(default_factory=dict)
    exclude: list[str] = Field(default_factory=list)

    @field_validator("rules")
    @classmethod
    def validate_rules(cls, rules: dict[str, RuleOverride]) -> dict[str, RuleOverride]:
        for rule_id in rules:
            _validate_rule_id(rule_id)
        return rules

    @field_validator("languages")
    @classmethod
    def validate_languages(
        cls,
        languages: dict[str, dict[str, RuleOverride]],
    ) -> dict[str, dict[str, RuleOverride]]:
        normalized: dict[str, dict[str, RuleOverride]] = {}
        for language, rules in languages.items():
            canonical = LANGUAGE_ALIASES.get(language.strip().lower())
            if canonical is None:
                raise ValueError(f"unsupported language: {language}")
            for rule_id in rules:
                _validate_rule_id(rule_id)
            normalized[canonical] = rules
        return normalized

    @field_validator("exclude")
    @classmethod
    def validate_exclusions(cls, patterns: list[str]) -> list[str]:
        for pattern in patterns:
            normalized = pattern.replace("\\", "/").strip()
            if (
                not normalized
                or PurePosixPath(normalized).is_absolute()
                or PureWindowsPath(normalized).is_absolute()
                or ".." in PurePosixPath(normalized).parts
            ):
                raise ValueError("exclude patterns must be non-empty relative paths without '..'")
        return [pattern.replace("\\", "/").strip() for pattern in patterns]

    @model_validator(mode="after")
    def require_override_value(self) -> "ProjectRuleConfig":
        for rule_id, override in _all_overrides(self):
            if override.enabled is None and override.severity is None:
                raise ValueError(f"rule {rule_id} override must set enabled or severity")
        return self


def load_rule_config(project_path: Path, config_path: Path | None = None) -> ProjectRuleConfig:
    """Load the project-local JSON config, rejecting malformed or unknown values."""
    project_path = project_path.resolve()
    candidate = config_path or Path(DEFAULT_CONFIG_NAME)
    if not candidate.is_absolute():
        candidate = project_path / candidate
    if not candidate.exists():
        if config_path is not None:
            raise ConfigurationError(f"Configuration file not found: {candidate}")
        return ProjectRuleConfig()
    if not candidate.is_file():
        raise ConfigurationError(f"Configuration path is not a file: {candidate}")
    try:
        payload = json.loads(candidate.read_text(encoding="utf-8"))
        return ProjectRuleConfig.model_validate(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, ValidationError) as error:
        raise ConfigurationError(
            f"Invalid ProjectAnalyser configuration in {candidate}: {error}"
        ) from error


def apply_rule_config(
    findings: list[Finding],
    config: ProjectRuleConfig,
    *,
    enabled_rules: list[str] | None = None,
    disabled_rules: list[str] | None = None,
) -> list[Finding]:
    """Apply validated config and CLI filters to normalized findings."""
    enabled = set(enabled_rules or [])
    disabled = set(disabled_rules or [])
    for rule_id in enabled | disabled:
        _validate_rule_id(rule_id)

    result: list[Finding] = []
    for finding in findings:
        rule_ids = equivalent_rule_ids(finding.rule_id, finding.file)
        global_override = next(
            (config.rules[rule_id] for rule_id in rule_ids if rule_id in config.rules),
            None,
        )
        language = EXTENSION_LANGUAGES.get(Path(finding.file).suffix.lower())
        language_override = (
            next(
                (
                    config.languages.get(language, {})[rule_id]
                    for rule_id in rule_ids
                    if rule_id in config.languages.get(language, {})
                ),
                None,
            )
            if language is not None
            else None
        )
        if any(rule_id in disabled for rule_id in rule_ids):
            continue
        if enabled and not any(rule_id in enabled for rule_id in rule_ids):
            continue
        if language_override is not None and language_override.enabled is not None:
            if not language_override.enabled:
                continue
        elif global_override is not None and global_override.enabled is False:
            continue

        severity_override = (
            language_override.severity
            if language_override is not None and language_override.severity is not None
            else global_override.severity if global_override is not None else None
        )
        if severity_override is not None:
            finding = finding.model_copy(update={"severity": severity_override})
        result.append(finding)
    return result


def _validate_rule_id(rule_id: str) -> None:
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]*", rule_id) or rule_id not in KNOWN_RULE_IDS:
        raise ValueError(f"unknown rule ID: {rule_id}")


def _all_overrides(config: ProjectRuleConfig):
    yield from config.rules.items()
    for rules in config.languages.values():
        yield from rules.items()
