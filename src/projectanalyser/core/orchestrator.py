"""Coordinate project scanning operations."""

import logging
from pathlib import Path

from projectanalyser.analyzers.parse_service import (
    ParseService,
    current_parse_service,
    get_parse_service,
    parse_service_context,
)
from projectanalyser.analyzers.python.analyzer import PythonAnalyzer
from projectanalyser.analyzers.quality.generic_analyzer import (
    GenericQualityAnalyzer,
)
from projectanalyser.analyzers.quality.tree_sitter_analyzer import (
    TreeSitterQualityAnalyzer,
)
from projectanalyser.analyzers.registry import AnalyzerRegistry
from projectanalyser.analyzers.security.configuration_analyzer import (
    ConfigurationAnalyzer,
)
from projectanalyser.analyzers.security.dependency_analyzer import (
    DependencyAnalyzer,
)
from projectanalyser.analyzers.security.osv_analyzer import OsvDependencyAnalyzer
from projectanalyser.analyzers.security.secrets_analyzer import SecretsAnalyzer
from projectanalyser.analyzers.security.taint_analyzer import TaintAnalyzer
from projectanalyser.analyzers.security.tree_sitter_vulnerability_analyzer import (
    TreeSitterVulnerabilityAnalyzer,
)
from projectanalyser.analyzers.security.vulnerability_analyzer import (
    VulnerabilityAnalyzer,
)
from projectanalyser.analyzers.tree_sitter_support import (
    EXTENSION_LANGUAGES,
    AnalyzerUnavailableError,
    language_context,
)
from projectanalyser.core.detector import detect_project_type
from projectanalyser.core.discovery import (
    count_project_files,
    discover_files,
    discover_languages,
)
from projectanalyser.core.exclusions import exclusion_context
from projectanalyser.core.metadata import extract_metadata
from projectanalyser.core.rule_config import (
    ProjectRuleConfig,
    apply_rule_config,
    equivalent_rule_ids,
    load_rule_config,
)
from projectanalyser.findings.models import Finding

logger = logging.getLogger(__name__)


def create_analyzer_registry(*, enable_osv: bool = False) -> AnalyzerRegistry:
    """Create and configure the analyzer registry."""
    registry = AnalyzerRegistry()
    registry.register(PythonAnalyzer())
    registry.register(GenericQualityAnalyzer())
    registry.register(SecretsAnalyzer())
    registry.register(VulnerabilityAnalyzer())
    registry.register(TreeSitterVulnerabilityAnalyzer())
    registry.register(TaintAnalyzer())
    registry.register(ConfigurationAnalyzer())
    registry.register(DependencyAnalyzer())
    registry.register(TreeSitterQualityAnalyzer())
    if enable_osv:
        registry.register(OsvDependencyAnalyzer())
    return registry


def run_analyzers(
    languages: list[str],
    project_path: Path,
    registry: AnalyzerRegistry,
    *,
    analyzer_names: list[str] | None = None,
    security_only: bool = False,
    quality_only: bool = False,
    enabled_rules: list[str] | None = None,
    disabled_rules: list[str] | None = None,
    extra_exclusions: list[str] | None = None,
    analyzer_statuses: list[dict] | None = None,
) -> list[Finding]:
    """Run all registered analyzers for detected languages."""
    project_path = project_path.resolve()
    active_parse_service = current_parse_service()
    if (
        active_parse_service is None
        or active_parse_service.project_root != project_path
    ):
        with parse_service_context(ParseService(project_path)):
            return run_analyzers(
                languages,
                project_path,
                registry,
                analyzer_names=analyzer_names,
                security_only=security_only,
                quality_only=quality_only,
                enabled_rules=enabled_rules,
                disabled_rules=disabled_rules,
                extra_exclusions=extra_exclusions,
                analyzer_statuses=analyzer_statuses,
            )

    selected_names = {name.lower() for name in analyzer_names or []}
    if analyzer_names:
        available_names = {
            alias
            for analyzer in registry.get_all()
            for alias in _analyzer_selection_names(analyzer)
        }
        unknown_names = selected_names - available_names
        if unknown_names:
            unknown = ", ".join(sorted(unknown_names))
            raise ValueError(f"Unknown analyzer selection: {unknown}")

    def should_run(analyzer) -> bool:
        if analyzer_names and not selected_names.intersection(
            _analyzer_selection_names(analyzer)
        ):
            return False
        category = getattr(analyzer, "category", "")
        if security_only and category != "security":
            return False
        return not (quality_only and category not in {"code_quality", ""})

    applicable = [
        analyzer
        for analyzer in registry.get_all()
        if (
            "*" in analyzer.supported_languages
            or any(language in analyzer.supported_languages for language in languages)
        )
        and should_run(analyzer)
    ]
    parse_aware = [
        analyzer
        for analyzer in applicable
        if callable(getattr(analyzer, "analyze_parse_result", None))
    ]
    project_analyzers = [
        analyzer for analyzer in applicable if analyzer not in parse_aware
    ]
    findings: list[Finding] = []
    counts = {analyzer.name: 0 for analyzer in applicable}
    failures: dict[str, Exception] = {}
    parse_service = current_parse_service()
    if parse_service is None:
        raise RuntimeError("Analyzer execution requires an active parse service.")

    def record_failure(analyzer, error: Exception) -> None:
        if analyzer.name in failures:
            return
        failures[analyzer.name] = error
        logger.error("Analyzer '%s' failed (%s)", analyzer.name, type(error).__name__)

    for analyzer in project_analyzers:
        try:
            analyzer_findings = analyzer.analyze(project_path)
            findings.extend(analyzer_findings)
            counts[analyzer.name] += len(analyzer_findings)
        except Exception as error:  # noqa: BLE001
            record_failure(analyzer, error)

    selected_languages = set(languages)
    for file_path in discover_files(project_path):
        language = EXTENSION_LANGUAGES.get(file_path.suffix.lower())
        if language is None or language not in selected_languages:
            continue
        file_analyzers = [
            analyzer
            for analyzer in parse_aware
            if language in analyzer.supported_languages
        ]
        if not file_analyzers:
            continue
        try:
            parsed = parse_service.parse_file(file_path, language)
        except Exception as error:  # noqa: BLE001
            for analyzer in file_analyzers:
                record_failure(analyzer, error)
            continue
        if parsed.status == "error":
            error = OSError(f"Unable to read source file ({parsed.error}).")
            for analyzer in file_analyzers:
                record_failure(analyzer, error)
            parse_service.discard(file_path)
            continue
        try:
            for analyzer in file_analyzers:
                if analyzer.name in failures:
                    continue
                try:
                    analyzer_findings = analyzer.analyze_parse_result(parsed)
                    findings.extend(analyzer_findings)
                    counts[analyzer.name] += len(analyzer_findings)
                except Exception as error:  # noqa: BLE001
                    record_failure(analyzer, error)
        finally:
            parse_service.discard(file_path)

    if analyzer_statuses is not None:
        for analyzer in applicable:
            error = failures.get(analyzer.name)
            if error is None:
                analyzer_statuses.append(
                    _analyzer_status(
                        analyzer,
                        "ok",
                        findings=counts[analyzer.name],
                    )
                )
            else:
                analyzer_statuses.append({
                    "analyzer": analyzer.name,
                    "status": "error",
                    "findings": counts[analyzer.name],
                    "error": type(error).__name__,
                    "message": (
                        str(error)
                        if isinstance(error, AnalyzerUnavailableError)
                        else None
                    ),
                })

    findings = deduplicate_findings(
        findings,
        preferred_rule_ids=enabled_rules,
    )
    if enabled_rules:
        enabled = set(enabled_rules)
        findings = [
            finding
            for finding in findings
            if any(
                rule_id in enabled
                for rule_id in equivalent_rule_ids(finding.rule_id, finding.file)
            )
        ]
    if disabled_rules:
        disabled = set(disabled_rules)
        findings = [
            finding
            for finding in findings
            if not any(
                rule_id in disabled
                for rule_id in equivalent_rule_ids(finding.rule_id, finding.file)
            )
        ]
    return findings


def deduplicate_findings(
    findings: list[Finding],
    *,
    preferred_rule_ids: list[str] | None = None,
) -> list[Finding]:
    """Remove findings that describe the same rule and location."""
    unique: list[Finding] = []
    seen: dict[tuple[str, str, int | None, int | None, str | None], int] = {}
    for finding in findings:
        discriminator = (
            finding.evidence
            if finding.line is None and finding.column is None
            else None
        )
        key = (
            _canonical_rule_id(finding),
            finding.file,
            finding.line,
            finding.column,
            discriminator,
        )
        duplicate_index = seen.get(key)
        if duplicate_index is None and finding.column is not None:
            duplicate_index = seen.get(
                (_canonical_rule_id(finding), finding.file, finding.line, None, discriminator)
            )
        if duplicate_index is None and finding.column is None:
            same_line = [
                index
                for existing_key, index in seen.items()
                if existing_key[:3] == key[:3]
                and existing_key[4] == discriminator
                and existing_key[0] == key[0]
            ]
            if len(same_line) == 1:
                duplicate_index = same_line[0]
        if duplicate_index is None:
            seen[key] = len(unique)
            unique.append(finding)
            continue

        existing = unique[duplicate_index]
        confidence_rank = {"low": 0, "medium": 1, "high": 2}
        existing_rank = (
            confidence_rank.get(existing.confidence, 0),
            existing.source in {
                TaintAnalyzer.name,
                "Intraprocedural Taint Analyzer",
            },
        )
        new_rank = (
            confidence_rank.get(finding.confidence, 0),
            finding.source in {
                TaintAnalyzer.name,
                "Intraprocedural Taint Analyzer",
            },
            _rule_preference(finding, preferred_rule_ids),
        )
        existing_rank = (
            *existing_rank,
            _rule_preference(existing, preferred_rule_ids),
        )
        if new_rank > existing_rank:
            unique[duplicate_index] = finding
            seen[key] = duplicate_index
    if preferred_rule_ids:
        for index, finding in enumerate(unique):
            aliases = equivalent_rule_ids(finding.rule_id, finding.file)
            selected_alias = next(
                (rule_id for rule_id in preferred_rule_ids if rule_id in aliases),
                None,
            )
            if selected_alias is not None and selected_alias != finding.rule_id:
                unique[index] = finding.model_copy(update={"rule_id": selected_alias})
    return unique


def _canonical_rule_id(finding: Finding) -> str:
    rule_ids = equivalent_rule_ids(finding.rule_id, finding.file)
    return next(
        (
            rule_id
            for rule_id in rule_ids
            if rule_id.startswith("PY-QUAL-")
        ),
        finding.rule_id,
    )


def _analyzer_selection_names(analyzer) -> set[str]:
    names = {analyzer.name.lower()}
    names.add(analyzer.name.lower().replace(" ", "-"))
    for alias in getattr(analyzer, "aliases", ()):
        names.add(alias.lower())
        names.add(alias.lower().replace(" ", "-"))
    return names


def _rule_preference(
    finding: Finding,
    preferred_rule_ids: list[str] | None,
) -> int:
    if preferred_rule_ids:
        selected = set(preferred_rule_ids)
        if finding.rule_id in selected:
            return 2
        if any(rule_id in selected for rule_id in equivalent_rule_ids(finding.rule_id, finding.file)):
            return 1
    return int(finding.rule_id.startswith("PY-QUAL-"))


def _analyzer_status(analyzer, status: str, **details) -> dict:
    record = {
        "analyzer": analyzer.name,
        "status": status,
        **details,
    }
    engine = getattr(analyzer, "engine", None)
    if engine:
        record["engine"] = engine
        engine_version = getattr(analyzer, "engine_version", None)
        if callable(engine_version):
            record["version"] = engine_version()
    return record


def _osv_rule_enabled(
    config: ProjectRuleConfig,
    *,
    enabled_rules: list[str] | None,
    disabled_rules: list[str] | None,
    requested: bool,
) -> bool:
    rule_id = "SEC-OSV-001"
    if not requested or rule_id in (disabled_rules or []):
        return False
    if enabled_rules and rule_id not in enabled_rules:
        return False
    override = config.rules.get(rule_id)
    return override is None or override.enabled is not False


def analyze_project(
    project_path: Path,
    *,
    languages: list[str] | None = None,
    analyzers: list[str] | None = None,
    security_only: bool = False,
    quality_only: bool = False,
    enabled_rules: list[str] | None = None,
    disabled_rules: list[str] | None = None,
    extra_exclusions: list[str] | None = None,
    config_path: Path | None = None,
    enable_osv: bool = False,
) -> dict:
    """Analyze project structure, metadata, and code quality."""

    project_path = project_path.resolve()

    config: ProjectRuleConfig = load_rule_config(project_path, config_path)
    apply_rule_config(
        [],
        config,
        enabled_rules=enabled_rules,
        disabled_rules=disabled_rules,
    )
    exclusions = [*config.exclude, *(extra_exclusions or [])]
    with exclusion_context(exclusions):
        detected_languages = discover_languages(project_path)
        languages = _normalize_languages(languages) if languages else detected_languages
        with language_context(languages):
            frameworks = detect_project_type(project_path)
            total_files = count_project_files(project_path)
            metadata = extract_metadata(project_path)

            registry = create_analyzer_registry(
                enable_osv=_osv_rule_enabled(
                    config,
                    enabled_rules=enabled_rules,
                    disabled_rules=disabled_rules,
                    requested=enable_osv,
                )
            )
            analyzer_statuses: list[dict] = []
            with parse_service_context(get_parse_service(project_path)):
                findings = run_analyzers(
                    languages,
                    project_path,
                    registry,
                    analyzer_names=analyzers,
                    security_only=security_only,
                    quality_only=quality_only,
                    enabled_rules=enabled_rules,
                    disabled_rules=disabled_rules,
                    analyzer_statuses=analyzer_statuses,
                )
            findings = apply_rule_config(findings, config)

    return {
        "path": str(project_path),
        "frameworks": frameworks,
        "languages": languages,
        "total_files": total_files,
        "metadata": metadata,
        "findings": findings,
        "analyzer_statuses": analyzer_statuses,
    }


def _normalize_languages(languages: list[str]) -> list[str]:
    known_languages = {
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
    normalized = []
    for language in languages:
        canonical = known_languages.get(language.strip().lower())
        if canonical is None:
            raise ValueError(f"Unsupported language: {language}")
        if canonical not in normalized:
            normalized.append(canonical)
    return normalized