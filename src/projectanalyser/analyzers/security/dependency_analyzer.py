"""Offline dependency manifest security analysis."""

import json
import re
from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.core.discovery import MAX_DISCOVERY_FILE_SIZE, discover_files
from projectanalyser.findings.models import Finding, Severity


class DependencyAnalyzer(BaseAnalyzer):
    name = "Dependency Security Analyzer"
    category = "security"
    supported_languages = ("*",)

    def analyze(self, project_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        project_path = project_path.resolve()

        for file_path in discover_files(project_path):
            name = file_path.name.lower()
            if name not in {
                "requirements.txt", "requirements-dev.txt", "package.json",
                "pyproject.toml", "composer.json", "go.mod", "cargo.toml",
                "gemfile", "pom.xml", "build.gradle", "build.gradle.kts",
            }:
                continue
            try:
                if file_path.stat().st_size > MAX_DISCOVERY_FILE_SIZE:
                    continue
                raw_content = file_path.read_bytes()
                if b"\x00" in raw_content:
                    continue
                content = raw_content.decode("utf-8")
            except (OSError, UnicodeError):
                continue
            relative = str(file_path.relative_to(project_path))

            if name.startswith("requirements"):
                findings.extend(self._requirements(relative, content))
            elif name == "package.json":
                findings.extend(self._package_json(file_path, relative, content))
            elif name in {"pyproject.toml", "go.mod", "cargo.toml", "gemfile", "pom.xml"}:
                findings.extend(self._generic_manifest(relative, content, name))

        return findings

    def _requirements(self, file: str, content: str) -> list[Finding]:
        findings = []
        for number, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue
            package = re.split(r"[<>=!~;\[]", stripped, maxsplit=1)[0].strip()
            if package and not re.search(r"(?:==|~=|>=|<=|!=|<|>)", stripped):
                findings.append(self._finding(
                    "SEC-DEP-001", "Dependency Version Not Pinned",
                    file, number, "A Python dependency does not declare an explicit fixed version.",
                    "Pin reviewed dependencies and record them in a lockfile.",
                ))
        return findings

    def _package_json(self, path: Path, file: str, content: str) -> list[Finding]:
        findings = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings
        dependencies = {}
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            dependencies.update(data.get(section, {}) or {})
        for package, version in dependencies.items():
            if isinstance(version, str) and not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+", version):
                findings.append(self._finding(
                    "SEC-DEP-002", "Dependency Version Not Exact",
                    file, 1, f"Package '{package}' uses a range or tag instead of an exact version.",
                    "Pin dependencies and use a lockfile for reproducible installs.",
                ))
        return findings

    def _generic_manifest(self, file: str, content: str, name: str) -> list[Finding]:
        findings = []
        for number, line in enumerate(content.splitlines(), start=1):
            if re.search(r"(?i)(?:password|secret|token)\s*(?:=|:)\s*[\"'][^\"']+[\"']", line):
                findings.append(self._finding(
                    "SEC-DEP-003", "Secret in Dependency Manifest",
                    file, number, "A likely credential was detected in a dependency manifest.",
                    "Remove the credential, rotate it, and use package manager secret configuration.",
                ))
        return findings

    @staticmethod
    def _finding(rule_id: str, title: str, file: str, line: int, description: str, recommendation: str) -> Finding:
        return Finding(
            rule_id=rule_id,
            title=title,
            category="security",
            severity=Severity.MEDIUM,
            confidence="medium",
            file=file,
            line=line,
            description=description,
            recommendation=recommendation,
            source="ProjectAnalyser Dependency Security Analyzer",
            evidence="<dependency metadata only>",
        )
