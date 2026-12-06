"""Opt-in vulnerability lookups against OSV.dev using dependency coordinates only."""

import json
import re
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from typing import Any

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.analyzers.tree_sitter_support import AnalyzerUnavailableError
from projectanalyser.core.discovery import discover_files
from projectanalyser.findings.models import Finding, Severity

OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
REQUEST_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 5_000_000
MAX_DEPENDENCIES = 2_000
QUERY_BATCH_SIZE = 100
CACHE_TTL_SECONDS = 3_600
CACHE_MAX_ENTRIES = 1_000
EXACT_VERSION = re.compile(r"^v?[0-9][A-Za-z0-9.+_-]*$")
PREFERRED_LOCKFILES = {
    "poetry.lock",
    "package-lock.json",
    "cargo.lock",
    "go.sum",
    "gemfile.lock",
    "composer.lock",
    "packages.lock.json",
    "gradle.lockfile",
}
_cache: dict[tuple[str, str, str], tuple[float, list[dict[str, Any]]]] = {}
_cache_lock = threading.Lock()


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str
    file: str
    line: int | None = None


class OsvLookupError(AnalyzerUnavailableError):
    """Raised when an opted-in advisory lookup cannot produce reliable results."""


class OsvDependencyAnalyzer(BaseAnalyzer):
    """Check pinned local dependencies with OSV.dev; never invoked by default."""

    name = "OSV Dependency Vulnerability Analyzer"
    category = "security"
    supported_languages = ("*",)

    def analyze(self, project_path: Path) -> list[Finding]:
        project_path = project_path.resolve()
        dependencies = self._collect_dependencies(project_path)
        if not dependencies:
            return []
        if len(dependencies) > MAX_DEPENDENCIES:
            raise OsvLookupError(
                f"OSV lookup is limited to {MAX_DEPENDENCIES} dependency entries per scan."
            )

        coordinates = list(
            dict.fromkeys((item.ecosystem, item.name, item.version) for item in dependencies)
        )
        vulnerabilities = self._query(coordinates)
        findings: list[Finding] = []
        for dependency in dependencies:
            package_vulnerabilities = vulnerabilities.get(
                (dependency.ecosystem, dependency.name, dependency.version),
                [],
            )
            for vulnerability in package_vulnerabilities:
                findings.append(self._finding(dependency, vulnerability))
        return findings

    def _collect_dependencies(self, project_path: Path) -> list[Dependency]:
        collected: list[Dependency] = []
        files = sorted(
            discover_files(project_path),
            key=lambda item: (
                item.name.lower() not in PREFERRED_LOCKFILES,
                str(item).lower(),
            ),
        )
        for file_path in files:
            name = file_path.name.lower()
            if not (
                name.startswith("requirements") and name.endswith(".txt")
                or name in {
                    "pyproject.toml", "poetry.lock", "package.json", "package-lock.json",
                    "cargo.lock", "cargo.toml", "go.mod", "go.sum", "gemfile.lock",
                    "composer.lock", "pom.xml", "packages.lock.json", "gradle.lockfile",
                }
            ):
                continue
            try:
                if file_path.stat().st_size > 5_000_000:
                    continue
                content = file_path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            relative = str(file_path.relative_to(project_path))
            collected.extend(self._parse_file(name, content, relative))
        unique: dict[tuple[str, str, str], Dependency] = {}
        for dependency in collected:
            coordinate = (dependency.ecosystem, dependency.name, dependency.version)
            unique.setdefault(coordinate, dependency)
        return list(unique.values())

    def _parse_file(self, name: str, content: str, file: str) -> list[Dependency]:
        if name.startswith("requirements") and name.endswith(".txt"):
            return self._requirements(content, file)
        if name in {"pyproject.toml", "poetry.lock", "cargo.lock", "cargo.toml"}:
            return self._toml(name, content, file)
        if name in {"package.json", "package-lock.json", "composer.lock", "packages.lock.json"}:
            return self._json(name, content, file)
        if name == "go.mod":
            return self._go_mod(content, file)
        if name == "go.sum":
            return self._go_sum(content, file)
        if name == "gemfile.lock":
            return self._gemfile_lock(content, file)
        if name == "pom.xml":
            return self._maven(content, file)
        if name == "gradle.lockfile":
            return self._gradle_lock(content, file)
        return []

    @staticmethod
    def _requirements(content: str, file: str) -> list[Dependency]:
        result = []
        pattern = re.compile(
            r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*==\s*"
            r"([A-Za-z0-9][A-Za-z0-9.+!_-]*)"
        )
        for line_number, line in enumerate(content.splitlines(), start=1):
            match = pattern.match(line.split("#", 1)[0])
            if match:
                result.append(
                    Dependency(match.group(1).replace("_", "-").lower(), match.group(2), "PyPI", file, line_number)
                )
        return result

    @staticmethod
    def _toml(name: str, content: str, file: str) -> list[Dependency]:
        result = []
        try:
            parser = import_module("tomllib")
        except ImportError:
            try:
                parser = import_module("tomli")
            except ImportError as error:
                raise OsvLookupError(
                    "TOML dependency parsing on Python 3.10 requires the declared tomli dependency."
                ) from error
        try:
            data = parser.loads(content)
        except ValueError:
            return result

        if name == "poetry.lock":
            for package in data.get("package", []):
                package_name = package.get("name")
                version = package.get("version")
                if package_name and _is_exact_version(version):
                    result.append(Dependency(package_name.lower(), version, "PyPI", file))
        elif name == "cargo.lock":
            for package in data.get("package", []):
                package_name = package.get("name")
                version = package.get("version")
                if package_name and _is_exact_version(version):
                    result.append(Dependency(package_name, version, "crates.io", file))
        elif name == "cargo.toml":
            dependencies = data.get("dependencies", {})
            for package_name, declaration in dependencies.items():
                version = declaration if isinstance(declaration, str) else declaration.get("version")
                if _is_exact_version(version):
                    result.append(Dependency(package_name, version, "crates.io", file))
        else:
            project_dependencies = data.get("project", {}).get("dependencies", [])
            result.extend(_parse_pep508(item, file) for item in project_dependencies)
            result = [dependency for dependency in result if dependency is not None]
            poetry_dependencies = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            for package_name, declaration in poetry_dependencies.items():
                if package_name.lower() == "python":
                    continue
                version = declaration if isinstance(declaration, str) else declaration.get("version")
                if isinstance(version, str) and version.startswith("=="):
                    version = version[2:]
                if _is_exact_version(version):
                    result.append(Dependency(package_name.lower(), version, "PyPI", file))
        return result

    @staticmethod
    def _json(name: str, content: str, file: str) -> list[Dependency]:
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return []
        if not isinstance(data, dict):
            return []
        if name == "package.json":
            result = []
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                dependencies = data.get(section) or {}
                if not isinstance(dependencies, dict):
                    continue
                for package_name, version in dependencies.items():
                    if _is_exact_version(version):
                        result.append(Dependency(package_name, version.lstrip("v"), "npm", file))
            return result
        if name == "package-lock.json":
            return _npm_lock(data, file)
        if name == "composer.lock":
            packages = data.get("packages", [])
            packages_dev = data.get("packages-dev", [])
            if not isinstance(packages, list) or not isinstance(packages_dev, list):
                return []
            return [
                Dependency(package["name"], package["version"].lstrip("v"), "Packagist", file)
                for package in packages + packages_dev
                if isinstance(package, dict)
                and isinstance(package.get("name"), str)
                and _is_exact_version(package.get("version"))
            ]
        if name == "packages.lock.json":
            result = []
            for framework in (data.get("dependencies") or {}).values():
                if not isinstance(framework, dict):
                    continue
                for package_name, package in framework.items():
                    version = package.get("resolved") if isinstance(package, dict) else None
                    if _is_exact_version(version):
                        result.append(Dependency(package_name, version, "NuGet", file))
            return result
        return []

    @staticmethod
    def _go_mod(content: str, file: str) -> list[Dependency]:
        result = []
        in_require_block = False
        pattern = re.compile(r"^\s*([^\s()]+)\s+(v[0-9][^\s]+)")
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("require ("):
                in_require_block = True
                continue
            if in_require_block and stripped == ")":
                in_require_block = False
                continue
            if stripped.startswith("require "):
                stripped = stripped[len("require "):]
            elif not in_require_block:
                continue
            match = pattern.match(stripped)
            if match and "=>" not in stripped and _is_exact_version(match.group(2)):
                result.append(Dependency(match.group(1), match.group(2), "Go", file))
        return result

    @staticmethod
    def _go_sum(content: str, file: str) -> list[Dependency]:
        result = []
        pattern = re.compile(r"^([^\s]+)\s+(v[0-9][^\s]+)\s+h1:")
        for line in content.splitlines():
            match = pattern.match(line)
            if match and not match.group(2).endswith("/go.mod"):
                result.append(Dependency(match.group(1), match.group(2), "Go", file))
        return result

    @staticmethod
    def _gemfile_lock(content: str, file: str) -> list[Dependency]:
        result = []
        in_specs = False
        pattern = re.compile(r"^\s{4}([A-Za-z0-9_.-]+) \(([^ )]+)\)")
        for line in content.splitlines():
            if line == "  specs:":
                in_specs = True
                continue
            if in_specs and line and not line.startswith("    "):
                in_specs = False
            if in_specs:
                match = pattern.match(line)
                if match and _is_exact_version(match.group(2)):
                    result.append(Dependency(match.group(1), match.group(2), "RubyGems", file))
        return result

    @staticmethod
    def _maven(content: str, file: str) -> list[Dependency]:
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", content, re.IGNORECASE):
            return []
        try:
            root = ET.fromstring(content)
        except ET.ParseError:
            return []
        result = []
        for dependency in root.iter():
            if dependency.tag.split("}")[-1] != "dependency":
                continue
            fields = {
                child.tag.split("}")[-1]: (child.text or "").strip()
                for child in dependency
            }
            group = fields.get("groupId")
            artifact = fields.get("artifactId")
            version = fields.get("version")
            if group and artifact and _is_exact_version(version):
                result.append(Dependency(f"{group}:{artifact}", version, "Maven", file))
        return result

    @staticmethod
    def _gradle_lock(content: str, file: str) -> list[Dependency]:
        result = []
        for line in content.splitlines():
            coordinate = line.split("=", 1)[0].strip()
            parts = coordinate.rsplit(":", 2)
            if len(parts) == 3 and _is_exact_version(parts[-1]):
                result.append(Dependency(":".join(parts[:2]), parts[-1], "Maven", file))
        return result

    def _query(
        self,
        coordinates: list[tuple[str, str, str]],
    ) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
        now = time.monotonic()
        results: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        missing = []
        with _cache_lock:
            for coordinate in coordinates:
                cached = _cache.get(coordinate)
                if cached is not None and now - cached[0] < CACHE_TTL_SECONDS:
                    results[coordinate] = cached[1]
                else:
                    _cache.pop(coordinate, None)
                    missing.append(coordinate)

        for start in range(0, len(missing), QUERY_BATCH_SIZE):
            chunk = missing[start : start + QUERY_BATCH_SIZE]
            response = self._send_batch(chunk)
            for coordinate, item in zip(chunk, response):
                vulnerabilities = item.get("vulns", [])
                if not isinstance(vulnerabilities, list) or not all(
                    isinstance(vulnerability, dict) for vulnerability in vulnerabilities
                ):
                    raise OsvLookupError("OSV returned an invalid vulnerability list.")
                results[coordinate] = vulnerabilities
                with _cache_lock:
                    _cache[coordinate] = (time.monotonic(), vulnerabilities)
                    if len(_cache) > CACHE_MAX_ENTRIES:
                        oldest = min(_cache, key=lambda key: _cache[key][0])
                        _cache.pop(oldest, None)
        return results

    @staticmethod
    def _send_batch(
        coordinates: list[tuple[str, str, str]],
    ) -> list[dict[str, Any]]:
        body = {
            "queries": [
                {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
                for ecosystem, name, version in coordinates
            ]
        }
        request = urllib.request.Request(
            OSV_QUERY_BATCH_URL,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "ProjectAnalyser"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
                payload = response.read(MAX_RESPONSE_BYTES + 1)
            if len(payload) > MAX_RESPONSE_BYTES:
                raise OsvLookupError("OSV response exceeded the configured size limit.")
            decoded = json.loads(payload)
        except OsvLookupError:
            raise
        except (OSError, TimeoutError, UnicodeError, json.JSONDecodeError) as error:
            raise OsvLookupError(
                f"OSV lookup failed ({type(error).__name__}); no vulnerability results were assumed."
            ) from error
        results = decoded.get("results") if isinstance(decoded, dict) else None
        if not isinstance(results, list) or len(results) != len(coordinates):
            raise OsvLookupError("OSV returned an incomplete or malformed batch response.")
        if not all(isinstance(item, dict) for item in results):
            raise OsvLookupError("OSV returned a malformed batch result.")
        return results

    @staticmethod
    def _finding(dependency: Dependency, vulnerability: dict[str, Any]) -> Finding:
        advisory_id = vulnerability.get("id")
        if not isinstance(advisory_id, str) or not advisory_id:
            raise OsvLookupError("OSV returned an advisory without an identifier.")
        fixed_versions = _fixed_versions(vulnerability)
        summary = vulnerability.get("summary")
        description = summary if isinstance(summary, str) and summary else (
            f"OSV reports {dependency.name} {dependency.version} as affected by {advisory_id}."
        )
        modified = vulnerability.get("modified")
        if isinstance(modified, str):
            description = f"{description} Advisory modified: {modified}."
        fix_text = (
            f"Upgrade to a fixed version: {', '.join(fixed_versions)}."
            if fixed_versions
            else "Review the OSV advisory for affected and fixed releases before upgrading."
        )
        database_specific = vulnerability.get("database_specific", {})
        if not isinstance(database_specific, dict):
            database_specific = {}
        database_severity = database_specific.get("severity")
        severity = _osv_severity(database_severity)
        cwes = database_specific.get("cwe_ids", [])
        cwe = next(
            (item for item in cwes if isinstance(item, str) and item.startswith("CWE-")),
            None,
        ) if isinstance(cwes, list) else None
        return Finding(
            rule_id="SEC-OSV-001",
            title=f"Vulnerable dependency: {dependency.name} {dependency.version}",
            category="security",
            severity=severity,
            confidence="high",
            file=dependency.file,
            line=dependency.line,
            description=description,
            recommendation=fix_text,
            source="OSV.dev",
            evidence=(
                f"<OSV advisory {advisory_id}; {dependency.ecosystem} package "
                f"{dependency.name} {dependency.version}>"
            ),
            cwe=cwe,
        )


def _is_exact_version(version: Any) -> bool:
    return isinstance(version, str) and bool(EXACT_VERSION.fullmatch(version))


def _parse_pep508(requirement: Any, file: str) -> Dependency | None:
    if not isinstance(requirement, str):
        return None
    match = re.match(
        r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)",
        requirement,
    )
    if not match:
        return None
    return Dependency(match.group(1).replace("_", "-").lower(), match.group(2), "PyPI", file)


def _npm_lock(data: dict[str, Any], file: str) -> list[Dependency]:
    result = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for package_path, package in packages.items():
            if not package_path or not isinstance(package, dict):
                continue
            package_name = package.get("name") or _npm_package_name(package_path)
            version = package.get("version")
            if package_name and _is_exact_version(version):
                result.append(Dependency(package_name, version.lstrip("v"), "npm", file))
        return result

    def visit(dependencies: Any) -> None:
        if not isinstance(dependencies, dict):
            return
        for package_name, package in dependencies.items():
            if not isinstance(package, dict):
                continue
            version = package.get("version")
            if _is_exact_version(version):
                result.append(Dependency(package_name, version.lstrip("v"), "npm", file))
            visit(package.get("dependencies"))

    visit(data.get("dependencies"))
    return result


def _npm_package_name(package_path: str) -> str:
    marker = "node_modules/"
    if marker not in package_path:
        return ""
    return package_path.rsplit(marker, 1)[-1]


def _fixed_versions(vulnerability: dict[str, Any]) -> list[str]:
    versions: set[str] = set()
    affected = vulnerability.get("affected", [])
    if not isinstance(affected, list):
        return []
    for package in affected:
        if not isinstance(package, dict):
            continue
        ranges = package.get("ranges", [])
        if not isinstance(ranges, list):
            continue
        for version_range in ranges:
            if not isinstance(version_range, dict):
                continue
            events = version_range.get("events", [])
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    versions.add(event["fixed"])
    return sorted(versions)


def _osv_severity(value: Any) -> Severity:
    if not isinstance(value, str):
        return Severity.INFO
    return {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "moderate": Severity.MEDIUM,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
    }.get(value.strip().lower(), Severity.INFO)
