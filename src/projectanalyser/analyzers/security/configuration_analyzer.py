"""Security checks for common configuration and infrastructure files."""

import re
from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.core.discovery import discover_files
from projectanalyser.findings.models import Finding, Severity


class ConfigurationAnalyzer(BaseAnalyzer):
    name = "Security Configuration Analyzer"
    category = "security"
    supported_languages = ("*",)

    def analyze(self, project_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        project_path = project_path.resolve()

        rules = (
            (re.compile(r"(?im)^\s*FROM\s+[^\s:]+\s*$"), "SEC-CFG-001", "Unpinned Container Base Image", "HIGH", "Pin the Docker base image to a trusted immutable tag or digest."),
            (re.compile(r"(?im)^\s*USER\s+(?:root|0)\b"), "SEC-CFG-002", "Container Runs as Root", "HIGH", "Create and switch to a non-root user."),
            (re.compile(r"(?i)\bprivileged\s*:\s*true\b"), "SEC-CFG-003", "Privileged Container", "HIGH", "Disable privileged mode and use the minimum required capabilities."),
            (re.compile(r"(?i)\brunAsUser\s*:\s*0\b"), "SEC-CFG-004", "Kubernetes Runs as Root", "HIGH", "Set runAsNonRoot and a non-zero runAsUser."),
            (re.compile(r"(?i)\ballowPrivilegeEscalation\s*:\s*true\b"), "SEC-CFG-005", "Privilege Escalation Allowed", "HIGH", "Set allowPrivilegeEscalation to false."),
            (re.compile(r"(?i)\bpull_request_target\b"), "SEC-CFG-006", "Dangerous GitHub Actions Trigger", "MEDIUM", "Avoid pull_request_target or strictly restrict permissions and untrusted checkout usage."),
            (re.compile(r"(?i)\bpermissions\s*:\s*write-all\b"), "SEC-CFG-007", "Overbroad GitHub Actions Permissions", "MEDIUM", "Set an explicit least-privilege permissions block."),
            (re.compile(r"(?i)\bverify\s*=\s*false\b"), "SEC-CFG-008", "TLS Verification Disabled", "HIGH", "Enable certificate verification."),
        )

        for file_path in discover_files(project_path):
            name = file_path.name.lower()
            is_config = (
                name == "dockerfile"
                or name.startswith("docker-compose")
                or name.endswith((".yaml", ".yml", ".env"))
                or ".github" in file_path.as_posix()
            )
            if not is_config:
                continue
            try:
                if file_path.stat().st_size > 1_000_000:
                    continue
                raw_content = file_path.read_bytes()
                if b"\x00" in raw_content:
                    continue
                content = raw_content.decode("utf-8")
            except (OSError, UnicodeError):
                continue
            relative = str(file_path.relative_to(project_path))
            for line_number, line in enumerate(content.splitlines(), start=1):
                for pattern, rule_id, title, severity_name, recommendation in rules:
                    if pattern.search(line):
                        severity = getattr(Severity, severity_name)
                        findings.append(Finding(
                            rule_id=rule_id,
                            title=title,
                            category="security",
                            severity=severity,
                            confidence="high",
                            file=relative,
                            line=line_number,
                            description=f"A potentially unsafe configuration was detected: {title}.",
                            recommendation=recommendation,
                            source="ProjectAnalyser Security Configuration Analyzer",
                            evidence="<configuration setting; value redacted>",
                        ))
        return findings
