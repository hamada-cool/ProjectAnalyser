"""Local, redaction-safe hardcoded secret detection."""

import math
import re
from collections import Counter
from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.core.discovery import discover_files
from projectanalyser.findings.models import Finding, Severity

ASSIGNMENT_PATTERN = re.compile(
    r"""(?ix)
    \b(?P<name>
        (?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|
        auth[_-]?token|client[_-]?secret|github[_-]?token|aws[_-]?(?:access|secret)|
        connection[_-]?string|database[_-]?url|bearer[_-]?token|jwt[_-]?token|
        private[_-]?key)
    )\b
    \s*(?:=|:)\s*
    (?P<quote>["']?)(?P<value>[A-Za-z0-9_./+:=@!${}-]{4,})(?P=quote)
    """
)
AWS_ACCESS_KEY_PATTERN = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
GITHUB_TOKEN_PATTERN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
JWT_PATTERN = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)
DATABASE_URL_PATTERN = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
    r"[^:\s/@]+:[^@\s]+@[^\s]+"
)
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?P<key_type>(?:RSA |EC |OPENSSH )?PRIVATE KEY)-----"
)

ENVIRONMENT_REFERENCE_PATTERN = re.compile(
    r"""(?ix)
    (?:os\s*\.\s*(?:getenv|environ)|process\s*\.\s*env|
    getenv\s*\(|env\s*\(|Deno\.env\.get\s*\(|System\.getenv\s*\()
    """
)
PLACEHOLDERS = {
    "your_password", "your_api_key", "changeme", "change_me", "placeholder",
    "example", "example_key", "none", "null", "password", "secret", "xxx",
    "test", "testing", "dummy", "fake", "replace_me", "todo",
}
MAX_FILE_SIZE = 1_000_000
INDEPENDENT_PATTERNS = (
    (AWS_ACCESS_KEY_PATTERN, "AWS access key"),
    (GITHUB_TOKEN_PATTERN, "GitHub token"),
    (JWT_PATTERN, "JWT token"),
    (DATABASE_URL_PATTERN, "database connection string"),
)


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in frequencies.values())


def _looks_placeholder(value: str) -> bool:
    normalized = value.strip().lower().strip("\"'")
    if normalized in PLACEHOLDERS:
        return True
    if "${" in normalized or "{{" in normalized or "<" in normalized:
        return True
    return normalized.startswith(("env.", "process.env", "os.getenv"))


class SecretsAnalyzer(BaseAnalyzer):
    """Detect hardcoded secrets without exposing their values."""

    name = "Secrets Analyzer"
    category = "security"
    supported_languages = ("*",)

    def analyze(self, project_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        project_path = project_path.resolve()

        for file_path in discover_files(project_path):
            try:
                if file_path.stat().st_size > MAX_FILE_SIZE:
                    continue
                raw_content = file_path.read_bytes()
                if b"\x00" in raw_content:
                    continue
                content = raw_content.decode("utf-8")
            except (OSError, UnicodeError):
                continue

            relative_path = str(file_path.relative_to(project_path))
            lines = content.splitlines()
            nonempty_after = [False] * (len(lines) + 1)
            for index in range(len(lines) - 1, -1, -1):
                nonempty_after[index] = bool(lines[index].strip()) or nonempty_after[index + 1]
            seen_columns: set[int] = set()

            line_offset = 0
            for line_number, line in enumerate(lines, start=1):
                for match in ASSIGNMENT_PATTERN.finditer(line):
                    value = match.group("value").strip()
                    if _looks_placeholder(value):
                        continue
                    if ENVIRONMENT_REFERENCE_PATTERN.search(value):
                        continue
                    column = match.start("value") + 1
                    seen_columns.add(column)
                    findings.append(self._finding(relative_path, line_number, column, "assigned secret"))

                for pattern, label in INDEPENDENT_PATTERNS:
                    for match in pattern.finditer(line):
                        column = match.start() + 1
                        if any(abs(column - existing) <= len(match.group()) for existing in seen_columns):
                            continue
                        seen_columns.add(column)
                        findings.append(
                            Finding(
                                rule_id="SEC-SECRET-001",
                                title=f"Possible Hardcoded {label}",
                                category="security",
                                severity=Severity.CRITICAL if label in {"Private key", "AWS access key"} else Severity.HIGH,
                                confidence="high",
                                file=relative_path,
                                line=line_number,
                                column=column,
                                description=f"A possible {label} was detected. Its value has been redacted.",
                                recommendation="Move the secret to a secrets manager or environment variable and rotate it if exposed.",
                                source="ProjectAnalyser Secrets Analyzer",
                                evidence=f"<redacted {label}>",
                            )
                        )

                for match in PRIVATE_KEY_PATTERN.finditer(line):
                    absolute_position = line_offset + match.start()
                    after_header = absolute_position + len(match.group())
                    if (
                        after_header >= len(content)
                        or content[after_header] not in "\r\n"
                        or not nonempty_after[line_number]
                    ):
                        continue
                    column = match.start() + 1
                    if column not in seen_columns:
                        seen_columns.add(column)
                        findings.append(
                            Finding(
                                rule_id="SEC-SECRET-001",
                                title="Possible Hardcoded Private Key",
                                category="security",
                                severity=Severity.CRITICAL,
                                confidence="high",
                                file=relative_path,
                                line=line_number,
                                column=column,
                                description="A private key header was detected. Key material has been redacted.",
                                recommendation="Remove the key from source control, revoke it, and use a secure secrets manager.",
                                source="ProjectAnalyser Secrets Analyzer",
                                evidence="<redacted private key>",
                            )
                        )
                line_offset += len(line) + (2 if content[line_offset + len(line):].startswith("\r\n") else 1)

            # Assignment values with no label are only reported at strong entropy thresholds.
            for line_number, line in enumerate(lines, start=1):
                for match in re.finditer(r"""["']([A-Za-z0-9+/=_-]{24,})["']""", line):
                    value = match.group(1)
                    if _looks_placeholder(value) or _entropy(value) < 3.8:
                        continue
                    column = match.start(1) + 1
                    if any(abs(column - existing) <= 16 for existing in seen_columns):
                        continue
                    seen_columns.add(column)
                    findings.append(
                        Finding(
                            rule_id="SEC-SECRET-002",
                            title="Possible High-Entropy Secret",
                            category="security",
                            severity=Severity.MEDIUM,
                            confidence="low",
                            file=relative_path,
                            line=line_number,
                            column=column,
                            description="A high-entropy string was detected outside a known secret label.",
                            recommendation="Verify whether this is a secret and rotate or move it to a secrets manager if necessary.",
                            source="ProjectAnalyser Secrets Analyzer",
                            evidence="<redacted high-entropy value>",
                        )
                    )

        return findings

    def _finding(
        self,
        file: str,
        line: int,
        column: int,
        label: str,
    ) -> Finding:
        return Finding(
            rule_id="SEC-SECRET-001",
            title="Possible Hardcoded Secret",
            category="security",
            severity=Severity.HIGH,
            confidence="medium",
            file=file,
            line=line,
            column=column,
            description=f"A possible {label} was detected. Its value has been redacted.",
            recommendation="Move the secret to a secure environment variable or secrets manager and rotate it if exposed.",
            source="ProjectAnalyser Secrets Analyzer",
            evidence="<redacted secret>",
            cwe="CWE-798",
            owasp="A07:2021 - Identification and Authentication Failures",
        )
