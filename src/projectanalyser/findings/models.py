"""Unified analysis finding models."""

from enum import Enum

from pydantic import BaseModel


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: str = "medium"
    file: str
    line: int | None = None
    column: int | None = None
    description: str
    recommendation: str
    source: str
    evidence: str | None = None
    cwe: str | None = None
    owasp: str | None = None