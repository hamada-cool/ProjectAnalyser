"""Base contract for all ProjectAnalyser analyzers."""

from abc import ABC, abstractmethod
from pathlib import Path

from projectanalyser.findings.models import Finding


class BaseAnalyzer(ABC):
    """Abstract base class for language-specific analyzers."""

    name: str = "Base Analyzer"
    aliases: tuple[str, ...] = ()
    supported_languages: tuple[str, ...] = ()

    @abstractmethod
    def analyze(self, project_path: Path) -> list[Finding]:
        """Analyze a project and return standardized findings."""
        raise NotImplementedError