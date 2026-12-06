"""Registry for managing project analyzers."""

from projectanalyser.analyzers.base import BaseAnalyzer


class AnalyzerRegistry:
    """Register and retrieve analyzers."""

    def __init__(self) -> None:
        self._analyzers: list[BaseAnalyzer] = []

    def register(self, analyzer: BaseAnalyzer) -> None:
        """Register an analyzer."""
        if not isinstance(analyzer, BaseAnalyzer):
            raise TypeError("Analyzer must inherit from BaseAnalyzer.")

        if any(
            existing.name == analyzer.name
            for existing in self._analyzers
        ):
            raise ValueError(
                f"Analyzer '{analyzer.name}' is already registered."
            )

        self._analyzers.append(analyzer)

    def get_analyzers(self, language: str) -> list[BaseAnalyzer]:
        """Get analyzers supporting a specific language."""
        return [
            analyzer
            for analyzer in self._analyzers
            if language in analyzer.supported_languages
            or "*" in analyzer.supported_languages
        ]

    def get_all(self) -> list[BaseAnalyzer]:
        """Return all registered analyzers."""
        return self._analyzers.copy()