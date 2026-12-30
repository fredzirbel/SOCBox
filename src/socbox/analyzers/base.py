"""Base analyzer interfaces for SOC Box."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from socbox.models import AnalyzerResult, PageFacts
from socbox.visit import Visit


class BaseAnalyzer(ABC):
    """Checks an address without opening the page: its name, domain, certificate or feeds."""

    name: str = ""

    @abstractmethod
    def analyze(self, url: str, config: dict[str, Any]) -> AnalyzerResult:
        """Return the findings about *url*."""


class VisitAnalyzer(ABC):
    """Checks the recording of a visit. It never opens the link itself."""

    name: str = ""

    @abstractmethod
    def analyze(
        self, visit: Visit, facts: list[PageFacts], config: dict[str, Any],
    ) -> AnalyzerResult:
        """Return the findings. *facts* holds one entry for each screen."""
