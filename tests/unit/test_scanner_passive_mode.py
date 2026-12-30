from socbox.analyzers.base import BaseAnalyzer
from socbox.models import AnalyzerResult, AnalyzerStatus
from socbox.scanner import scan_url


class _LexicalAnalyzer(BaseAnalyzer):
    name = "URL Lexical Analysis"

    def analyze(self, *args):  # type: ignore[override]
        return AnalyzerResult(
            analyzer_name=self.name,
            status=AnalyzerStatus.COMPLETED,
            findings=[],
        )


class _HTTPAnalyzer(BaseAnalyzer):
    name = "HTTP Response Analysis"

    def analyze(self, *args):  # type: ignore[override]
        raise AssertionError("HTTP analyzer should be skipped in passive mode")


def _config() -> dict:
    return {
        "scoring": {
            "thresholds": {"safe": 30, "malicious": 70},
        }
    }


def test_passive_mode_skips_network_and_browser_analyzers(monkeypatch) -> None:
    monkeypatch.setattr("socbox.scanner.ADDRESS_ANALYZERS", [_LexicalAnalyzer])
    monkeypatch.setattr("socbox.scanner.VISIT_ANALYZERS", [_HTTPAnalyzer])

    def _fail_get_browser(**kwargs):
        raise AssertionError("Browser should not be initialized in passive mode")

    monkeypatch.setattr("socbox.scanner._get_browser", _fail_get_browser)

    report = scan_url(
        "https://example.com",
        _config(),
        passive_only=True,
        screenshot_dir="",
    )

    statuses = {r.analyzer_name: r.status for r in report.analyzer_results}
    assert statuses["URL Lexical Analysis"] == AnalyzerStatus.COMPLETED
    assert statuses["HTTP Response Analysis"] == AnalyzerStatus.SKIPPED
