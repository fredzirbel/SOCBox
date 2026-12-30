"""Rich terminal output renderer for SOC Box."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from socbox.models import AnalyzerStatus, FeedResult, RiskCategory, ScanReport
from socbox.web.defang import defang
from socbox.web.writeup import KIND_NAMES, actions, defang_indicator, headline, why

console = Console(force_terminal=True)

CATEGORY_COLORS = {
    RiskCategory.NOTHING_FOUND: "cyan",
    RiskCategory.COULD_NOT_CHECK: "white",
    RiskCategory.UNCERTAIN: "yellow",
    RiskCategory.MALICIOUS: "bold red",
    RiskCategory.MALICIOUS_DOWNLOAD: "bold red",
    RiskCategory.SUSPICIOUS_DOWNLOAD: "red",
}

STATUS_SYMBOLS = {
    AnalyzerStatus.COMPLETED: "[green]OK[/green]",
    AnalyzerStatus.SKIPPED: "[yellow]--[/yellow]",
    AnalyzerStatus.ERROR: "[red]ERR[/red]",
}


def render_report(report: ScanReport, verbose: bool = False) -> None:
    """Print the full Rich-formatted scan report to the terminal.

    Args:
        report: The completed ScanReport to render.
        verbose: If True, show detailed findings for each analyzer.
    """
    console.print()
    _render_answer(report)
    _render_steps(report)
    if report.indicators:
        _render_indicators(report)
    if report.score_breakdown.get("clues"):
        _render_clues(report)
    _render_checks(report, verbose)

    if report.redirect_chain:
        _render_redirect_chain(report.redirect_chain)

    feed_matches = [fr for fr in report.feed_results if fr.matched]
    if feed_matches:
        _render_feed_matches(feed_matches)

    _render_screenshot_info(report)
    console.print()


def _render_answer(report: ScanReport) -> None:
    """Render the verdict with its reasons."""
    color = CATEGORY_COLORS.get(report.risk_category, "white")
    sure = f" ({report.confidence:.0f}% confidence)" if report.confidence else ""
    lines = [
        f"[{color}]{report.risk_category.value}[/{color}]{sure}",
        f"[bold]{escape(headline(report))}[/bold]",
        *(f"* {escape(reason)}" for reason in why(report)),
        "",
        f"Link: {escape(defang(report.url))}",
    ]
    if report.final_url and report.final_url != report.url:
        lines.append(f"Leads to: {escape(defang(report.final_url))}")
    lines.append(f"Scanned: {report.timestamp}")
    console.print(Panel("\n".join(lines), title="[bold]SOC Box[/bold]", border_style=color))


def _render_steps(report: ScanReport) -> None:
    """Render what to do next."""
    steps = "\n".join(f"{n}. {s['text']}" for n, s in enumerate(actions(report), 1))
    console.print(Panel(escape(steps), title="[bold]What to do[/bold]", border_style="blue"))


def _render_indicators(report: ScanReport) -> None:
    """Render what to block or search for, defanged."""
    table = Table(title="Indicators")
    table.add_column("Kind")
    table.add_column("Value", overflow="fold")
    table.add_column("Note", overflow="fold")
    for row in report.indicators:
        table.add_row(KIND_NAMES.get(row["kind"], row["kind"]), escape(defang_indicator(row)),
                      escape(row["note"]))
    console.print(table)


def _render_clues(report: ScanReport) -> None:
    """Render how the score came about."""
    table = Table(title=f"Score: {report.overall_score:.0f} of 100")
    table.add_column("Clue", overflow="fold")
    table.add_column("Takes away", justify="right")
    table.add_column("Doubt left", justify="right")
    for clue in report.score_breakdown.get("clues", []):
        table.add_row(escape(f"{clue['label']}: {clue['text']}"), f"{clue['weight']}%",
                      f"{clue['doubt_left']}%")
    console.print(table)


def _render_checks(report: ScanReport, verbose: bool) -> None:
    """Render what each analyzer found."""
    table = Table(title="Checks", show_lines=True)
    table.add_column("Status", justify="center", width=6)
    table.add_column("Analyzer", min_width=25)

    if verbose:
        table.add_column("Findings", min_width=40)

    for result in report.analyzer_results:
        status = STATUS_SYMBOLS.get(result.status, "?")
        row = [status, result.analyzer_name]

        if verbose:
            if result.status == AnalyzerStatus.ERROR:
                findings_str = f"[red]Error: {escape(result.error_message)}[/red]"
            elif result.status == AnalyzerStatus.SKIPPED:
                findings_str = f"[yellow]{result.error_message}[/yellow]"
            elif result.findings:
                findings_str = "\n".join(
                    f"[{_severity_color(f.severity)}]"
                    f"* {escape(f.description)}"
                    f"[/{_severity_color(f.severity)}]"
                    for f in result.findings
                )
            else:
                findings_str = "[dim]No findings[/dim]"
            row.append(findings_str)

        table.add_row(*row)

    console.print(table)


def _render_redirect_chain(chain: list[str]) -> None:
    """Render the redirect chain if present."""
    chain_display = escape(" -> ".join(map(defang, chain)))
    console.print(
        Panel(
            f"[bold]Redirect Chain ({len(chain)} hops):[/bold]\n{chain_display}",
            title="[bold yellow]Redirects[/bold yellow]",
            border_style="yellow",
        )
    )


def _render_feed_matches(feed_matches: list[FeedResult]) -> None:
    """Render threat feed matches."""
    lines = []
    for fr in feed_matches:
        lines.append(f"[bold red]! {fr.feed_name}:[/bold red] {escape(fr.details)}")

    console.print(
        Panel(
            "\n".join(lines),
            title="[bold red]Threat Feed Matches[/bold red]",
            border_style="red",
        )
    )


def _render_screenshot_info(report: ScanReport) -> None:
    """Render the screenshot file path or failure notice."""
    if report.screenshot_path:
        console.print(
            Panel(
                f"[bold]Saved to:[/bold] {report.screenshot_path}",
                title="[bold cyan]Screenshot[/bold cyan]",
                border_style="cyan",
            )
        )
    else:
        console.print("[dim]Screenshot: not captured (passive mode or capture failed)[/dim]")


def _severity_color(severity: str) -> str:
    """Map finding severity to a Rich color.

    Args:
        severity: One of 'info', 'low', 'medium', 'high', 'critical'.

    Returns:
        A Rich color string.
    """
    return {
        "info": "dim",
        "low": "cyan",
        "medium": "yellow",
        "high": "red",
        "critical": "bold red",
    }.get(severity, "white")
