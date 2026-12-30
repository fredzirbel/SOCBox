"""CLI entry point for SOC Box."""

from __future__ import annotations

import argparse
import sys
import warnings
from pathlib import Path

from socbox import __version__, egress
from socbox.alert import read_alert, why_no_link
from socbox.config import load_config
from socbox.output import render_report
from socbox.scanner import scan_url
from socbox.web.defang import defang


def main() -> None:
    """Parse CLI arguments and run an SOC Box scan."""
    parser = argparse.ArgumentParser(
        prog="socbox",
        description="SOC Box - The SOC Analyst's Toolbox",
    )
    parser.add_argument(
        "url", metavar="URL",
        help="The URL to analyze, or a whole alert in quotes (- reads it from the standard input)",
    )
    parser.add_argument(
        "-c", "--config",
        default=None,
        help="Path to config YAML file (default: config/default.yaml)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show detailed findings for each analyzer",
    )
    parser.add_argument(
        "--no-active",
        action="store_true",
        help="Lexical-only passive mode (disables network/browser analyzers)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "-i", "--interactive",
        action="store_true",
        help=(
            "Open the browser on-screen and pause on an unsolvable CAPTCHA so "
            "you can solve it by hand; analysis resumes once it clears"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    args = parser.parse_args()

    text = sys.stdin.read() if args.url == "-" else args.url
    alert = read_alert(text)
    if len(alert.links) != 1:
        print(
            "\n".join(["Several links found. Scan one of them:", *map(defang, alert.links)])
            if alert.links else why_no_link(text, alert), file=sys.stderr,
        )
        sys.exit(2)
    url = alert.links[0]
    if url in alert.unpacked:
        print(f"Unpacked from {' and '.join(alert.unpacked[url][0])}: {defang(url)}")

    try:
        config = load_config(args.config)
    except Exception as e:
        print(f"Error loading config: {e}", file=sys.stderr)
        sys.exit(1)

    if args.no_color:
        from socbox.output import console
        console.no_color = True

    # Suppress SSL warnings only when SSL verification is explicitly disabled.
    if not config.get("requests", {}).get("verify_ssl", True):
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")

    # Set up screenshots directory
    project_root = Path(__file__).resolve().parent.parent.parent
    screenshot_dir = project_root / "screenshots"
    screenshot_dir.mkdir(exist_ok=True)

    report = scan_url(
        url,
        config,
        passive_only=args.no_active,
        screenshot_dir=str(screenshot_dir),
        interactive=args.interactive,
    )
    render_report(report, verbose=args.verbose)
    if not args.no_active:
        print(f"Link opened from: {egress.route()}")


if __name__ == "__main__":
    main()
