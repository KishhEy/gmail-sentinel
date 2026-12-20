"""CLI entry point for Gmail Sentinel."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sentinel.config import Config
from sentinel.dashboard import serve_dashboard
from sentinel.pipeline import run_pipeline
from sentinel.storage import SentinelStorage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gmail-sentinel",
        description="Filter, categorize, report, and security-check your Gmail inbox.",
    )
    parser.add_argument(
        "--mode",
        choices=("demo", "live"),
        default=None,
        help="Run on synthetic demo emails or your live Gmail inbox (default: SENTINEL_MODE or demo).",
    )
    parser.add_argument(
        "--query",
        default="is:unread",
        help="Gmail search query used in live mode (default: is:unread).",
    )
    parser.add_argument(
        "--max-results",
        type=int,
        default=25,
        help="Maximum number of emails to fetch and process (default: 25).",
    )
    parser.add_argument(
        "--format",
        choices=("md", "html", "both"),
        default="both",
        help="Report output format (default: both).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Reprocess emails even if already stored in SQLite.",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Show summary statistics from the local SQLite database and exit.",
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch the local Insights web dashboard for processed emails.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host interface for the dashboard server (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port for the dashboard server (default: 8080).",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Optional override path to the SQLite database file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = Config.from_env(Path.cwd())
    db_path = Path(args.db) if args.db else config.db_path

    if args.dashboard:
        serve_dashboard(db_path=db_path, host=args.host, port=args.port)
        return 0

    if args.stats:
        with SentinelStorage(db_path) as storage:
            print(json.dumps(storage.get_stats(), indent=2))
            jobs = storage.get_job_applications()
            if jobs:
                print("\nTracked Job Applications:")
                for job in jobs:
                    print(f"  - {job['company']} | {job['stage']} | {job['subject']}")
        return 0

    analyzed, report_paths = run_pipeline(
        config=config,
        mode=args.mode,
        query=args.query,
        max_results=args.max_results,
        report_format=args.format,
        force_reprocess=args.force,
    )

    if not analyzed:
        print("No new emails to process (use --force to reprocess previously seen emails).")
        return 0

    flagged = sum(1 for item in analyzed if item.security.risk_score >= config.security_alert_threshold)
    print(f"Processed {len(analyzed)} email(s). Flagged {flagged} suspicious email(s).")
    for item in analyzed:
        print(
            f"  [{item.classification.category:16s}] "
            f"[{item.classification.priority:8s}] "
            f"(risk {item.security.risk_score:3d}) "
            f"{item.email.subject}"
        )

    print("\nGenerated report(s):")
    for path in report_paths:
        print(f"  - {path.resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
