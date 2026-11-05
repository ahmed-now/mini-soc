
"""Command-line interface for Mini-SOC."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .parser import parse_lines
from .detector import detect_all
from .collector import collect_auth_logs, CollectorError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minisoc",
        description="Mini-SOC Security Monitoring and Threat Detection"
    )

    source_group = parser.add_mutually_exclusive_group(required=True)

    source_group.add_argument(
        "--input",
        type=Path,
        help="Path to an authentication log file"
    )

    source_group.add_argument(
        "--auto",
        action="store_true",
        help="Automatically discover and collect authentication logs"
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/alerts.json"),
        help="Output JSON report path (default: reports/alerts.json)"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed attempts threshold (default: 5)"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=10,
        help="Detection time window in minutes (default: 10)"
    )

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.threshold < 2:
        parser.error("--threshold must be at least 2")

    if args.window < 1:
        parser.error("--window must be at least 1")

    # Step 1: Collect log lines
    if args.auto:
        print("[*] Discovering authentication log source...")

        try:
            collection = collect_auth_logs()
        except CollectorError as exc:
            print(f"[ERROR] Log collection failed: {exc}")
            return 1

        source = collection.source
        log_lines = collection.lines

        # Windows logs need a dedicated parser that we have not
        # implemented yet. Do not silently treat them as Linux logs.
        if source.startswith("Windows"):
            print(
                "[ERROR] Windows log collection is available, "
                "but Windows event parsing is not implemented yet."
            )
            return 1

        print(f"[+] Log source: {source}")

    else:
        if not args.input.is_file():
            print(f"[ERROR] Input file not found: {args.input}")
            return 1

        try:
            log_lines = args.input.read_text(
                encoding="utf-8",
                errors="replace"
            ).splitlines()
        except OSError as exc:
            print(f"[ERROR] Could not read input file: {exc}")
            return 1

        source = str(args.input)

    # Step 2: Parse events
    events = parse_lines(log_lines)

    print(f"[+] Log lines collected: {len(log_lines)}")
    print(f"[+] Events parsed: {len(events)}")

    # Step 3: Detect threats
    alerts = detect_all(
        events,
        threshold=args.threshold,
        window_minutes=args.window
    )

    # Step 4: Build report
    report = {
        "tool": "Mini-SOC",
        "source": source,
        "events_parsed": len(events),
        "alerts_generated": len(alerts),
        "configuration": {
            "threshold": args.threshold,
            "window_minutes": args.window,
        },
        "alerts": alerts,
    }

    # Step 5: Save report
    try:
        args.output.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        args.output.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )
    except OSError as exc:
        print(f"[ERROR] Could not write report: {exc}")
        return 1

    print(f"[+] Alerts generated: {len(alerts)}")
    print(f"[+] Report written to: {args.output}")

    if not alerts:
        print("[INFO] No suspicious activity detected.")

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['title']} | "
            f"IP={alert['source_ip']} | "
            f"failures={alert['failed_attempts']}"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
