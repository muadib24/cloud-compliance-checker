#!/usr/bin/env python3
"""CLI interface for the Cloud Compliance Checker."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from typing import Optional

from src.checker import ComplianceChecker
from src.models import CheckStatus, ComplianceReport, Severity

# ---------------------------------------------------------------------------
# ANSI colour helpers (no external dependencies)
# ---------------------------------------------------------------------------

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

FG_RED = "\033[91m"
FG_GREEN = "\033[92m"
FG_YELLOW = "\033[93m"
FG_BLUE = "\033[94m"
FG_MAGENTA = "\033[95m"
FG_CYAN = "\033[96m"
FG_WHITE = "\033[97m"

STATUS_COLOURS = {
    CheckStatus.PASS: FG_GREEN,
    CheckStatus.FAIL: FG_RED,
    CheckStatus.ERROR: FG_MAGENTA,
    CheckStatus.WARNING: FG_YELLOW,
}

SEVERITY_COLOURS = {
    Severity.CRITICAL: FG_RED,
    Severity.HIGH: FG_YELLOW,
    Severity.MEDIUM: FG_CYAN,
    Severity.LOW: FG_BLUE,
}


def _c(text: str, colour: str) -> str:
    return f"{colour}{text}{RESET}"


# ---------------------------------------------------------------------------
# Pretty-print helpers
# ---------------------------------------------------------------------------

BANNER = rf"""
{FG_CYAN}{BOLD}
   _____ _                 _    ____                      _ _
  / ____| |               | |  / ___|___  _ __ ___  _ __ | (_) __ _ _ __   ___ ___
 | |    | | ___  _   _  __| | | |   / _ \| '_ ` _ \| '_ \| | |/ _` | '_ \ / __/ _ \
 | |____| |/ _ \| | | |/ _` | | |__| (_) | | | | | | |_) | | | (_| | | | | (_|  __/
  \_____|_|\___/ \__,_|\__,_|  \____\___/|_| |_| |_| .__/|_|_|\__,_|_| |_|\___\___|
                                                    |_|
   _____ _               _
  / ____| |             | |
 | |    | |__   ___  ___| | _____ _ __
 | |    | '_ \ / _ \/ __| |/ / _ \ '__|
 | |____| | | |  __/ (__|   <  __/ |
  \_____|_| |_|\___|\___|_|\_\___|_|
{RESET}"""


def print_banner() -> None:
    print(BANNER)


def print_summary(report: ComplianceReport) -> None:
    score = report.compliance_score
    if score >= 80:
        score_col = FG_GREEN
    elif score >= 60:
        score_col = FG_YELLOW
    else:
        score_col = FG_RED

    print(f"\n{BOLD}{'═' * 70}{RESET}")
    print(f"{BOLD}  COMPLIANCE SUMMARY{RESET}")
    print(f"{'═' * 70}")
    print(f"  Score:          {_c(f'{score}%', score_col + BOLD)}")
    print(f"  Total Checks:   {report.total_checks}")
    print(f"  {_c('✔ Passed', FG_GREEN)}:       {report.passed_checks}")
    print(f"  {_c('✘ Failed', FG_RED)}:       {report.failed_checks}")
    print(f"  {_c('⚠ Errors', FG_MAGENTA)}:       {report.error_checks}")
    print(f"  Frameworks:     {', '.join(report.frameworks)}")
    print(f"  Account:        {report.aws_account_id or 'N/A'}")
    print(f"  Region:         {report.aws_region or 'N/A'}")
    print(f"{'═' * 70}\n")


def print_results_table(report: ComplianceReport, verbose: bool = False) -> None:
    sorted_results = sorted(
        report.results,
        key=lambda x: (
            x.status != CheckStatus.FAIL,
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(x.severity.value)
            if x.severity.value in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] else 99,
        ),
    )

    hdr = f"  {'ID':<10} {'Title':<35} {'Status':<10} {'Severity':<12} {'Control':<10}"
    print(f"{BOLD}{hdr}{RESET}")
    print(f"  {'─' * 77}")

    for r in sorted_results:
        st_col = STATUS_COLOURS.get(r.status, "")
        sv_col = SEVERITY_COLOURS.get(r.severity, "")
        control = r.iso27001_control or r.nist_control or "—"
        print(
            f"  {r.check_id:<10} "
            f"{r.title:<35} "
            f"{_c(r.status.value:<10, st_col)} "
            f"{_c(r.severity.value:<12, sv_col)} "
            f"{control:<10}"
        )

        if verbose and r.status == CheckStatus.FAIL:
            print(f"  {DIM}  ↳ {r.description}{RESET}")
            if r.affected_resources:
                for ar in r.affected_resources[:3]:
                    print(f"  {DIM}    • {ar.resource_type}: {ar.resource_id}{RESET}")
                if len(r.affected_resources) > 3:
                    print(f"  {DIM}    ... +{len(r.affected_resources) - 3} more{RESET}")
            print(f"  {FG_CYAN}  ⮕ {r.remediation}{RESET}")
            print()

    print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloud-compliance-checker",
        description="Automated cloud security compliance checker against ISO 27001 and NIST CSF controls.",
    )
    parser.add_argument("--profile", type=str, default=None, help="AWS named profile to use")
    parser.add_argument("--region", type=str, default=None, help="AWS region (default: session default)")
    parser.add_argument(
        "--framework", type=str, default="all",
        choices=["iso27001", "nist", "all"],
        help="Compliance framework to check against (default: all)",
    )
    parser.add_argument(
        "--output", type=str, default="json",
        choices=["json", "html", "csv"],
        help="Output report format (default: json)",
    )
    parser.add_argument("--output-file", type=str, default=None, help="Path to write the report file")
    parser.add_argument(
        "--severity-filter", type=str, default=None,
        help="Comma-separated severity levels to include (e.g. CRITICAL,HIGH)",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Show detailed findings in console")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress console output except errors")
    return parser


def parse_severity_filter(raw: Optional[str]) -> Optional[list[Severity]]:
    if raw is None:
        return None
    values = [v.strip().upper() for v in raw.split(",") if v.strip()]
    result: list[Severity] = []
    for v in values:
        try:
            result.append(Severity(v))
        except ValueError:
            print(f"{FG_RED}Warning: unknown severity '{v}', ignoring.{RESET}", file=sys.stderr)
    return result or None


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    log_level = logging.WARNING if args.quiet else (logging.DEBUG if args.verbose else logging.INFO)
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if not args.quiet:
        print_banner()

    frameworks = ["iso27001", "nist"] if args.framework == "all" else [args.framework]
    severity_filter = parse_severity_filter(args.severity_filter)

    if not args.quiet:
        print(f"{DIM}  Initializing checker...{RESET}")
        print(f"{DIM}  Profile: {args.profile or 'default'}  |  Region: {args.region or 'default'}  |  Frameworks: {', '.join(frameworks)}{RESET}\n")

    try:
        checker = ComplianceChecker(
            profile=args.profile,
            region=args.region,
            frameworks=frameworks,
            severity_filter=severity_filter,
        )
    except Exception as exc:
        print(f"\n{FG_RED}Error initializing checker: {exc}{RESET}", file=sys.stderr)
        return 1

    if not args.quiet:
        print(f"  Running {len(checker._checks)} checks...\n")

    start = time.monotonic()
    try:
        report = checker.run_all_checks()
    except Exception as exc:
        print(f"\n{FG_RED}Error running checks: {exc}{RESET}", file=sys.stderr)
        return 1
    elapsed = time.monotonic() - start

    if not args.quiet:
        print_results_table(report, verbose=args.verbose)
        print_summary(report)
        print(f"  {DIM}Completed in {elapsed:.1f}s{RESET}\n")

    content = checker.generate_report(report=report, fmt=args.output, output_file=args.output_file)

    if args.output_file:
        if not args.quiet:
            print(f"  {FG_GREEN}Report saved to: {args.output_file}{RESET}\n")
    else:
        if args.quiet:
            print(content)

    has_critical = any(
        r.status == CheckStatus.FAIL and r.severity == Severity.CRITICAL
        for r in report.results
    )
    return 2 if has_critical else 0


if __name__ == "__main__":
    raise SystemExit(main())
