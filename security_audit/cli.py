"""Command line interface.

    python -m security_audit example.com
    python -m security_audit https://github.com https://example.com --json
    python -m security_audit example.com --json --output report.json
    python -m security_audit example.com --fail-under 80

Exit codes: 0 all URLs audited (and above --fail-under), 1 a score fell below
--fail-under, 2 at least one URL could not be audited.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .core import Options, audit_url
from .core_types import Audit
from .report import render, summary_table, to_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-audit",
        description="Audit security headers, TLS, redirects and information leaks for one or more URLs.",
    )
    parser.add_argument("urls", nargs="+", metavar="URL", help="URL or host to audit, e.g. example.com")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--output", metavar="PATH", help="also write the JSON report to this file")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colour in the terminal report")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS", help="per-request timeout (default 10)")
    parser.add_argument("--max-redirects", type=int, default=8, help="give up after this many redirects (default 8)")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="do not verify TLS certificates (still reports the problem)",
    )
    parser.add_argument(
        "--fail-under",
        type=int,
        default=None,
        metavar="SCORE",
        help="exit with status 1 when any score is below this value",
    )
    parser.add_argument("--version", action="version", version=f"security-headers-auditor {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    options = Options(timeout=args.timeout, max_redirects=args.max_redirects, verify_tls=not args.insecure)

    audits: List[Audit] = [audit_url(url, options) for url in args.urls]

    if args.json:
        print(to_json(audits))
    else:
        color = not args.no_color and sys.stdout.isatty()
        for index, audit in enumerate(audits):
            if index:
                print()
            print(render(audit, color=color))
        if len(audits) > 1:
            print()
            print(summary_table(audits))

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(to_json(audits) + "\n")
        if not args.json:
            print(f"\nJSON report written to {args.output}")

    if any(audit.error for audit in audits):
        return 2
    if args.fail_under is not None and any(audit.score < args.fail_under for audit in audits):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
