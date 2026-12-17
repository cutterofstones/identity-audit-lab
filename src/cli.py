#!/usr/bin/env python3
"""CLI for identity-audit-lab."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from audit import findings_to_json, load_and_audit, summarize  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURES = ROOT / "fixtures"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit Contoso-style identity fixtures; exit 1 if Critical findings."
    )
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=DEFAULT_FIXTURES,
        help=f"Fixture directory (default: {DEFAULT_FIXTURES})",
    )
    parser.add_argument(
        "--stale-days",
        type=int,
        default=90,
        help="Days without sign-in before stale finding (default: 90)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "any"],
        default="critical",
        help="Exit 1 threshold (default: critical)",
    )
    args = parser.parse_args(argv)

    if not args.fixtures.is_dir():
        print(f"ERROR: fixtures dir not found: {args.fixtures}", file=sys.stderr)
        return 2

    findings = load_and_audit(args.fixtures, stale_days=args.stale_days)
    counts = summarize(findings)

    print("=== Identity audit summary ===")
    for key in ("Critical", "High", "Medium", "Low", "total"):
        print(f"  {key}: {counts.get(key, 0)}")
    print("=== Findings ===")
    if not findings:
        print("  (none)")
    else:
        for f in findings:
            print(f"[{f.severity}] {f.control_id} :: {f.subject}")
            print(f"    {f.title} — {f.detail}")
            print(f"    fix: {f.recommendation}")
    print(findings_to_json(findings))

    if args.fail_on == "critical" and counts.get("Critical", 0) > 0:
        return 1
    if args.fail_on == "high" and (
        counts.get("Critical", 0) > 0 or counts.get("High", 0) > 0
    ):
        return 1
    if args.fail_on == "any" and counts.get("total", 0) > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
