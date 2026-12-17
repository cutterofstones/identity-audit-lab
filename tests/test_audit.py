#!/usr/bin/env python3
from __future__ import annotations

import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from audit import load_and_audit, load_roles, load_users, run_audit, summarize  # noqa: E402


class IdentityAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = ROOT / "fixtures"
        cls.now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)

    def test_fixtures_load(self) -> None:
        users = load_users(self.fixtures / "users.csv")
        roles = load_roles(self.fixtures / "role_assignments.csv")
        self.assertGreaterEqual(len(users), 8)
        self.assertTrue(any(r["privileged"] for r in roles))

    def test_critical_controls_fire(self) -> None:
        findings = load_and_audit(self.fixtures, stale_days=90)
        # Freeze "now" via run_audit for stale checks
        users = load_users(self.fixtures / "users.csv")
        roles = load_roles(self.fixtures / "role_assignments.csv")
        from audit import load_groups

        groups = load_groups(self.fixtures / "groups.csv")
        findings = run_audit(users, roles, groups, now=self.now, stale_days=90)
        ids = {f.control_id for f in findings}
        self.assertIn("PRIV-NO-MFA", ids)
        self.assertIn("GUEST-PRIVILEGED", ids)
        self.assertIn("BG-MFA-EXEMPT-REVIEW", ids)
        self.assertIn("DISABLED-LICENSED", ids)
        counts = summarize(findings)
        self.assertGreaterEqual(counts["Critical"], 2)

    def test_cli_exits_1_on_critical(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SRC / "cli.py"), "--fixtures", str(self.fixtures)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("PRIV-NO-MFA", proc.stdout)
        self.assertIn("Critical:", proc.stdout)

    def test_break_glass_doc_exists(self) -> None:
        doc = ROOT / "docs" / "break-glass-notes.md"
        text = doc.read_text(encoding="utf-8")
        self.assertIn("PRIV-NO-MFA", text)
        self.assertIn("Break-glass baseline", text)


if __name__ == "__main__":
    unittest.main()
