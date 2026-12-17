"""Identity control checks against sanitised Contoso-style fixtures."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


@dataclass(frozen=True)
class Finding:
    severity: str
    control_id: str
    title: str
    subject: str
    detail: str
    recommendation: str


def _parse_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def load_users(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def load_roles(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for row in rows:
        row["privileged"] = _parse_bool(row["privileged"])
    return rows


def load_groups(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _parse_ts(value: str) -> datetime | None:
    if not value or not str(value).strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def privileged_user_ids(roles: list[dict]) -> set[str]:
    return {r["user_id"] for r in roles if r["privileged"]}


def run_audit(
    users: list[dict],
    roles: list[dict],
    groups: list[dict],
    *,
    now: datetime | None = None,
    stale_days: int = 90,
) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    users_by_id = {u["user_id"]: u for u in users}
    priv_ids = privileged_user_ids(roles)
    findings: list[Finding] = []

    # Privileged without MFA
    for uid in sorted(priv_ids):
        u = users_by_id.get(uid)
        if not u:
            continue
        if not _parse_bool(u["mfa_registered"]):
            # Break-glass often exempt from MFA but must be tightly controlled
            is_breakglass = "breakglass" in u["upn"].lower() or "break glass" in u[
                "display_name"
            ].lower()
            if is_breakglass:
                findings.append(
                    Finding(
                        "Critical",
                        "BG-MFA-EXEMPT-REVIEW",
                        "Break-glass account without MFA",
                        u["upn"],
                        "Emergency admin lacks MFA; acceptable only with compensating controls and monitored use.",
                        "Confirm named break-glass process, vaulted creds, alert on sign-in; prefer temporary MFA exemption documented.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "Critical",
                        "PRIV-NO-MFA",
                        "Privileged account without MFA",
                        u["upn"],
                        f"{u['upn']} holds privileged role(s) but mfa_registered=false.",
                        "Enforce MFA immediately or remove privileged roles.",
                    )
                )

    # Disabled but still licensed
    for u in users:
        if not _parse_bool(u["account_enabled"]) and _parse_bool(u["licensed"]):
            findings.append(
                Finding(
                    "High",
                    "DISABLED-LICENSED",
                    "Disabled account still licensed",
                    u["upn"],
                    f"{u['upn']} is disabled but licensed=true.",
                    "Reclaim license; confirm HR offboarding completed.",
                )
            )

    # Stale sign-in on enabled accounts
    for u in users:
        if not _parse_bool(u["account_enabled"]):
            continue
        last = _parse_ts(u.get("last_sign_in_utc", ""))
        if last is None:
            continue
        age_days = (now - last).total_seconds() / 86400.0
        if age_days < stale_days:
            continue
        if u["user_id"] in priv_ids:
            findings.append(
                Finding(
                    "High",
                    "STALE-PRIVILEGED",
                    "Privileged account stale sign-in",
                    u["upn"],
                    f"Last sign-in {age_days:.0f} days ago (threshold {stale_days}d).",
                    "Validate still required; disable or rotate credentials if unused.",
                )
            )
        else:
            findings.append(
                Finding(
                    "Medium",
                    "STALE-USER",
                    "Enabled account stale sign-in",
                    u["upn"],
                    f"Last sign-in {age_days:.0f} days ago (threshold {stale_days}d).",
                    "Review with manager; disable if no longer needed.",
                )
            )

    # Guest with privileged role
    for uid in sorted(priv_ids):
        u = users_by_id.get(uid)
        if u and u.get("account_type", "").lower() == "guest":
            findings.append(
                Finding(
                    "Critical",
                    "GUEST-PRIVILEGED",
                    "Guest account has privileged role",
                    u["upn"],
                    "Guest identities must not hold privileged directory roles in this lab baseline.",
                    "Remove privileged role; use least-privilege guest access instead.",
                )
            )

    # Duplicate display names (shared identity smell)
    by_name: dict[str, list[dict]] = {}
    for u in users:
        key = u["display_name"].strip().lower()
        by_name.setdefault(key, []).append(u)
    for name, rows in sorted(by_name.items()):
        if len(rows) < 2:
            continue
        upns = ", ".join(r["upn"] for r in rows)
        findings.append(
            Finding(
                "Medium",
                "DUP-DISPLAY-NAME",
                "Duplicate display names",
                name,
                f"Display name shared by: {upns}",
                "Clarify ownership; avoid shared interactive admin identities.",
            )
        )

    # Shared-looking UPN used with privileged role
    for uid in sorted(priv_ids):
        u = users_by_id.get(uid)
        if not u:
            continue
        upn = u["upn"].lower()
        if any(token in upn for token in ("shared.", "helpdesk@", "team@")):
            findings.append(
                Finding(
                    "High",
                    "SHARED-PRIV-UPN",
                    "Shared-style UPN with privileged role",
                    u["upn"],
                    "UPN suggests a shared mailbox/identity but holds a privileged role.",
                    "Move admin rights to named accounts; keep shared mailboxes non-privileged.",
                )
            )

    # Break-glass should be in Break Glass group
    bg_members: set[str] = set()
    for g in groups:
        if "break glass" in g["group_name"].lower():
            bg_members = {
                m for m in g.get("member_user_ids", "").split(";") if m.strip()
            }
    for u in users:
        is_bg_name = "breakglass" in u["upn"].lower() or "break glass" in u[
            "display_name"
        ].lower()
        if is_bg_name and u["user_id"] not in bg_members:
            findings.append(
                Finding(
                    "High",
                    "BG-GROUP-MISSING",
                    "Break-glass account not in Break Glass group",
                    u["upn"],
                    "Emergency account is not listed in the Break Glass Accounts group.",
                    "Add to dedicated break-glass group and monitor membership.",
                )
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.control_id, f.subject))
    return findings


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "total": len(findings)}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def findings_to_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2)


def load_and_audit(fixtures_dir: Path, *, stale_days: int = 90) -> list[Finding]:
    users = load_users(fixtures_dir / "users.csv")
    roles = load_roles(fixtures_dir / "role_assignments.csv")
    groups = load_groups(fixtures_dir / "groups.csv")
    return run_audit(users, roles, groups, stale_days=stale_days)
