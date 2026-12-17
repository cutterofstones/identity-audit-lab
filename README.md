# identity-audit-lab

[![CI](https://github.com/cutterofstones/identity-audit-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/cutterofstones/identity-audit-lab/actions/workflows/ci.yml)

**Why it matters:** catch MFA gaps, over-privileged guests, stale admins, and wasted licenses on an identity export — before an audit or breach review does.

**Ops-style identity / access audit lab** against sanitised Contoso-style CSV exports (users, roles, groups). Severity-ranked findings, JSON output, exit codes for CI — **no real tenant**.

## When you’d use this

| Situation | What to run |
|-----------|-------------|
| Periodic control check on an identity export | `python src/cli.py --fixtures fixtures` |
| Prove privileged accounts without MFA get caught | same — expect Critical + exit **1** |
| Brief responders on break-glass expectations | `docs/break-glass-notes.md` |

Same habit as directory hygiene work: **export → evaluate controls → rank → act**.


## Demo output

![identity audit findings](docs/audit-findings.png)

*Sanitised Contoso-style fixtures: Critical/High findings ranked for response; default fail-on Critical for CI.*

## Controls covered

| ID | Severity (typical) | Check |
|----|--------------------|-------|
| `PRIV-NO-MFA` | Critical | Privileged role, MFA not registered |
| `BG-MFA-EXEMPT-REVIEW` | Critical | Break-glass without MFA (review exception) |
| `GUEST-PRIVILEGED` | Critical | Guest holds privileged role |
| `DISABLED-LICENSED` | High | Disabled account still licensed |
| `STALE-PRIVILEGED` / `STALE-USER` | High / Medium | Enabled but no recent sign-in |
| `SHARED-PRIV-UPN` | High | Shared-style UPN with privilege |
| `DUP-DISPLAY-NAME` | Medium | Duplicate display names |
| `BG-GROUP-MISSING` | High | Break-glass not in dedicated group |

**Exit code:** default `--fail-on critical` → **1** if any Critical findings, else **0**.

## Requirements

- **Python 3.10+** (stdlib only)

## Test it (Windows PowerShell)

```powershell
cd $HOME
git clone https://github.com/cutterofstones/identity-audit-lab.git
cd identity-audit-lab

python -m unittest discover -s tests -v

python src\cli.py --fixtures fixtures
echo $LASTEXITCODE
```

**Expect:** tests OK; CLI prints Critical findings; exit **1**.

Optional stricter gate:

```powershell
python src\cli.py --fixtures fixtures --fail-on high
```

## What's inside

| Path | Purpose |
|------|---------|
| `fixtures/*.csv` | Fake Contoso users / roles / groups |
| `src/audit.py` | Control evaluation |
| `src/cli.py` | CLI entrypoint |
| `docs/break-glass-notes.md` | Response notes by finding type |
| `tests/` | Fixture + CLI exit-code tests |

## Author

cutterofstones
