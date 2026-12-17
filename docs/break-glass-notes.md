# Break-glass / response notes (lab)

Sanitised process notes mapped to finding types from this lab. Not employer policy.

| Finding | Immediate response |
|---------|-------------------|
| `PRIV-NO-MFA` | Remove privileged role **or** enforce MFA before next sign-in; page identity owner. |
| `BG-MFA-EXEMPT-REVIEW` | Confirm vaulted credentials, alerting on use, dual control; schedule review. |
| `GUEST-PRIVILEGED` | Strip privileged roles from guest now; open access review. |
| `DISABLED-LICENSED` | Reclaim license; verify offboarding ticket closed. |
| `STALE-PRIVILEGED` | Disable if unused; rotate secrets if any were shared. |
| `SHARED-PRIV-UPN` | Move admin rights to named humans; leave shared mailbox non-admin. |
| `DUP-DISPLAY-NAME` | Clarify which identity is authoritative; rename/disable the other. |
| `BG-GROUP-MISSING` | Add emergency account to dedicated break-glass group; audit membership. |
| `STALE-USER` | Manager review within standard leaver/joiner cadence. |

## Break-glass baseline (lab expectation)

1. Named emergency accounts only (no shared day-to-day admin).  
2. Stored offline/vaulted; use generates a high-severity alert.  
3. Membership tracked in a dedicated group.  
4. MFA exemption is an explicit, reviewed exception — not silent misconfiguration.
