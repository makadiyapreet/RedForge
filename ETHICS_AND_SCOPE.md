# Ethics & Authorized Use Policy

## Important Disclaimer

RedForge is a security testing tool designed **exclusively for authorized use**. By using this software, you agree to the following terms.

## Authorized Use Only

You **MUST** have explicit, written authorization before scanning any target. This includes:

- ✅ Your own applications and infrastructure
- ✅ Systems you have a signed penetration testing agreement for
- ✅ Bug bounty targets within their defined scope
- ✅ Intentionally vulnerable practice labs (DVWA, Juice Shop, PortSwigger Academy)

## Prohibited Use

You **MUST NOT** use RedForge for:

- ❌ Scanning systems without explicit permission
- ❌ Attacking production systems without authorization
- ❌ Denial of Service attacks
- ❌ Data theft or exfiltration
- ❌ Any activity that violates applicable laws

## Built-in Safeguards

RedForge includes several safeguards to prevent misuse:

1. **Scope Guard** (`backend/core/scope_guard.py`): All scan targets are validated against an authorized target list before any requests are sent
2. **Authorized Targets File** (`authorized_targets.json`): Targets must be explicitly whitelisted
3. **Audit Logging**: All scans are logged with timestamps and target information
4. **Rate Limiting**: Request engine enforces rate limits to prevent DoS

## Legal Compliance

Users are responsible for ensuring compliance with:

- Computer Fraud and Abuse Act (CFAA) — United States
- Computer Misuse Act 1990 — United Kingdom
- IT Act 2000 — India
- Applicable local and international cybersecurity laws

## Liability

The developers of RedForge are not responsible for any misuse of this tool. All liability for unauthorized use rests with the user.

## Contact

If you believe RedForge is being used for unauthorized purposes, please contact the maintainers immediately.

---

*"With great power comes great responsibility."*
