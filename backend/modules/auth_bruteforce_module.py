"""
RedForge — Auth Brute-Force Module
Verifies lockout/rate-limiting exists on login endpoints (defensive-posture check).
OWASP A07:2021 — Identification and Authentication Failures
"""

from urllib.parse import urlparse
from backend.core.plugin_loader import BaseModule


class AuthBruteforceModule(BaseModule):
    MODULE_NAME = "auth_bruteforce"
    MODULE_CATEGORY = "Authentication Failures"
    MODULE_DESCRIPTION = "Verifies lockout/rate-limiting exists on login endpoints (defensive-posture check, not credential attack)"
    OWASP_MAPPING = "A07:2021 Identification and Authentication Failures"
    DEFAULT_SEVERITY = "medium"

    LOGIN_PATHS = ["/login", "/api/login", "/auth/login", "/api/auth/login",
                   "/signin", "/api/signin", "/api/auth/signin"]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting auth brute-force defense check against {target_url}")

        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        total = len(self.LOGIN_PATHS) * 2
        completed = 0

        for path in self.LOGIN_PATHS:
            endpoint = f"{base}{path}"

            # Check rate limiting
            await self._check_lockout(endpoint)
            completed += 1

            # Check account enumeration
            await self._check_account_enumeration(endpoint)
            completed += 1

            self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Auth defense check complete — {len(self.findings)} findings")
        return self.findings

    async def _check_lockout(self, endpoint: str):
        """Send multiple failed login attempts to verify lockout/rate-limiting."""
        statuses = []
        for i in range(15):
            try:
                response = await self.request_engine.post(
                    endpoint,
                    json={"username": "admin", "password": f"wrong{i}", "email": "admin@test.com"},
                )
                statuses.append(response.status_code)
            except Exception:
                break

        if len(statuses) < 10:
            return  # Endpoint likely doesn't exist

        # Check if rate limiting or lockout kicked in
        rate_limited = 429 in statuses or any(s == 403 for s in statuses[8:])

        if not rate_limited:
            self.add_finding(
                title=f"No Account Lockout / Rate Limiting on Login: {endpoint}",
                description=(
                    f"The login endpoint accepted {len(statuses)} rapid consecutive failed login attempts "
                    f"without triggering any lockout or rate limiting mechanism."
                ),
                severity="medium",
                evidence={
                    "endpoint": endpoint,
                    "attempts": len(statuses),
                    "response_codes": statuses,
                },
                remediation=(
                    "Implement account lockout after 5-10 failed attempts. "
                    "Add rate limiting (e.g., 5 attempts per minute). "
                    "Use CAPTCHA after repeated failures. "
                    "Consider progressive delays between attempts."
                ),
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            )

    async def _check_account_enumeration(self, endpoint: str):
        """Check if login responses differ for valid vs invalid usernames."""
        test_cases = {
            "likely_valid": {"username": "admin", "password": "wrong", "email": "admin@test.com"},
            "definitely_invalid": {"username": "xyznonexistent99", "password": "wrong", "email": "xyznonexistent99@test.com"},
        }

        responses = {}
        for label, creds in test_cases.items():
            try:
                r = await self.request_engine.post(endpoint, json=creds)
                responses[label] = {"status": r.status_code, "length": len(r.text), "body": r.text[:500]}
            except Exception:
                continue

        if len(responses) == 2:
            v = responses["likely_valid"]
            i = responses["definitely_invalid"]

            if v["status"] != i["status"] or abs(v["length"] - i["length"]) > 20:
                self.add_finding(
                    title=f"Account Enumeration via Login Response: {endpoint}",
                    description=(
                        "The login endpoint returns different responses for valid vs invalid usernames, "
                        "allowing an attacker to enumerate valid accounts."
                    ),
                    severity="medium",
                    evidence={
                        "endpoint": endpoint,
                        "valid_user_response": {"status": v["status"], "length": v["length"]},
                        "invalid_user_response": {"status": i["status"], "length": i["length"]},
                    },
                    remediation="Use generic error messages ('Invalid credentials') regardless of whether the username exists.",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                )
