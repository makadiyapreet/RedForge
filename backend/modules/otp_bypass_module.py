"""
RedForge — OTP Bypass Module
Checks OTP/verification endpoints for missing rate limiting and response-based oracles.
OWASP A07:2021 — Identification and Authentication Failures
"""

import asyncio
from urllib.parse import urlparse
from backend.core.plugin_loader import BaseModule


class OTPBypassModule(BaseModule):
    MODULE_NAME = "otp_bypass"
    MODULE_CATEGORY = "Authentication Flow"
    MODULE_DESCRIPTION = "Checks OTP/verification endpoints for missing rate limiting and response-based oracles"
    OWASP_MAPPING = "A07:2021 Identification and Authentication Failures"
    DEFAULT_SEVERITY = "high"

    OTP_PATHS = ["/verify", "/otp", "/verify-otp", "/api/verify", "/api/otp/verify",
                 "/auth/verify", "/2fa/verify", "/mfa/verify", "/api/auth/2fa"]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting OTP bypass checks against {target_url}")

        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        total = len(self.OTP_PATHS) * 3
        completed = 0

        for path in self.OTP_PATHS:
            endpoint = f"{base}{path}"
            self._log(f"Probing OTP endpoint: {endpoint}")

            # Check 1: Rate limiting
            await self._check_rate_limiting(endpoint)
            completed += 1

            # Check 2: Response oracle
            await self._check_response_oracle(endpoint)
            completed += 1

            # Check 3: OTP reuse
            await self._check_otp_reuse(endpoint)
            completed += 1

            self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"OTP bypass scan complete — {len(self.findings)} findings")
        return self.findings

    async def _check_rate_limiting(self, endpoint: str):
        """Send multiple OTP attempts to check for rate limiting."""
        statuses = []
        for i in range(10):
            try:
                response = await self.request_engine.post(
                    endpoint, json={"otp": f"{i:06d}", "code": f"{i:06d}"}
                )
                statuses.append(response.status_code)
            except Exception:
                break

        # If we got 10 responses without a 429 or block, rate limiting may be missing
        if len(statuses) >= 10 and 429 not in statuses:
            valid_responses = [s for s in statuses if s in (200, 400, 401, 403, 422)]
            if len(valid_responses) >= 8:
                self.add_finding(
                    title=f"Missing Rate Limiting on OTP Endpoint: {endpoint}",
                    description=(
                        f"The OTP verification endpoint accepted {len(statuses)} rapid consecutive "
                        f"attempts without rate limiting or lockout. An attacker could brute-force "
                        f"the OTP (typically 4-6 digit codes = 10,000-1,000,000 combinations)."
                    ),
                    severity="high",
                    evidence={
                        "endpoint": endpoint,
                        "attempts": len(statuses),
                        "response_codes": statuses,
                        "rate_limited": False,
                    },
                    remediation=(
                        "Implement rate limiting on OTP verification endpoints (e.g., 5 attempts per 15 minutes). "
                        "Lock the account or OTP after a maximum number of failed attempts. "
                        "Use exponential backoff for retry delays. Consider using longer OTP codes (6+ digits)."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                )

    async def _check_response_oracle(self, endpoint: str):
        """Check if responses differ between valid and invalid OTP formats."""
        responses = {}
        test_codes = {"valid_format": "123456", "invalid_format": "abc", "empty": "", "short": "12"}

        for label, code in test_codes.items():
            try:
                response = await self.request_engine.post(
                    endpoint, json={"otp": code, "code": code}
                )
                responses[label] = {
                    "status": response.status_code,
                    "length": len(response.text),
                    "body_preview": response.text[:200],
                }
            except Exception:
                continue

        if len(responses) >= 2:
            lengths = {k: v["length"] for k, v in responses.items()}
            statuses = {k: v["status"] for k, v in responses.items()}

            # Check for different response lengths/statuses (information oracle)
            unique_lengths = len(set(lengths.values()))
            unique_statuses = len(set(statuses.values()))

            if unique_lengths > 1 or unique_statuses > 1:
                self.add_finding(
                    title=f"OTP Response Oracle Detected: {endpoint}",
                    description=(
                        "The OTP endpoint returns different responses for different input types, "
                        "which could help an attacker distinguish valid OTP formats from invalid ones "
                        "and optimize a brute-force attack."
                    ),
                    severity="medium",
                    evidence={
                        "endpoint": endpoint,
                        "responses": responses,
                    },
                    remediation=(
                        "Return identical response codes, timing, and body lengths for both valid and invalid OTP submissions. "
                        "Use generic error messages like 'Invalid code' regardless of the failure reason."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                )

    async def _check_otp_reuse(self, endpoint: str):
        """Check if an OTP can be reused (submitted multiple times)."""
        test_code = "000000"
        responses = []

        for _ in range(3):
            try:
                response = await self.request_engine.post(
                    endpoint, json={"otp": test_code, "code": test_code}
                )
                responses.append(response.status_code)
            except Exception:
                break

        # If all responses are the same success code, OTP might not be invalidated after use
        if len(responses) >= 3 and len(set(responses)) == 1 and responses[0] in (200, 201):
            self.add_finding(
                title=f"OTP Reuse Possible: {endpoint}",
                description="The same OTP code was accepted multiple times, indicating the OTP is not invalidated after first use.",
                severity="medium",
                evidence={"endpoint": endpoint, "code": test_code, "responses": responses},
                remediation="Invalidate OTP codes immediately after successful verification. Use one-time-use tokens.",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            )
