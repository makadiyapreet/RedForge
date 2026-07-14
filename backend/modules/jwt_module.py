"""
RedForge — JWT Security Module
Checks token handling for algorithm confusion, weak signing secrets, and header manipulation.
OWASP A07:2021 — Identification and Authentication Failures
"""

import json
import base64
import hashlib
import hmac
from urllib.parse import urlparse

from backend.core.plugin_loader import BaseModule


# Common weak JWT secrets to test against
WEAK_SECRETS = [
    "secret", "password", "123456", "key", "jwt_secret", "changeme",
    "admin", "test", "default", "mysecret", "letmein", "qwerty",
    "supersecret", "jwt", "token", "s3cr3t", "application_secret",
    "", "null", "undefined", "none", "pass", "1234567890",
]


class JWTModule(BaseModule):
    MODULE_NAME = "jwt"
    MODULE_CATEGORY = "Authentication / Integrity"
    MODULE_DESCRIPTION = "Checks JWT token handling for algorithm confusion, weak signing secrets, and header manipulation"
    OWASP_MAPPING = "A07:2021 Identification and Authentication Failures"
    DEFAULT_SEVERITY = "high"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting JWT analysis against {target_url}")

        # Step 1: Discover JWT tokens from the target
        tokens = await self._discover_tokens(target_url)

        if not tokens:
            self._log("No JWT tokens discovered — scanning for common auth endpoints")
            tokens = await self._probe_auth_endpoints(target_url)

        if not tokens:
            self._log("No JWT tokens found to analyze")
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        total = len(tokens) * 4  # 4 check types per token
        completed = 0

        for token in tokens:
            # Parse the token
            parsed = self._parse_jwt(token)
            if not parsed:
                continue

            header, payload, signature = parsed

            # Check 1: Algorithm "none" attack
            self._log("Testing algorithm 'none' bypass")
            await self._test_alg_none(target_url, token, header, payload)
            completed += 1
            self.update_progress(completed / total)

            # Check 2: Algorithm confusion (HS256/RS256 swap)
            self._log("Testing algorithm confusion")
            self._test_alg_confusion(header)
            completed += 1
            self.update_progress(completed / total)

            # Check 3: Weak secret brute-force
            self._log("Testing for weak signing secrets")
            self._test_weak_secrets(token, header, payload, signature)
            completed += 1
            self.update_progress(completed / total)

            # Check 4: Token expiration and claims
            self._log("Checking token claims and expiration")
            self._test_token_claims(payload)
            completed += 1
            self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"JWT analysis complete — {len(self.findings)} findings")
        return self.findings

    def _parse_jwt(self, token: str) -> tuple | None:
        """Parse a JWT into its three components."""
        parts = token.split(".")
        if len(parts) != 3:
            return None

        try:
            # Decode header and payload (add padding)
            header_raw = parts[0] + "=" * (4 - len(parts[0]) % 4)
            payload_raw = parts[1] + "=" * (4 - len(parts[1]) % 4)

            header = json.loads(base64.urlsafe_b64decode(header_raw))
            payload = json.loads(base64.urlsafe_b64decode(payload_raw))
            signature = parts[2]

            return header, payload, signature
        except Exception:
            return None

    async def _discover_tokens(self, target_url: str) -> list[str]:
        """Try to find JWTs in response headers and cookies."""
        tokens = []
        try:
            response = await self.request_engine.get(target_url)

            # Check Authorization header in response
            for header_name, header_value in response.headers.items():
                if "bearer" in header_value.lower():
                    token = header_value.replace("Bearer ", "").replace("bearer ", "")
                    if token.count(".") == 2:
                        tokens.append(token)

            # Check Set-Cookie headers
            for cookie_value in response.headers.get_list("set-cookie"):
                for part in cookie_value.split(";"):
                    if "=" in part:
                        val = part.split("=", 1)[1].strip()
                        if val.count(".") == 2 and len(val) > 30:
                            parsed = self._parse_jwt(val)
                            if parsed:
                                tokens.append(val)

            # Check response body for tokens
            body = response.text
            import re
            jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
            found = re.findall(jwt_pattern, body)
            tokens.extend(found)

        except Exception as e:
            self._log(f"Error discovering tokens: {e}")

        # Deduplicate
        return list(set(tokens))

    async def _probe_auth_endpoints(self, target_url: str) -> list[str]:
        """Try common login/auth endpoints to obtain a JWT."""
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        auth_paths = ["/api/auth/login", "/api/login", "/auth/token", "/login", "/api/token"]
        tokens = []

        for path in auth_paths:
            try:
                response = await self.request_engine.post(
                    f"{base}{path}",
                    json={"username": "test", "password": "test"},
                )
                body = response.text
                import re
                jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
                found = re.findall(jwt_pattern, body)
                tokens.extend(found)
            except Exception:
                continue

        return list(set(tokens))

    async def _test_alg_none(self, target_url: str, original_token: str, header: dict, payload: dict):
        """Test if the server accepts JWT with alg: none."""
        # Create a token with alg: none
        none_header = {**header, "alg": "none"}
        header_b64 = base64.urlsafe_b64encode(json.dumps(none_header).encode()).rstrip(b"=").decode()
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
        forged_token = f"{header_b64}.{payload_b64}."

        try:
            # Send request with forged token
            response = await self.request_engine.get(
                target_url,
                headers={"Authorization": f"Bearer {forged_token}"},
            )

            # If server accepts it (2xx), that's a vulnerability
            if 200 <= response.status_code < 300:
                self.add_finding(
                    title="JWT Algorithm 'none' Accepted",
                    description=(
                        "The server accepts JWT tokens with the algorithm set to 'none', "
                        "which means the signature is not verified. An attacker can forge "
                        "arbitrary tokens with any claims."
                    ),
                    severity="critical",
                    evidence={
                        "original_token": original_token[:50] + "...",
                        "forged_token": forged_token[:50] + "...",
                        "response_status": response.status_code,
                        "forged_header": json.dumps(none_header),
                    },
                    remediation=(
                        "Explicitly validate the 'alg' header and reject 'none'. "
                        "Use a whitelist of allowed algorithms (e.g., RS256 only). "
                        "Use a well-tested JWT library that handles this securely."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                )
        except Exception as e:
            self._log(f"Alg-none test error: {e}")

    def _test_alg_confusion(self, header: dict):
        """Check for algorithm confusion vulnerability potential."""
        alg = header.get("alg", "").upper()

        if alg in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512"):
            self.add_finding(
                title="JWT Uses Asymmetric Algorithm — Algorithm Confusion Risk",
                description=(
                    f"The JWT uses asymmetric algorithm '{alg}'. If the server's public key "
                    f"is accessible, an attacker could attempt an algorithm confusion attack "
                    f"by switching to HS256 and signing with the public key."
                ),
                severity="medium",
                evidence={
                    "algorithm": alg,
                    "header": json.dumps(header),
                    "notes": "Requires further manual verification with the server's public key",
                },
                remediation=(
                    "Ensure the JWT verification library validates the algorithm header against a whitelist. "
                    "Never use the 'alg' header from the token to select the verification algorithm."
                ),
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            )

    def _test_weak_secrets(self, token: str, header: dict, payload: dict, signature: str):
        """Test if the JWT is signed with a weak/common secret."""
        alg = header.get("alg", "")
        if alg not in ("HS256", "HS384", "HS512"):
            return

        parts = token.split(".")
        message = f"{parts[0]}.{parts[1]}".encode()

        hash_fn = {
            "HS256": hashlib.sha256,
            "HS384": hashlib.sha384,
            "HS512": hashlib.sha512,
        }.get(alg, hashlib.sha256)

        for secret in WEAK_SECRETS:
            computed = hmac.new(secret.encode(), message, hash_fn).digest()
            computed_b64 = base64.urlsafe_b64encode(computed).rstrip(b"=").decode()

            if computed_b64 == signature:
                severity = "critical" if secret == "" else "high"
                self.add_finding(
                    title=f"JWT Signed with Weak Secret: '{secret or '(empty)'}'",
                    description=(
                        f"The JWT is signed using the weak secret '{secret or '(empty string)'}' "
                        f"with algorithm {alg}. An attacker can forge arbitrary tokens."
                    ),
                    severity=severity,
                    evidence={
                        "algorithm": alg,
                        "cracked_secret": secret or "(empty string)",
                        "token_preview": token[:60] + "...",
                    },
                    remediation=(
                        "Use a strong, randomly generated secret (at least 256 bits). "
                        "Consider using asymmetric algorithms (RS256) instead. "
                        "Rotate JWT secrets immediately."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                )
                return  # Found the secret, no need to continue

    def _test_token_claims(self, payload: dict):
        """Check JWT claims for security issues."""
        import time

        # Check expiration
        exp = payload.get("exp")
        if exp is None:
            self.add_finding(
                title="JWT Missing Expiration Claim",
                description="The JWT does not contain an 'exp' (expiration) claim, meaning the token never expires.",
                severity="medium",
                evidence={"payload_claims": list(payload.keys())},
                remediation="Always set a reasonable expiration time (exp) for JWTs. Short-lived tokens (15-60 minutes) are recommended.",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
            )
        elif isinstance(exp, (int, float)) and exp < time.time():
            # Token is expired but we still received it — server might not check
            self.add_finding(
                title="Expired JWT Token Still Accepted",
                description="An expired JWT token is being served or accepted, indicating the server may not validate token expiration.",
                severity="medium",
                evidence={
                    "exp_timestamp": exp,
                    "current_timestamp": int(time.time()),
                    "expired_for_seconds": int(time.time() - exp),
                },
                remediation="Ensure the server validates the 'exp' claim on every request and rejects expired tokens.",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
            )

        # Check for sensitive data in payload
        sensitive_keys = ["password", "pwd", "pass", "secret", "ssn", "credit_card", "cc"]
        found_sensitive = [k for k in payload.keys() if k.lower() in sensitive_keys]
        if found_sensitive:
            self.add_finding(
                title="Sensitive Data in JWT Payload",
                description=f"The JWT payload contains potentially sensitive fields: {', '.join(found_sensitive)}. JWT payloads are base64-encoded, not encrypted.",
                severity="high",
                evidence={"sensitive_fields": found_sensitive, "all_fields": list(payload.keys())},
                remediation="Never store sensitive data in JWT payloads. JWTs are easily decoded by anyone. Use server-side session storage for sensitive information.",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            )
