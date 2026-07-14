"""
RedForge — CSRF Module
Evaluates anti-CSRF token presence, uniqueness, and validation enforcement.
OWASP A01:2021 — Broken Access Control
"""

import re
from urllib.parse import urlparse

from backend.core.plugin_loader import BaseModule


class CSRFModule(BaseModule):
    MODULE_NAME = "csrf"
    MODULE_CATEGORY = "Session Security"
    MODULE_DESCRIPTION = "Evaluates anti-CSRF token presence, uniqueness, and validation enforcement on state-changing forms"
    OWASP_MAPPING = "A01:2021 Broken Access Control"
    DEFAULT_SEVERITY = "medium"

    # Patterns for finding CSRF tokens in HTML
    CSRF_TOKEN_PATTERNS = [
        r'<input[^>]*name=["\'](?:csrf|_csrf|csrfmiddlewaretoken|__RequestVerificationToken|authenticity_token|_token|XSRF-TOKEN|anti-forgery)["\'][^>]*value=["\']([^"\']+)["\']',
        r'<meta[^>]*name=["\'](?:csrf-token|_csrf_token|csrf-param)["\'][^>]*content=["\']([^"\']+)["\']',
    ]

    CSRF_HEADER_NAMES = [
        "x-csrf-token", "x-xsrf-token", "x-request-verification-token",
        "csrf-token", "anti-csrf-token",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting CSRF analysis against {target_url}")

        # Step 1: Fetch the page and find forms
        forms = await self._discover_forms(target_url)
        self.update_progress(0.2)

        if not forms:
            self._log("No forms discovered — checking headers for CSRF protection")
            await self._check_csrf_headers(target_url)
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        total = len(forms) * 3  # 3 checks per form
        completed = 0

        for form in forms:
            # Check 1: Token presence
            self._log(f"Checking CSRF token presence on form: {form.get('action', 'unknown')}")
            has_token = self._check_token_presence(target_url, form)
            completed += 1
            self.update_progress(0.2 + 0.8 * completed / total)

            if has_token:
                # Check 2: Token uniqueness
                self._log("Checking CSRF token uniqueness across requests")
                await self._check_token_uniqueness(target_url, form)
                completed += 1
                self.update_progress(0.2 + 0.8 * completed / total)

                # Check 3: Token validation enforcement
                self._log("Checking CSRF token validation enforcement")
                await self._check_token_validation(target_url, form)
                completed += 1
                self.update_progress(0.2 + 0.8 * completed / total)
            else:
                completed += 2  # skip remaining checks

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"CSRF analysis complete — {len(self.findings)} findings")
        return self.findings

    async def _discover_forms(self, target_url: str) -> list[dict]:
        """Find all forms on the page."""
        forms = []
        try:
            response = await self.request_engine.get(target_url)
            body = response.text

            # Parse forms from HTML
            form_pattern = r'<form[^>]*>(.*?)</form>'
            form_matches = re.findall(form_pattern, body, re.DOTALL | re.IGNORECASE)

            for i, form_html in enumerate(form_matches):
                # Extract action
                action_match = re.search(r'action=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
                method_match = re.search(r'method=["\']([^"\']*)["\']', form_html, re.IGNORECASE)

                action = action_match.group(1) if action_match else target_url
                method = (method_match.group(1) if method_match else "GET").upper()

                # Only check state-changing forms (POST, PUT, DELETE)
                if method not in ("POST", "PUT", "DELETE", "PATCH"):
                    continue

                # Find input fields
                inputs = re.findall(
                    r'<input[^>]*name=["\']([^"\']+)["\'][^>]*(?:value=["\']([^"\']*)["\'])?',
                    form_html, re.IGNORECASE
                )

                # Check for CSRF token in form
                csrf_token = None
                for pattern in self.CSRF_TOKEN_PATTERNS:
                    match = re.search(pattern, form_html, re.IGNORECASE)
                    if match:
                        csrf_token = match.group(1)
                        break

                forms.append({
                    "index": i,
                    "action": action,
                    "method": method,
                    "inputs": inputs,
                    "csrf_token": csrf_token,
                    "html": form_html[:500],
                })

        except Exception as e:
            self._log(f"Error discovering forms: {e}")

        self._log(f"Found {len(forms)} state-changing forms")
        return forms

    def _check_token_presence(self, target_url: str, form: dict) -> bool:
        """Check if a CSRF token is present in the form."""
        if form.get("csrf_token"):
            self._log(f"CSRF token found in form '{form['action']}'")
            return True

        self.add_finding(
            title=f"Missing CSRF Token on Form: {form['action']}",
            description=(
                f"A state-changing form ({form['method']} {form['action']}) does not contain "
                f"a CSRF token. This makes the form vulnerable to Cross-Site Request Forgery attacks, "
                f"allowing an attacker to perform actions on behalf of authenticated users."
            ),
            severity="medium",
            evidence={
                "form_action": form["action"],
                "form_method": form["method"],
                "form_inputs": [name for name, _ in form["inputs"]],
                "form_html_preview": form["html"][:300],
            },
            remediation=(
                "Implement anti-CSRF tokens: generate a unique, unpredictable token per session, "
                "include it as a hidden form field, and validate it on the server for every "
                "state-changing request. Use SameSite cookie attributes as an additional defense layer."
            ),
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        )
        return False

    async def _check_token_uniqueness(self, target_url: str, form: dict):
        """Check if CSRF tokens are unique per request/session."""
        tokens = []
        for _ in range(3):
            try:
                response = await self.request_engine.get(target_url)
                body = response.text
                for pattern in self.CSRF_TOKEN_PATTERNS:
                    match = re.search(pattern, body, re.IGNORECASE)
                    if match:
                        tokens.append(match.group(1))
                        break
            except Exception:
                continue

        if len(tokens) >= 2 and len(set(tokens)) == 1:
            self.add_finding(
                title=f"Static CSRF Token on Form: {form['action']}",
                description=(
                    "The CSRF token does not change between requests, indicating it may be "
                    "static or per-session rather than per-request. While per-session tokens "
                    "provide some protection, per-request tokens are more secure."
                ),
                severity="low",
                evidence={
                    "tokens_collected": tokens,
                    "unique_tokens": len(set(tokens)),
                    "form_action": form["action"],
                },
                remediation="Generate a new CSRF token per request, not just per session, for stronger protection.",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
            )

    async def _check_token_validation(self, target_url: str, form: dict):
        """Test if removing or modifying the CSRF token is accepted."""
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        action_url = form["action"] if form["action"].startswith("http") else f"{base}{form['action']}"

        # Build form data without CSRF token
        form_data = {}
        for name, value in form["inputs"]:
            if not any(csrf in name.lower() for csrf in ["csrf", "token", "xsrf", "verification"]):
                form_data[name] = value or "test"

        try:
            response = await self.request_engine.post(action_url, data=form_data)

            # If request succeeds without token, validation is not enforced
            if response.status_code in (200, 201, 301, 302, 303):
                self.add_finding(
                    title=f"CSRF Token Not Validated on Form: {form['action']}",
                    description=(
                        "The server accepted a form submission without the CSRF token, "
                        "indicating that token validation is not enforced. The CSRF token "
                        "is present in the form but serves no protective purpose."
                    ),
                    severity="high",
                    evidence={
                        "form_action": action_url,
                        "submitted_without_token": True,
                        "response_status": response.status_code,
                        "form_data_sent": list(form_data.keys()),
                    },
                    remediation=(
                        "Ensure the server validates the CSRF token on every state-changing request. "
                        "Reject requests that are missing the token or have an invalid token with a 403 Forbidden response."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                )
        except Exception as e:
            self._log(f"Token validation test error: {e}")

    async def _check_csrf_headers(self, target_url: str):
        """Check if the response includes CSRF token headers."""
        try:
            response = await self.request_engine.get(target_url)
            has_csrf_header = any(
                h in response.headers for h in self.CSRF_HEADER_NAMES
            )

            if not has_csrf_header:
                # Check SameSite cookie attribute
                cookies = response.headers.get_list("set-cookie")
                has_samesite = any("samesite" in c.lower() for c in cookies)

                if not has_samesite and cookies:
                    self.add_finding(
                        title="Cookies Missing SameSite Attribute",
                        description=(
                            "Session cookies are set without the SameSite attribute, "
                            "which provides browser-level CSRF protection."
                        ),
                        severity="low",
                        evidence={
                            "cookies": [c[:100] for c in cookies],
                        },
                        remediation="Set the SameSite attribute to 'Strict' or 'Lax' on all session cookies.",
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
                    )
        except Exception as e:
            self._log(f"CSRF header check error: {e}")
