"""
RedForge — Security Headers Module
Audits presence and correctness of security-related HTTP headers.
OWASP A05:2021 — Security Misconfiguration
"""

from backend.core.plugin_loader import BaseModule


# Expected security headers and their ideal values
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "required": True,
        "severity": "high",
        "description": "HTTP Strict Transport Security (HSTS) forces browsers to use HTTPS",
        "ideal": "max-age=31536000; includeSubDomains; preload",
        "checks": [
            ("max-age", "Must include max-age directive"),
            ("31536000", "max-age should be at least 1 year (31536000 seconds)"),
        ],
    },
    "Content-Security-Policy": {
        "required": True,
        "severity": "high",
        "description": "CSP restricts the sources from which content can be loaded",
        "ideal": "default-src 'self'; script-src 'self'; style-src 'self'",
        "bad_values": ["unsafe-inline", "unsafe-eval", "*"],
    },
    "X-Frame-Options": {
        "required": True,
        "severity": "medium",
        "description": "Prevents the page from being embedded in iframes (clickjacking protection)",
        "ideal": "DENY or SAMEORIGIN",
        "valid_values": ["DENY", "SAMEORIGIN"],
    },
    "X-Content-Type-Options": {
        "required": True,
        "severity": "medium",
        "description": "Prevents MIME-type sniffing",
        "ideal": "nosniff",
        "valid_values": ["nosniff"],
    },
    "X-XSS-Protection": {
        "required": False,
        "severity": "low",
        "description": "Legacy XSS filter (deprecated in modern browsers, CSP preferred)",
        "ideal": "0 (disabled, as it can introduce vulnerabilities in older browsers)",
    },
    "Referrer-Policy": {
        "required": True,
        "severity": "low",
        "description": "Controls how much referrer information is sent with requests",
        "ideal": "strict-origin-when-cross-origin or no-referrer",
        "good_values": ["no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin"],
    },
    "Permissions-Policy": {
        "required": True,
        "severity": "low",
        "description": "Controls which browser features and APIs can be used (formerly Feature-Policy)",
        "ideal": "camera=(), microphone=(), geolocation=()",
    },
    "X-Permitted-Cross-Domain-Policies": {
        "required": False,
        "severity": "info",
        "description": "Controls Adobe Flash/Acrobat cross-domain policy files",
        "ideal": "none",
    },
    "Cross-Origin-Embedder-Policy": {
        "required": False,
        "severity": "low",
        "description": "Prevents a document from loading cross-origin resources that don't grant permission",
        "ideal": "require-corp",
    },
    "Cross-Origin-Opener-Policy": {
        "required": False,
        "severity": "low",
        "description": "Isolates browsing context group",
        "ideal": "same-origin",
    },
    "Cross-Origin-Resource-Policy": {
        "required": False,
        "severity": "low",
        "description": "Prevents cross-origin reads of the resource",
        "ideal": "same-origin",
    },
}

# Headers that leak information
INFO_LEAK_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Runtime",
    "X-Version",
    "X-Generator",
]


class SecurityHeadersModule(BaseModule):
    MODULE_NAME = "security_headers"
    MODULE_CATEGORY = "Security Misconfiguration"
    MODULE_DESCRIPTION = "Audits presence and correctness of security-related HTTP response headers (CSP, HSTS, X-Frame-Options, etc.)"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "medium"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting security headers audit against {target_url}")

        try:
            response = await self.request_engine.get(target_url)
        except Exception as e:
            self._log(f"Failed to fetch target: {e}")
            self.status = "failed"
            return self.findings

        headers = {k.lower(): v for k, v in response.headers.items()}
        total_checks = len(SECURITY_HEADERS) + len(INFO_LEAK_HEADERS) + 1  # +1 for cookie check
        completed = 0

        # Check each security header
        missing_headers = []
        for header_name, spec in SECURITY_HEADERS.items():
            header_lower = header_name.lower()
            value = headers.get(header_lower)

            if value is None:
                if spec["required"]:
                    missing_headers.append(header_name)
                    self.add_finding(
                        title=f"Missing Security Header: {header_name}",
                        description=(
                            f"The response is missing the '{header_name}' header. "
                            f"{spec['description']}. "
                            f"Recommended value: {spec['ideal']}"
                        ),
                        severity=spec["severity"],
                        evidence={
                            "header": header_name,
                            "expected": spec["ideal"],
                            "actual": "Not present",
                        },
                        remediation=f"Add the '{header_name}' header with value: {spec['ideal']}",
                        cvss_vector=self._severity_to_cvss(spec["severity"]),
                    )
            else:
                # Header exists — check its value
                self._validate_header_value(header_name, value, spec)

            completed += 1
            self.update_progress(completed / total_checks)

        # Check for information leakage headers
        self._log("Checking for information leakage headers")
        leaked_info = []
        for header_name in INFO_LEAK_HEADERS:
            value = headers.get(header_name.lower())
            if value:
                leaked_info.append(f"{header_name}: {value}")
            completed += 1
            self.update_progress(completed / total_checks)

        if leaked_info:
            self.add_finding(
                title="Information Leakage via HTTP Headers",
                description=(
                    "The server exposes version/technology information through HTTP headers. "
                    "This information helps attackers identify specific software versions and "
                    "known vulnerabilities."
                ),
                severity="info",
                evidence={
                    "leaked_headers": leaked_info,
                },
                remediation=(
                    "Remove or suppress headers that reveal server technology and version information. "
                    "Configure the web server to hide Server, X-Powered-By, and similar headers."
                ),
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            )

        # Check cookie security attributes
        self._log("Checking cookie security attributes")
        await self._check_cookie_security(response)
        completed += 1
        self.update_progress(1.0)

        self.status = "completed"
        self._log(f"Security headers audit complete — {len(self.findings)} findings")
        return self.findings

    def _validate_header_value(self, header_name: str, value: str, spec: dict):
        """Validate a security header's value against best practices."""
        header_lower = header_name.lower()

        # CSP-specific checks
        if header_lower == "content-security-policy":
            bad_values = spec.get("bad_values", [])
            found_bad = [bv for bv in bad_values if bv in value]
            if found_bad:
                self.add_finding(
                    title=f"Weak Content Security Policy",
                    description=(
                        f"The CSP contains weak directives: {', '.join(found_bad)}. "
                        f"'unsafe-inline' allows inline scripts (XSS risk), "
                        f"'unsafe-eval' allows eval() (code injection risk), "
                        f"'*' allows loading from any origin."
                    ),
                    severity="medium",
                    evidence={
                        "header": header_name,
                        "value": value,
                        "weak_directives": found_bad,
                    },
                    remediation=(
                        "Remove 'unsafe-inline', 'unsafe-eval', and wildcard (*) from CSP. "
                        "Use nonce-based or hash-based CSP for inline scripts. "
                        "Specify explicit allowed origins for each directive."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                )

        # X-Frame-Options specific checks
        elif header_lower == "x-frame-options":
            valid = spec.get("valid_values", [])
            if value.upper() not in valid and not value.upper().startswith("ALLOW-FROM"):
                self.add_finding(
                    title=f"Invalid X-Frame-Options Value",
                    description=f"X-Frame-Options is set to '{value}', which is not a valid value. Valid values are: {', '.join(valid)}.",
                    severity="medium",
                    evidence={"header": header_name, "value": value, "valid_values": valid},
                    remediation=f"Set X-Frame-Options to DENY or SAMEORIGIN.",
                )

        # HSTS specific checks
        elif header_lower == "strict-transport-security":
            if "max-age=" not in value.lower():
                self.add_finding(
                    title="HSTS Missing max-age Directive",
                    description=f"HSTS header is present but missing the required max-age directive. Current value: {value}",
                    severity="medium",
                    evidence={"header": header_name, "value": value},
                    remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                )
            else:
                import re
                max_age_match = re.search(r'max-age=(\d+)', value)
                if max_age_match:
                    max_age = int(max_age_match.group(1))
                    if max_age < 31536000:
                        self.add_finding(
                            title="HSTS max-age Too Short",
                            description=f"HSTS max-age is {max_age} seconds ({max_age // 86400} days). Recommended minimum is 31536000 seconds (1 year).",
                            severity="low",
                            evidence={"header": header_name, "value": value, "max_age_seconds": max_age},
                            remediation="Increase max-age to at least 31536000 (1 year).",
                        )

    async def _check_cookie_security(self, response):
        """Check security attributes of Set-Cookie headers."""
        cookies = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
        if not cookies:
            return

        for cookie in cookies:
            cookie_name = cookie.split("=")[0].strip() if "=" in cookie else "unknown"
            cookie_lower = cookie.lower()

            issues = []
            if "secure" not in cookie_lower:
                issues.append("Missing 'Secure' flag (cookie sent over HTTP)")
            if "httponly" not in cookie_lower:
                issues.append("Missing 'HttpOnly' flag (accessible via JavaScript)")
            if "samesite" not in cookie_lower:
                issues.append("Missing 'SameSite' attribute (CSRF risk)")

            if issues:
                self.add_finding(
                    title=f"Insecure Cookie: {cookie_name}",
                    description=f"Cookie '{cookie_name}' has security attribute issues: {'; '.join(issues)}",
                    severity="low",
                    evidence={
                        "cookie_name": cookie_name,
                        "cookie_header": cookie[:200],
                        "issues": issues,
                    },
                    remediation=(
                        "Set all security attributes on cookies: Secure (HTTPS only), "
                        "HttpOnly (no JavaScript access), SameSite=Strict or Lax (CSRF protection)."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                )

    def _severity_to_cvss(self, severity: str) -> str:
        """Map severity to a default CVSS vector."""
        vectors = {
            "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "low": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "info": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        }
        return vectors.get(severity, vectors["info"])
