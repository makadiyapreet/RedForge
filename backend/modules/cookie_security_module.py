"""
RedForge — Cookie Security Audit Module
Checks cookie attributes (Secure, HttpOnly, SameSite, Path, Domain) for security issues.
OWASP A05:2021 — Security Misconfiguration
"""

from backend.core.plugin_loader import BaseModule


class CookieSecurityModule(BaseModule):
    MODULE_NAME = "cookie_security"
    MODULE_CATEGORY = "Security Misconfiguration"
    MODULE_DESCRIPTION = "Audits cookie security attributes (Secure, HttpOnly, SameSite, Path, Domain)"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "medium"

    SESSION_COOKIE_NAMES = [
        "sessionid", "session_id", "sid", "phpsessid", "jsessionid",
        "aspsessionid", "asp.net_sessionid", "connect.sid", "laravel_session",
        "csrftoken", "csrf_token", "_csrf", "token", "auth_token",
        "access_token", "jwt", "remember_me", "remember_token",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting cookie security audit against {target_url}")

        is_https = target_url.startswith("https://")

        # Fetch main page and login page to collect cookies
        pages_to_check = [
            target_url,
            f"{target_url.rstrip('/')}/login",
            f"{target_url.rstrip('/')}/login/",
            f"{target_url.rstrip('/')}/admin/",
        ]

        all_cookies = {}
        total = len(pages_to_check) + 1
        completed = 0

        for page_url in pages_to_check:
            try:
                response = await self.request_engine.get(page_url)
                if response:
                    # Parse Set-Cookie headers
                    for header_value in response.headers.get_list("set-cookie") if hasattr(response.headers, 'get_list') else [response.headers.get("set-cookie", "")]:
                        if not header_value:
                            continue
                        cookie_parts = header_value.split(";")
                        if "=" not in cookie_parts[0]:
                            continue
                        name = cookie_parts[0].split("=")[0].strip()
                        attrs = header_value.lower()
                        all_cookies[name] = {
                            "raw": header_value,
                            "secure": "secure" in attrs,
                            "httponly": "httponly" in attrs,
                            "samesite": self._parse_samesite(attrs),
                            "path": self._parse_attr(attrs, "path"),
                            "domain": self._parse_attr(attrs, "domain"),
                            "source_url": page_url,
                        }
            except Exception:
                pass

            completed += 1
            self.update_progress(completed / total)

        if not all_cookies:
            self._log("No cookies found on target")
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        self._log(f"Found {len(all_cookies)} cookies to audit")

        # Audit each cookie
        for name, attrs in all_cookies.items():
            is_session = name.lower() in self.SESSION_COOKIE_NAMES or any(
                kw in name.lower() for kw in ["session", "token", "auth", "csrf", "jwt"]
            )
            issues = []

            # Check Secure flag
            if not attrs["secure"] and is_https:
                issues.append("Missing Secure flag (cookie transmitted over HTTP)")

            # Check HttpOnly flag
            if not attrs["httponly"] and is_session:
                issues.append("Missing HttpOnly flag (accessible via JavaScript/XSS)")

            # Check SameSite
            if attrs["samesite"] == "none":
                issues.append("SameSite=None (vulnerable to cross-site request forgery)")
            elif not attrs["samesite"] and is_session:
                issues.append("Missing SameSite attribute (defaults to Lax in modern browsers)")

            # Check overly broad path
            if attrs["path"] == "/":
                pass  # Path=/ is normal
            elif not attrs["path"]:
                issues.append("No Path attribute set")

            # Check overly broad domain
            if attrs["domain"] and attrs["domain"].startswith("."):
                issues.append(f"Overly broad Domain={attrs['domain']} (shared with all subdomains)")

            if issues and is_session:
                severity = "medium" if "HttpOnly" in str(issues) or "Secure" in str(issues) else "low"
                self.add_finding(
                    title=f"Insecure Cookie: '{name}'",
                    description=(
                        f"The session/auth cookie '{name}' has the following security issues:\n"
                        + "\n".join(f"• {issue}" for issue in issues)
                    ),
                    severity=severity,
                    evidence={
                        "cookie_name": name,
                        "raw_header": attrs["raw"],
                        "issues": issues,
                        "is_session_cookie": is_session,
                        "source_url": attrs["source_url"],
                    },
                    remediation=(
                        "Set Secure flag on all cookies when using HTTPS. "
                        "Set HttpOnly on session cookies to prevent XSS theft. "
                        "Set SameSite=Strict or SameSite=Lax to mitigate CSRF. "
                        "Scope cookies with appropriate Path and Domain attributes."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                )

        # Check for session fixation indicators
        try:
            resp1 = await self.request_engine.get(target_url)
            resp2 = await self.request_engine.get(target_url)
            if resp1 and resp2:
                cookies1 = resp1.headers.get("set-cookie", "")
                cookies2 = resp2.headers.get("set-cookie", "")
                if cookies1 and cookies1 == cookies2 and "session" in cookies1.lower():
                    self.add_finding(
                        title="Potential Session Fixation",
                        description="The server issues the same session cookie on repeated unauthenticated requests, which may indicate session fixation vulnerability.",
                        severity="low",
                        evidence={"cookie_1": cookies1, "cookie_2": cookies2},
                        remediation="Regenerate session IDs after login. Never reuse pre-authentication sessions.",
                    )
        except Exception:
            pass

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Cookie security audit complete — {len(self.findings)} findings")
        return self.findings

    @staticmethod
    def _parse_samesite(attrs: str) -> str:
        if "samesite=strict" in attrs:
            return "strict"
        if "samesite=lax" in attrs:
            return "lax"
        if "samesite=none" in attrs:
            return "none"
        return ""

    @staticmethod
    def _parse_attr(attrs: str, name: str) -> str:
        for part in attrs.split(";"):
            part = part.strip()
            if part.lower().startswith(f"{name}="):
                return part.split("=", 1)[1].strip()
        return ""
