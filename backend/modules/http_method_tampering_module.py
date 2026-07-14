"""
RedForge — HTTP Method Tampering Module
Tests for improper HTTP verb access controls and method override bypasses.
OWASP A01:2021 — Broken Access Control
"""

from backend.core.plugin_loader import BaseModule


class HTTPMethodTamperingModule(BaseModule):
    MODULE_NAME = "http_method_tampering"
    MODULE_CATEGORY = "Broken Access Control"
    MODULE_DESCRIPTION = "Tests for HTTP verb tampering and method override bypass"
    OWASP_MAPPING = "A01:2021 Broken Access Control"
    DEFAULT_SEVERITY = "medium"

    SENSITIVE_PATHS = [
        "/admin", "/admin/", "/api/admin", "/api/users", "/api/config",
        "/dashboard", "/settings", "/api/settings", "/management",
        "/internal", "/api/internal", "/debug", "/api/debug",
    ]

    DANGEROUS_METHODS = ["PUT", "DELETE", "PATCH", "TRACE", "OPTIONS"]

    OVERRIDE_HEADERS = [
        ("X-HTTP-Method-Override", "DELETE"),
        ("X-Method-Override", "PUT"),
        ("X-HTTP-Method", "TRACE"),
        ("_method", "DELETE"),  # Used as query param too
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting HTTP method tampering scan against {target_url}")

        base = target_url.rstrip("/")
        total = len(self.SENSITIVE_PATHS) * (len(self.DANGEROUS_METHODS) + len(self.OVERRIDE_HEADERS)) + 1
        completed = 0

        # 1. Test TRACE method (can leak cookies/auth headers)
        try:
            response = await self.request_engine.request("TRACE", base + "/")
            if response and response.status_code == 200:
                self.add_finding(
                    title="TRACE Method Enabled",
                    description=(
                        "The server responds to HTTP TRACE requests. This can be exploited via "
                        "Cross-Site Tracing (XST) attacks to steal authentication credentials "
                        "including HttpOnly cookies."
                    ),
                    severity="medium",
                    evidence={"url": base, "method": "TRACE", "status": response.status_code},
                    remediation="Disable the TRACE HTTP method on the web server.",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                )
        except Exception:
            pass
        completed += 1

        # 2. Test dangerous methods on sensitive paths
        for path in self.SENSITIVE_PATHS:
            url = f"{base}{path}"

            # First check if GET is blocked (403/401)
            try:
                get_resp = await self.request_engine.get(url)
                get_blocked = get_resp and get_resp.status_code in (401, 403, 405)
            except Exception:
                get_blocked = True

            for method in self.DANGEROUS_METHODS:
                try:
                    response = await self.request_engine.request(method, url)
                    if response and response.status_code in (200, 201, 204):
                        severity = "high" if method in ("PUT", "DELETE") else "medium"
                        if get_blocked:
                            self.add_finding(
                                title=f"Access Control Bypass via {method} on {path}",
                                description=(
                                    f"The path {path} blocks GET requests (returns 401/403) but allows "
                                    f"{method} method, returning HTTP {response.status_code}. "
                                    f"An attacker could use verb tampering to bypass access controls."
                                ),
                                severity=severity,
                                evidence={
                                    "url": url, "method": method,
                                    "get_status": get_resp.status_code if get_resp else "N/A",
                                    "bypass_status": response.status_code,
                                },
                                remediation=(
                                    "Enforce access controls regardless of HTTP method. "
                                    "Block unused HTTP methods at the web server level. "
                                    "Use allowlists for permitted methods per endpoint."
                                ),
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                            )
                except Exception:
                    pass

                completed += 1
                self.update_progress(completed / total)

            # 3. Test method override headers
            for header_name, override_method in self.OVERRIDE_HEADERS:
                try:
                    response = await self.request_engine.get(
                        url, headers={header_name: override_method}
                    )
                    if response and response.status_code in (200, 201, 204) and get_blocked:
                        self.add_finding(
                            title=f"Method Override Bypass via {header_name} on {path}",
                            description=(
                                f"The server honors the '{header_name}: {override_method}' header, "
                                f"allowing method override that bypasses access controls on {path}."
                            ),
                            severity="medium",
                            evidence={"url": url, "header": header_name, "value": override_method},
                            remediation="Disable method override headers in production. Validate actual HTTP method.",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        )
                except Exception:
                    pass

                completed += 1
                self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"HTTP method tampering scan complete — {len(self.findings)} findings")
        return self.findings
