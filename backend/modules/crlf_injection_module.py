"""
RedForge — CRLF Injection Module
Tests for HTTP response splitting via CRLF injection in headers/parameters.
OWASP A03:2021 — Injection
"""

from urllib.parse import quote
from backend.core.plugin_loader import BaseModule


class CRLFInjectionModule(BaseModule):
    MODULE_NAME = "crlf_injection"
    MODULE_CATEGORY = "Injection"
    MODULE_DESCRIPTION = "Tests for HTTP response splitting via CRLF injection"
    OWASP_MAPPING = "A03:2021 Injection"
    DEFAULT_SEVERITY = "medium"

    CRLF_PAYLOADS = [
        ("%0d%0aInjected-Header:RedForge", "Injected-Header", "URL-encoded CRLF"),
        ("%0ASet-Cookie:crlf=true", "Set-Cookie", "LF-only injection"),
        ("%E5%98%8A%E5%98%8DSet-Cookie:crlf=true", "Set-Cookie", "Unicode CRLF bypass"),
        ("%0d%0a%0d%0a<script>alert(1)</script>", "<script>", "CRLF + XSS body injection"),
        ("\\r\\nX-Injected:true", "X-Injected", "Literal escape sequence"),
    ]

    INJECT_PARAMS = ["url", "redirect", "next", "return", "callback", "dest", "redir", "q", "search", "lang"]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting CRLF injection scan against {target_url}")

        total = len(self.INJECT_PARAMS) * len(self.CRLF_PAYLOADS)
        completed = 0

        for param in self.INJECT_PARAMS:
            for payload, indicator, desc in self.CRLF_PAYLOADS:
                try:
                    test_url = f"{target_url.rstrip('/')}?{param}={payload}"
                    response = await self.request_engine.get(test_url)

                    if response:
                        # Check if injected header appears in response headers
                        raw_headers = str(response.headers).lower()
                        if indicator.lower() in raw_headers:
                            self.add_finding(
                                title=f"CRLF Injection via '{param}' Parameter ({desc})",
                                description=(
                                    f"The parameter '{param}' is vulnerable to CRLF injection. "
                                    f"The payload successfully injected a custom HTTP header into the response. "
                                    f"This can lead to HTTP response splitting, cache poisoning, or XSS attacks."
                                ),
                                severity="medium",
                                evidence={
                                    "url": test_url,
                                    "parameter": param,
                                    "payload": payload,
                                    "injected_indicator": indicator,
                                    "response_headers": dict(response.headers),
                                },
                                remediation=(
                                    "Strip or reject CRLF characters (\\r\\n, %0d%0a) from all user inputs "
                                    "before using them in HTTP headers. Use a framework that automatically "
                                    "handles header injection prevention."
                                ),
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            )

                        # Check for body injection (XSS via CRLF)
                        if "<script>" in (response.text or "").lower() and "alert" in (response.text or "").lower():
                            self.add_finding(
                                title=f"CRLF Injection Leading to XSS ({desc})",
                                description="CRLF injection allows injecting arbitrary HTML/JavaScript into the response body.",
                                severity="high",
                                evidence={"url": test_url, "payload": payload},
                                remediation="Sanitize all user input used in HTTP responses. Implement Content-Security-Policy headers.",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            )
                except Exception:
                    pass

                completed += 1
                self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"CRLF injection scan complete — {len(self.findings)} findings")
        return self.findings
