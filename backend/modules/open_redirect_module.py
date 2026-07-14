"""
RedForge — Open Redirect Module
Tests redirect parameters for unvalidated destination handling.
OWASP A01:2021 — Broken Access Control
"""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from backend.core.plugin_loader import BaseModule

REDIRECT_PARAMS = ["url", "redirect", "next", "return", "returnUrl", "return_url",
                   "continue", "dest", "destination", "redir", "redirect_url", "target",
                   "rurl", "forward", "go", "out", "callback", "checkout_url", "ref"]

REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "https://evil.com%2F%2F",
    "https://evil.com/.example.com",
    "////evil.com",
    "https:evil.com",
    "java%0d%0ascript:alert(1)",
]


class OpenRedirectModule(BaseModule):
    MODULE_NAME = "open_redirect"
    MODULE_CATEGORY = "Access Control"
    MODULE_DESCRIPTION = "Tests redirect parameters for unvalidated destination handling"
    OWASP_MAPPING = "A01:2021 Broken Access Control"
    DEFAULT_SEVERITY = "medium"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting open redirect scan against {target_url}")

        parsed = urlparse(target_url)
        params = parse_qs(parsed.query)

        candidates = [p for p in params if p.lower() in [r.lower() for r in REDIRECT_PARAMS]]
        if not candidates:
            candidates = [p for p in params if any(r in p.lower() for r in ["url", "redirect", "next", "return"])]

        if not candidates:
            await self._test_common_redirect_endpoints(target_url)
        else:
            total = len(candidates) * len(REDIRECT_PAYLOADS)
            completed = 0
            for param in candidates:
                for payload in REDIRECT_PAYLOADS:
                    injected = dict(params)
                    injected[param] = [payload]
                    test_url = urlunparse(parsed._replace(query=urlencode(injected, doseq=True)))

                    try:
                        response = await self.request_engine.request(
                            "GET", test_url, allow_redirects=False
                        )
                        location = response.headers.get("location", "")

                        if response.status_code in (301, 302, 303, 307, 308):
                            if "evil.com" in location:
                                self.add_finding(
                                    title=f"Open Redirect via '{param}'",
                                    description=f"Parameter '{param}' redirects to attacker-controlled URL. Payload: {payload}",
                                    severity="medium",
                                    evidence={
                                        "parameter": param, "payload": payload,
                                        "redirect_location": location, "status": response.status_code,
                                    },
                                    remediation="Validate redirect URLs against an allow-list of permitted domains. Use relative paths instead of full URLs.",
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                )
                                break
                    except Exception:
                        pass
                    completed += 1
                    self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Open redirect scan complete — {len(self.findings)} findings")
        return self.findings

    async def _test_common_redirect_endpoints(self, target_url: str):
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        paths = ["/redirect?url=", "/login?next=", "/logout?redirect=", "/auth/callback?return_url="]

        for path in paths:
            for payload in REDIRECT_PAYLOADS[:3]:
                try:
                    response = await self.request_engine.request(
                        "GET", f"{base}{path}{payload}", allow_redirects=False
                    )
                    location = response.headers.get("location", "")
                    if response.status_code in (301, 302, 303, 307, 308) and "evil.com" in location:
                        self.add_finding(
                            title=f"Open Redirect on {path.split('?')[0]}",
                            description=f"Endpoint redirects to unvalidated external URL.",
                            severity="medium",
                            evidence={"endpoint": path, "payload": payload, "location": location},
                            remediation="Validate redirect destinations against an allow-list.",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                        )
                        return
                except Exception:
                    continue
