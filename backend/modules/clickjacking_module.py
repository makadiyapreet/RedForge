"""
RedForge — Clickjacking Module
Checks X-Frame-Options and frame-ancestors CSP enforcement.
OWASP A05:2021 — Security Misconfiguration
"""

from backend.core.plugin_loader import BaseModule


class ClickjackingModule(BaseModule):
    MODULE_NAME = "clickjacking"
    MODULE_CATEGORY = "Security Misconfiguration"
    MODULE_DESCRIPTION = "Checks X-Frame-Options and frame-ancestors CSP enforcement against clickjacking"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "medium"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting clickjacking check against {target_url}")

        try:
            response = await self.request_engine.get(target_url)
        except Exception as e:
            self._log(f"Failed to fetch target: {e}")
            self.status = "failed"
            return self.findings

        xfo = response.headers.get("x-frame-options", "").upper()
        csp = response.headers.get("content-security-policy", "")

        has_xfo = bool(xfo) and xfo in ("DENY", "SAMEORIGIN")
        has_frame_ancestors = "frame-ancestors" in csp.lower()

        self.update_progress(0.5)

        if not has_xfo and not has_frame_ancestors:
            self.add_finding(
                title="Clickjacking Protection Missing",
                description=(
                    "The page is missing both X-Frame-Options header and CSP frame-ancestors directive. "
                    "An attacker can embed this page in a malicious iframe to trick users into performing unintended actions."
                ),
                severity="medium",
                evidence={
                    "x_frame_options": xfo or "Not set",
                    "csp_frame_ancestors": "Not set",
                    "url": target_url,
                },
                remediation=(
                    "Set X-Frame-Options to DENY or SAMEORIGIN. Additionally, set "
                    "Content-Security-Policy: frame-ancestors 'self' for modern browser support."
                ),
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            )
        elif has_xfo and not has_frame_ancestors:
            self.add_finding(
                title="Clickjacking: Only X-Frame-Options Set (No CSP frame-ancestors)",
                description="X-Frame-Options is set but CSP frame-ancestors is missing. Modern browsers prefer CSP frame-ancestors.",
                severity="info",
                evidence={"x_frame_options": xfo, "csp": "frame-ancestors not set"},
                remediation="Add CSP frame-ancestors directive alongside X-Frame-Options for comprehensive coverage.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Clickjacking check complete — {len(self.findings)} findings")
        return self.findings
