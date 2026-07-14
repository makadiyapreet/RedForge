"""
RedForge — CORS Misconfiguration Module
Audits CORS policy for overly permissive origin handling.
OWASP A05:2021 — Security Misconfiguration
"""

from backend.core.plugin_loader import BaseModule


class CORSMisconfigModule(BaseModule):
    MODULE_NAME = "cors_misconfig"
    MODULE_CATEGORY = "Security Misconfiguration"
    MODULE_DESCRIPTION = "Audits CORS policy for overly permissive origin handling"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "medium"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting CORS audit against {target_url}")

        test_origins = [
            ("https://evil.com", "Arbitrary origin reflection"),
            ("null", "Null origin accepted"),
            (f"https://evil-{target_url.split('//')[1].split('/')[0]}", "Subdomain prefix bypass"),
            (f"https://{target_url.split('//')[1].split('/')[0]}.evil.com", "Domain suffix bypass"),
        ]

        total = len(test_origins) + 1
        completed = 0

        # Check 1: Wildcard CORS
        try:
            response = await self.request_engine.get(target_url)
            acao = response.headers.get("access-control-allow-origin", "")
            if acao == "*":
                acac = response.headers.get("access-control-allow-credentials", "").lower()
                severity = "high" if acac == "true" else "low"
                self.add_finding(
                    title="Wildcard CORS Policy",
                    description=f"CORS is set to '*' (allow all origins){' with credentials allowed' if acac == 'true' else ''}.",
                    severity=severity,
                    evidence={"acao": acao, "acac": acac},
                    remediation="Restrict CORS to specific trusted origins. Never combine '*' with credentials.",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N" if acac == "true" else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                )
        except Exception:
            pass
        completed += 1
        self.update_progress(completed / total)

        # Check 2-5: Origin reflection tests
        for origin, label in test_origins:
            try:
                response = await self.request_engine.get(
                    target_url, headers={"Origin": origin}
                )
                acao = response.headers.get("access-control-allow-origin", "")
                acac = response.headers.get("access-control-allow-credentials", "").lower()

                if acao == origin:
                    severity = "high" if acac == "true" else "medium"
                    self.add_finding(
                        title=f"CORS Origin Reflection: {label}",
                        description=f"The server reflects the Origin header '{origin}' in Access-Control-Allow-Origin{' with credentials' if acac == 'true' else ''}.",
                        severity=severity,
                        evidence={"origin_sent": origin, "acao": acao, "acac": acac, "label": label},
                        remediation="Validate Origin against a strict allow-list. Never reflect arbitrary origins.",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                    )
            except Exception:
                pass
            completed += 1
            self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"CORS audit complete — {len(self.findings)} findings")
        return self.findings
