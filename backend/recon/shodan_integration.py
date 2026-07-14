"""
RedForge — Shodan Integration
Surfaces exposed services/ports on in-scope assets via Shodan API.
"""

from urllib.parse import urlparse
from backend.core.plugin_loader import BaseModule
from backend.config import settings


class ShodanIntegrationModule(BaseModule):
    MODULE_NAME = "shodan"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Surfaces exposed services and ports using Shodan (requires API key)"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        parsed = urlparse(target_url)
        domain = parsed.hostname
        self._log(f"Starting Shodan lookup for {domain}")

        api_key = settings.shodan_api_key
        if not api_key:
            self._log("Shodan API key not configured — skipping (set SHODAN_API_KEY in .env)")
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        # Resolve domain to IP
        try:
            import socket
            ip = socket.gethostbyname(domain)
            self._log(f"Resolved {domain} to {ip}")
        except Exception as e:
            self._log(f"DNS resolution failed: {e}")
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        self.update_progress(0.3)

        # Query Shodan host API
        try:
            response = await self.request_engine.get(
                f"https://api.shodan.io/shodan/host/{ip}?key={api_key}",
            )
            if response.status_code != 200:
                self._log(f"Shodan API returned {response.status_code}")
                self.status = "completed"
                return self.findings

            import json
            data = json.loads(response.text)

            # Extract exposed services
            ports = data.get("ports", [])
            services = []
            for item in data.get("data", []):
                services.append({
                    "port": item.get("port"),
                    "transport": item.get("transport"),
                    "product": item.get("product", "Unknown"),
                    "version": item.get("version", ""),
                    "banner": item.get("data", "")[:200],
                })

            vulns = data.get("vulns", [])

            if services:
                self.add_finding(
                    title=f"Shodan: {len(ports)} Open Ports on {ip} ({domain})",
                    description=f"Shodan reports {len(ports)} open ports with {len(services)} services exposed. {f'{len(vulns)} known CVEs flagged.' if vulns else ''}",
                    severity="medium" if vulns else "info",
                    evidence={
                        "ip": ip, "domain": domain, "ports": ports,
                        "services": services, "vulns": vulns[:20],
                        "os": data.get("os"), "org": data.get("org"),
                    },
                    remediation="Review exposed services and close unnecessary ports. Patch any flagged CVEs immediately.",
                )

        except Exception as e:
            self._log(f"Shodan API error: {e}")

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Shodan lookup complete — {len(self.findings)} findings")
        return self.findings
