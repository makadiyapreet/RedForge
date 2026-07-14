"""
RedForge — Wayback Recon
Pulls historical URLs/parameters from archive.org for forgotten endpoints.
"""

import re
from urllib.parse import urlparse
from backend.core.plugin_loader import BaseModule


class WaybackReconModule(BaseModule):
    MODULE_NAME = "wayback_recon"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Discovers historical URLs and parameters from archive.org Wayback Machine"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        parsed = urlparse(target_url)
        domain = parsed.hostname
        self._log(f"Starting Wayback Machine recon for {domain}")

        try:
            response = await self.request_engine.get(
                f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&collapse=urlkey&limit=500",
            )
            if response.status_code != 200:
                self._log(f"Wayback API returned {response.status_code}")
                self.status = "completed"
                return self.findings

            import json
            data = json.loads(response.text)
            if len(data) <= 1:
                self._log("No historical URLs found")
                self.status = "completed"
                return self.findings

            urls = set()
            params = set()
            for row in data[1:]:  # Skip header row
                if len(row) >= 3:
                    url = row[2]  # Original URL
                    urls.add(url)
                    url_parsed = urlparse(url)
                    if url_parsed.query:
                        for param in url_parsed.query.split("&"):
                            if "=" in param:
                                params.add(param.split("=")[0])

            # Filter interesting URLs
            interesting = [u for u in urls if any(ext in u.lower() for ext in
                [".php", ".asp", ".jsp", ".cgi", ".json", ".xml", ".bak", ".sql",
                 ".config", ".env", "/api/", "/admin/", "/debug/", "/test/"])]

            self.add_finding(
                title=f"Wayback Machine: {len(urls)} Historical URLs for {domain}",
                description=f"Found {len(urls)} archived URLs with {len(params)} unique parameters. {len(interesting)} potentially interesting endpoints identified.",
                severity="info",
                evidence={
                    "total_urls": len(urls),
                    "unique_parameters": sorted(params),
                    "interesting_urls": sorted(interesting)[:50],
                    "param_count": len(params),
                },
                remediation="Review historical endpoints for unpatched or forgotten functionality that may still be accessible.",
            )

        except Exception as e:
            self._log(f"Wayback API error: {e}")

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Wayback recon complete — {len(self.findings)} findings")
        return self.findings
