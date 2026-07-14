"""
RedForge — Subdomain Enumeration
Passive subdomain discovery via certificate transparency logs and DNS.
"""

from urllib.parse import urlparse
from backend.core.plugin_loader import BaseModule


class SubdomainEnumModule(BaseModule):
    MODULE_NAME = "subdomain_enum"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Passive subdomain discovery via certificate transparency logs (crt.sh)"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    COMMON_SUBDOMAINS = [
        "www", "mail", "ftp", "admin", "api", "dev", "staging", "test", "beta",
        "portal", "vpn", "cdn", "app", "m", "mobile", "shop", "blog", "support",
        "docs", "wiki", "git", "gitlab", "jenkins", "ci", "cd", "monitor",
        "grafana", "kibana", "elastic", "db", "database", "redis", "mysql",
        "postgres", "mongo", "backup", "internal", "intranet", "uat", "qa",
        "sandbox", "demo", "stage", "pre-prod", "prod", "old", "new", "v2",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        parsed = urlparse(target_url)
        domain = parsed.hostname
        self._log(f"Starting subdomain enumeration for {domain}")

        discovered = set()

        # Method 1: Certificate Transparency via crt.sh
        self._log("Querying certificate transparency logs (crt.sh)")
        ct_subdomains = await self._query_crt_sh(domain)
        discovered.update(ct_subdomains)
        self.update_progress(0.5)

        # Method 2: DNS brute-force with common subdomains
        self._log("Testing common subdomain names via DNS")
        dns_subdomains = await self._dns_bruteforce(domain)
        discovered.update(dns_subdomains)
        self.update_progress(0.9)

        if discovered:
            self.add_finding(
                title=f"Discovered {len(discovered)} Subdomains for {domain}",
                description=f"Subdomain enumeration discovered {len(discovered)} subdomains through certificate transparency logs and DNS resolution.",
                severity="info",
                evidence={
                    "domain": domain,
                    "subdomains": sorted(discovered),
                    "count": len(discovered),
                    "sources": ["crt.sh", "DNS brute-force"],
                },
                remediation="Review all discovered subdomains for unnecessary exposure. Decommission unused subdomains.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Subdomain enumeration complete — {len(discovered)} subdomains found")
        return self.findings

    async def _query_crt_sh(self, domain: str) -> set[str]:
        """Query crt.sh certificate transparency logs."""
        subdomains = set()
        try:
            response = await self.request_engine.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                headers={"Accept": "application/json"},
            )
            if response.status_code == 200:
                import json
                entries = json.loads(response.text)
                for entry in entries:
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        sub = sub.strip().lower()
                        if sub.endswith(f".{domain}") or sub == domain:
                            subdomains.add(sub)
        except Exception as e:
            self._log(f"crt.sh query error: {e}")
        return subdomains

    async def _dns_bruteforce(self, domain: str) -> set[str]:
        """Test common subdomain names via DNS resolution."""
        import asyncio
        subdomains = set()

        async def check_subdomain(sub: str):
            fqdn = f"{sub}.{domain}"
            try:
                import socket
                loop = asyncio.get_event_loop()
                await loop.getaddrinfo(fqdn, None)
                subdomains.add(fqdn)
            except (socket.gaierror, OSError):
                pass

        tasks = [check_subdomain(sub) for sub in self.COMMON_SUBDOMAINS]
        await asyncio.gather(*tasks, return_exceptions=True)
        return subdomains
