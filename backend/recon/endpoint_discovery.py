"""
RedForge — Endpoint Discovery
Parses client-side JS bundles for hidden API routes and checks robots.txt/sitemap.
"""

import re
from urllib.parse import urlparse, urljoin
from backend.core.plugin_loader import BaseModule


class EndpointDiscoveryModule(BaseModule):
    MODULE_NAME = "endpoint_discovery"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Discovers hidden API routes from JS bundles, robots.txt, and sitemap.xml"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    COMMON_PATHS = [
        "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
        "/api/", "/api/v1/", "/api/v2/", "/graphql", "/swagger.json",
        "/openapi.json", "/api-docs", "/.env", "/config.json",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        self._log(f"Starting endpoint discovery for {base}")

        discovered_endpoints = set()

        # Step 1: Parse JS files for API routes
        self._log("Parsing JavaScript bundles for API routes")
        js_endpoints = await self._parse_js_files(target_url, base)
        discovered_endpoints.update(js_endpoints)
        self.update_progress(0.4)

        # Step 2: Check robots.txt
        self._log("Checking robots.txt")
        robots_paths = await self._parse_robots(base)
        discovered_endpoints.update(robots_paths)
        self.update_progress(0.6)

        # Step 3: Check sitemap.xml
        self._log("Checking sitemap.xml")
        sitemap_paths = await self._parse_sitemap(base)
        discovered_endpoints.update(sitemap_paths)
        self.update_progress(0.8)

        # Step 4: Probe common paths
        self._log("Probing common paths")
        for path in self.COMMON_PATHS:
            try:
                r = await self.request_engine.head(f"{base}{path}")
                if r.status_code in (200, 301, 302, 403):
                    discovered_endpoints.add(path)
            except Exception:
                continue
        self.update_progress(0.95)

        if discovered_endpoints:
            self.add_finding(
                title=f"Discovered {len(discovered_endpoints)} Endpoints",
                description=f"Endpoint discovery found {len(discovered_endpoints)} endpoints through JS parsing, robots.txt, sitemap.xml, and path probing.",
                severity="info",
                evidence={
                    "endpoints": sorted(discovered_endpoints),
                    "count": len(discovered_endpoints),
                    "sources": ["JavaScript parsing", "robots.txt", "sitemap.xml", "Common path probing"],
                },
                remediation="Review discovered endpoints for unintended exposure. Remove sensitive paths from client-side code and robots.txt.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Endpoint discovery complete — {len(discovered_endpoints)} endpoints found")
        return self.findings

    async def _parse_js_files(self, target_url: str, base: str) -> set[str]:
        """Find and parse JavaScript files for API endpoints."""
        endpoints = set()
        try:
            response = await self.request_engine.get(target_url)
            body = response.text

            # Find JS file URLs
            js_urls = set(re.findall(r'src=["\']([^"\']*\.js[^"\']*)["\']', body))

            for js_url in list(js_urls)[:10]:  # Limit to 10 JS files
                full_url = urljoin(base, js_url)
                try:
                    js_response = await self.request_engine.get(full_url)
                    js_content = js_response.text

                    # Extract API paths
                    api_patterns = [
                        r'["\'](/api/[a-zA-Z0-9_/\-{}]+)["\']',
                        r'["\'](/v[0-9]+/[a-zA-Z0-9_/\-{}]+)["\']',
                        r'fetch\(["\']([^"\']+)["\']',
                        r'axios\.[a-z]+\(["\']([^"\']+)["\']',
                        r'\.get\(["\']([^"\']+)["\']',
                        r'\.post\(["\']([^"\']+)["\']',
                    ]

                    for pattern in api_patterns:
                        matches = re.findall(pattern, js_content)
                        for match in matches:
                            if match.startswith("/") or match.startswith("http"):
                                endpoints.add(match)
                except Exception:
                    continue

        except Exception as e:
            self._log(f"JS parsing error: {e}")
        return endpoints

    async def _parse_robots(self, base: str) -> set[str]:
        """Parse robots.txt for disallowed/allowed paths."""
        paths = set()
        try:
            response = await self.request_engine.get(f"{base}/robots.txt")
            if response.status_code == 200:
                for line in response.text.split("\n"):
                    line = line.strip()
                    if line.lower().startswith(("disallow:", "allow:")):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            paths.add(path)
        except Exception:
            pass
        return paths

    async def _parse_sitemap(self, base: str) -> set[str]:
        """Parse sitemap.xml for URL paths."""
        paths = set()
        try:
            response = await self.request_engine.get(f"{base}/sitemap.xml")
            if response.status_code == 200:
                urls = re.findall(r'<loc>([^<]+)</loc>', response.text)
                for url in urls[:50]:
                    parsed = urlparse(url)
                    paths.add(parsed.path)
        except Exception:
            pass
        return paths
