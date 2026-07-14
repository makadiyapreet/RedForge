"""
RedForge — Robots.txt & Sitemap.xml Parser Module
Extracts disallowed paths and sitemap URLs as potential attack surface.
OWASP Reconnaissance
"""

from urllib.parse import urljoin
from backend.core.plugin_loader import BaseModule


class RobotsSitemapModule(BaseModule):
    MODULE_NAME = "robots_sitemap"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Parses robots.txt and sitemap.xml for hidden paths and attack surface"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting robots/sitemap scan against {target_url}")

        base = target_url.rstrip("/")
        disallowed = []
        sitemaps = []
        sitemap_urls = []

        # 1. Parse robots.txt
        self.update_progress(0.1)
        try:
            response = await self.request_engine.get(f"{base}/robots.txt")
            if response and response.status_code == 200 and response.text:
                lines = response.text.strip().split("\n")
                for line in lines:
                    line = line.strip()
                    if line.lower().startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            disallowed.append(path)
                    elif line.lower().startswith("sitemap:"):
                        sitemap_url = line.split(":", 1)[1].strip()
                        if ":" in sitemap_url:  # Fix: sitemap URLs have colon after scheme
                            sitemap_url = line.split(" ", 1)[1].strip() if " " in line else line.split(":", 1)[1].strip()
                        sitemaps.append(sitemap_url)

                self._log(f"robots.txt: {len(disallowed)} disallowed paths, {len(sitemaps)} sitemaps")
        except Exception as e:
            self._log(f"Failed to fetch robots.txt: {e}")

        self.update_progress(0.3)

        # 2. Probe disallowed paths for accessibility
        accessible_disallowed = []
        for path in disallowed[:30]:  # Limit to 30 paths
            try:
                url = urljoin(base + "/", path.lstrip("/"))
                response = await self.request_engine.get(url)
                if response and response.status_code in (200, 301, 302):
                    accessible_disallowed.append({
                        "path": path,
                        "status": response.status_code,
                        "url": url,
                        "size": len(response.text or ""),
                    })
            except Exception:
                pass

        self.update_progress(0.5)

        if accessible_disallowed:
            self.add_finding(
                title=f"Accessible Disallowed Paths ({len(accessible_disallowed)} found)",
                description=(
                    f"Found {len(accessible_disallowed)} paths that are listed in robots.txt Disallow "
                    f"but are still accessible via HTTP. These may expose sensitive admin panels, "
                    f"API endpoints, or internal pages.\n\n"
                    + "\n".join(f"• {p['path']} → HTTP {p['status']}" for p in accessible_disallowed[:15])
                ),
                severity="low" if len(accessible_disallowed) < 5 else "medium",
                evidence={
                    "accessible_paths": accessible_disallowed[:20],
                    "total_disallowed": len(disallowed),
                },
                remediation=(
                    "robots.txt is not an access control mechanism. Protect sensitive paths with "
                    "authentication and authorization. Consider removing sensitive paths from robots.txt "
                    "to reduce information disclosure."
                ),
            )

        # 3. Parse sitemap.xml
        sitemap_targets = [f"{base}/sitemap.xml", f"{base}/sitemap_index.xml"]
        sitemap_targets.extend(sitemaps)

        for sitemap_url in sitemap_targets[:5]:
            try:
                response = await self.request_engine.get(sitemap_url)
                if response and response.status_code == 200 and response.text:
                    import re
                    urls = re.findall(r"<loc>(.*?)</loc>", response.text)
                    sitemap_urls.extend(urls)
                    self._log(f"Sitemap {sitemap_url}: {len(urls)} URLs")
            except Exception:
                pass

        self.update_progress(0.8)

        if sitemap_urls:
            unique_urls = list(set(sitemap_urls))
            self.add_finding(
                title=f"Sitemap Discovery: {len(unique_urls)} URLs Found",
                description=(
                    f"Extracted {len(unique_urls)} URLs from sitemap files. "
                    f"These reveal the application's page structure and content.\n\n"
                    + "\n".join(f"• {u}" for u in unique_urls[:20])
                    + (f"\n... and {len(unique_urls) - 20} more" if len(unique_urls) > 20 else "")
                ),
                severity="info",
                evidence={
                    "urls": unique_urls[:50],
                    "total_count": len(unique_urls),
                    "sitemap_sources": sitemap_targets[:5],
                },
                remediation="Review sitemap content. Exclude sensitive or internal pages from public sitemaps.",
            )

        # Summary finding if robots.txt has interesting content
        if disallowed:
            self.add_finding(
                title=f"Robots.txt Analysis: {len(disallowed)} Disallowed Paths",
                description=(
                    f"The robots.txt file reveals {len(disallowed)} disallowed paths that may indicate "
                    f"admin panels, API endpoints, or sensitive areas:\n\n"
                    + "\n".join(f"• {p}" for p in disallowed[:20])
                ),
                severity="info",
                evidence={
                    "disallowed_paths": disallowed,
                    "sitemaps_referenced": sitemaps,
                },
                remediation="Use robots.txt for crawler guidance only, not security. Implement proper access controls.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Robots/sitemap scan complete — {len(self.findings)} findings")
        return self.findings
