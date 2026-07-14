"""
RedForge — API Versioning Scanner Module
Finds legacy and unversioned API endpoints that may still be accessible.
OWASP A09:2021 — Security Logging and Monitoring Failures (Improper Asset Management)
"""

import re
from backend.core.plugin_loader import BaseModule


class APIVersioningScannerModule(BaseModule):
    MODULE_NAME = "api_versioning_scanner"
    MODULE_CATEGORY = "Broken Access Control"
    MODULE_DESCRIPTION = "Finds legacy and unversioned API endpoints still accessible"
    OWASP_MAPPING = "A01:2021 Broken Access Control"
    DEFAULT_SEVERITY = "low"

    VERSION_PATTERNS = [
        "/api/v{v}/",
        "/v{v}/",
        "/api/{v}/",
    ]

    VERSIONS_TO_TEST = ["1", "2", "3", "4", "5", "0"]

    COMMON_ENDPOINTS = [
        "users", "auth", "login", "health", "status", "config",
        "settings", "admin", "data", "search", "items", "products",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting API versioning scan against {target_url}")

        base = target_url.rstrip("/")
        found_versions = {}  # version -> list of endpoints
        current_version = None

        # Phase 1: Discover current API version from main page
        self.update_progress(0.05)
        try:
            response = await self.request_engine.get(base)
            if response and response.text:
                # Find version references in HTML/JS
                version_refs = re.findall(r'/(?:api/)?v(\d+)/', response.text)
                if version_refs:
                    current_version = max(set(version_refs), key=version_refs.count)
                    self._log(f"Detected current API version: v{current_version}")
        except Exception:
            pass

        # Phase 2: Test all version patterns
        total_tests = len(self.VERSION_PATTERNS) * len(self.VERSIONS_TO_TEST) * len(self.COMMON_ENDPOINTS[:6])
        completed = 0

        for pattern in self.VERSION_PATTERNS:
            for version in self.VERSIONS_TO_TEST:
                # Skip current version
                if version == current_version:
                    continue

                version_path = pattern.replace("{v}", version)

                for endpoint in self.COMMON_ENDPOINTS[:6]:
                    url = f"{base}{version_path}{endpoint}"
                    try:
                        response = await self.request_engine.get(url)
                        if response and response.status_code in (200, 201, 401, 403):
                            ver_key = f"v{version}"
                            found_versions.setdefault(ver_key, []).append({
                                "path": f"{version_path}{endpoint}",
                                "url": url,
                                "status": response.status_code,
                                "size": len(response.text or ""),
                                "version": version,
                            })
                    except Exception:
                        pass

                    completed += 1
                    self.update_progress(0.1 + (completed / total_tests) * 0.8)

        # Phase 3: Check for unversioned API
        self.update_progress(0.9)
        unversioned = []
        for endpoint in self.COMMON_ENDPOINTS[:8]:
            for prefix in ["/api/", "/"]:
                url = f"{base}{prefix}{endpoint}"
                try:
                    response = await self.request_engine.get(url)
                    if response and response.status_code in (200, 201):
                        unversioned.append({
                            "path": f"{prefix}{endpoint}",
                            "url": url,
                            "status": response.status_code,
                        })
                except Exception:
                    pass

        # Generate findings
        if found_versions:
            for ver, endpoints in found_versions.items():
                is_legacy = current_version and int(ver[1:]) < int(current_version)
                severity = "medium" if is_legacy else "low"

                ep_list = "\n".join(
                    f"• `{e['path']}` → HTTP {e['status']}"
                    for e in endpoints[:10]
                )

                self.add_finding(
                    title=f"{'Legacy' if is_legacy else 'Alternative'} API Version {ver} Accessible ({len(endpoints)} endpoints)",
                    description=(
                        f"API version {ver} is still accessible"
                        f"{f' (current version appears to be v{current_version})' if current_version else ''}.\n\n"
                        f"{ep_list}\n\n"
                        f"{'Legacy API versions may lack security patches and bypass newer access controls.' if is_legacy else 'Multiple API versions increase the attack surface.'}"
                    ),
                    severity=severity,
                    evidence={
                        "version": ver,
                        "current_version": f"v{current_version}" if current_version else "unknown",
                        "endpoints": endpoints[:10],
                        "is_legacy": is_legacy,
                    },
                    remediation=(
                        "Deprecate and remove old API versions. If backward compatibility is needed, "
                        "ensure legacy versions have the same security controls as the current version."
                    ),
                )

        if unversioned:
            ep_list = "\n".join(f"• `{e['path']}` → HTTP {e['status']}" for e in unversioned[:10])
            self.add_finding(
                title=f"Unversioned API Endpoints ({len(unversioned)})",
                description=f"Found {len(unversioned)} API endpoints without version prefix:\n\n{ep_list}",
                severity="info",
                evidence={"endpoints": unversioned[:10]},
                remediation="Use versioned API paths (e.g., /api/v2/) for better lifecycle management.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"API versioning scan complete — {len(self.findings)} findings")
        return self.findings
