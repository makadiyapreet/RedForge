"""
RedForge — Tech Fingerprint
Identifies CMS/framework/server stack for targeted testing.
"""

import re
from urllib.parse import urlparse
from backend.core.plugin_loader import BaseModule


TECH_SIGNATURES = {
    "WordPress": {"paths": ["/wp-login.php", "/wp-admin/", "/wp-content/"], "headers": {"x-powered-by": "WordPress"}, "meta": ["generator.*wordpress"]},
    "Drupal": {"paths": ["/core/misc/drupal.js", "/sites/default/"], "headers": {}, "meta": ["generator.*drupal"]},
    "Joomla": {"paths": ["/administrator/", "/media/system/js/"], "headers": {}, "meta": ["generator.*joomla"]},
    "Django": {"headers": {"x-frame-options": "DENY"}, "cookies": ["csrftoken", "sessionid"], "paths": ["/admin/"]},
    "Laravel": {"headers": {}, "cookies": ["laravel_session", "XSRF-TOKEN"], "paths": []},
    "Express.js": {"headers": {"x-powered-by": "Express"}, "paths": []},
    "ASP.NET": {"headers": {"x-aspnet-version": "", "x-powered-by": "ASP.NET"}, "cookies": ["ASP.NET_SessionId", ".ASPXAUTH"], "paths": []},
    "Ruby on Rails": {"headers": {"x-powered-by": "Phusion Passenger"}, "cookies": ["_session_id"], "meta": ["csrf-param.*authenticity_token"]},
    "Spring": {"headers": {}, "cookies": ["JSESSIONID"], "paths": ["/actuator/health"]},
    "Flask": {"headers": {"server": "Werkzeug"}, "paths": []},
    "Nginx": {"headers": {"server": "nginx"}, "paths": []},
    "Apache": {"headers": {"server": "Apache"}, "paths": []},
    "React": {"body": ["_reactRootContainer", "react-root", "__NEXT_DATA__"]},
    "Angular": {"body": ["ng-version", "ng-app", "angular"]},
    "Vue.js": {"body": ["__vue__", "data-v-", "Vue.js"]},
    "jQuery": {"body": ["jquery", "jQuery"]},
}


class TechFingerprintModule(BaseModule):
    MODULE_NAME = "tech_fingerprint"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Identifies CMS, framework, and server stack for targeted testing"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting technology fingerprinting for {target_url}")

        detected_tech = []

        try:
            response = await self.request_engine.get(target_url)
            headers = {k.lower(): v.lower() for k, v in response.headers.items()}
            body = response.text
            cookies_raw = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
            cookie_names = [c.split("=")[0].strip() for c in cookies_raw if "=" in c]
        except Exception as e:
            self._log(f"Failed to fetch target: {e}")
            self.status = "failed"
            return self.findings

        self.update_progress(0.2)

        # Check signatures
        for tech_name, sig in TECH_SIGNATURES.items():
            matched = False

            # Header matching
            for h_name, h_val in sig.get("headers", {}).items():
                if h_name in headers:
                    if not h_val or h_val in headers[h_name]:
                        detected_tech.append({"name": tech_name, "source": f"Header: {h_name}", "value": headers[h_name]})
                        matched = True
                        break

            # Cookie matching
            if not matched:
                for cookie in sig.get("cookies", []):
                    if cookie in cookie_names:
                        detected_tech.append({"name": tech_name, "source": f"Cookie: {cookie}"})
                        matched = True
                        break

            # Meta tag matching
            if not matched:
                for pattern in sig.get("meta", []):
                    if re.search(pattern, body, re.IGNORECASE):
                        detected_tech.append({"name": tech_name, "source": "Meta tag"})
                        matched = True
                        break

            # Body pattern matching
            if not matched:
                for pattern in sig.get("body", []):
                    if pattern.lower() in body.lower():
                        detected_tech.append({"name": tech_name, "source": "HTML body"})
                        matched = True
                        break

        self.update_progress(0.6)

        # Check known paths
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        for tech_name, sig in TECH_SIGNATURES.items():
            for path in sig.get("paths", []):
                if any(t["name"] == tech_name for t in detected_tech):
                    continue
                try:
                    r = await self.request_engine.head(f"{base}{path}")
                    if r.status_code in (200, 301, 302, 403):
                        detected_tech.append({"name": tech_name, "source": f"Path: {path}", "status": r.status_code})
                except Exception:
                    continue

        self.update_progress(0.9)

        if detected_tech:
            tech_names = list(set(t["name"] for t in detected_tech))
            self.add_finding(
                title=f"Technology Stack Detected: {', '.join(tech_names)}",
                description=f"Identified {len(tech_names)} technologies in use on the target through header analysis, cookie inspection, HTML parsing, and path probing.",
                severity="info",
                evidence={
                    "technologies": detected_tech,
                    "summary": tech_names,
                },
                remediation="Remove version information from HTTP headers. Suppress technology-identifying headers in production.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Fingerprinting complete — detected: {[t['name'] for t in detected_tech]}")
        return self.findings
