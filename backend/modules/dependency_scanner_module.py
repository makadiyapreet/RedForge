"""
RedForge — Dependency Scanner Module
Checks JavaScript libraries in page source against known vulnerabilities.
OWASP A06:2021 — Vulnerable and Outdated Components
"""

import re
from backend.core.plugin_loader import BaseModule


class DependencyScannerModule(BaseModule):
    MODULE_NAME = "dependency_scanner"
    MODULE_CATEGORY = "Vulnerable Components"
    MODULE_DESCRIPTION = "Detects outdated/vulnerable JavaScript libraries in page source"
    OWASP_MAPPING = "A06:2021 Vulnerable and Outdated Components"
    DEFAULT_SEVERITY = "medium"

    # Known vulnerable library patterns: (regex, library name, version group index)
    # Maps lib+version to known CVE ranges
    KNOWN_VULNERABLE = {
        "jquery": [
            {"below": "3.5.0", "severity": "medium", "cve": "CVE-2020-11022", "desc": "XSS via HTML passed to DOM manipulation methods"},
            {"below": "3.0.0", "severity": "medium", "cve": "CVE-2015-9251", "desc": "XSS in jQuery.ajax cross-domain redirect"},
            {"below": "1.12.0", "severity": "high", "cve": "CVE-2019-11358", "desc": "Prototype pollution in jQuery.extend"},
        ],
        "angular": [
            {"below": "1.6.9", "severity": "high", "cve": "CVE-2019-14863", "desc": "XSS via $sanitize bypass"},
            {"below": "1.5.0", "severity": "high", "cve": "CVE-2022-25869", "desc": "XSS via angular.copy"},
        ],
        "lodash": [
            {"below": "4.17.21", "severity": "high", "cve": "CVE-2021-23337", "desc": "Command injection via template"},
            {"below": "4.17.12", "severity": "high", "cve": "CVE-2019-10744", "desc": "Prototype pollution"},
        ],
        "moment": [
            {"below": "2.29.4", "severity": "high", "cve": "CVE-2022-31129", "desc": "ReDoS in moment.js"},
            {"below": "2.19.3", "severity": "medium", "cve": "CVE-2017-18214", "desc": "ReDoS vulnerability"},
        ],
        "bootstrap": [
            {"below": "3.4.0", "severity": "medium", "cve": "CVE-2018-14040", "desc": "XSS in tooltip data-template"},
            {"below": "4.3.1", "severity": "medium", "cve": "CVE-2019-8331", "desc": "XSS in tooltip/popover"},
        ],
        "vue": [
            {"below": "2.5.17", "severity": "medium", "cve": "CVE-2018-11235", "desc": "XSS via v-bind in SSR"},
        ],
        "react": [
            {"below": "16.4.2", "severity": "medium", "cve": "CVE-2018-6341", "desc": "XSS in server-side rendering"},
        ],
        "handlebars": [
            {"below": "4.7.7", "severity": "critical", "cve": "CVE-2021-23369", "desc": "Remote code execution"},
            {"below": "4.5.3", "severity": "critical", "cve": "CVE-2019-19919", "desc": "Prototype pollution → RCE"},
        ],
        "axios": [
            {"below": "0.21.1", "severity": "high", "cve": "CVE-2021-3749", "desc": "ReDoS via crafted URL"},
        ],
        "dompurify": [
            {"below": "2.3.6", "severity": "high", "cve": "CVE-2022-25927", "desc": "XSS bypass in DOMPurify"},
        ],
    }

    # Regex patterns to detect library versions in page source / JS files
    DETECTION_PATTERNS = [
        (r'jquery[./\s-]v?(\d+\.\d+\.\d+)', "jquery"),
        (r'jQuery\s+v(\d+\.\d+\.\d+)', "jquery"),
        (r'jQuery JavaScript Library v(\d+\.\d+\.\d+)', "jquery"),
        (r'angular[./\s-]v?(\d+\.\d+\.\d+)', "angular"),
        (r'AngularJS v(\d+\.\d+\.\d+)', "angular"),
        (r'lodash[./\s-]v?(\d+\.\d+\.\d+)', "lodash"),
        (r'moment[./\s-]v?(\d+\.\d+\.\d+)', "moment"),
        (r'bootstrap[./\s-]v?(\d+\.\d+\.\d+)', "bootstrap"),
        (r'Bootstrap v(\d+\.\d+\.\d+)', "bootstrap"),
        (r'vue[./\s-]v?(\d+\.\d+\.\d+)', "vue"),
        (r'Vue\.js v(\d+\.\d+\.\d+)', "vue"),
        (r'react[./\s-]v?(\d+\.\d+\.\d+)', "react"),
        (r'React v(\d+\.\d+\.\d+)', "react"),
        (r'handlebars[./\s-]v?(\d+\.\d+\.\d+)', "handlebars"),
        (r'Handlebars v(\d+\.\d+\.\d+)', "handlebars"),
        (r'axios[./\s-]v?(\d+\.\d+\.\d+)', "axios"),
        (r'dompurify[./\s-]v?(\d+\.\d+\.\d+)', "dompurify"),
        (r'DOMPurify (\d+\.\d+\.\d+)', "dompurify"),
    ]

    def _version_compare(self, version_str: str, threshold: str) -> bool:
        """Return True if version_str < threshold."""
        try:
            v_parts = [int(x) for x in version_str.split(".")]
            t_parts = [int(x) for x in threshold.split(".")]
            # Pad shorter list with zeros
            while len(v_parts) < len(t_parts):
                v_parts.append(0)
            while len(t_parts) < len(v_parts):
                t_parts.append(0)
            return v_parts < t_parts
        except (ValueError, AttributeError):
            return False

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting dependency scan against {target_url}")

        base = target_url.rstrip("/")
        detected_libs = {}  # lib_name -> {"version": ..., "source": ...}

        # Phase 1: Fetch main page and extract JS URLs
        pages_to_scan = [base]
        self.update_progress(0.05)

        try:
            response = await self.request_engine.get(base)
            if response and response.text:
                js_urls = re.findall(
                    r'(?:src|href)=["\']([^"\']*\.js(?:\?[^"\']*)?)["\']',
                    response.text
                )
                from urllib.parse import urljoin
                for js_url in js_urls[:25]:
                    full_url = urljoin(base + "/", js_url)
                    if full_url not in pages_to_scan:
                        pages_to_scan.append(full_url)
        except Exception:
            pass

        self.update_progress(0.1)

        # Phase 2: Scan all pages for library version strings
        total = len(pages_to_scan)
        completed = 0

        for url in pages_to_scan:
            try:
                response = await self.request_engine.get(url)
                if response and response.status_code == 200 and response.text:
                    body = response.text
                    for pattern, lib_name in self.DETECTION_PATTERNS:
                        matches = re.findall(pattern, body, re.IGNORECASE)
                        if matches:
                            version = matches[0]
                            if lib_name not in detected_libs:
                                detected_libs[lib_name] = {
                                    "version": version,
                                    "source": url.split("/")[-1] or url,
                                }
            except Exception:
                pass

            completed += 1
            self.update_progress(0.1 + (completed / total) * 0.7)

        # Phase 3: Check detected libraries against known vulnerabilities
        self.update_progress(0.85)
        vuln_count = 0

        for lib_name, lib_info in detected_libs.items():
            version = lib_info["version"]
            vulns = self.KNOWN_VULNERABLE.get(lib_name, [])
            matched_vulns = []

            for vuln in vulns:
                if self._version_compare(version, vuln["below"]):
                    matched_vulns.append(vuln)

            if matched_vulns:
                vuln_count += len(matched_vulns)
                worst_severity = "low"
                for v in matched_vulns:
                    if v["severity"] == "critical":
                        worst_severity = "critical"
                    elif v["severity"] == "high" and worst_severity not in ("critical",):
                        worst_severity = "high"
                    elif v["severity"] == "medium" and worst_severity not in ("critical", "high"):
                        worst_severity = "medium"

                cve_list = "\n".join(
                    f"• **{v['cve']}** ({v['severity'].upper()}) — {v['desc']} (fixed in {v['below']})"
                    for v in matched_vulns
                )

                self.add_finding(
                    title=f"Vulnerable {lib_name} v{version} ({len(matched_vulns)} CVEs)",
                    description=(
                        f"Detected **{lib_name} v{version}** (source: `{lib_info['source']}`) "
                        f"with {len(matched_vulns)} known vulnerability(ies):\n\n{cve_list}"
                    ),
                    severity=worst_severity,
                    evidence={
                        "library": lib_name,
                        "version": version,
                        "source": lib_info["source"],
                        "vulnerabilities": matched_vulns,
                    },
                    remediation=f"Update {lib_name} to the latest version. Current: v{version}.",
                )
            else:
                # Library detected but no known vulns
                self._log(f"Detected {lib_name} v{version} — no known vulnerabilities")

        if detected_libs and vuln_count == 0:
            self.add_finding(
                title=f"Client-Side Libraries Detected ({len(detected_libs)} libraries)",
                description=(
                    "Detected the following client-side libraries (no known vulnerabilities found):\n\n"
                    + "\n".join(f"• **{name}** v{info['version']}" for name, info in detected_libs.items())
                ),
                severity="info",
                evidence={"libraries": detected_libs},
                remediation="Keep all libraries updated to latest stable versions.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Dependency scan complete — {len(detected_libs)} libs, {vuln_count} vulns, {len(self.findings)} findings")
        return self.findings
