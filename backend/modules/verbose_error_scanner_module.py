"""
RedForge — Verbose Error Scanner Module
Detects stack traces, debug information, and error messages leaking in responses.
OWASP A05:2021 — Security Misconfiguration
"""

import re
from backend.core.plugin_loader import BaseModule


class VerboseErrorScannerModule(BaseModule):
    MODULE_NAME = "verbose_error_scanner"
    MODULE_CATEGORY = "Security Misconfiguration"
    MODULE_DESCRIPTION = "Detects stack traces, debug info, and verbose error messages in responses"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "medium"

    ERROR_PATTERNS = {
        "Python/Django Traceback": [
            r"Traceback \(most recent call last\)",
            r"File \"[^\"]+\.py\", line \d+",
            r"django\.core\.exceptions",
            r"settings\.py",
            r"DEBUG\s*=\s*True",
        ],
        "PHP Error": [
            r"Fatal error:.*on line \d+",
            r"Warning:.*on line \d+",
            r"Parse error:.*on line \d+",
            r"<b>Notice</b>:.*in <b>",
            r"Stack trace:.*#\d+",
            r"phpinfo\(\)",
        ],
        "Java/Spring Stack Trace": [
            r"java\.\w+\.\w+Exception",
            r"at\s+[\w.]+\([\w]+\.java:\d+\)",
            r"org\.springframework",
            r"javax?\.\w+\.\w+Exception",
            r"Whitelabel Error Page",
        ],
        ".NET Error": [
            r"System\.\w+Exception",
            r"Stack Trace:.*at\s+",
            r"Server Error in '/.*' Application",
            r"ASP\.NET.*Version Information",
            r"System\.Web\.Http",
        ],
        "Node.js Error": [
            r"at\s+Object\.\<anonymous\>.*\.js:\d+",
            r"ReferenceError:",
            r"TypeError:.*is not a function",
            r"SyntaxError:.*Unexpected token",
            r"Error:.*Cannot find module",
        ],
        "SQL Error": [
            r"SQL syntax.*MySQL",
            r"Unclosed quotation mark",
            r"Microsoft OLE DB Provider",
            r"ORA-\d{5}",
            r"PostgreSQL.*ERROR",
            r"SQLite3::.*Exception",
        ],
        "Debug Information": [
            r"DJANGO_SETTINGS_MODULE",
            r"APP_DEBUG.*true",
            r"WP_DEBUG",
            r"display_errors\s*=\s*on",
            r"X-Debug-Token",
        ],
        "Server Path Disclosure": [
            r"/home/\w+/",
            r"/var/www/",
            r"/usr/local/",
            r"C:\\\\(?:Users|inetpub|xampp)",
            r"/opt/\w+/",
        ],
    }

    ERROR_TRIGGER_PATHS = [
        "/%00",
        "/<invalid>",
        "/undefined",
        "/null",
        "/?id='",
        "/?id=1%27",
        "/api/v99/nonexistent",
        "/wp-admin/admin-ajax.php",
        "/.env.bak",
        "/debug",
        "/trace",
        "/error",
        "/test",
        "/?debug=true",
        "/?test=1",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting verbose error scan against {target_url}")

        base = target_url.rstrip("/")
        all_detections = {}
        total = len(self.ERROR_TRIGGER_PATHS)
        completed = 0

        for path in self.ERROR_TRIGGER_PATHS:
            url = f"{base}{path}"
            try:
                response = await self.request_engine.get(url)
                if response and response.text:
                    body = response.text

                    for category, patterns in self.ERROR_PATTERNS.items():
                        for pattern in patterns:
                            matches = re.findall(pattern, body, re.IGNORECASE)
                            if matches:
                                key = f"{category}:{path}"
                                if key not in all_detections:
                                    all_detections[key] = {
                                        "category": category,
                                        "path": path,
                                        "url": url,
                                        "status": response.status_code,
                                        "pattern": pattern,
                                        "match_sample": matches[0][:200] if matches else "",
                                        "match_count": len(matches),
                                    }
            except Exception:
                pass

            completed += 1
            self.update_progress(completed / total)

        # Group by category
        categories = {}
        for det in all_detections.values():
            categories.setdefault(det["category"], []).append(det)

        for category, detections in categories.items():
            severity = "medium"
            if "SQL Error" in category or "Stack Trace" in category:
                severity = "high"
            elif "Debug" in category or "Path Disclosure" in category:
                severity = "medium"

            paths_list = "\n".join(f"• `{d['path']}` → HTTP {d['status']} — matched: `{d['match_sample'][:60]}`" for d in detections[:10])

            self.add_finding(
                title=f"Verbose Error Disclosure: {category}",
                description=(
                    f"Detected {category} information leaking in {len(detections)} endpoint(s).\n"
                    f"This exposes internal server details to attackers.\n\n{paths_list}"
                ),
                severity=severity,
                evidence={
                    "category": category,
                    "detections": detections[:10],
                    "total_matches": len(detections),
                },
                remediation=(
                    "Disable debug mode in production. Configure custom error pages. "
                    "Suppress stack traces, file paths, and SQL errors in HTTP responses."
                ),
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Verbose error scan complete — {len(self.findings)} findings")
        return self.findings
