"""
RedForge — Git Leak Scanner
Checks for exposed .git directories and leaked sensitive files.
"""

from urllib.parse import urlparse
from backend.core.plugin_loader import BaseModule


class GitLeakScannerModule(BaseModule):
    MODULE_NAME = "git_leak_scanner"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Checks for exposed .git directories and leaked sensitive config/secret files"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "high"

    SENSITIVE_PATHS = [
        ("/.git/HEAD", "Git repository", "critical"),
        ("/.git/config", "Git config", "critical"),
        ("/.env", "Environment variables", "critical"),
        ("/.env.local", "Local environment variables", "critical"),
        ("/.env.production", "Production environment", "critical"),
        ("/config.json", "Configuration file", "high"),
        ("/config.yml", "Configuration file", "high"),
        ("/config.yaml", "Configuration file", "high"),
        ("/.htaccess", "Apache config", "medium"),
        ("/.htpasswd", "Apache passwords", "critical"),
        ("/wp-config.php.bak", "WordPress config backup", "critical"),
        ("/web.config", "IIS configuration", "high"),
        ("/database.yml", "Database config", "critical"),
        ("/secrets.yml", "Secrets file", "critical"),
        ("/credentials.json", "Credentials file", "critical"),
        ("/.aws/credentials", "AWS credentials", "critical"),
        ("/id_rsa", "SSH private key", "critical"),
        ("/backup.sql", "Database backup", "critical"),
        ("/dump.sql", "Database dump", "critical"),
        ("/.DS_Store", "macOS directory listing", "low"),
        ("/phpinfo.php", "PHP info page", "medium"),
        ("/server-status", "Apache server status", "medium"),
        ("/elmah.axd", "ELMAH error log", "high"),
        ("/.svn/entries", "SVN repository", "high"),
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        self._log(f"Starting git/sensitive file scan against {base}")

        total = len(self.SENSITIVE_PATHS)
        completed = 0

        for path, description, severity in self.SENSITIVE_PATHS:
            url = f"{base}{path}"
            try:
                response = await self.request_engine.get(url)

                if response.status_code == 200 and len(response.text) > 10:
                    # Verify it's not a generic error page
                    body_lower = response.text.lower()
                    if not any(err in body_lower for err in ["404", "not found", "page not found", "error"]):
                        is_git = path.startswith("/.git/")
                        if is_git and "ref:" not in response.text and "[core]" not in response.text:
                            continue  # Likely false positive for .git

                        self.add_finding(
                            title=f"Exposed Sensitive File: {path}",
                            description=f"The sensitive file '{path}' ({description}) is publicly accessible. This may expose credentials, configuration, or source code.",
                            severity=severity,
                            evidence={
                                "url": url,
                                "path": path,
                                "description": description,
                                "response_preview": response.text[:500],
                                "status_code": response.status_code,
                                "content_length": len(response.text),
                            },
                            remediation=f"Remove or restrict access to '{path}'. Block access to sensitive files in your web server configuration (nginx: location ~ /\\. {{ deny all; }}).",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if severity == "critical" else "",
                        )
            except Exception:
                pass

            completed += 1
            self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Git/sensitive file scan complete — {len(self.findings)} findings")
        return self.findings
