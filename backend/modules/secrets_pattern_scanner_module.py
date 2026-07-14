"""
RedForge — Secrets Pattern Scanner Module
Detects exposed API keys, tokens, passwords, and credentials in page source / JS bundles.
OWASP A02:2021 — Cryptographic Failures
"""

import re
from urllib.parse import urljoin
from backend.core.plugin_loader import BaseModule


class SecretsPatternScannerModule(BaseModule):
    MODULE_NAME = "secrets_pattern_scanner"
    MODULE_CATEGORY = "Cryptographic Failures"
    MODULE_DESCRIPTION = "Detects exposed API keys, tokens, and credentials in responses and JS bundles"
    OWASP_MAPPING = "A02:2021 Cryptographic Failures"
    DEFAULT_SEVERITY = "high"

    SECRET_PATTERNS = {
        "AWS Access Key": r"AKIA[0-9A-Z]{16}",
        "AWS Secret Key": r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})",
        "Google API Key": r"AIza[0-9A-Za-z_-]{35}",
        "Google OAuth Token": r"ya29\.[0-9A-Za-z_-]+",
        "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "Slack Token": r"xox[bporas]-[0-9]+-[0-9]+-[a-zA-Z0-9]+",
        "Slack Webhook": r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[a-zA-Z0-9]+",
        "Stripe Secret Key": r"sk_live_[0-9a-zA-Z]{24,}",
        "Stripe Publishable Key": r"pk_live_[0-9a-zA-Z]{24,}",
        "Twilio API Key": r"SK[0-9a-fA-F]{32}",
        "Mailgun API Key": r"key-[0-9a-zA-Z]{32}",
        "SendGrid API Key": r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}",
        "Firebase URL": r"https://[a-z0-9-]+\.firebaseio\.com",
        "Firebase API Key": r"(?i)firebase.*api[_-]?key\s*[=:]\s*['\"]?([A-Za-z0-9_-]{20,})",
        "JWT Token": r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        "Private Key": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "Generic API Key": r"(?i)(?:api[_-]?key|apikey|api_secret)\s*[=:]\s*['\"]?([A-Za-z0-9_-]{16,})",
        "Generic Secret": r"(?i)(?:secret|password|passwd|pwd|token|auth)\s*[=:]\s*['\"]([^'\"]{8,})['\"]",
        "Database URL": r"(?:mysql|postgres|mongodb|redis)://[^\s'\"<>]+",
        "Heroku API Key": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        "Telegram Bot Token": r"\d{9,10}:[A-Za-z0-9_-]{35}",
        "Discord Webhook": r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
        "Shopify Token": r"shpat_[a-fA-F0-9]{32}",
        "NPM Token": r"npm_[A-Za-z0-9]{36}",
    }

    JS_PATHS_TO_CHECK = [
        "/static/js/main.js", "/static/js/app.js", "/static/js/bundle.js",
        "/assets/index.js", "/dist/main.js", "/build/static/js/main.js",
        "/js/app.js", "/js/main.js", "/js/config.js",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting secrets pattern scan against {target_url}")

        base = target_url.rstrip("/")
        all_secrets = {}  # pattern_name -> list of findings

        # Phase 1: Scan main page
        self.update_progress(0.1)
        pages_to_scan = [base]

        try:
            response = await self.request_engine.get(base)
            if response and response.text:
                # Extract JS file URLs from page source
                js_urls = re.findall(r'(?:src|href)=["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', response.text)
                for js_url in js_urls[:20]:
                    full_url = urljoin(base + "/", js_url)
                    if full_url not in pages_to_scan:
                        pages_to_scan.append(full_url)
        except Exception:
            pass

        # Add common JS paths
        for js_path in self.JS_PATHS_TO_CHECK:
            url = f"{base}{js_path}"
            if url not in pages_to_scan:
                pages_to_scan.append(url)

        self.update_progress(0.2)

        # Phase 2: Scan all pages for secrets
        total = len(pages_to_scan)
        completed = 0

        for url in pages_to_scan:
            try:
                response = await self.request_engine.get(url)
                if response and response.status_code == 200 and response.text:
                    body = response.text

                    for pattern_name, pattern in self.SECRET_PATTERNS.items():
                        matches = re.findall(pattern, body)
                        if matches:
                            for match in matches[:3]:  # Limit per pattern
                                match_str = match if isinstance(match, str) else str(match)
                                # Mask the secret for safe display
                                if len(match_str) > 8:
                                    masked = match_str[:4] + "•" * (len(match_str) - 8) + match_str[-4:]
                                else:
                                    masked = "•" * len(match_str)

                                key = f"{pattern_name}:{masked}"
                                if key not in all_secrets:
                                    all_secrets[key] = {
                                        "type": pattern_name,
                                        "masked_value": masked,
                                        "source_url": url,
                                        "full_length": len(match_str),
                                    }

            except Exception:
                pass

            completed += 1
            self.update_progress(0.2 + (completed / total) * 0.7)

        # Generate findings
        if all_secrets:
            # Group by secret type
            by_type = {}
            for secret in all_secrets.values():
                by_type.setdefault(secret["type"], []).append(secret)

            for secret_type, secrets in by_type.items():
                severity = "high"
                if secret_type in ("Generic Secret", "Generic API Key", "Heroku API Key"):
                    severity = "medium"
                elif secret_type in ("Firebase URL", "Stripe Publishable Key"):
                    severity = "low"

                details = "\n".join(
                    f"• `{s['masked_value']}` in {s['source_url'].split('/')[-1]}"
                    for s in secrets[:5]
                )

                self.add_finding(
                    title=f"Exposed {secret_type} ({len(secrets)} found)",
                    description=(
                        f"Found {len(secrets)} {secret_type} pattern(s) exposed in page source or JavaScript:\n\n"
                        f"{details}\n\n"
                        f"Exposed secrets can be extracted by attackers to access external services."
                    ),
                    severity=severity,
                    evidence={
                        "secret_type": secret_type,
                        "count": len(secrets),
                        "locations": [s["source_url"] for s in secrets],
                    },
                    remediation=(
                        f"Remove {secret_type} from client-side code. Use environment variables "
                        f"and server-side proxies. Rotate the exposed credential immediately."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Secrets scan complete — {len(all_secrets)} secrets, {len(self.findings)} findings")
        return self.findings
