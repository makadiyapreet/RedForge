"""
RedForge — WAF Detector Module
Identifies Web Application Firewall presence and type.
OWASP Reconnaissance
"""

import re
from backend.core.plugin_loader import BaseModule


class WAFDetectorModule(BaseModule):
    MODULE_NAME = "waf_detector"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Detects Web Application Firewall (WAF) presence and identifies the product"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    WAF_SIGNATURES = {
        "Cloudflare": {
            "headers": ["cf-ray", "cf-cache-status", "cf-request-id", "__cfduid"],
            "server": ["cloudflare"],
            "body": ["attention required! | cloudflare", "cloudflare ray id"],
            "cookies": ["__cfduid", "__cf_bm"],
        },
        "AWS WAF": {
            "headers": ["x-amzn-requestid", "x-amz-cf-id"],
            "server": ["awselb", "amazons3"],
            "body": [],
            "cookies": ["awsalb", "awsalbcors"],
        },
        "Akamai": {
            "headers": ["x-akamai-transformed", "akamai-grn"],
            "server": ["akamaighost", "akamai"],
            "body": ["access denied - akamai"],
            "cookies": ["akamai"],
        },
        "Imperva/Incapsula": {
            "headers": ["x-iinfo", "x-cdn"],
            "server": [],
            "body": ["incapsula incident id", "powered by incapsula"],
            "cookies": ["incap_ses", "visid_incap"],
        },
        "Sucuri": {
            "headers": ["x-sucuri-id", "x-sucuri-cache"],
            "server": ["sucuri/cloudproxy"],
            "body": ["sucuri website firewall", "access denied - sucuri"],
            "cookies": ["sucuri_cloudproxy"],
        },
        "ModSecurity": {
            "headers": ["x-mod-security"],
            "server": ["mod_security", "modsecurity"],
            "body": ["mod_security", "modsecurity", "not acceptable"],
            "cookies": [],
        },
        "F5 BIG-IP": {
            "headers": [],
            "server": ["big-ip", "bigip"],
            "body": [],
            "cookies": ["bigipserver", "f5_hz", "ts"],
        },
        "Barracuda": {
            "headers": ["barra_counter_session"],
            "server": ["barracuda"],
            "body": ["barracuda web application firewall"],
            "cookies": ["barra_counter_session"],
        },
        "Fortinet FortiWeb": {
            "headers": ["fortiwafsid"],
            "server": ["fortiweb"],
            "body": [],
            "cookies": ["cookiesession1"],
        },
        "DDoS-Guard": {
            "headers": [],
            "server": ["ddos-guard"],
            "body": ["ddos-guard"],
            "cookies": ["__ddg1", "__ddg2"],
        },
    }

    # Payloads that typically trigger WAF blocks
    WAF_TRIGGER_PAYLOADS = [
        ("?test=<script>alert(1)</script>", "XSS payload"),
        ("?test=1' OR '1'='1", "SQLi payload"),
        ("?test=/../../../etc/passwd", "Path traversal"),
        ("?test=;cat /etc/passwd", "Command injection"),
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting WAF detection against {target_url}")

        base = target_url.rstrip("/")
        detected_wafs = {}

        # Phase 1: Check normal response for WAF signatures
        self.update_progress(0.1)
        try:
            response = await self.request_engine.get(base)
            if response:
                self._check_waf_signatures(response, detected_wafs, "normal_request")
        except Exception:
            pass

        self.update_progress(0.3)

        # Phase 2: Send attack payloads and check for WAF blocking
        blocked_count = 0
        block_responses = []

        for payload, desc in self.WAF_TRIGGER_PAYLOADS:
            try:
                test_url = f"{base}{payload}"
                response = await self.request_engine.get(test_url)
                if response:
                    # Common WAF block indicators
                    is_blocked = (
                        response.status_code in (403, 406, 429, 503) or
                        any(kw in (response.text or "").lower() for kw in [
                            "blocked", "forbidden", "access denied", "firewall",
                            "security", "waf", "detected", "not acceptable",
                        ])
                    )
                    if is_blocked:
                        blocked_count += 1
                        block_responses.append({
                            "payload": desc,
                            "status": response.status_code,
                            "url": test_url,
                        })

                    self._check_waf_signatures(response, detected_wafs, desc)
            except Exception:
                pass

        self.update_progress(0.7)

        # Phase 3: Check error pages
        try:
            response = await self.request_engine.get(f"{base}/this-page-definitely-does-not-exist-12345")
            if response:
                self._check_waf_signatures(response, detected_wafs, "404_page")
        except Exception:
            pass

        self.update_progress(0.9)

        # Generate findings
        if detected_wafs:
            waf_list = ", ".join(detected_wafs.keys())
            details = []
            for waf, info in detected_wafs.items():
                details.append(f"**{waf}** (confidence: {info['confidence']}%)")
                for ev in info.get("evidence", [])[:3]:
                    details.append(f"  • {ev}")

            self.add_finding(
                title=f"WAF Detected: {waf_list}",
                description=(
                    f"Web Application Firewall detected on target:\n\n"
                    + "\n".join(details)
                    + f"\n\nBlocked {blocked_count}/{len(self.WAF_TRIGGER_PAYLOADS)} attack payloads."
                ),
                severity="info",
                evidence={
                    "detected_wafs": {k: v for k, v in detected_wafs.items()},
                    "blocked_payloads": block_responses,
                    "block_rate": f"{blocked_count}/{len(self.WAF_TRIGGER_PAYLOADS)}",
                },
                remediation=(
                    "WAF detection helps attackers craft bypass techniques. "
                    "Consider hiding WAF identity headers. Ensure WAF rules are up-to-date."
                ),
            )
        elif blocked_count > 0:
            self.add_finding(
                title="Unknown WAF Detected",
                description=f"Attack payloads were blocked ({blocked_count}/{len(self.WAF_TRIGGER_PAYLOADS)}) but the WAF could not be identified.",
                severity="info",
                evidence={"block_responses": block_responses},
                remediation="A WAF is in place but could not be fingerprinted.",
            )
        else:
            self.add_finding(
                title="No WAF Detected",
                description="No Web Application Firewall was detected. The application may be exposed to direct attacks.",
                severity="low",
                evidence={"payloads_tested": len(self.WAF_TRIGGER_PAYLOADS), "blocked": 0},
                remediation="Consider deploying a WAF (Cloudflare, AWS WAF, ModSecurity) to protect against common attacks.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"WAF detection complete — {len(self.findings)} findings")
        return self.findings

    def _check_waf_signatures(self, response, detected_wafs, context):
        """Check response against WAF signature database."""
        headers_str = str(response.headers).lower()
        server = response.headers.get("server", "").lower()
        body = (response.text or "").lower()[:5000]
        cookies = response.headers.get("set-cookie", "").lower()

        for waf_name, sigs in self.WAF_SIGNATURES.items():
            confidence = 0
            evidence = []

            for h in sigs["headers"]:
                if h.lower() in headers_str:
                    confidence += 30
                    evidence.append(f"Header: {h} ({context})")

            for s in sigs["server"]:
                if s.lower() in server:
                    confidence += 40
                    evidence.append(f"Server: {s}")

            for b in sigs["body"]:
                if b.lower() in body:
                    confidence += 25
                    evidence.append(f"Body pattern: {b}")

            for c in sigs["cookies"]:
                if c.lower() in cookies:
                    confidence += 20
                    evidence.append(f"Cookie: {c}")

            if confidence > 0:
                if waf_name in detected_wafs:
                    detected_wafs[waf_name]["confidence"] = min(
                        detected_wafs[waf_name]["confidence"] + confidence, 100
                    )
                    detected_wafs[waf_name]["evidence"].extend(evidence)
                else:
                    detected_wafs[waf_name] = {
                        "confidence": min(confidence, 100),
                        "evidence": evidence,
                    }
