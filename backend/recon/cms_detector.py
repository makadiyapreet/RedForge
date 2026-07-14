"""
RedForge — CMS Detector Module
Identifies CMS platforms (WordPress, Joomla, Drupal, etc.) and their plugins/themes.
OWASP Reconnaissance
"""

import re
from backend.core.plugin_loader import BaseModule


class CMSDetectorModule(BaseModule):
    MODULE_NAME = "cms_detector"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Detects CMS platforms (WordPress, Joomla, Drupal) and their plugins/themes"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    CMS_SIGNATURES = {
        "WordPress": {
            "paths": ["/wp-login.php", "/wp-admin/", "/wp-content/", "/xmlrpc.php", "/wp-json/wp/v2/"],
            "headers": ["x-powered-by: wordpress"],
            "meta": ['name="generator" content="WordPress'],
            "cookies": ["wordpress_", "wp-settings"],
            "body": ["/wp-content/themes/", "/wp-content/plugins/", "wp-emoji-release"],
        },
        "Joomla": {
            "paths": ["/administrator/", "/components/", "/modules/", "/api/index.php/v1/"],
            "headers": [],
            "meta": ['name="generator" content="Joomla'],
            "cookies": ["joomla_"],
            "body": ["/media/jui/", "/components/com_", "Joomla!"],
        },
        "Drupal": {
            "paths": ["/user/login", "/admin/config", "/core/misc/drupal.js", "/sites/default/"],
            "headers": ["x-generator: drupal", "x-drupal-cache"],
            "meta": ['name="Generator" content="Drupal'],
            "cookies": ["SESS", "Drupal.visitor"],
            "body": ["Drupal.settings", "/sites/default/files/", "/core/themes/"],
        },
        "Magento": {
            "paths": ["/admin/", "/downloader/", "/skin/frontend/", "/js/mage/"],
            "headers": [],
            "meta": [],
            "cookies": ["frontend", "adminhtml"],
            "body": ["Mage.Cookies", "/skin/frontend/", "var BLANK_URL"],
        },
        "Shopify": {
            "paths": [],
            "headers": ["x-shopid", "x-shopify-stage"],
            "meta": ['name="shopify-checkout-api-token"'],
            "cookies": ["_shopify_s"],
            "body": ["cdn.shopify.com", "Shopify.theme"],
        },
        "Laravel": {
            "paths": [],
            "headers": [],
            "meta": [],
            "cookies": ["laravel_session", "XSRF-TOKEN"],
            "body": [],
        },
        "Django": {
            "paths": ["/admin/login/"],
            "headers": [],
            "meta": [],
            "cookies": ["csrftoken", "sessionid"],
            "body": ["csrfmiddlewaretoken", "__admin_media_prefix__"],
        },
        "Express.js": {
            "paths": [],
            "headers": ["x-powered-by: express"],
            "meta": [],
            "cookies": ["connect.sid"],
            "body": [],
        },
    }

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting CMS detection against {target_url}")

        base = target_url.rstrip("/")
        detected_cms = {}

        # Fetch main page
        main_response = None
        try:
            main_response = await self.request_engine.get(base)
        except Exception:
            pass

        self.update_progress(0.1)
        total_cms = len(self.CMS_SIGNATURES)
        completed = 0

        for cms_name, sigs in self.CMS_SIGNATURES.items():
            confidence = 0
            evidence_items = []

            # Check paths
            for path in sigs["paths"][:3]:  # Limit path probes
                try:
                    response = await self.request_engine.get(f"{base}{path}")
                    if response and response.status_code in (200, 301, 302, 403):
                        confidence += 25
                        evidence_items.append(f"Path {path} → HTTP {response.status_code}")
                except Exception:
                    pass

            # Check main page response
            if main_response:
                body = main_response.text or ""
                headers_str = str(main_response.headers).lower()
                cookies_str = str(main_response.headers.get("set-cookie", "")).lower()

                # Check headers
                for header_sig in sigs["headers"]:
                    if header_sig.lower() in headers_str:
                        confidence += 30
                        evidence_items.append(f"Header: {header_sig}")

                # Check meta tags
                for meta_sig in sigs["meta"]:
                    if meta_sig.lower() in body.lower():
                        confidence += 40
                        evidence_items.append(f"Meta tag: {meta_sig}")

                # Check cookies
                for cookie_sig in sigs["cookies"]:
                    if cookie_sig.lower() in cookies_str:
                        confidence += 20
                        evidence_items.append(f"Cookie: {cookie_sig}")

                # Check body patterns
                for body_sig in sigs["body"]:
                    if body_sig.lower() in body.lower():
                        confidence += 15
                        evidence_items.append(f"Body pattern: {body_sig}")

            if confidence >= 25:
                detected_cms[cms_name] = {
                    "confidence": min(confidence, 100),
                    "evidence": evidence_items,
                }

            completed += 1
            self.update_progress(0.1 + (completed / total_cms) * 0.5)

        # WordPress-specific: enumerate plugins and themes
        wp_plugins = []
        wp_themes = []
        if "WordPress" in detected_cms:
            self.update_progress(0.7)

            # Extract plugins from page source
            if main_response:
                body = main_response.text or ""
                plugin_matches = re.findall(r'/wp-content/plugins/([^/"\s]+)', body)
                wp_plugins = list(set(plugin_matches))

                theme_matches = re.findall(r'/wp-content/themes/([^/"\s]+)', body)
                wp_themes = list(set(theme_matches))

            # Probe common vulnerable plugins
            common_plugins = [
                "contact-form-7", "akismet", "jetpack", "woocommerce",
                "elementor", "yoast-seo", "wordfence", "wp-super-cache",
                "really-simple-ssl", "all-in-one-seo-pack",
            ]
            for plugin in common_plugins:
                if plugin not in wp_plugins:
                    try:
                        resp = await self.request_engine.get(f"{base}/wp-content/plugins/{plugin}/readme.txt")
                        if resp and resp.status_code == 200:
                            wp_plugins.append(plugin)
                            # Try to get version
                            version_match = re.search(r"Stable tag:\s*(.+)", resp.text)
                            if version_match:
                                wp_plugins[-1] = f"{plugin} (v{version_match.group(1).strip()})"
                    except Exception:
                        pass

            # Try to get WordPress version
            try:
                resp = await self.request_engine.get(f"{base}/feed/")
                if resp and resp.status_code == 200:
                    ver = re.search(r'generator>https://wordpress.org/\?v=([\d.]+)', resp.text)
                    if ver:
                        detected_cms["WordPress"]["version"] = ver.group(1)
            except Exception:
                pass

        self.update_progress(0.9)

        # Generate findings
        if detected_cms:
            cms_list = ", ".join(detected_cms.keys())
            details = []
            for cms, info in detected_cms.items():
                version = info.get("version", "Unknown")
                details.append(f"**{cms}** (confidence: {info['confidence']}%, version: {version})")
                for ev in info["evidence"][:5]:
                    details.append(f"  • {ev}")

            self.add_finding(
                title=f"CMS Detected: {cms_list}",
                description=(
                    f"Identified the following CMS/framework(s) on the target:\n\n"
                    + "\n".join(details)
                ),
                severity="info",
                evidence={
                    "detected_cms": {k: {"confidence": v["confidence"], "version": v.get("version", "unknown")} for k, v in detected_cms.items()},
                    "wp_plugins": wp_plugins[:20] if wp_plugins else [],
                    "wp_themes": wp_themes[:10] if wp_themes else [],
                },
                remediation="Keep CMS and all plugins/themes updated. Remove version information from public pages.",
            )

            if wp_plugins:
                self.add_finding(
                    title=f"WordPress Plugins Detected ({len(wp_plugins)})",
                    description=(
                        f"Discovered {len(wp_plugins)} WordPress plugins:\n\n"
                        + "\n".join(f"• {p}" for p in wp_plugins)
                    ),
                    severity="info",
                    evidence={"plugins": wp_plugins, "themes": wp_themes},
                    remediation="Keep all plugins updated. Remove unused plugins. Check for known CVEs.",
                )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"CMS detection complete — {len(self.findings)} findings")
        return self.findings
