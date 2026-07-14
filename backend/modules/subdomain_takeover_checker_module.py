"""
RedForge — Subdomain Takeover Checker Module
Detects dangling DNS records pointing to unclaimed cloud services.
OWASP A05:2021 — Security Misconfiguration
"""

import socket
from backend.core.plugin_loader import BaseModule


class SubdomainTakeoverCheckerModule(BaseModule):
    MODULE_NAME = "subdomain_takeover_checker"
    MODULE_CATEGORY = "Security Misconfiguration"
    MODULE_DESCRIPTION = "Detects dangling DNS (CNAME) records vulnerable to subdomain takeover"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "high"

    # Fingerprints: CNAME target pattern → (service, detection strings in response body)
    TAKEOVER_SIGNATURES = {
        "s3.amazonaws.com": ("AWS S3", ["NoSuchBucket", "The specified bucket does not exist"]),
        "s3-website": ("AWS S3 Website", ["NoSuchBucket", "The specified bucket does not exist"]),
        ".herokuapp.com": ("Heroku", ["No such app", "There is no app configured at that hostname"]),
        ".herokudns.com": ("Heroku DNS", ["No such app"]),
        "github.io": ("GitHub Pages", ["There isn't a GitHub Pages site here", "For root URLs"]),
        ".ghost.io": ("Ghost", ["The thing you were looking for is no longer here"]),
        ".pantheonsite.io": ("Pantheon", ["404 error unknown site", "The gods are wise"]),
        ".shopify.com": ("Shopify", ["Sorry, this shop is currently unavailable"]),
        ".myshopify.com": ("Shopify", ["Sorry, this shop is currently unavailable"]),
        ".zendesk.com": ("Zendesk", ["Help Center Closed"]),
        ".tumblr.com": ("Tumblr", ["There's nothing here", "Whatever you were looking for"]),
        ".wordpress.com": ("WordPress.com", ["Do you want to register"]),
        ".wpengine.com": ("WPEngine", ["The site you were looking for couldn't be found"]),
        ".surge.sh": ("Surge.sh", ["project not found"]),
        ".bitbucket.io": ("Bitbucket", ["Repository not found"]),
        ".azurewebsites.net": ("Azure", ["404 Web Site not found"]),
        ".cloudapp.net": ("Azure VM", []),
        ".trafficmanager.net": ("Azure Traffic Manager", []),
        ".blob.core.windows.net": ("Azure Blob", ["BlobNotFound", "The specified blob does not exist"]),
        ".cloudfront.net": ("AWS CloudFront", ["Bad Request", "ERROR: The request could not be satisfied"]),
        ".elasticbeanstalk.com": ("AWS Elastic Beanstalk", []),
        ".awsapps.com": ("AWS Apps", []),
        ".netlify.app": ("Netlify", ["Not Found", "Page not found"]),
        ".netlify.com": ("Netlify", ["Not Found"]),
        ".vercel.app": ("Vercel", []),
        ".firebaseapp.com": ("Firebase", ["Site Not Found"]),
        ".web.app": ("Firebase", ["Site Not Found"]),
        ".fly.dev": ("Fly.io", []),
        ".render.com": ("Render", []),
    }

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting subdomain takeover check against {target_url}")

        # Extract domain from URL
        from urllib.parse import urlparse
        parsed = urlparse(target_url)
        domain = parsed.hostname or parsed.path
        self._log(f"Target domain: {domain}")

        # We need subdomains - try to fetch from previous recon data or enumerate common ones
        subdomains_to_check = [domain]

        # Add common subdomains
        common_prefixes = [
            "www", "mail", "api", "dev", "staging", "test", "beta", "demo",
            "cdn", "assets", "static", "media", "blog", "shop", "store",
            "app", "admin", "portal", "docs", "support", "help", "status",
            "git", "ci", "jenkins", "grafana", "monitor", "analytics",
        ]

        base_domain = domain
        for prefix in common_prefixes:
            subdomains_to_check.append(f"{prefix}.{base_domain}")

        total = len(subdomains_to_check)
        completed = 0
        vulnerable = []
        potential = []

        for subdomain in subdomains_to_check:
            try:
                # Check CNAME records
                import subprocess
                result = subprocess.run(
                    ["dig", "+short", "CNAME", subdomain],
                    capture_output=True, text=True, timeout=5
                )
                cname = result.stdout.strip().rstrip(".")

                if cname:
                    # Check if CNAME points to a known service
                    for pattern, (service, signatures) in self.TAKEOVER_SIGNATURES.items():
                        if pattern in cname.lower():
                            # Try to resolve the CNAME target
                            try:
                                socket.gethostbyname(cname)
                                resolvable = True
                            except socket.gaierror:
                                resolvable = False

                            # Check HTTP response for takeover signatures
                            takeover_confirmed = False
                            if signatures:
                                try:
                                    response = await self.request_engine.get(
                                        f"https://{subdomain}",
                                        allow_redirects=True,
                                    )
                                    if response and response.text:
                                        body = response.text
                                        for sig in signatures:
                                            if sig.lower() in body.lower():
                                                takeover_confirmed = True
                                                break
                                except Exception:
                                    try:
                                        response = await self.request_engine.get(
                                            f"http://{subdomain}",
                                            allow_redirects=True,
                                        )
                                        if response and response.text:
                                            body = response.text
                                            for sig in signatures:
                                                if sig.lower() in body.lower():
                                                    takeover_confirmed = True
                                                    break
                                    except Exception:
                                        pass

                            entry = {
                                "subdomain": subdomain,
                                "cname": cname,
                                "service": service,
                                "resolvable": resolvable,
                                "takeover_confirmed": takeover_confirmed,
                            }

                            if takeover_confirmed or not resolvable:
                                vulnerable.append(entry)
                            else:
                                potential.append(entry)
                            break

            except Exception:
                pass

            completed += 1
            self.update_progress(completed / total)

        # Generate findings
        if vulnerable:
            for v in vulnerable:
                self.add_finding(
                    title=f"Subdomain Takeover: {v['subdomain']} ({v['service']})",
                    description=(
                        f"**{v['subdomain']}** has a CNAME record pointing to `{v['cname']}` "
                        f"({v['service']}) which {'returned a takeover signature' if v['takeover_confirmed'] else 'does not resolve'}.\n\n"
                        f"An attacker could claim this resource and serve malicious content "
                        f"under your domain, enabling phishing, cookie theft, and XSS."
                    ),
                    severity="high",
                    evidence={
                        "subdomain": v["subdomain"],
                        "cname": v["cname"],
                        "service": v["service"],
                        "confirmed": v["takeover_confirmed"],
                    },
                    remediation=(
                        f"Remove the dangling CNAME record for {v['subdomain']} or "
                        f"reclaim the {v['service']} resource that it points to."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
                )

        if potential:
            subs_list = "\n".join(
                f"• `{p['subdomain']}` → `{p['cname']}` ({p['service']})"
                for p in potential
            )
            self.add_finding(
                title=f"Potential Subdomain Takeover Targets ({len(potential)})",
                description=(
                    f"Found {len(potential)} subdomain(s) with CNAME records pointing to "
                    f"cloud services. These currently resolve but should be monitored:\n\n{subs_list}"
                ),
                severity="info",
                evidence={"potential": potential},
                remediation="Monitor these subdomains. Remove CNAME records when decommissioning services.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Subdomain takeover check complete — {len(self.findings)} findings")
        return self.findings
