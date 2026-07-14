"""
RedForge — Email Harvester Module
Extracts email addresses, contact info, and metadata from page source and linked pages.
OWASP Reconnaissance
"""

import re
from urllib.parse import urljoin
from backend.core.plugin_loader import BaseModule


class EmailHarvesterModule(BaseModule):
    MODULE_NAME = "email_harvester"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Extracts emails, contacts, and metadata from target pages"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    EMAIL_REGEX = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')

    PAGES_TO_CRAWL = [
        "/", "/contact", "/contact-us", "/about", "/about-us",
        "/team", "/our-team", "/staff", "/people",
        "/privacy", "/privacy-policy", "/terms",
        "/support", "/help", "/faq",
        "/sitemap.xml", "/humans.txt",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting email harvesting against {target_url}")

        base = target_url.rstrip("/")
        all_emails = set()
        page_emails = {}  # email -> list of source pages
        metadata = {
            "phone_numbers": set(),
            "social_links": set(),
        }

        total = len(self.PAGES_TO_CRAWL)
        completed = 0

        for page in self.PAGES_TO_CRAWL:
            url = f"{base}{page}"
            try:
                response = await self.request_engine.get(url)
                if response and response.status_code == 200 and response.text:
                    body = response.text

                    # Extract emails
                    emails = set(self.EMAIL_REGEX.findall(body))
                    # Filter out common false positives
                    emails = {e for e in emails if not e.endswith(('.png', '.jpg', '.gif', '.css', '.js', '.svg'))}

                    for email in emails:
                        all_emails.add(email)
                        page_emails.setdefault(email, []).append(page)

                    # Extract phone numbers
                    phones = re.findall(r'(?:\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}', body)
                    for phone in phones:
                        if len(phone) >= 10:
                            metadata["phone_numbers"].add(phone.strip())

                    # Extract social media links
                    social_patterns = [
                        r'https?://(?:www\.)?twitter\.com/[\w]+',
                        r'https?://(?:www\.)?linkedin\.com/(?:in|company)/[\w-]+',
                        r'https?://(?:www\.)?facebook\.com/[\w.]+',
                        r'https?://(?:www\.)?instagram\.com/[\w.]+',
                        r'https?://(?:www\.)?github\.com/[\w-]+',
                    ]
                    for pattern in social_patterns:
                        matches = re.findall(pattern, body)
                        for match in matches:
                            metadata["social_links"].add(match)

            except Exception:
                pass

            completed += 1
            self.update_progress(completed / total)

        # Convert sets for JSON serialization
        metadata["phone_numbers"] = list(metadata["phone_numbers"])
        metadata["social_links"] = list(metadata["social_links"])

        if all_emails:
            # Categorize emails
            domain_from_url = base.split("//")[1].split("/")[0].split(":")[0]
            internal_emails = [e for e in all_emails if domain_from_url in e]
            external_emails = [e for e in all_emails if domain_from_url not in e]
            admin_emails = [e for e in all_emails if any(kw in e.lower() for kw in ["admin", "root", "webmaster", "info@", "contact@", "support@"])]

            email_list = "\n".join(f"• {e} (found on: {', '.join(page_emails.get(e, [])[:3])})" for e in sorted(all_emails))

            severity = "info"
            if admin_emails:
                severity = "low"

            self.add_finding(
                title=f"Harvested {len(all_emails)} Email Addresses",
                description=(
                    f"Email harvesting discovered {len(all_emails)} unique email addresses:\n\n"
                    f"{email_list}\n\n"
                    f"Internal: {len(internal_emails)} | External: {len(external_emails)} | "
                    f"Admin/System: {len(admin_emails)}"
                ),
                severity=severity,
                evidence={
                    "emails": sorted(all_emails),
                    "internal": internal_emails,
                    "external": external_emails,
                    "admin_emails": admin_emails,
                    "sources": {e: pages for e, pages in page_emails.items()},
                },
                remediation=(
                    "Obfuscate email addresses on public pages (use contact forms instead). "
                    "Exposed emails are targets for phishing and social engineering attacks."
                ),
            )

        if metadata["phone_numbers"]:
            self.add_finding(
                title=f"Phone Numbers Discovered ({len(metadata['phone_numbers'])})",
                description="Found phone numbers on public pages:\n\n" + "\n".join(f"• {p}" for p in metadata["phone_numbers"]),
                severity="info",
                evidence={"phone_numbers": metadata["phone_numbers"]},
                remediation="Review exposure of phone numbers. Consider using web forms instead.",
            )

        if metadata["social_links"]:
            self.add_finding(
                title=f"Social Media Profiles ({len(metadata['social_links'])})",
                description="Discovered social media profiles:\n\n" + "\n".join(f"• {s}" for s in sorted(metadata["social_links"])),
                severity="info",
                evidence={"social_links": metadata["social_links"]},
                remediation="Ensure social profiles are official and don't leak internal information.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Email harvesting complete — {len(all_emails)} emails, {len(self.findings)} findings")
        return self.findings
