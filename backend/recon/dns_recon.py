"""
RedForge — DNS Recon Module
Enumerates DNS records (MX, TXT, NS, CNAME, SOA) and checks SPF/DMARC policies.
OWASP Reconnaissance
"""

import asyncio
import socket
from urllib.parse import urlparse

from backend.core.plugin_loader import BaseModule


class DNSReconModule(BaseModule):
    MODULE_NAME = "dns_recon"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Enumerates DNS records (MX, TXT, NS, CNAME) and checks SPF/DMARC policies"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting DNS recon against {target_url}")

        parsed = urlparse(target_url)
        domain = parsed.hostname or parsed.path.split("/")[0]

        records = {
            "A": [],
            "MX": [],
            "NS": [],
            "TXT": [],
            "CNAME": [],
        }

        self.update_progress(0.1)

        # Use dns.resolver if available, fallback to socket + nslookup
        try:
            import dns.resolver
            has_dnspython = True
        except ImportError:
            has_dnspython = False
            self._log("dnspython not installed, using basic resolution")

        if has_dnspython:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            resolver.timeout = 10
            resolver.lifetime = 15

            for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
                try:
                    answers = resolver.resolve(domain, rtype)
                    for rdata in answers:
                        records.setdefault(rtype, []).append(str(rdata))
                except Exception:
                    pass

            # Also check _dmarc
            try:
                dmarc_answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
                for rdata in dmarc_answers:
                    records.setdefault("DMARC", []).append(str(rdata))
            except Exception:
                pass

        else:
            # Fallback: basic A record lookup
            try:
                loop = asyncio.get_event_loop()
                addrs = await loop.getaddrinfo(domain, None)
                for addr in addrs:
                    ip = addr[4][0]
                    if ip not in records["A"]:
                        records["A"].append(ip)
            except Exception:
                pass

            # Try nslookup for MX/TXT
            for rtype in ["MX", "TXT", "NS"]:
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "nslookup", "-type=" + rtype, domain,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
                    output = stdout.decode("utf-8", errors="ignore")
                    for line in output.split("\n"):
                        line = line.strip()
                        if "=" in line and rtype.lower() in line.lower():
                            records[rtype].append(line.split("=")[-1].strip())
                        elif rtype == "TXT" and '"' in line:
                            records[rtype].append(line.strip('"').strip())
                except Exception:
                    pass

        self.update_progress(0.6)

        # Analyze records
        total_records = sum(len(v) for v in records.values())
        if total_records == 0:
            self._log("No DNS records found")
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        # Build summary finding
        summary_lines = []
        for rtype, vals in records.items():
            if vals:
                summary_lines.append(f"**{rtype}** ({len(vals)}): {', '.join(vals[:5])}")

        self.add_finding(
            title=f"DNS Records for {domain} ({total_records} records)",
            description=(
                f"DNS enumeration discovered {total_records} records for {domain}:\n\n"
                + "\n".join(f"• {line}" for line in summary_lines)
            ),
            severity="info",
            evidence=records,
            remediation="Review DNS records for unnecessary exposure. Remove unused entries.",
        )

        # Check SPF
        txt_records = records.get("TXT", [])
        spf_records = [r for r in txt_records if "v=spf1" in r.lower()]

        if not spf_records:
            self.add_finding(
                title=f"No SPF Record for {domain}",
                description="No SPF (Sender Policy Framework) record found. This allows anyone to send emails as this domain (email spoofing).",
                severity="medium",
                evidence={"domain": domain, "txt_records": txt_records},
                remediation="Add an SPF TXT record: v=spf1 include:_spf.google.com ~all (adjust for your email provider).",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            )
        else:
            for spf in spf_records:
                if "+all" in spf:
                    self.add_finding(
                        title="Permissive SPF Record (+all)",
                        description=f"The SPF record uses '+all' which allows ANY server to send email as {domain}.",
                        severity="medium",
                        evidence={"spf": spf},
                        remediation="Change +all to ~all (softfail) or -all (hardfail).",
                    )

        # Check DMARC
        dmarc_records = records.get("DMARC", [])
        if not dmarc_records:
            self.add_finding(
                title=f"No DMARC Record for {domain}",
                description="No DMARC policy found. Without DMARC, the domain is vulnerable to email spoofing and phishing attacks.",
                severity="medium",
                evidence={"domain": domain},
                remediation="Add a DMARC TXT record: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            )
        else:
            for dmarc in dmarc_records:
                if "p=none" in dmarc.lower():
                    self.add_finding(
                        title="DMARC Policy Set to None",
                        description="DMARC policy is 'none' which only monitors but doesn't reject spoofed emails.",
                        severity="low",
                        evidence={"dmarc": dmarc},
                        remediation="Upgrade DMARC policy to p=quarantine or p=reject after monitoring.",
                    )

        # Check for MX records (mail server exposure)
        mx_records = records.get("MX", [])
        if mx_records:
            self._log(f"Found {len(mx_records)} MX records")

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"DNS recon complete — {len(self.findings)} findings")
        return self.findings
