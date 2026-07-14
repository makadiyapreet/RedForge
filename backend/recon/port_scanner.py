"""
RedForge — Port Scanner Module
Scans top web-related ports via async socket connections with service detection.
OWASP Reconnaissance
"""

import asyncio
import socket
from urllib.parse import urlparse

from backend.core.plugin_loader import BaseModule


class PortScannerModule(BaseModule):
    MODULE_NAME = "port_scanner"
    MODULE_CATEGORY = "Reconnaissance"
    MODULE_DESCRIPTION = "Scans top web-related ports with service detection"
    OWASP_MAPPING = "Reconnaissance"
    DEFAULT_SEVERITY = "info"

    # Top 25 web-related ports
    PORTS = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        993: "IMAPS",
        995: "POP3S",
        1433: "MSSQL",
        1521: "Oracle",
        2082: "cPanel",
        2083: "cPanel SSL",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        6379: "Redis",
        8080: "HTTP Proxy",
        8443: "HTTPS Alt",
        8888: "HTTP Alt",
        27017: "MongoDB",
    }

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting port scan against {target_url}")

        parsed = urlparse(target_url)
        hostname = parsed.hostname or parsed.path.split("/")[0]

        # Resolve hostname to IP
        try:
            loop = asyncio.get_event_loop()
            addrs = await loop.getaddrinfo(hostname, None)
            ip = addrs[0][4][0] if addrs else hostname
            self._log(f"Resolved {hostname} → {ip}")
        except Exception:
            ip = hostname

        open_ports = []
        total = len(self.PORTS)
        completed = 0

        # Scan ports concurrently in batches
        semaphore = asyncio.Semaphore(10)  # Max 10 concurrent connections

        async def scan_port(port, service):
            nonlocal completed
            async with semaphore:
                try:
                    future = asyncio.open_connection(ip, port)
                    reader, writer = await asyncio.wait_for(future, timeout=3)

                    # Try banner grab
                    banner = ""
                    try:
                        data = await asyncio.wait_for(reader.read(1024), timeout=2)
                        banner = data.decode("utf-8", errors="ignore").strip()[:200]
                    except Exception:
                        pass

                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

                    open_ports.append({
                        "port": port,
                        "service": service,
                        "banner": banner,
                        "state": "open",
                    })
                    self._log(f"Port {port}/{service} — OPEN {f'({banner[:50]})' if banner else ''}")

                except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                    pass
                except Exception:
                    pass

                completed += 1
                self.update_progress(completed / total)

        # Run all port scans concurrently
        tasks = [scan_port(port, service) for port, service in self.PORTS.items()]
        await asyncio.gather(*tasks)

        # Sort by port number
        open_ports.sort(key=lambda x: x["port"])

        if open_ports:
            # Categorize risk
            risky_ports = [p for p in open_ports if p["port"] in (21, 23, 445, 3389, 5900, 6379, 27017, 3306, 5432)]
            web_ports = [p for p in open_ports if p["port"] in (80, 443, 8080, 8443, 8888, 2082, 2083)]

            severity = "info"
            if risky_ports:
                severity = "medium"

            port_list = "\n".join(
                f"• **{p['port']}/{p['service']}** — {'⚠️ ' if p in risky_ports else ''}{p['banner'][:80] if p['banner'] else 'Open'}"
                for p in open_ports
            )

            self.add_finding(
                title=f"Open Ports: {len(open_ports)} on {hostname}",
                description=(
                    f"Port scan discovered {len(open_ports)} open ports on {hostname} ({ip}):\n\n"
                    f"{port_list}\n\n"
                    f"Web services: {len(web_ports)} | Potentially risky: {len(risky_ports)}"
                ),
                severity=severity,
                evidence={
                    "hostname": hostname,
                    "ip": ip,
                    "open_ports": open_ports,
                    "total_scanned": len(self.PORTS),
                    "risky_ports": [p["port"] for p in risky_ports],
                },
                remediation=(
                    "Close unnecessary ports. Use firewall rules to restrict access. "
                    "Ensure database ports (MySQL, Redis, MongoDB) are not exposed to the internet."
                ),
            )

            # Specific findings for dangerous services
            for p in risky_ports:
                if p["port"] == 6379:
                    self.add_finding(
                        title="Redis Port Exposed (6379)",
                        description="Redis is accessible on port 6379. Redis often has no authentication by default, allowing unauthorized data access.",
                        severity="high",
                        evidence={"port": 6379, "banner": p["banner"]},
                        remediation="Bind Redis to localhost. Set requirepass. Use firewall rules.",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    )
                elif p["port"] == 27017:
                    self.add_finding(
                        title="MongoDB Port Exposed (27017)",
                        description="MongoDB is accessible on port 27017. Exposed MongoDB instances are a common source of data breaches.",
                        severity="high",
                        evidence={"port": 27017, "banner": p["banner"]},
                        remediation="Enable MongoDB authentication. Bind to localhost. Use firewall rules.",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    )
                elif p["port"] == 23:
                    self.add_finding(
                        title="Telnet Port Exposed (23)",
                        description="Telnet transmits credentials in plaintext and should never be exposed to the internet.",
                        severity="medium",
                        evidence={"port": 23, "banner": p["banner"]},
                        remediation="Disable Telnet. Use SSH for remote administration.",
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Port scan complete — {len(open_ports)} open ports, {len(self.findings)} findings")
        return self.findings
