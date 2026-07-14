"""
RedForge — TLS/SSL Audit Module
Audits TLS configuration: protocol versions, certificate validity, and security issues.
OWASP A02:2021 — Cryptographic Failures
"""

import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

from backend.core.plugin_loader import BaseModule


class TLSAuditModule(BaseModule):
    MODULE_NAME = "tls_audit"
    MODULE_CATEGORY = "Cryptographic Failures"
    MODULE_DESCRIPTION = "Audits TLS/SSL configuration, protocols, and certificate validity"
    OWASP_MAPPING = "A02:2021 Cryptographic Failures"
    DEFAULT_SEVERITY = "medium"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting TLS audit against {target_url}")

        parsed = urlparse(target_url)
        hostname = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if parsed.scheme != "https":
            self.add_finding(
                title="No HTTPS — Plain HTTP in Use",
                description=f"The target {target_url} uses HTTP instead of HTTPS. All traffic is unencrypted and vulnerable to eavesdropping and MITM attacks.",
                severity="high",
                evidence={"url": target_url, "scheme": parsed.scheme},
                remediation="Enable HTTPS with a valid TLS certificate. Redirect all HTTP traffic to HTTPS. Use HSTS headers.",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            )
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        self.update_progress(0.1)

        # 1. Certificate checks
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    protocol_version = ssock.version()

                    self._log(f"TLS connected: {protocol_version} | Cipher: {cipher[0] if cipher else 'N/A'}")
                    self.update_progress(0.3)

                    # Check certificate expiry
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        try:
                            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            now = datetime.now(timezone.utc)
                            days_left = (expiry - now).days

                            if days_left < 0:
                                self.add_finding(
                                    title="TLS Certificate Expired",
                                    description=f"The TLS certificate expired {abs(days_left)} days ago on {not_after}.",
                                    severity="high",
                                    evidence={"expiry": not_after, "days_expired": abs(days_left)},
                                    remediation="Renew the TLS certificate immediately.",
                                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                )
                            elif days_left < 30:
                                self.add_finding(
                                    title=f"TLS Certificate Expiring Soon ({days_left} days)",
                                    description=f"The certificate expires on {not_after} ({days_left} days remaining).",
                                    severity="low",
                                    evidence={"expiry": not_after, "days_remaining": days_left},
                                    remediation="Schedule certificate renewal before expiry.",
                                )
                        except ValueError:
                            pass

                    # Check subject/SAN
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    cn = subject.get("commonName", "")
                    san = [entry[1] for entry in cert.get("subjectAltName", ())]

                    if hostname not in san and hostname != cn and f"*.{hostname.split('.', 1)[-1]}" not in san:
                        self.add_finding(
                            title="TLS Certificate Hostname Mismatch",
                            description=f"The certificate CN '{cn}' and SANs {san} don't match the hostname '{hostname}'.",
                            severity="medium",
                            evidence={"hostname": hostname, "cn": cn, "san": san},
                            remediation="Ensure the certificate covers the exact domain name being served.",
                            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        )

                    self.update_progress(0.5)

                    # Check cipher strength
                    if cipher:
                        cipher_name = cipher[0]
                        weak_ciphers = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon", "MD5"]
                        if any(weak in cipher_name.upper() for weak in weak_ciphers):
                            self.add_finding(
                                title=f"Weak TLS Cipher in Use: {cipher_name}",
                                description=f"The server negotiated a weak cipher suite: {cipher_name}.",
                                severity="medium",
                                evidence={"cipher": cipher_name, "protocol": protocol_version},
                                remediation="Disable weak cipher suites. Use only AES-GCM, ChaCha20-Poly1305 ciphers.",
                                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            )

                    # Check protocol version
                    if protocol_version in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"):
                        self.add_finding(
                            title=f"Deprecated TLS Protocol: {protocol_version}",
                            description=f"The server supports {protocol_version} which is deprecated and has known vulnerabilities.",
                            severity="medium",
                            evidence={"protocol": protocol_version},
                            remediation="Disable TLSv1.0, TLSv1.1, SSLv2, SSLv3. Use TLSv1.2 or TLSv1.3 only.",
                            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        )
                    elif protocol_version in ("TLSv1.3",):
                        self._log("TLSv1.3 in use — good")

        except ssl.SSLCertVerificationError as e:
            self.add_finding(
                title="TLS Certificate Verification Failed",
                description=f"Certificate verification failed: {e}. This indicates a self-signed, expired, or misconfigured certificate.",
                severity="high",
                evidence={"error": str(e), "hostname": hostname},
                remediation="Use a certificate from a trusted CA. Ensure the certificate chain is complete.",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            )
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            self._log(f"Could not connect for TLS audit: {e}")
        except Exception as e:
            self._log(f"TLS audit error: {e}")

        self.update_progress(0.7)

        # 2. Test deprecated protocol support
        deprecated_protocols = [
            (ssl.PROTOCOL_TLSv1 if hasattr(ssl, 'PROTOCOL_TLSv1') else None, "TLSv1.0"),
        ]

        for proto, name in deprecated_protocols:
            if proto is None:
                continue
            try:
                ctx = ssl.SSLContext(proto)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((hostname, port), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                        self.add_finding(
                            title=f"Server Supports Deprecated {name}",
                            description=f"The server accepts connections using {name}, which has known vulnerabilities.",
                            severity="medium",
                            evidence={"protocol": name, "hostname": hostname},
                            remediation=f"Disable {name} on the server. Only allow TLSv1.2+.",
                            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        )
            except Exception:
                pass

        # 3. Check HSTS header
        try:
            response = await self.request_engine.get(target_url)
            if response:
                hsts = response.headers.get("strict-transport-security", "")
                if not hsts:
                    self.add_finding(
                        title="Missing HSTS Header",
                        description="The server doesn't set Strict-Transport-Security header, allowing SSL stripping attacks.",
                        severity="low",
                        evidence={"url": target_url, "hsts_header": "Not set"},
                        remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                    )
                elif "max-age" in hsts:
                    import re
                    match = re.search(r"max-age=(\d+)", hsts)
                    if match and int(match.group(1)) < 2592000:  # 30 days
                        self.add_finding(
                            title="Weak HSTS max-age",
                            description=f"HSTS max-age is only {match.group(1)} seconds (< 30 days). Recommend at least 1 year.",
                            severity="info",
                            evidence={"hsts": hsts},
                            remediation="Set max-age to at least 31536000 (1 year).",
                        )
        except Exception:
            pass

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"TLS audit complete — {len(self.findings)} findings")
        return self.findings
