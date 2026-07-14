"""
RedForge — File Upload Scanner Module
Probes for unrestricted file upload vulnerabilities and MIME type bypasses.
OWASP A04:2021 — Insecure Design
"""

from backend.core.plugin_loader import BaseModule


class FileUploadModule(BaseModule):
    MODULE_NAME = "file_upload"
    MODULE_CATEGORY = "Insecure Design"
    MODULE_DESCRIPTION = "Probes for unrestricted file upload vulnerabilities and MIME type bypass"
    OWASP_MAPPING = "A04:2021 Insecure Design"
    DEFAULT_SEVERITY = "high"

    UPLOAD_ENDPOINTS = [
        "/upload", "/api/upload", "/api/v1/upload", "/api/files",
        "/api/images", "/api/media", "/api/attachments", "/file/upload",
        "/admin/upload", "/wp-admin/media-new.php", "/editor/upload",
        "/ckeditor/upload", "/tinymce/upload", "/api/avatar",
    ]

    # MIME bypass test cases
    BYPASS_TESTS = [
        {
            "name": "PHP extension bypass (.php.jpg)",
            "filename": "test.php.jpg",
            "content_type": "image/jpeg",
            "content": b"<?php echo 'RCE'; ?>",
            "severity": "critical",
        },
        {
            "name": "Double extension (.jpg.php)",
            "filename": "test.jpg.php",
            "content_type": "image/jpeg",
            "content": b"<?php phpinfo(); ?>",
            "severity": "critical",
        },
        {
            "name": "Null byte extension (.php%00.jpg)",
            "filename": "test.php%00.jpg",
            "content_type": "image/jpeg",
            "content": b"<?php echo 'null'; ?>",
            "severity": "critical",
        },
        {
            "name": "Case manipulation (.PhP)",
            "filename": "test.PhP",
            "content_type": "application/x-php",
            "content": b"<?php phpinfo(); ?>",
            "severity": "high",
        },
        {
            "name": "SVG with embedded script",
            "filename": "test.svg",
            "content_type": "image/svg+xml",
            "content": b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
            "severity": "medium",
        },
        {
            "name": "HTML file upload (XSS)",
            "filename": "test.html",
            "content_type": "text/html",
            "content": b"<html><body><script>alert('XSS')</script></body></html>",
            "severity": "medium",
        },
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting file upload scan against {target_url}")

        base = target_url.rstrip("/")
        total = len(self.UPLOAD_ENDPOINTS) * (1 + len(self.BYPASS_TESTS))
        completed = 0

        # Phase 1: Discover upload endpoints
        upload_endpoints = []
        for endpoint in self.UPLOAD_ENDPOINTS:
            try:
                url = f"{base}{endpoint}"
                # Try GET to see if upload form exists
                response = await self.request_engine.get(url)
                if response and response.status_code in (200, 405):
                    if response.status_code == 200:
                        body = (response.text or "").lower()
                        if any(kw in body for kw in ["upload", "file", "multipart", "enctype", "input type=\"file\""]):
                            upload_endpoints.append(endpoint)
                            self._log(f"Upload endpoint found: {endpoint}")
                    elif response.status_code == 405:
                        # Method not allowed on GET = might accept POST
                        upload_endpoints.append(endpoint)
            except Exception:
                pass
            completed += 1
            self.update_progress(completed / total)

        if not upload_endpoints:
            self._log("No upload endpoints discovered")
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        # Phase 2: Test bypass payloads on found endpoints
        for endpoint in upload_endpoints:
            url = f"{base}{endpoint}"

            for test in self.BYPASS_TESTS:
                try:
                    # Build multipart form data manually
                    import io
                    files = {"file": (test["filename"], io.BytesIO(test["content"]), test["content_type"])}
                    response = await self.request_engine.post(url, files=files)

                    if response and response.status_code in (200, 201):
                        body = (response.text or "").lower()
                        # Check if upload was accepted (not rejected)
                        if not any(err in body for err in ["error", "invalid", "not allowed", "rejected", "forbidden"]):
                            self.add_finding(
                                title=f"Unrestricted File Upload: {test['name']} on {endpoint}",
                                description=(
                                    f"The upload endpoint {endpoint} accepted a potentially dangerous file "
                                    f"({test['filename']} with MIME type {test['content_type']}). "
                                    f"This could lead to Remote Code Execution or Stored XSS."
                                ),
                                severity=test["severity"],
                                evidence={
                                    "url": url,
                                    "filename": test["filename"],
                                    "content_type": test["content_type"],
                                    "response_status": response.status_code,
                                    "response_snippet": (response.text or "")[:300],
                                },
                                remediation=(
                                    "Implement a strict file type allowlist (not blocklist). "
                                    "Validate file content/magic bytes, not just extensions. "
                                    "Store uploads outside the web root. Rename files on upload. "
                                    "Set Content-Disposition: attachment on served uploads."
                                ),
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if test["severity"] == "critical"
                                    else "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            )
                except Exception:
                    pass

                completed += 1
                self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"File upload scan complete — {len(self.findings)} findings")
        return self.findings
