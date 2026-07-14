"""
RedForge — IDOR Module
Tests object-reference parameters for missing per-user authorization checks.
OWASP A01:2021 — Broken Access Control
"""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from backend.core.plugin_loader import BaseModule


# Common IDOR parameter names
IDOR_PARAMS = ["id", "user_id", "uid", "account", "account_id", "profile", "order_id",
               "doc_id", "file_id", "item_id", "record_id", "ref", "pid", "cid"]


class IDORModule(BaseModule):
    MODULE_NAME = "idor"
    MODULE_CATEGORY = "Access Control"
    MODULE_DESCRIPTION = "Tests object-reference parameters for missing per-user authorization checks"
    OWASP_MAPPING = "A01:2021 Broken Access Control"
    DEFAULT_SEVERITY = "high"

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting IDOR scan against {target_url}")

        parsed = urlparse(target_url)
        params = parse_qs(parsed.query)

        # Identify potential IDOR parameters
        idor_candidates = []
        for param_name, values in params.items():
            if any(keyword in param_name.lower() for keyword in IDOR_PARAMS):
                idor_candidates.append((param_name, values[0] if values else "1"))
            elif values and values[0].isdigit():
                idor_candidates.append((param_name, values[0]))

        if not idor_candidates:
            self._log("No IDOR candidate parameters found — testing common endpoints")
            await self._test_common_api_patterns(target_url)
            self.status = "completed"
            self.update_progress(1.0)
            return self.findings

        total = len(idor_candidates) * 5
        completed = 0

        for param_name, original_value in idor_candidates:
            self._log(f"Testing parameter '{param_name}' for IDOR (original value: {original_value})")

            # Get baseline response
            try:
                baseline = await self.request_engine.get(target_url)
                baseline_status = baseline.status_code
                baseline_len = len(baseline.text)
            except Exception as e:
                self._log(f"Baseline request failed: {e}")
                continue

            # Test sequential IDs
            test_values = self._generate_test_ids(original_value)
            for test_value in test_values:
                injected_params = dict(params)
                injected_params[param_name] = [str(test_value)]
                test_url = urlunparse(parsed._replace(query=urlencode(injected_params, doseq=True)))

                try:
                    response = await self.request_engine.get(test_url)

                    if (response.status_code == 200
                            and abs(len(response.text) - baseline_len) > 50
                            and len(response.text) > 100):
                        self.add_finding(
                            title=f"Potential IDOR in Parameter '{param_name}'",
                            description=(
                                f"Changing the '{param_name}' parameter from '{original_value}' to "
                                f"'{test_value}' returned a successful response with different content "
                                f"({len(response.text)} bytes vs {baseline_len} bytes). This may indicate "
                                f"missing authorization checks, allowing access to other users' resources."
                            ),
                            severity="high",
                            evidence={
                                "parameter": param_name,
                                "original_value": original_value,
                                "test_value": str(test_value),
                                "original_url": target_url,
                                "test_url": test_url,
                                "baseline_status": baseline_status,
                                "test_status": response.status_code,
                                "baseline_length": baseline_len,
                                "test_length": len(response.text),
                            },
                            remediation=(
                                "Implement per-user authorization checks on every resource access. "
                                "Verify that the authenticated user owns or has permission to access "
                                "the requested resource. Use UUIDs instead of sequential IDs. "
                                "Implement access control at the application logic layer, not just the URL level."
                            ),
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                        )
                        break
                except Exception:
                    pass

                completed += 1
                self.update_progress(completed / total)

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"IDOR scan complete — {len(self.findings)} findings")
        return self.findings

    def _generate_test_ids(self, original_value: str) -> list:
        """Generate test IDs to try based on the original value."""
        test_ids = []
        if original_value.isdigit():
            val = int(original_value)
            test_ids = [val - 1, val + 1, val - 2, val + 2, 1]
            test_ids = [v for v in test_ids if v > 0 and v != val]
        else:
            test_ids = ["1", "2", "admin", "test"]
        return test_ids[:5]

    async def _test_common_api_patterns(self, target_url: str):
        """Test common REST API patterns for IDOR."""
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        api_patterns = [
            "/api/users/1", "/api/users/2",
            "/api/profile/1", "/api/profile/2",
            "/api/account/1", "/api/account/2",
            "/api/orders/1", "/api/orders/2",
        ]

        for i in range(0, len(api_patterns), 2):
            try:
                r1 = await self.request_engine.get(f"{base}{api_patterns[i]}")
                r2 = await self.request_engine.get(f"{base}{api_patterns[i + 1]}")

                if (r1.status_code == 200 and r2.status_code == 200
                        and len(r1.text) > 50 and len(r2.text) > 50
                        and r1.text != r2.text):
                    endpoint_base = api_patterns[i].rsplit("/", 1)[0]
                    self.add_finding(
                        title=f"Potential IDOR on API Endpoint: {endpoint_base}/{{id}}",
                        description=f"Both {api_patterns[i]} and {api_patterns[i + 1]} returned successful responses with different content, suggesting missing authorization controls.",
                        severity="high",
                        evidence={
                            "endpoint_1": api_patterns[i],
                            "endpoint_2": api_patterns[i + 1],
                            "response_1_length": len(r1.text),
                            "response_2_length": len(r2.text),
                        },
                        remediation="Implement per-user authorization checks on all API endpoints. Verify resource ownership before serving data.",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    )
            except Exception:
                continue
