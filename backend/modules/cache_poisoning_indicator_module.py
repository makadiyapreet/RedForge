"""
RedForge — Cache Poisoning Indicator Module
Detects unkeyed inputs reflected in cacheable responses (Web Cache Poisoning indicators).
OWASP A05:2021 — Security Misconfiguration
"""

from backend.core.plugin_loader import BaseModule


class CachePoisoningIndicatorModule(BaseModule):
    MODULE_NAME = "cache_poisoning_indicator"
    MODULE_CATEGORY = "Security Misconfiguration"
    MODULE_DESCRIPTION = "Detects unkeyed inputs reflected in cacheable responses"
    OWASP_MAPPING = "A05:2021 Security Misconfiguration"
    DEFAULT_SEVERITY = "medium"

    # Headers that are typically unkeyed in caches
    UNKEYED_HEADERS = [
        ("X-Forwarded-Host", "redforge-cache-test.evil.com", "Host header injection"),
        ("X-Forwarded-Scheme", "nothttps", "Scheme override"),
        ("X-Original-URL", "/cache-test-12345", "URL override"),
        ("X-Rewrite-URL", "/cache-test-12345", "URL rewrite"),
        ("X-Forwarded-For", "127.0.0.1", "IP spoofing"),
        ("X-Host", "redforge-cache-test.evil.com", "Host override"),
        ("X-Forwarded-Port", "1337", "Port override"),
        ("X-Custom-IP-Authorization", "127.0.0.1", "IP authorization bypass"),
    ]

    CACHE_HEADERS = [
        "x-cache", "x-cache-hits", "cf-cache-status", "x-varnish",
        "age", "x-fastly-request-id", "x-served-by", "x-cdn",
        "via", "x-amz-cf-id", "x-cache-status",
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting cache poisoning indicator scan against {target_url}")

        base = target_url.rstrip("/")
        cache_detected = False
        cache_provider = None
        reflected_headers = []

        # Phase 1: Check if target uses caching
        self.update_progress(0.1)
        try:
            response = await self.request_engine.get(base)
            if response:
                resp_headers = {k.lower(): v for k, v in response.headers.items()}
                for cache_header in self.CACHE_HEADERS:
                    if cache_header in resp_headers:
                        cache_detected = True
                        cache_provider = f"{cache_header}: {resp_headers[cache_header]}"
                        break

                # Check Cache-Control
                cache_control = resp_headers.get("cache-control", "")
                if "public" in cache_control or "s-maxage" in cache_control:
                    cache_detected = True
                    if not cache_provider:
                        cache_provider = f"Cache-Control: {cache_control}"

                self._log(f"Cache detected: {cache_detected} ({cache_provider})")
        except Exception:
            pass

        # Phase 2: Test unkeyed headers for reflection
        self.update_progress(0.2)
        total = len(self.UNKEYED_HEADERS)
        completed = 0

        for header_name, header_value, description in self.UNKEYED_HEADERS:
            try:
                response = await self.request_engine.get(
                    base,
                    headers={header_name: header_value},
                )
                if response and response.text:
                    body = response.text.lower()
                    # Check if our injected value is reflected
                    if header_value.lower() in body:
                        resp_headers = {k.lower(): v for k, v in response.headers.items()}
                        is_cached = any(h in resp_headers for h in self.CACHE_HEADERS)

                        reflected_headers.append({
                            "header": header_name,
                            "value": header_value,
                            "description": description,
                            "reflected_in": "body",
                            "response_cached": is_cached,
                            "cache_headers": {h: resp_headers[h] for h in self.CACHE_HEADERS if h in resp_headers},
                        })
                        self._log(f"Header {header_name} reflected in response body!")

                    # Also check response headers for reflection
                    for rh_key, rh_val in response.headers.items():
                        if header_value.lower() in rh_val.lower():
                            reflected_headers.append({
                                "header": header_name,
                                "value": header_value,
                                "description": description,
                                "reflected_in": f"header:{rh_key}",
                                "response_cached": False,
                            })
            except Exception:
                pass

            completed += 1
            self.update_progress(0.2 + (completed / total) * 0.7)

        # Generate findings
        if reflected_headers:
            cached_reflections = [r for r in reflected_headers if r.get("response_cached")]
            uncached_reflections = [r for r in reflected_headers if not r.get("response_cached")]

            if cached_reflections:
                details = "\n".join(
                    f"• `{r['header']}: {r['value']}` → reflected in {r['reflected_in']} (CACHED)"
                    for r in cached_reflections
                )
                self.add_finding(
                    title=f"Web Cache Poisoning Possible ({len(cached_reflections)} vectors)",
                    description=(
                        f"Found {len(cached_reflections)} unkeyed header(s) that are reflected in "
                        f"cached responses. This may allow Web Cache Poisoning attacks.\n\n"
                        f"{details}\n\n"
                        f"Cache provider: {cache_provider or 'Unknown'}"
                    ),
                    severity="high",
                    evidence={
                        "reflections": cached_reflections,
                        "cache_provider": cache_provider,
                    },
                    remediation=(
                        "Include all user-controlled headers in the cache key. "
                        "Strip unnecessary headers at the CDN/proxy level. "
                        "Use 'Vary' headers appropriately."
                    ),
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                )

            if uncached_reflections:
                details = "\n".join(
                    f"• `{r['header']}: {r['value']}` → reflected in {r['reflected_in']}"
                    for r in uncached_reflections
                )
                self.add_finding(
                    title=f"Unkeyed Header Reflection ({len(uncached_reflections)} headers)",
                    description=(
                        f"Found {len(uncached_reflections)} unkeyed header(s) reflected in responses. "
                        f"While not currently cached, these could become exploitable if caching is enabled.\n\n"
                        f"{details}"
                    ),
                    severity="low",
                    evidence={"reflections": uncached_reflections},
                    remediation="Sanitize and validate all request headers. Don't reflect unkeyed inputs.",
                )

        if cache_detected and not reflected_headers:
            self.add_finding(
                title="Caching Detected (No Poisoning Vectors Found)",
                description=f"Target uses caching ({cache_provider}) but no unkeyed header reflections were found.",
                severity="info",
                evidence={"cache_provider": cache_provider},
                remediation="Continue monitoring for cache poisoning when adding new features.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Cache poisoning scan complete — {len(self.findings)} findings")
        return self.findings
