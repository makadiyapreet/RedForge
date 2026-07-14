"""
RedForge — Request Engine
Async HTTP client with rate limiting, proxy support, retries, and evidence capture.
"""

import asyncio
import time
import logging
from typing import Any
from dataclasses import dataclass, field

import httpx

logger = logging.getLogger("redforge.request_engine")


USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0",
]


@dataclass
class RequestRecord:
    """Captures a single request-response pair for evidence."""
    method: str
    url: str
    headers: dict
    body: str | None
    status_code: int
    response_headers: dict
    response_body: str
    elapsed_ms: float
    timestamp: float = field(default_factory=time.time)


class TokenBucketRateLimiter:
    """Token-bucket rate limiter for controlling request throughput."""

    def __init__(self, rate: float, burst: int = 1):
        self.rate = rate  # tokens per second
        self.burst = burst
        self.tokens = burst
        self.last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self):
        """Wait until a token is available."""
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_refill
            self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
            self.last_refill = now

            if self.tokens < 1:
                wait_time = (1 - self.tokens) / self.rate
                await asyncio.sleep(wait_time)
                self.tokens = 0
            else:
                self.tokens -= 1


class RequestEngine:
    """
    Async HTTP client wrapping httpx with:
    - Configurable rate limiting (token bucket)
    - Proxy support (HTTP/SOCKS)
    - Automatic retries with exponential backoff
    - Request/response logging for evidence capture
    - User-agent rotation
    """

    def __init__(
        self,
        rate_limit: float = 10.0,
        timeout: int = 30,
        max_retries: int = 3,
        proxy: str | None = None,
        verify_ssl: bool = True,
    ):
        self.rate_limiter = TokenBucketRateLimiter(rate=rate_limit, burst=3)
        self.timeout = timeout
        self.max_retries = max_retries
        self.proxy = proxy
        self.verify_ssl = verify_ssl
        self._ua_index = 0
        self._client: httpx.AsyncClient | None = None
        self.request_log: list[RequestRecord] = []

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, *args):
        await self.close()

    async def start(self):
        """Initialize the async HTTP client."""
        transport = httpx.AsyncHTTPTransport(retries=0)
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(self.timeout),
            verify=self.verify_ssl,
            follow_redirects=True,
            proxy=self.proxy,
        )
        logger.info("Request engine started (rate_limit=%.1f/s, timeout=%ds)", self.rate_limiter.rate, self.timeout)

    async def close(self):
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    def _rotate_user_agent(self) -> str:
        """Cycle through user agents."""
        ua = USER_AGENTS[self._ua_index % len(USER_AGENTS)]
        self._ua_index += 1
        return ua

    async def request(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        params: dict | None = None,
        data: Any = None,
        json: Any = None,
        content: Any = None,
        files: Any = None,
        cookies: dict | None = None,
        allow_redirects: bool = True,
        capture_evidence: bool = True,
    ) -> httpx.Response:
        """
        Send an HTTP request with rate limiting, retries, and evidence capture.
        """
        if not self._client:
            await self.start()

        # Rate limiting
        await self.rate_limiter.acquire()

        # Set default headers
        request_headers = {"User-Agent": self._rotate_user_agent()}
        if headers:
            request_headers.update(headers)

        last_error = None
        for attempt in range(self.max_retries + 1):
            try:
                start_time = time.monotonic()
                response = await self._client.request(
                    method=method,
                    url=url,
                    headers=request_headers,
                    params=params,
                    data=data,
                    json=json,
                    content=content,
                    files=files,
                    cookies=cookies,
                    follow_redirects=allow_redirects,
                )
                elapsed_ms = (time.monotonic() - start_time) * 1000

                # Capture evidence
                if capture_evidence:
                    body_str = ""
                    if data:
                        body_str = str(data)
                    elif json:
                        import json as json_lib
                        body_str = json_lib.dumps(json)

                    try:
                        response_text = response.text
                    except Exception:
                        response_text = "<binary content>"

                    record = RequestRecord(
                        method=method,
                        url=str(url),
                        headers=dict(request_headers),
                        body=body_str or None,
                        status_code=response.status_code,
                        response_headers=dict(response.headers),
                        response_body=response_text[:10000],  # cap evidence size
                        elapsed_ms=elapsed_ms,
                    )
                    self.request_log.append(record)

                logger.debug(
                    "%s %s → %d (%.0fms, attempt %d)",
                    method, url, response.status_code, elapsed_ms, attempt + 1,
                )
                return response

            except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as e:
                last_error = e
                if attempt < self.max_retries:
                    wait = (2 ** attempt) * 0.5  # exponential backoff
                    logger.warning(
                        "%s %s failed (attempt %d/%d): %s — retrying in %.1fs",
                        method, url, attempt + 1, self.max_retries + 1, str(e), wait,
                    )
                    await asyncio.sleep(wait)
                else:
                    logger.error(
                        "%s %s failed after %d attempts: %s",
                        method, url, self.max_retries + 1, str(e),
                    )

        raise last_error

    # Convenience methods
    async def get(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("PUT", url, **kwargs)

    async def delete(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("OPTIONS", url, **kwargs)

    def get_evidence(self) -> list[RequestRecord]:
        """Return all captured request/response pairs."""
        return list(self.request_log)

    def clear_evidence(self):
        """Clear the request log."""
        self.request_log.clear()
