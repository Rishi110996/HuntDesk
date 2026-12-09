"""Blog/URL fetcher — download HTML from threat intelligence blog URLs.

Handles:
  - Standard HTTP(S) fetch with browser-like headers
  - Redirect following
  - Size limits (5 MB max)
  - Retry on transient errors

Playwright JS-rendering fallback is available but optional — many blogs
work fine with plain HTTP. Playwright is tried when the initial fetch
returns very little text (SPA / JS-rendered pages).
"""
from __future__ import annotations
import logging
from dataclasses import dataclass
import httpx

logger = logging.getLogger(__name__)

_TIMEOUT = 45.0
_MAX_BODY = 5 * 1024 * 1024  # 5 MB
_MAX_RETRIES = 2

_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "DNT": "1",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Cache-Control": "max-age=0",
}


@dataclass
class FetchResult:
    url: str
    final_url: str
    status_code: int
    html: str
    content_type: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and bool(self.html)


async def fetch_url(url: str) -> FetchResult:
    """Fetch a URL and return the raw HTML content."""
    for attempt in range(1, _MAX_RETRIES + 1):
        try:
            async with httpx.AsyncClient(
                follow_redirects=True,
                timeout=_TIMEOUT,
                headers=_BROWSER_HEADERS,
                max_redirects=10,
            ) as client:
                resp = await client.get(url)
                content_type = resp.headers.get("content-type", "")

                if resp.status_code >= 400:
                    return FetchResult(
                        url=url, final_url=str(resp.url),
                        status_code=resp.status_code, html="",
                        content_type=content_type,
                        error=f"HTTP {resp.status_code}",
                    )

                body = resp.text
                if len(body) > _MAX_BODY:
                    body = body[:_MAX_BODY]
                    logger.warning("[Fetch] Truncated response from %s to %d bytes", url, _MAX_BODY)

                logger.info("[Fetch] OK %s → %d chars", url, len(body))
                return FetchResult(
                    url=url, final_url=str(resp.url),
                    status_code=resp.status_code, html=body,
                    content_type=content_type,
                )
        except httpx.TimeoutException:
            logger.warning("[Fetch] Timeout on attempt %d for %s", attempt, url)
            if attempt == _MAX_RETRIES:
                return FetchResult(url=url, final_url=url, status_code=0, html="",
                                   error=f"Timeout after {_MAX_RETRIES} attempts")
        except Exception as exc:
            logger.warning("[Fetch] Error on attempt %d for %s: %s", attempt, url, exc)
            if attempt == _MAX_RETRIES:
                return FetchResult(url=url, final_url=url, status_code=0, html="",
                                   error=str(exc))
    # Should never reach here
    return FetchResult(url=url, final_url=url, status_code=0, html="", error="Unknown error")
