"""urlscan.io API client. Adapted from iotMalwarePipeline.
Supports: search, submit scan, get result, domain/IP/URL enrichment.
"""
from __future__ import annotations
import asyncio, logging
from dataclasses import dataclass, field
from typing import Any
import httpx
from backend.core.config import settings

logger = logging.getLogger(__name__)
_BASE = "https://urlscan.io/api/v1"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

@dataclass
class URLScanHit:
    uuid: str = ""; url: str = ""; domain: str = ""; ip: str = ""
    country: str = ""; title: str = ""; screenshot_url: str = ""
    scan_time: str = ""

@dataclass
class URLScanResponse:
    ok: bool; results: list[URLScanHit] = field(default_factory=list)
    scan_uuid: str = ""; total: int = 0; error: str | None = None

def _h() -> dict:
    return {"API-Key": settings.urlscan_api_key, "Content-Type": "application/json"}

def _ok() -> bool:
    return bool(settings.urlscan_api_key)

async def search(query: str, size: int = 10) -> URLScanResponse:
    if not _ok(): return URLScanResponse(ok=False, error="urlscan not configured")
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/search/", params={"q": query, "size": size}, headers=_h())
            r.raise_for_status(); d = r.json()
        hits = []
        for h in d.get("results", []):
            p = h.get("page", {}); t = h.get("task", {})
            hits.append(URLScanHit(uuid=h.get("_id",""), url=p.get("url",""),
                domain=p.get("domain",""), ip=p.get("ip",""), country=p.get("country",""),
                title=p.get("title",""), screenshot_url=h.get("screenshot",""),
                scan_time=t.get("time","")))
        return URLScanResponse(ok=True, results=hits, total=d.get("total",len(hits)))
    except Exception as e: return URLScanResponse(ok=False, error=str(e))

async def submit_scan(url: str, visibility: str = "unlisted") -> URLScanResponse:
    if not _ok(): return URLScanResponse(ok=False, error="not configured")
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.post(f"{_BASE}/scan/", json={"url":url,"visibility":visibility}, headers=_h())
            r.raise_for_status(); d = r.json()
        return URLScanResponse(ok=True, scan_uuid=d.get("uuid",""))
    except Exception as e: return URLScanResponse(ok=False, error=str(e))

async def get_result(uuid: str) -> URLScanResponse:
    if not _ok(): return URLScanResponse(ok=False, error="not configured")
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/result/{uuid}/", headers=_h())
            if r.status_code == 404: return URLScanResponse(ok=False, error="still processing")
            r.raise_for_status()
        return URLScanResponse(ok=True, scan_uuid=uuid)
    except Exception as e: return URLScanResponse(ok=False, error=str(e))

async def enrich_domain(domain: str) -> dict:
    r = await search(f"domain:{domain}", size=5)
    if not r.ok: return {"error": r.error}
    return {"total": r.total, "recent": [{"url":h.url,"ip":h.ip,"title":h.title,"time":h.scan_time} for h in r.results]}

async def enrich_ip(ip: str) -> dict:
    r = await search(f"ip:{ip}", size=5)
    if not r.ok: return {"error": r.error}
    return {"total": r.total, "recent": [{"url":h.url,"domain":h.domain,"title":h.title,"time":h.scan_time} for h in r.results]}
