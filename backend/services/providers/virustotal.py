"""VirusTotal v3 API client.

Supports: file report, download, behaviour, relationships, search,
domain/IP enrichment. Adapted from iotMalwarePipeline.
"""
from __future__ import annotations
import logging
from dataclasses import dataclass, field
from typing import Any
import httpx
from backend.core.config import settings

logger = logging.getLogger(__name__)
_BASE = "https://www.virustotal.com/api/v3"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

@dataclass
class VTFileReport:
    sha256: str = ""; sha1: str = ""; md5: str = ""
    file_name: str = ""; file_size: int = 0
    file_type: str = ""; type_tag: str = ""
    detection_count: int = 0; total_engines: int = 0
    popular_threat_name: str = ""
    tags: list[str] = field(default_factory=list)
    first_submission: str = ""; last_analysis_date: str = ""
    sandbox_verdicts: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> VTFileReport:
        a = data.get("attributes", {})
        s = a.get("last_analysis_stats", {})
        names = a.get("names", [])
        return cls(
            sha256=a.get("sha256",""), sha1=a.get("sha1",""), md5=a.get("md5",""),
            file_name=a.get("meaningful_name","") or (names[0] if names else ""),
            file_size=int(a.get("size",0)), file_type=a.get("type_description",""),
            type_tag=a.get("type_tag",""),
            detection_count=int(s.get("malicious",0)),
            total_engines=sum(s.values()) if s else 0,
            popular_threat_name=a.get("popular_threat_classification",{}).get("suggested_threat_label",""),
            tags=a.get("tags") or [], first_submission=str(a.get("first_submission_date","")),
            last_analysis_date=str(a.get("last_analysis_date","")),
            sandbox_verdicts=a.get("sandbox_verdicts",{}), raw=data,
        )

def _h() -> dict[str, str]:
    return {"x-apikey": settings.virustotal_api_key, "Accept": "application/json"}

def _ok() -> bool:
    return bool(settings.virustotal_api_key)

async def get_file_report(h: str) -> dict[str, Any]:
    if not _ok(): return {"error": "VT not configured"}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/files/{h}", headers=_h())
            if r.status_code == 404: return {"error": "not_found"}
            r.raise_for_status(); return r.json().get("data", {})
    except Exception as e:
        logger.error("[VT] report fail %s: %s", h[:16], e); return {"error": str(e)}

async def get_parsed_report(h: str) -> VTFileReport | None:
    d = await get_file_report(h)
    return None if "error" in d else VTFileReport.from_api(d)

async def download_file(h: str) -> tuple[bytes | None, str | None]:
    """Download a file from VT. Follows 302 redirects to the CDN."""
    if not _ok(): return None, "VT not configured"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(120, connect=10),
            follow_redirects=True,
            max_redirects=5,
        ) as c:
            r = await c.get(f"{_BASE}/files/{h}/download", headers=_h())
            if r.status_code == 404: return None, "not_found"
            r.raise_for_status()
            if len(r.content) < 100:
                # VT may return a small JSON error body instead of the file
                try:
                    err = r.json()
                    return None, f"VT error: {err.get('error', {}).get('message', str(err))}"
                except Exception:
                    pass
            logger.info("[VT] Downloaded %s (%d bytes)", h[:16], len(r.content))
            return r.content, None
    except Exception as e: return None, str(e)

async def get_file_behaviour(h: str) -> dict[str, Any]:
    if not _ok(): return {"error": "not configured"}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/files/{h}/behaviours", headers=_h())
            r.raise_for_status(); return r.json()
    except Exception as e: return {"error": str(e)}

async def get_file_relationship(h: str, rel: str, limit: int = 40) -> dict:
    if not _ok(): return {"error": "not configured"}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/files/{h}/{rel}", params={"limit": limit}, headers=_h())
            r.raise_for_status(); return r.json()
    except Exception as e: return {"error": str(e)}

async def search_intelligence(query: str, limit: int = 20) -> list[dict]:
    if not _ok(): return []
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/intelligence/search",
                            params={"query": query, "limit": limit}, headers=_h())
            r.raise_for_status(); return r.json().get("data", [])
    except Exception as e:
        logger.error("[VT] search fail: %s", e); return []

async def get_domain_report(d: str) -> dict:
    if not _ok(): return {"error": "not configured"}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/domains/{d}", headers=_h())
            r.raise_for_status(); return r.json().get("data", {})
    except Exception as e: return {"error": str(e)}

async def get_ip_report(ip: str) -> dict:
    if not _ok(): return {"error": "not configured"}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/ip_addresses/{ip}", headers=_h())
            r.raise_for_status(); return r.json().get("data", {})
    except Exception as e: return {"error": str(e)}

async def get_full_file_relations(h: str, rels: tuple[str,...] | None = None, limit: int = 40) -> dict[str, list[str]]:
    import asyncio
    rels = rels or ("contacted_domains","contacted_ips","contacted_urls",
                    "dropped_files","execution_parents","bundled_files","similar_files","itw_urls")
    async def _one(rel):
        p = await get_file_relationship(h, rel, limit=limit)
        return rel, [i.get("id","") for i in (p.get("data") or []) if i.get("id")]
    pairs = await asyncio.gather(*[_one(r) for r in rels])
    return {r: ids for r, ids in pairs}
