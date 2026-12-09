"""Hybrid Analysis API client. Adapted from iotMalwarePipeline.
Supports: file overview, summary, sample download, deep behaviour.
"""
from __future__ import annotations
import logging
from dataclasses import dataclass, field
from typing import Any
import httpx
from backend.core.config import settings

logger = logging.getLogger(__name__)
_BASE = "https://hybrid-analysis.com/api/v2"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

@dataclass
class HAReport:
    sha256: str = ""; sha1: str = ""; md5: str = ""
    file_name: str = ""; file_size: int = 0; file_type: str = ""
    verdict: str = ""; threat_score: int = 0; av_detect: int = 0
    family: str = ""; tags: list[str] = field(default_factory=list)
    mitre_attcks: list[dict] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_api(cls, d: dict) -> HAReport:
        return cls(sha256=d.get("sha256",""), sha1=d.get("sha1",""), md5=d.get("md5",""),
            file_name=d.get("last_file_name","") or d.get("submit_name",""),
            file_size=int(d.get("size",0) or 0), file_type=d.get("type",""),
            verdict=d.get("verdict",""), threat_score=int(d.get("threat_score") or 0),
            family=d.get("vx_family","") or "", tags=d.get("tags") or [],
            mitre_attcks=d.get("mitre_attcks") or [],
            domains=d.get("domains") or [], hosts=d.get("hosts") or [], raw=d)

@dataclass
class HAResult:
    ok: bool; reports: list[HAReport] = field(default_factory=list)
    error: str | None = None

def _h() -> dict:
    return {"api-key": settings.hybrid_analysis_api_key,
            "Accept": "application/json", "User-Agent": "Falcon Sandbox"}

def _ok() -> bool:
    return bool(settings.hybrid_analysis_api_key)

async def get_overview(sha256: str) -> HAResult:
    if not _ok(): return HAResult(ok=False, error="HA not configured")
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/overview/{sha256}", headers=_h())
            if r.status_code == 404: return HAResult(ok=True)
            r.raise_for_status(); d = r.json()
        return HAResult(ok=True, reports=[HAReport.from_api(d)])
    except Exception as e: return HAResult(ok=False, error=str(e))

async def get_summary(sha256: str) -> dict[str, Any]:
    if not _ok(): return {"error": "not configured"}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(f"{_BASE}/overview/{sha256}/summary", headers=_h())
            r.raise_for_status(); return r.json()
    except Exception as e: return {"error": str(e)}

async def download_sample(sha256: str) -> tuple[bytes | None, str | None]:
    if not _ok(): return None, "HA not configured"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(120,connect=10)) as c:
            r = await c.get(f"{_BASE}/overview/{sha256}/sample", headers=_h())
            if r.status_code in (404, 403): return None, f"HTTP {r.status_code}"
            r.raise_for_status()
            if b"PK" not in r.content[:4] and len(r.content) < 500:
                return None, "No sample available"
        logger.info("[HA] Downloaded %s (%d bytes)", sha256[:16], len(r.content))
        return r.content, None
    except Exception as e: return None, str(e)
