"""ThreatFox API client. Adapted from iotMalwarePipeline.
Supports: IOC lookup, malware family search, tag search, recent IOCs.
"""
from __future__ import annotations
import logging
from dataclasses import dataclass, field
from typing import Any
import httpx
from backend.core.config import settings

logger = logging.getLogger(__name__)
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

@dataclass
class ThreatFoxIOC:
    ioc_id: int = 0; ioc_value: str = ""; ioc_type: str = ""
    threat_type: str = ""; malware: str = ""; malware_printable: str = ""
    confidence_level: int = 0; first_seen: str = ""
    tags: list[str] = field(default_factory=list)
    reference: str = ""; raw: dict[str, Any] = field(default_factory=dict)
    @classmethod
    def from_api(cls, d: dict) -> ThreatFoxIOC:
        return cls(ioc_id=int(d.get("id",0)), ioc_value=d.get("ioc",""),
            ioc_type=d.get("ioc_type",""), threat_type=d.get("threat_type",""),
            malware=d.get("malware",""), malware_printable=d.get("malware_printable",""),
            confidence_level=int(d.get("confidence_level",0)),
            first_seen=d.get("first_seen",""), tags=d.get("tags") or [],
            reference=d.get("reference",""), raw=d)

@dataclass
class ThreatFoxResult:
    ok: bool; iocs: list[ThreatFoxIOC] = field(default_factory=list)
    error: str | None = None

def _h() -> dict:
    h: dict[str,str] = {}
    if settings.abusech_auth_key: h["Auth-Key"] = settings.abusech_auth_key
    return h

async def _post(payload: dict) -> dict:
    async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
        r = await c.post(settings.threatfox_api_base, json=payload, headers=_h())
        r.raise_for_status(); return r.json()

def _parse(d: dict) -> ThreatFoxResult:
    items = d.get("data", [])
    if isinstance(items, list) and items:
        return ThreatFoxResult(ok=True, iocs=[ThreatFoxIOC.from_api(i) for i in items if isinstance(i,dict)])
    s = d.get("query_status","")
    if s in ("no_result","ok"): return ThreatFoxResult(ok=True)
    return ThreatFoxResult(ok=False, error=f"status: {s}")

async def lookup_ioc(ioc_value: str) -> ThreatFoxResult:
    try: return _parse(await _post({"query":"search_ioc","search_term":ioc_value}))
    except Exception as e: return ThreatFoxResult(ok=False, error=str(e))

async def search_malware(name: str, limit: int = 100) -> ThreatFoxResult:
    try: return _parse(await _post({"query":"malwareinfo","malware":name,"limit":limit}))
    except Exception as e: return ThreatFoxResult(ok=False, error=str(e))

async def search_tag(tag: str, limit: int = 100) -> ThreatFoxResult:
    try: return _parse(await _post({"query":"taginfo","tag":tag,"limit":limit}))
    except Exception as e: return ThreatFoxResult(ok=False, error=str(e))

async def get_recent(days: int = 3, limit: int = 100) -> ThreatFoxResult:
    try:
        d = await _post({"query":"get_iocs","days":days})
        if d.get("query_status") != "ok": return ThreatFoxResult(ok=False, error=d.get("query_status"))
        items = (d.get("data",[]) or [])[:limit]
        return ThreatFoxResult(ok=True, iocs=[ThreatFoxIOC.from_api(i) for i in items])
    except Exception as e: return ThreatFoxResult(ok=False, error=str(e))
