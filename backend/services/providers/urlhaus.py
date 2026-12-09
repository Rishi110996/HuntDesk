"""URLhaus API client. Adapted from iotMalwarePipeline.
Supports: URL lookup, payload lookup/download, host lookup.
"""
from __future__ import annotations
import hashlib, io, logging, zipfile
from dataclasses import dataclass, field
from typing import Any
import httpx
from backend.core.config import settings

logger = logging.getLogger(__name__)
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_ZIP_PW = b"infected"

@dataclass
class URLhausURLInfo:
    url: str; url_status: str = ""; threat: str = ""
    tags: list[str] = field(default_factory=list)
    host: str = ""; date_added: str = ""
    payloads: list[dict] = field(default_factory=list)

@dataclass
class URLhausPayload:
    sha256: str; md5: str = ""; file_type: str = ""
    file_size: int = 0; signature: str = ""; first_seen: str = ""
    urls: list[str] = field(default_factory=list)

@dataclass
class URLhausResult:
    ok: bool; urls: list[URLhausURLInfo] = field(default_factory=list)
    payloads: list[URLhausPayload] = field(default_factory=list)
    error: str | None = None

def _h() -> dict:
    h: dict[str,str] = {}
    if settings.abusech_auth_key: h["Auth-Key"] = settings.abusech_auth_key
    return h

async def lookup_url(url: str) -> URLhausResult:
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.post(f"{settings.urlhaus_api_base}/v1/url/", data={"url":url}, headers=_h())
            r.raise_for_status(); d = r.json()
        if d.get("query_status") == "no_results": return URLhausResult(ok=True)
        if d.get("query_status") != "ok": return URLhausResult(ok=False, error=d.get("query_status"))
        return URLhausResult(ok=True, urls=[URLhausURLInfo(
            url=d.get("url",url), url_status=d.get("url_status",""), threat=d.get("threat",""),
            tags=d.get("tags") or [], host=d.get("host",""), date_added=d.get("date_added",""),
            payloads=d.get("payloads") or [],
        )])
    except Exception as e: return URLhausResult(ok=False, error=str(e))

async def lookup_payload(hash_val: str, hash_type: str = "sha256") -> URLhausResult:
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.post(f"{settings.urlhaus_api_base}/v1/payload/",
                data={f"{hash_type}_hash": hash_val.strip().lower()}, headers=_h())
            r.raise_for_status(); d = r.json()
        if d.get("query_status") == "no_results": return URLhausResult(ok=True)
        if d.get("query_status") != "ok": return URLhausResult(ok=False, error=d.get("query_status"))
        return URLhausResult(ok=True, payloads=[URLhausPayload(
            sha256=d.get("sha256_hash",""), md5=d.get("md5_hash",""),
            file_type=d.get("file_type",""), file_size=int(d.get("file_size",0)),
            signature=d.get("signature") or "", first_seen=d.get("firstseen",""),
            urls=[u.get("url","") for u in (d.get("urls") or [])],
        )])
    except Exception as e: return URLhausResult(ok=False, error=str(e))

async def download_payload(sha256: str) -> tuple[bytes | None, str | None]:
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(120,connect=10)) as c:
            r = await c.get(f"{settings.urlhaus_api_base}/v1/download/{sha256.strip().lower()}/", headers=_h())
            if "application/json" in r.headers.get("content-type",""):
                return None, r.json().get("query_status","error")
            r.raise_for_status()
        try:
            with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                names = zf.namelist()
                data = zf.read(names[0], pwd=_ZIP_PW) if names else r.content
        except zipfile.BadZipFile:
            data = r.content
        logger.info("[URLhaus] Downloaded %s (%d bytes)", sha256[:16], len(data))
        return data, None
    except Exception as e: return None, str(e)

async def lookup_host(host: str) -> URLhausResult:
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.post(f"{settings.urlhaus_api_base}/v1/host/", data={"host":host}, headers=_h())
            r.raise_for_status(); d = r.json()
        if d.get("query_status") in ("no_results",): return URLhausResult(ok=True)
        if d.get("query_status") != "ok": return URLhausResult(ok=False, error=d.get("query_status"))
        urls = [URLhausURLInfo(url=u.get("url",""), url_status=u.get("url_status",""),
            threat=u.get("threat",""), tags=u.get("tags") or [], date_added=u.get("date_added",""))
            for u in d.get("urls",[])]
        return URLhausResult(ok=True, urls=urls)
    except Exception as e: return URLhausResult(ok=False, error=str(e))
