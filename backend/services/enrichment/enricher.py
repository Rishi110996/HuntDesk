"""IOC enrichment — fan-out across all configured providers.

For a given IOC, queries all relevant providers concurrently
and aggregates results into a unified enrichment response.
"""
from __future__ import annotations
import asyncio, logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)
_BATCH_CONCURRENCY = 4

@dataclass
class EnrichmentRecord:
    provider: str; found: bool = False
    verdict: str = "unknown"; confidence: int = 0
    family: str = ""; tags: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

@dataclass
class IOCEnrichment:
    ioc_value: str; ioc_type: str
    records: list[EnrichmentRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    def to_dict(self) -> dict:
        return {"ioc_value": self.ioc_value, "ioc_type": self.ioc_type,
                "records": [{"provider":r.provider,"found":r.found,"verdict":r.verdict,
                             "family":r.family,"tags":r.tags,"error":r.error} for r in self.records],
                "errors": self.errors}


async def enrich_hash(hash_val: str) -> IOCEnrichment:
    """Enrich a file hash across VT, MalwareBazaar, ThreatFox, Hybrid Analysis."""
    result = IOCEnrichment(ioc_value=hash_val, ioc_type="hash")
    async def _vt():
        try:
            from backend.services.providers.virustotal import get_parsed_report
            r = await get_parsed_report(hash_val)
            if r:
                v = "malicious" if r.detection_count > 5 else "suspicious" if r.detection_count > 0 else "clean"
                return EnrichmentRecord("virustotal", found=True, verdict=v,
                    confidence=min(r.detection_count*2,100), family=r.popular_threat_name, tags=r.tags)
            return EnrichmentRecord("virustotal", found=False)
        except Exception as e: return EnrichmentRecord("virustotal", error=str(e))
    async def _mb():
        try:
            from backend.services.providers.malwarebazaar import lookup_hash
            r = await lookup_hash(hash_val)
            if r.ok and r.samples:
                s = r.samples[0]
                return EnrichmentRecord("malwarebazaar", found=True, verdict="malicious",
                    confidence=90, family=s.signature, tags=s.tags)
            return EnrichmentRecord("malwarebazaar", found=False)
        except Exception as e: return EnrichmentRecord("malwarebazaar", error=str(e))
    async def _tf():
        try:
            from backend.services.providers.threatfox import lookup_ioc
            r = await lookup_ioc(hash_val)
            if r.ok and r.iocs:
                return EnrichmentRecord("threatfox", found=True, verdict="malicious",
                    confidence=r.iocs[0].confidence_level, family=r.iocs[0].malware_printable)
            return EnrichmentRecord("threatfox", found=False)
        except Exception as e: return EnrichmentRecord("threatfox", error=str(e))
    async def _ha():
        try:
            from backend.services.providers.hybrid_analysis import get_overview
            r = await get_overview(hash_val)
            if r.ok and r.reports:
                rp = r.reports[0]
                return EnrichmentRecord("hybrid_analysis", found=True,
                    verdict=rp.verdict or "unknown", confidence=rp.threat_score, family=rp.family)
            return EnrichmentRecord("hybrid_analysis", found=False)
        except Exception as e: return EnrichmentRecord("hybrid_analysis", error=str(e))

    records = await asyncio.gather(_vt(), _mb(), _tf(), _ha())
    result.records = list(records)
    result.errors = [r.error for r in result.records if r.error]
    logger.info("[Enrich] hash %s: %d found", hash_val[:16], sum(1 for r in result.records if r.found))
    return result


async def enrich_domain(domain: str) -> IOCEnrichment:
    """Enrich a domain across VT, ThreatFox, URLhaus."""
    result = IOCEnrichment(ioc_value=domain, ioc_type="domain")
    async def _vt():
        try:
            from backend.services.providers.virustotal import get_domain_report
            d = await get_domain_report(domain)
            if "error" not in d:
                s = d.get("attributes",{}).get("last_analysis_stats",{})
                v = "malicious" if s.get("malicious",0) > 3 else "clean"
                return EnrichmentRecord("virustotal", found=True, verdict=v,
                    confidence=min(s.get("malicious",0)*10,100))
            return EnrichmentRecord("virustotal", found=False)
        except Exception as e: return EnrichmentRecord("virustotal", error=str(e))
    async def _tf():
        try:
            from backend.services.providers.threatfox import lookup_ioc
            r = await lookup_ioc(domain)
            if r.ok and r.iocs:
                return EnrichmentRecord("threatfox", found=True, verdict="malicious",
                    family=r.iocs[0].malware_printable, confidence=r.iocs[0].confidence_level)
            return EnrichmentRecord("threatfox", found=False)
        except Exception as e: return EnrichmentRecord("threatfox", error=str(e))
    async def _uh():
        try:
            from backend.services.providers.urlhaus import lookup_host
            r = await lookup_host(domain)
            if r.ok and r.urls:
                return EnrichmentRecord("urlhaus", found=True, verdict="malicious",
                    confidence=80, details={"url_count": len(r.urls)})
            return EnrichmentRecord("urlhaus", found=False)
        except Exception as e: return EnrichmentRecord("urlhaus", error=str(e))
    result.records = list(await asyncio.gather(_vt(), _tf(), _uh()))
    return result


async def enrich_ip(ip: str) -> IOCEnrichment:
    """Enrich an IP address across VT, ThreatFox."""
    result = IOCEnrichment(ioc_value=ip, ioc_type="ip")
    async def _vt():
        try:
            from backend.services.providers.virustotal import get_ip_report
            d = await get_ip_report(ip)
            if "error" not in d:
                s = d.get("attributes",{}).get("last_analysis_stats",{})
                v = "malicious" if s.get("malicious",0) > 3 else "clean"
                return EnrichmentRecord("virustotal", found=True, verdict=v,
                    confidence=min(s.get("malicious",0)*10,100))
            return EnrichmentRecord("virustotal", found=False)
        except Exception as e: return EnrichmentRecord("virustotal", error=str(e))
    async def _tf():
        try:
            from backend.services.providers.threatfox import lookup_ioc
            r = await lookup_ioc(ip)
            if r.ok and r.iocs:
                return EnrichmentRecord("threatfox", found=True, verdict="malicious",
                    family=r.iocs[0].malware_printable, confidence=r.iocs[0].confidence_level)
            return EnrichmentRecord("threatfox", found=False)
        except Exception as e: return EnrichmentRecord("threatfox", error=str(e))
    result.records = list(await asyncio.gather(_vt(), _tf()))
    return result


async def enrich_ioc(ioc_value: str, ioc_type: str) -> IOCEnrichment:
    """Route enrichment to the right function based on IOC type."""
    if ioc_type in ("sha256", "sha1", "md5", "hash"):
        return await enrich_hash(ioc_value)
    if ioc_type == "domain":
        return await enrich_domain(ioc_value)
    if ioc_type in ("ipv4", "ipv6", "ip"):
        return await enrich_ip(ioc_value)
    return IOCEnrichment(ioc_value=ioc_value, ioc_type=ioc_type,
                         errors=[f"Unsupported type: {ioc_type}"])


async def enrich_iocs_batch(iocs: list[dict], concurrency: int = _BATCH_CONCURRENCY) -> list[IOCEnrichment]:
    """Enrich a batch of IOCs concurrently with bounded concurrency."""
    sem = asyncio.Semaphore(max(1, concurrency))
    async def _run(item: dict) -> IOCEnrichment | None:
        t = item.get("ioc_type") or item.get("type", "")
        v = item.get("value") or item.get("ioc_value", "")
        if not t or not v: return None
        async with sem:
            return await enrich_ioc(v, t)
    out = await asyncio.gather(*[_run(i) for i in iocs])
    return [r for r in out if r is not None]

