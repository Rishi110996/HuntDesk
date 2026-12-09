"""MCP tools for IOC enrichment across multiple providers."""
from __future__ import annotations
from backend.mcp.server import mcp


@mcp.tool(
    name="enrich_hash",
    description=(
        "Enrich a file hash (SHA256/SHA1/MD5) across VirusTotal, MalwareBazaar, "
        "ThreatFox, and Hybrid Analysis simultaneously. Returns per-provider "
        "verdict, confidence, family, and tags."
    ),
)
async def enrich_hash(hash_value: str) -> dict:
    from backend.services.enrichment.enricher import enrich_hash as _enrich
    result = await _enrich(hash_value.strip())
    return result.to_dict()


@mcp.tool(
    name="enrich_domain",
    description=(
        "Enrich a domain across VirusTotal, ThreatFox, and URLhaus. "
        "Returns reputation verdicts and associated threat intelligence."
    ),
)
async def enrich_domain(domain: str) -> dict:
    from backend.services.enrichment.enricher import enrich_domain as _enrich
    result = await _enrich(domain.strip())
    return result.to_dict()


@mcp.tool(
    name="enrich_ip",
    description="Enrich an IP address across VirusTotal and ThreatFox.",
)
async def enrich_ip(ip: str) -> dict:
    from backend.services.enrichment.enricher import enrich_ip as _enrich
    result = await _enrich(ip.strip())
    return result.to_dict()


@mcp.tool(
    name="enrich_ioc",
    description=(
        "Enrich any single IOC — auto-routes to the right providers based on type. "
        "Supported types: sha256, sha1, md5, domain, ipv4, ipv6."
    ),
)
async def enrich_ioc(ioc_value: str, ioc_type: str) -> dict:
    from backend.services.enrichment.enricher import enrich_ioc as _enrich
    result = await _enrich(ioc_value.strip(), ioc_type.strip().lower())
    return result.to_dict()


@mcp.tool(
    name="lookup_malwarebazaar",
    description="Look up a hash on MalwareBazaar. Returns sample metadata, family, tags.",
)
async def lookup_malwarebazaar(hash_value: str) -> dict:
    from backend.services.providers.malwarebazaar import lookup_hash
    r = await lookup_hash(hash_value.strip())
    if r.ok and r.samples:
        s = r.samples[0]
        return {"found": True, "sha256": s.sha256, "family": s.signature,
                "file_type": s.file_type, "tags": s.tags, "first_seen": s.first_seen}
    return {"found": False, "error": r.error}


@mcp.tool(
    name="lookup_threatfox",
    description="Look up an IOC on ThreatFox. Returns threat type, malware family, confidence.",
)
async def lookup_threatfox(ioc_value: str) -> dict:
    from backend.services.providers.threatfox import lookup_ioc
    r = await lookup_ioc(ioc_value.strip())
    if r.ok and r.iocs:
        i = r.iocs[0]
        return {"found": True, "malware": i.malware_printable, "threat_type": i.threat_type,
                "confidence": i.confidence_level, "tags": i.tags}
    return {"found": False, "error": r.error}


@mcp.tool(
    name="lookup_urlhaus",
    description="Look up a URL or host on URLhaus. Returns threat info and associated payloads.",
)
async def lookup_urlhaus(url_or_host: str) -> dict:
    val = url_or_host.strip()
    if val.startswith("http"):
        from backend.services.providers.urlhaus import lookup_url
        r = await lookup_url(val)
        if r.ok and r.urls:
            u = r.urls[0]
            return {"found": True, "url_status": u.url_status, "threat": u.threat,
                    "tags": u.tags, "host": u.host}
    else:
        from backend.services.providers.urlhaus import lookup_host
        r = await lookup_host(val)
        if r.ok and r.urls:
            return {"found": True, "url_count": len(r.urls),
                    "urls": [{"url": u.url, "threat": u.threat} for u in r.urls[:10]]}
    return {"found": False, "error": getattr(r, "error", None)}


@mcp.tool(
    name="search_malware_family",
    description=(
        "Search for IOCs associated with a malware family name on ThreatFox. "
        "Example: 'Anubis', 'Cerberus', 'Mirai'. Returns known C2s, hashes, domains."
    ),
)
async def search_malware_family(family_name: str, limit: int = 50) -> dict:
    from backend.services.providers.threatfox import search_malware
    r = await search_malware(family_name.strip(), limit=limit)
    if r.ok:
        return {"found": len(r.iocs), "iocs": [
            {"value": i.ioc_value, "type": i.ioc_type, "threat_type": i.threat_type,
             "confidence": i.confidence_level, "first_seen": i.first_seen}
            for i in r.iocs[:limit]]}
    return {"found": 0, "error": r.error}
