"""MCP tools for VirusTotal operations."""
from __future__ import annotations
from backend.mcp.server import mcp


@mcp.tool(
    name="vt_file_report",
    description=(
        "Get a VirusTotal file report by hash (SHA256, SHA1, or MD5). "
        "Returns detection count, threat name, file type, tags, sandbox verdicts, "
        "and submission dates."
    ),
)
async def vt_file_report(file_hash: str) -> dict:
    from backend.services.providers.virustotal import get_file_report
    return await get_file_report(file_hash.strip())


@mcp.tool(
    name="vt_file_behaviour",
    description="Get VirusTotal sandbox behaviour report for a file hash.",
)
async def vt_file_behaviour(file_hash: str) -> dict:
    from backend.services.providers.virustotal import get_file_behaviour
    return await get_file_behaviour(file_hash.strip())


@mcp.tool(
    name="vt_file_relations",
    description=(
        "Get file relationships from VirusTotal: contacted domains/IPs/URLs, "
        "dropped files, execution parents, bundled files, similar files, ITW URLs. "
        "Returns all relationships in parallel."
    ),
)
async def vt_file_relations(file_hash: str) -> dict:
    from backend.services.providers.virustotal import get_full_file_relations
    return await get_full_file_relations(file_hash.strip())


@mcp.tool(
    name="vt_search",
    description=(
        "Search VirusTotal Intelligence (Premium). Query examples: "
        "'type:apk tag:banker', 'name:anubis', 'positives:10+ type:apk', "
        "'content:{hex_string}', 'behaviour_network:evil.com'. "
        "Returns up to 'limit' matching file objects."
    ),
)
async def vt_search(query: str, limit: int = 20) -> list:
    from backend.services.providers.virustotal import search_intelligence
    return await search_intelligence(query, limit=limit)


@mcp.tool(
    name="vt_domain_report",
    description="Get VirusTotal report for a domain — detections, categories, registrar, DNS.",
)
async def vt_domain_report(domain: str) -> dict:
    from backend.services.providers.virustotal import get_domain_report
    return await get_domain_report(domain.strip())


@mcp.tool(
    name="vt_ip_report",
    description="Get VirusTotal report for an IP address — detections, ASN, country, reputation.",
)
async def vt_ip_report(ip: str) -> dict:
    from backend.services.providers.virustotal import get_ip_report
    return await get_ip_report(ip.strip())
