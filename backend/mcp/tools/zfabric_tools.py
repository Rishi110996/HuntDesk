"""MCP tools for ZFabric production log queries.

Currently uses: SPM_YARA_HITS, IOT_HUNT.
More queries added as they get deployed.
"""
from __future__ import annotations
from datetime import datetime, timezone, timedelta
from mcp.server.fastmcp import Context
from backend.mcp.server import mcp
from backend.mcp.progress import emit, warn

def _ago(days: int) -> int:
    return int((datetime.now(timezone.utc) - timedelta(days=days)).timestamp())
def _now() -> int:
    return int(datetime.now(timezone.utc).timestamp())


@mcp.tool(
    name="zfabric_signature_hits",
    description=(
        "Get hit counts for YARA/SPM signatures from Zscaler production logs. "
        "Shows: total_hits, URLs, hashes, threat_names, company_ids per malsig_id. "
        "malsig_ids: comma-separated e.g. '525574,525575'. days: lookback (default 7)."
    ),
)
async def zfabric_signature_hits(malsig_ids: str, days: int = 7,
                                  limit: int = 40000, ctx: Context = None) -> dict:
    from backend.services.zfabric.client import execute_query
    ids = malsig_ids.strip()
    if not ids.startswith("("): ids = f"({ids})"
    await emit(ctx, f"📊 Querying signature hits: {ids} (last {days}d)")
    try:
        rows = await execute_query("SPM_YARA_HITS", {
            "stime": str(_ago(days)), "etime": str(_now()),
            "malsig_id": ids, "offset": "0", "limit": str(limit)})
        await emit(ctx, f"✅ {len(rows)} hit records")
        return {"ok": True, "count": len(rows), "rows": rows[:200],
                "truncated": len(rows) > 200}
    except Exception as e:
        await warn(ctx, f"❌ Failed: {e}")
        return {"ok": False, "error": str(e)}


@mcp.tool(
    name="zfabric_signature_urls",
    description=(
        "Get all destination URLs hit by specific signature(s). "
        "Reveals C2 infrastructure. Aggregated by URL with hit counts."
    ),
)
async def zfabric_signature_urls(malsig_ids: str, days: int = 7,
                                  ctx: Context = None) -> dict:
    from backend.services.zfabric.client import execute_query
    ids = malsig_ids.strip()
    if not ids.startswith("("): ids = f"({ids})"
    await emit(ctx, f"🌐 Getting URLs for signatures {ids}")
    try:
        rows = await execute_query("SPM_YARA_HITS", {
            "stime": str(_ago(days)), "etime": str(_now()),
            "malsig_id": ids, "offset": "0", "limit": "40000"})
        urls: dict[str, dict] = {}
        for r in rows:
            u = r.get("destination_url", "")
            if not u: continue
            if u not in urls:
                urls[u] = {"url": u, "hits": 0, "threat_name": "", "last_seen": ""}
            urls[u]["hits"] += int(r.get("total_hits", 0))
            urls[u]["threat_name"] = r.get("threat_name") or urls[u]["threat_name"]
            urls[u]["last_seen"] = r.get("last_seen") or urls[u]["last_seen"]
        result = sorted(urls.values(), key=lambda x: x["hits"], reverse=True)
        await emit(ctx, f"✅ {len(result)} unique URLs")
        return {"ok": True, "count": len(result), "urls": result[:100]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@mcp.tool(
    name="zfabric_signature_companies",
    description=(
        "Which companies are hit by specific signature(s). "
        "Hit count per company_id — customer impact analysis."
    ),
)
async def zfabric_signature_companies(malsig_ids: str, days: int = 7,
                                       ctx: Context = None) -> dict:
    from backend.services.zfabric.client import execute_query
    ids = malsig_ids.strip()
    if not ids.startswith("("): ids = f"({ids})"
    await emit(ctx, f"🏢 Company exposure for {ids}")
    try:
        rows = await execute_query("SPM_YARA_HITS", {
            "stime": str(_ago(days)), "etime": str(_now()),
            "malsig_id": ids, "offset": "0", "limit": "40000"})
        companies: dict[str, int] = {}
        for r in rows:
            for cid in (r.get("associated_company_ids") or []):
                s = str(cid)
                companies[s] = companies.get(s, 0) + int(r.get("total_hits", 0))
        result = [{"company_id": k, "total_hits": v}
                  for k, v in sorted(companies.items(), key=lambda x: x[1], reverse=True)]
        await emit(ctx, f"✅ {len(result)} companies affected")
        return {"ok": True, "count": len(result), "companies": result[:100]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@mcp.tool(
    name="zfabric_iot_hunt",
    description=(
        "Hunt for IoT/Linux malware downloads in Zscaler production traffic. "
        "Finds ELF binaries and arch-specific filenames (arm, mips, x86, etc.). "
        "Returns: hash, threat_name, filename, filetype, URL, User-Agent."
    ),
)
async def zfabric_iot_hunt(days: int = 7, ctx: Context = None) -> dict:
    from backend.services.zfabric.client import execute_query
    await emit(ctx, f"🔍 Hunting IoT malware (last {days}d)")
    try:
        rows = await execute_query("IOT_HUNT", {
            "stime": str(_ago(days)), "etime": str(_now())})
        await emit(ctx, f"✅ {len(rows)} IoT malware records")
        return {"ok": True, "count": len(rows), "rows": rows[:200],
                "truncated": len(rows) > 200}
    except Exception as e:
        await warn(ctx, f"❌ IOT_HUNT failed: {e}")
        return {"ok": False, "error": str(e)}


@mcp.tool(
    name="zfabric_iot_hunt_hashes",
    description=(
        "Get unique file hashes from IoT malware downloads. "
        "Aggregates by hash with hit count — find samples to download and analyse."
    ),
)
async def zfabric_iot_hunt_hashes(days: int = 7, ctx: Context = None) -> dict:
    from backend.services.zfabric.client import execute_query
    await emit(ctx, f"🔍 Getting IoT malware hashes (last {days}d)")
    try:
        rows = await execute_query("IOT_HUNT", {
            "stime": str(_ago(days)), "etime": str(_now())})
        hashes: dict[str, dict] = {}
        for r in rows:
            h = r.get("hash") or r.get("ba_md5_checksum", "")
            if not h or h == "00000000000000000000000000000000": continue
            if h not in hashes:
                hashes[h] = {"hash": h, "hits": 0, "threat_name": "",
                              "filename": "", "url": "", "last_seen": ""}
            hashes[h]["hits"] += int(r.get("hits", 1))
            for src, dst in [("threat_name","threat_name"), ("filename","filename"),
                             ("destination_url","url"), ("last_seen","last_seen")]:
                if r.get(src): hashes[h][dst] = r[src]
        result = sorted(hashes.values(), key=lambda x: x["hits"], reverse=True)
        await emit(ctx, f"✅ {len(result)} unique hashes")
        return {"ok": True, "count": len(result), "hashes": result[:100]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@mcp.tool(
    name="zfabric_iot_hunt_urls",
    description=(
        "Get unique C2/download URLs from IoT malware hunting. "
        "Shows which URLs serve IoT malware, ranked by hit count."
    ),
)
async def zfabric_iot_hunt_urls(days: int = 7, ctx: Context = None) -> dict:
    from backend.services.zfabric.client import execute_query
    await emit(ctx, f"🌐 Getting IoT download URLs (last {days}d)")
    try:
        rows = await execute_query("IOT_HUNT", {
            "stime": str(_ago(days)), "etime": str(_now())})
        urls: dict[str, dict] = {}
        for r in rows:
            u = r.get("destination_url", "")
            if not u: continue
            if u not in urls:
                urls[u] = {"url": u, "hits": 0, "threat_name": "", "last_seen": ""}
            urls[u]["hits"] += int(r.get("hits", 1))
            if r.get("threat_name"): urls[u]["threat_name"] = r["threat_name"]
            if r.get("last_seen"): urls[u]["last_seen"] = r["last_seen"]
        result = sorted(urls.values(), key=lambda x: x["hits"], reverse=True)
        await emit(ctx, f"✅ {len(result)} unique URLs")
        return {"ok": True, "count": len(result), "urls": result[:100]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@mcp.tool(
    name="zfabric_raw_query",
    description=(
        "Execute any deployed ZFabric named query with custom parameters. "
        "query_name: deployed name e.g. 'SPM_YARA_HITS', 'IOT_HUNT'. "
        "params_json: JSON string e.g. "
        "'{\"stime\":\"1796749665\",\"etime\":\"1797354465\",\"malsig_id\":\"(525574)\"}'"
    ),
)
async def zfabric_raw_query(query_name: str, params_json: str,
                             ctx: Context = None) -> dict:
    import json as _json
    from backend.services.zfabric.client import execute_query
    try:
        params = _json.loads(params_json)
    except _json.JSONDecodeError as e:
        return {"ok": False, "error": f"Invalid params_json: {e}"}
    await emit(ctx, f"🔧 Running: {query_name}")
    try:
        rows = await execute_query(query_name, params)
        await emit(ctx, f"✅ {len(rows)} rows")
        return {"ok": True, "count": len(rows), "rows": rows[:200],
                "truncated": len(rows) > 200}
    except Exception as e:
        await warn(ctx, f"❌ Failed: {e}")
        return {"ok": False, "error": str(e)}

