"""MCP tools for sample acquisition and management."""
from __future__ import annotations
from backend.mcp.server import mcp


@mcp.tool(
    name="download_sample",
    description=(
        "Download a malware sample by SHA-256 hash. Tries VirusTotal (Premium), "
        "MalwareBazaar, URLhaus, and Hybrid Analysis in order. Verifies hash "
        "after download. Returns file path on the server."
    ),
)
async def download_sample(sha256: str) -> dict:
    from backend.services.acquisition.acquirer import acquire_sample
    r = await acquire_sample(sha256.strip())
    return {"ok": r.ok, "sha256": r.sha256, "source": r.source,
            "file_path": r.file_path, "file_size": r.file_size, "error": r.error}


@mcp.tool(
    name="search_samples_bazaar",
    description=(
        "Search MalwareBazaar for samples by tag (e.g. 'anubis', 'apk', 'banker') "
        "or by malware signature/family name. Returns sample metadata."
    ),
)
async def search_samples_bazaar(
    query: str, search_type: str = "tag", limit: int = 25,
) -> dict:
    if search_type == "signature":
        from backend.services.providers.malwarebazaar import search_signature
        r = await search_signature(query.strip(), limit=limit)
    else:
        from backend.services.providers.malwarebazaar import search_tag
        r = await search_tag(query.strip(), limit=limit)
    if r.ok:
        return {"found": len(r.samples), "samples": [
            {"sha256": s.sha256, "file_name": s.file_name, "file_type": s.file_type,
             "signature": s.signature, "tags": s.tags, "first_seen": s.first_seen}
            for s in r.samples[:limit]]}
    return {"found": 0, "error": r.error}


@mcp.tool(
    name="check_sample_exists",
    description=(
        "Check if a sample already exists in ThreatDesk's local storage or in "
        "AndroAI's ledger. Returns status without downloading anything."
    ),
)
async def check_sample_exists(sha256: str) -> dict:
    from backend.core.config import settings
    from backend.services.androai.ledger_reader import get_sample_from_ledger

    sha = sha256.strip().lower()
    # Check local disk
    local = settings.samples_dir / sha[:2] / sha
    if local.exists():
        return {"exists": True, "location": "local_disk",
                "file_path": str(local), "file_size": local.stat().st_size}
    # Check AndroAI ledger
    ledger = get_sample_from_ledger(sha)
    if ledger:
        return {"exists": True, "location": "androai_ledger",
                "verdict": ledger.get("verdict", ""),
                "family": ledger.get("family", ""),
                "risk_score": ledger.get("risk_score")}
    return {"exists": False}


@mcp.tool(
    name="download_samples_bulk",
    description=(
        "Download multiple samples by SHA-256 hashes. Automatically uses the "
        "fast VT CLI tool for bulk downloads (parallel, rate-limit aware) when "
        "more than 5 hashes are requested. Falls back to API for smaller batches "
        "or when VT CLI is unavailable. Tries MalwareBazaar/URLhaus/HA for any "
        "hashes VT misses. Returns per-file results with paths."
    ),
)
async def download_samples_bulk(
    hashes: list[str],
    max_samples: int = 25,
) -> dict:
    from backend.services.acquisition.acquirer import acquire_samples_bulk
    r = await acquire_samples_bulk(hashes, max_samples=max_samples)
    return {
        "ok": r.ok,
        "method": r.method,
        "total_requested": r.total_requested,
        "acquired": len(r.acquired),
        "failed": len(r.failed),
        "files": [{"sha256": s.sha256, "source": s.source,
                   "file_path": s.file_path, "file_size": s.file_size}
                  for s in r.acquired],
        "failed_hashes": r.failed[:20],
        "errors": r.errors[:10],
    }
