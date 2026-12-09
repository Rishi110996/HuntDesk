"""MCP tools for querying ThreatDesk's central database."""
from __future__ import annotations
from backend.mcp.server import mcp


@mcp.tool(
    name="query_sample",
    description=(
        "Look up a sample in ThreatDesk's central database AND AndroAI's ledger "
        "by SHA-256. Returns everything we know: verdict, family, analysis results, "
        "IOCs, rules. This is the first check before querying external APIs."
    ),
)
async def query_sample(sha256: str) -> dict:
    from backend.core.database import get_session
    from backend.models.sample import Sample
    from backend.models.analysis import Analysis
    from backend.services.androai.ledger_reader import get_sample_from_ledger

    sha = sha256.strip().lower()
    result: dict = {"sha256": sha, "found_in": []}

    # 1. ThreatDesk DB
    with get_session() as session:
        s = session.query(Sample).filter(Sample.sha256 == sha).first()
        if s:
            result["found_in"].append("threatdesk_db")
            result["threatdesk"] = {
                "verdict": s.verdict, "family": s.family, "risk_score": s.risk_score,
                "file_type": s.file_type, "pipeline_source": s.pipeline_source,
                "vt_detections": s.vt_detection_count,
            }
        analyses = session.query(Analysis).filter(Analysis.sha256 == sha).all()
        if analyses:
            result["analyses"] = [
                {"analyser": a.analyser, "verdict": a.verdict, "status": a.status,
                 "family": a.family, "risk_score": a.risk_score}
                for a in analyses
            ]

    # 2. AndroAI ledger
    ledger = get_sample_from_ledger(sha)
    if ledger:
        result["found_in"].append("androai_ledger")
        result["androai"] = ledger

    if not result["found_in"]:
        result["found_in"] = ["not_found"]

    return result


@mcp.tool(
    name="search_samples_db",
    description=(
        "Search ThreatDesk's central database for samples by family name, "
        "verdict, or pipeline source. Returns matching samples."
    ),
)
async def search_samples_db(
    family: str = "", verdict: str = "", pipeline_source: str = "",
    limit: int = 50,
) -> dict:
    from backend.core.database import get_session
    from backend.models.sample import Sample

    with get_session() as session:
        q = session.query(Sample)
        if family:
            q = q.filter(Sample.family.ilike(f"%{family}%"))
        if verdict:
            q = q.filter(Sample.verdict == verdict)
        if pipeline_source:
            q = q.filter(Sample.pipeline_source == pipeline_source)
        rows = q.order_by(Sample.created_at.desc()).limit(limit).all()
        return {"count": len(rows), "samples": [
            {"sha256": s.sha256, "family": s.family, "verdict": s.verdict,
             "risk_score": s.risk_score, "pipeline_source": s.pipeline_source,
             "file_type": s.file_type}
            for s in rows
        ]}


@mcp.tool(
    name="search_iocs_db",
    description=(
        "Search ThreatDesk's IOC database by type, value pattern, or source. "
        "Example: type='domain', value='evil' finds all domains containing 'evil'."
    ),
)
async def search_iocs_db(
    ioc_type: str = "", value: str = "", source_type: str = "",
    limit: int = 100,
) -> dict:
    from backend.core.database import get_session
    from backend.models.ioc import IOC

    with get_session() as session:
        q = session.query(IOC)
        if ioc_type:
            q = q.filter(IOC.ioc_type == ioc_type.lower())
        if value:
            q = q.filter(IOC.normalized_value.ilike(f"%{value}%"))
        if source_type:
            q = q.filter(IOC.source_type == source_type)
        rows = q.order_by(IOC.created_at.desc()).limit(limit).all()
        return {"count": len(rows), "iocs": [
            {"type": i.ioc_type, "value": i.normalized_value,
             "confidence": i.confidence, "source": i.source_type,
             "extraction_method": i.extraction_method}
            for i in rows
        ]}


@mcp.tool(
    name="list_hunt_jobs",
    description="List recent threat hunting jobs and their status/results.",
)
async def list_hunt_jobs(limit: int = 20, status: str = "") -> dict:
    from backend.core.database import get_session
    from backend.models.hunt_job import HuntJob

    with get_session() as session:
        q = session.query(HuntJob)
        if status:
            q = q.filter(HuntJob.status == status)
        rows = q.order_by(HuntJob.created_at.desc()).limit(limit).all()
        return {"count": len(rows), "jobs": [
            {"id": j.id, "type": j.job_type, "query": j.input_query,
             "status": j.status, "iocs_extracted": j.iocs_extracted,
             "samples_found": j.samples_found, "samples_analysed": j.samples_analysed}
            for j in rows
        ]}


@mcp.tool(
    name="search_androai_family",
    description=(
        "Search AndroAI's ledger for all samples matching a malware family name. "
        "Returns verdicts, risk scores, and analysis status."
    ),
)
async def search_androai_family(family: str, limit: int = 50) -> dict:
    from backend.services.androai.ledger_reader import search_ledger_by_family
    results = search_ledger_by_family(family.strip(), limit=limit)
    return {"count": len(results), "samples": results}
