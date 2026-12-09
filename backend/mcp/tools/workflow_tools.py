"""MCP tools for end-to-end LangGraph workflows."""
from __future__ import annotations
from backend.mcp.server import mcp


@mcp.tool(
    name="workflow_process_blog",
    description=(
        "Full end-to-end blog processing workflow: "
        "fetch blog → extract IOCs → enrich → download samples → "
        "submit to AndroAI → get verdicts + YARA/Suricata rules → "
        "generate intelligence summary with next steps. "
        "Use this when user wants complete blog processing, not just IOC extraction."
    ),
)
async def workflow_process_blog(url: str) -> dict:
    from backend.workflows.process_blog import run
    result = await run(url)
    return {
        "status": result.get("status", "unknown"),
        "summary": result.get("final_summary", ""),
        "next_steps": result.get("next_steps", ""),
        "stats": {
            "blogs": len(result.get("blog_results", [])),
            "iocs": len(result.get("iocs", [])),
            "samples_downloaded": len(result.get("acquired_samples", [])),
            "samples_analysed": len(result.get("analysis_results", [])),
            "yara_rules": len(result.get("yara_rules", [])),
            "snort_rules": len(result.get("snort_rules", [])),
        },
        "threat_context": result.get("threat_context", {}),
        "errors": result.get("errors", []),
    }


@mcp.tool(
    name="workflow_hunt_family",
    description=(
        "Full end-to-end threat hunting for a malware family: "
        "discover blogs + ThreatFox/MalwareBazaar IOCs → process blogs → "
        "enrich IOCs → download samples → AndroAI analysis → "
        "YARA/Suricata rules → intelligence summary. "
        "Example: 'Hunt Anubis', 'Investigate Cerberus family'."
    ),
)
async def workflow_hunt_family(family_name: str) -> dict:
    from backend.workflows.hunt_family import run
    result = await run(family_name)
    return {
        "status": result.get("status", "unknown"),
        "family": family_name,
        "summary": result.get("final_summary", ""),
        "next_steps": result.get("next_steps", ""),
        "stats": {
            "blogs": len(result.get("blog_results", [])),
            "iocs": len(result.get("iocs", [])),
            "samples_downloaded": len(result.get("acquired_samples", [])),
            "samples_analysed": len(result.get("analysis_results", [])),
            "yara_rules": len(result.get("yara_rules", [])),
        },
        "threat_context": result.get("threat_context", {}),
        "errors": result.get("errors", []),
    }


@mcp.tool(
    name="workflow_investigate_sample",
    description=(
        "Deep investigation of a single sample by hash: "
        "check DB/AndroAI → VT report + behaviour + relations → "
        "enrich contacted domains/IPs → download → AndroAI analysis → "
        "intelligence summary. Use for hash-based investigations."
    ),
)
async def workflow_investigate_sample(file_hash: str) -> dict:
    from backend.workflows.investigate_sample import run
    result = await run(file_hash)
    return {
        "status": result.get("status", "unknown"),
        "sample": file_hash,
        "summary": result.get("final_summary", ""),
        "next_steps": result.get("next_steps", ""),
        "threat_context": result.get("threat_context", {}),
        "iocs_found": len(result.get("iocs", [])),
        "enrichment_results": len(result.get("enrichment_results", [])),
        "analysis_results": result.get("analysis_results", []),
        "yara_rules": len(result.get("yara_rules", [])),
        "errors": result.get("errors", []),
    }
