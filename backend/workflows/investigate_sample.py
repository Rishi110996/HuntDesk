"""Investigate Sample workflow — hash → VT report → relations → enrich → analyse.

For when user says "investigate this hash" or "tell me about this sample".
Steps:
  1. Check ThreatDesk DB + AndroAI ledger first
  2. Get VT report + behaviour + relations
  3. Enrich related IOCs (contacted domains, IPs)
  4. Download if not on disk, submit to AndroAI
  5. Generate final intelligence summary
"""
from __future__ import annotations
import logging
from langgraph.graph import StateGraph, START, END
from backend.workflows.state import WorkflowState, initial_state
from backend.workflows.nodes import node_acquire_samples, node_submit_analysis
from backend.workflows.summarise import node_summarise

logger = logging.getLogger(__name__)


async def node_check_existing(state: WorkflowState) -> dict:
    """Check if we already have data on this sample."""
    from backend.services.androai.ledger_reader import get_sample_from_ledger
    sha = state.get("input_query", "").strip().lower()
    iocs: list[dict] = []
    ctx: dict = {}
    ledger = get_sample_from_ledger(sha)
    if ledger:
        ctx["existing_verdict"] = ledger.get("verdict", "")
        ctx["existing_family"] = ledger.get("family", "")
        ctx["existing_risk_score"] = ledger.get("risk_score")
        logger.info("[WF:inv] Found in AndroAI: verdict=%s", ctx["existing_verdict"])
    return {"sample_hashes": [sha], "threat_context": ctx, "iocs": iocs}


async def node_vt_deep_dive(state: WorkflowState) -> dict:
    """Get VT report, behaviour, and relations for the sample."""
    from backend.services.providers.virustotal import (
        get_parsed_report, get_file_behaviour, get_full_file_relations,
    )
    sha = state.get("sample_hashes", [""])[0]
    if not sha:
        return {"errors": ["No hash provided"]}

    iocs: list[dict] = []
    ctx = dict(state.get("threat_context", {}))

    # File report
    try:
        report = await get_parsed_report(sha)
        if report:
            ctx["vt_detections"] = report.detection_count
            ctx["vt_total"] = report.total_engines
            ctx["vt_threat_name"] = report.popular_threat_name
            ctx["file_type"] = report.file_type
            ctx["tags"] = report.tags
    except Exception as e:
        logger.warning("[WF:inv] VT report failed: %s", e)

    # Relations → extract contacted domains/IPs as IOCs
    try:
        rels = await get_full_file_relations(sha)
        for domain in rels.get("contacted_domains", []):
            iocs.append({"type": "domain", "value": domain, "confidence": 70,
                         "context": "VT contacted domain", "extraction_method": "vt_relations",
                         "source_url": f"vt:files/{sha}"})
        for ip in rels.get("contacted_ips", []):
            iocs.append({"type": "ipv4", "value": ip, "confidence": 70,
                         "context": "VT contacted IP", "extraction_method": "vt_relations",
                         "source_url": f"vt:files/{sha}"})
        ctx["vt_relations"] = {k: len(v) for k, v in rels.items() if v}
    except Exception as e:
        logger.warning("[WF:inv] VT relations failed: %s", e)

    return {"iocs": iocs, "threat_context": ctx}


async def node_enrich_related(state: WorkflowState) -> dict:
    """Enrich the IOCs discovered from VT relations."""
    from backend.services.enrichment.enricher import enrich_iocs_batch
    enrichable = [i for i in state.get("iocs", [])
                  if i.get("type") in ("domain", "ipv4", "ipv6")][:15]
    if not enrichable:
        return {"enrichment_results": []}
    try:
        results = await enrich_iocs_batch(
            [{"ioc_type": i["type"], "value": i["value"]} for i in enrichable])
        return {"enrichment_results": [r.to_dict() for r in results]}
    except Exception as e:
        return {"errors": [f"Enrichment: {e}"]}


def _should_analyse(state: WorkflowState) -> str:
    return "submit_analysis" if state.get("acquired_samples") else "summarise"


def build_graph() -> StateGraph:
    g = StateGraph(WorkflowState)
    g.add_node("check_existing", node_check_existing)
    g.add_node("vt_deep_dive", node_vt_deep_dive)
    g.add_node("enrich_related", node_enrich_related)
    g.add_node("acquire_samples", node_acquire_samples)
    g.add_node("submit_analysis", node_submit_analysis)
    g.add_node("summarise", node_summarise)

    g.add_edge(START, "check_existing")
    g.add_edge("check_existing", "vt_deep_dive")
    g.add_edge("vt_deep_dive", "enrich_related")
    g.add_edge("enrich_related", "acquire_samples")
    g.add_conditional_edges("acquire_samples", _should_analyse,
                             {"submit_analysis": "submit_analysis",
                              "summarise": "summarise"})
    g.add_edge("submit_analysis", "summarise")
    g.add_edge("summarise", END)
    return g


graph = build_graph().compile()


async def run(file_hash: str) -> WorkflowState:
    """Run the full investigate_sample workflow."""
    state = initial_state(input_query=file_hash, job_type="investigate_sample")
    return await graph.ainvoke(state)
