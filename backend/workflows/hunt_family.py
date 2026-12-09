"""Hunt Family workflow — family name → find blogs → process → samples → analyse.

For when the user says "Hunt Anubis malware" or "Investigate Cerberus family".
Steps:
  1. Search for recent blogs/reports about the family (via LLM)
  2. Search ThreatFox/MalwareBazaar for known IOCs/samples
  3. Process discovered blogs
  4. Enrich IOCs, download samples, run AndroAI analysis
  5. Generate final summary with findings
"""
from __future__ import annotations
import logging
from langgraph.graph import StateGraph, START, END
from backend.workflows.state import WorkflowState, initial_state
from backend.workflows.nodes import (
    node_extract_blog, node_extract_hashes, node_enrich_iocs,
    node_acquire_samples, node_submit_analysis,
)
from backend.workflows.summarise import node_summarise

logger = logging.getLogger(__name__)


async def node_discover_sources(state: WorkflowState) -> dict:
    """Use LLM + ThreatFox to discover blogs and known samples for a family."""
    from backend.services.llm.client import llm_json_call
    from backend.services.providers.threatfox import search_malware
    from backend.services.providers.malwarebazaar import search_signature

    family = state.get("input_query", "").strip()
    blog_urls: list[str] = []
    extra_hashes: list[str] = []
    extra_iocs: list[dict] = []

    # 1. Ask LLM for recent blog URLs about this family
    try:
        prompt = (
            f"List 3-5 recent (2025-2026) threat intelligence blog URLs that analyse "
            f"the '{family}' malware family. Return ONLY a JSON array of URL strings. "
            f"Focus on detailed technical analyses with IOCs, not news articles."
        )
        urls = await llm_json_call(prompt, model="fast")
        if isinstance(urls, list):
            blog_urls = [u for u in urls if isinstance(u, str) and u.startswith("http")][:5]
    except Exception as e:
        logger.warning("[WF:hunt] LLM blog discovery failed: %s", e)

    # 2. Search ThreatFox for known IOCs
    try:
        tf_result = await search_malware(family, limit=30)
        if tf_result.ok:
            for ioc in tf_result.iocs:
                extra_iocs.append({"type": ioc.ioc_type, "value": ioc.ioc_value,
                    "confidence": ioc.confidence_level, "context": f"ThreatFox: {ioc.threat_type}",
                    "extraction_method": "threatfox", "source_url": "threatfox"})
    except Exception as e:
        logger.warning("[WF:hunt] ThreatFox search failed: %s", e)

    # 3. Search MalwareBazaar for samples
    try:
        mb_result = await search_signature(family, limit=20)
        if mb_result.ok:
            for s in mb_result.samples:
                if s.sha256 and s.sha256 not in extra_hashes:
                    extra_hashes.append(s.sha256)
    except Exception as e:
        logger.warning("[WF:hunt] MalwareBazaar search failed: %s", e)

    logger.info("[WF:hunt] Discovered %d blogs, %d IOCs, %d sample hashes for '%s'",
                len(blog_urls), len(extra_iocs), len(extra_hashes), family)
    return {"blog_urls": blog_urls, "iocs": extra_iocs, "sample_hashes": extra_hashes}


def _should_process_blogs(state: WorkflowState) -> str:
    return "extract_blog" if state.get("blog_urls") else "enrich_iocs"

def _should_analyse(state: WorkflowState) -> str:
    return "submit_analysis" if state.get("acquired_samples") else "summarise"


def build_graph() -> StateGraph:
    g = StateGraph(WorkflowState)
    g.add_node("discover", node_discover_sources)
    g.add_node("extract_blog", node_extract_blog)
    g.add_node("extract_hashes", node_extract_hashes)
    g.add_node("enrich_iocs", node_enrich_iocs)
    g.add_node("acquire_samples", node_acquire_samples)
    g.add_node("submit_analysis", node_submit_analysis)
    g.add_node("summarise", node_summarise)

    g.add_edge(START, "discover")
    g.add_conditional_edges("discover", _should_process_blogs,
                             {"extract_blog": "extract_blog", "enrich_iocs": "enrich_iocs"})
    g.add_edge("extract_blog", "extract_hashes")
    g.add_edge("extract_hashes", "enrich_iocs")
    g.add_edge("enrich_iocs", "acquire_samples")
    g.add_conditional_edges("acquire_samples", _should_analyse,
                             {"submit_analysis": "submit_analysis", "summarise": "summarise"})
    g.add_edge("submit_analysis", "summarise")
    g.add_edge("summarise", END)
    return g


graph = build_graph().compile()


async def run(family_name: str) -> WorkflowState:
    """Run the full hunt_family workflow."""
    state = initial_state(input_query=family_name, job_type="hunt_family")
    return await graph.ainvoke(state)
