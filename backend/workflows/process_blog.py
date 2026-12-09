"""Process Blog workflow — blog → IOCs → enrich → download → analyse → report.

LangGraph pipeline with conditional edge: skips analysis if no samples found.
"""
from __future__ import annotations
from langgraph.graph import StateGraph, START, END
from backend.workflows.state import WorkflowState, initial_state
from backend.workflows.nodes import (
    node_extract_blog, node_extract_hashes, node_enrich_iocs,
    node_acquire_samples, node_submit_analysis,
)
from backend.workflows.summarise import node_summarise


def _should_analyse(state: WorkflowState) -> str:
    return "submit_analysis" if state.get("acquired_samples") else "summarise"


def build_graph() -> StateGraph:
    g = StateGraph(WorkflowState)
    g.add_node("extract_blog", node_extract_blog)
    g.add_node("extract_hashes", node_extract_hashes)
    g.add_node("enrich_iocs", node_enrich_iocs)
    g.add_node("acquire_samples", node_acquire_samples)
    g.add_node("submit_analysis", node_submit_analysis)
    g.add_node("summarise", node_summarise)

    g.add_edge(START, "extract_blog")
    g.add_edge("extract_blog", "extract_hashes")
    g.add_edge("extract_hashes", "enrich_iocs")
    g.add_edge("enrich_iocs", "acquire_samples")
    g.add_conditional_edges("acquire_samples", _should_analyse,
                             {"submit_analysis": "submit_analysis", "summarise": "summarise"})
    g.add_edge("submit_analysis", "summarise")
    g.add_edge("summarise", END)
    return g


graph = build_graph().compile()


async def run(url: str) -> WorkflowState:
    """Run the full process_blog workflow for a single URL."""
    state = initial_state(input_query=url, job_type="process_blog")
    state["blog_urls"] = [url]
    return await graph.ainvoke(state)
