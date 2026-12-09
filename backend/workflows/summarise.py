"""Summarise node — generates a final LLM summary and next steps."""
from __future__ import annotations
import logging
from backend.workflows.state import WorkflowState

logger = logging.getLogger(__name__)


async def node_summarise(state: WorkflowState) -> dict:
    """Generate a final LLM summary of all findings and next steps."""
    from backend.services.llm.client import llm_call

    ctx = state.get("threat_context", {})
    n_blogs = len(state.get("blog_results", []))
    n_iocs = len(state.get("iocs", []))
    n_samples = len(state.get("acquired_samples", []))
    n_analysed = len(state.get("analysis_results", []))
    n_yara = len(state.get("yara_rules", []))
    errs = state.get("errors", [])

    prompt = (
        f"Summarise this threat hunting session:\n"
        f"Query: {state.get('input_query', '')}\n"
        f"Threat context: {ctx}\n"
        f"Stats: {n_blogs} blogs, {n_iocs} IOCs, {n_samples} samples downloaded, "
        f"{n_analysed} analysed, {n_yara} YARA rules generated\n"
        f"Errors: {errs[:5]}\n\n"
        f"Write:\n1. A concise intelligence summary (3-5 sentences)\n"
        f"2. Recommended next steps\n"
        f"Format: Summary first, then 'Next steps:' on a new line."
    )

    try:
        text = await llm_call(prompt, model="deep")
        if "Next steps" in text:
            parts = text.split("Next steps", 1)
            return {
                "final_summary": parts[0].strip(),
                "next_steps": parts[1].strip().lstrip(":").strip(),
                "status": "done",
            }
        return {"final_summary": text.strip(), "status": "done"}
    except Exception as e:
        logger.warning("[WF] Summary generation failed: %s", e)
        fallback = (
            f"Processed {n_blogs} blog(s). Extracted {n_iocs} IOCs. "
            f"Downloaded {n_samples} sample(s). Analysed {n_analysed}. "
            f"Generated {n_yara} YARA rule(s)."
        )
        return {"final_summary": fallback, "status": "done"}
