"""Shared workflow state definitions for LangGraph pipelines.

All workflows share a common state shape so they can be composed.
Lists use Annotated[list, operator.add] for append-only accumulation
across nodes — this is the LangGraph pattern for safe merging.
"""
from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict


class WorkflowState(TypedDict, total=False):
    """Shared state for all ThreatDesk workflows.

    Fields are populated incrementally as nodes execute.
    Lists accumulate via operator.add (append-only across nodes).
    """
    # ── Input ─────────────────────────────────────────────────────────
    input_query: str               # What the user asked for
    job_type: str                  # hunt_family | process_blog | investigate_sample
    job_id: str                    # HuntJob.id for tracking

    # ── Blog processing ───────────────────────────────────────────────
    blog_urls: Annotated[list[str], operator.add]
    blog_results: Annotated[list[dict], operator.add]  # BlogExtractionResult.to_dict()

    # ── IOCs ──────────────────────────────────────────────────────────
    iocs: Annotated[list[dict], operator.add]
    # Each: {type, value, confidence, context, extraction_method, source_url}
    enrichment_results: Annotated[list[dict], operator.add]
    # Each: IOCEnrichment.to_dict()

    # ── Samples ───────────────────────────────────────────────────────
    sample_hashes: Annotated[list[str], operator.add]
    # SHA-256 hashes of samples to acquire/analyse
    acquired_samples: Annotated[list[dict], operator.add]
    # Each: {sha256, source, file_path, file_size}
    analysis_results: Annotated[list[dict], operator.add]
    # Each: AnalysisResult.to_dict()

    # ── Threat context ────────────────────────────────────────────────
    threat_context: dict[str, Any]
    # Merged ThreatContext from all blogs

    # ── Rules ─────────────────────────────────────────────────────────
    yara_rules: Annotated[list[dict], operator.add]
    snort_rules: Annotated[list[str], operator.add]

    # ── Status / output ───────────────────────────────────────────────
    status: str                    # running | done | failed | partial
    errors: Annotated[list[str], operator.add]
    final_summary: str             # LLM-generated summary of findings
    next_steps: str                # LLM-suggested next actions


def initial_state(
    input_query: str,
    job_type: str,
    job_id: str = "",
) -> WorkflowState:
    """Create a fresh workflow state with defaults."""
    return WorkflowState(
        input_query=input_query,
        job_type=job_type,
        job_id=job_id,
        blog_urls=[],
        blog_results=[],
        iocs=[],
        enrichment_results=[],
        sample_hashes=[],
        acquired_samples=[],
        analysis_results=[],
        threat_context={},
        yara_rules=[],
        snort_rules=[],
        status="running",
        errors=[],
        final_summary="",
        next_steps="",
    )
