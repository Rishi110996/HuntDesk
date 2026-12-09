"""Reusable workflow nodes for LangGraph pipelines.
Each node: async (WorkflowState) -> dict of partial updates.
"""
from __future__ import annotations
import logging
from backend.workflows.state import WorkflowState
from backend.core.config import settings

logger = logging.getLogger(__name__)


async def node_extract_blog(state: WorkflowState) -> dict:
    """Fetch blog URL(s) — extract IOCs and threat context."""
    from backend.services.blog.pipeline import process_blog
    results, all_iocs, ctx = [], [], {}
    for url in state.get("blog_urls", []):
        try:
            r = await process_blog(url)
            results.append(r.to_dict())
            for ioc in r.iocs:
                all_iocs.append({"type": ioc.ioc_type, "value": ioc.value,
                    "confidence": ioc.confidence, "context": ioc.context,
                    "extraction_method": ioc.extraction_method, "source_url": url})
            if r.threat_context:
                for k, v in r.threat_context.items():
                    if isinstance(v, list) and isinstance(ctx.get(k), list):
                        ctx[k] = list(set(ctx[k] + v))
                    elif v:
                        ctx[k] = v
        except Exception as e:
            results.append({"url": url, "status": "failed", "error": str(e)})
    return {"blog_results": results, "iocs": all_iocs, "threat_context": ctx}


async def node_extract_hashes(state: WorkflowState) -> dict:
    """Pull SHA-256 hashes from IOCs for sample acquisition."""
    seen, hashes = set(), []
    for ioc in state.get("iocs", []):
        if ioc.get("type") == "sha256":
            h = ioc["value"].lower()
            if h not in seen:
                seen.add(h); hashes.append(h)
    logger.info("[WF] %d unique sample hashes", len(hashes))
    return {"sample_hashes": hashes}


async def node_enrich_iocs(state: WorkflowState) -> dict:
    """Enrich IOCs (hashes, domains, IPs) across all providers."""
    from backend.services.enrichment.enricher import enrich_iocs_batch
    enrichable = [i for i in state.get("iocs", [])
                  if i.get("type") in ("sha256","sha1","md5","domain","ipv4","ipv6")
                  and i.get("confidence", 0) >= 50][:30]
    if not enrichable:
        return {"enrichment_results": []}
    try:
        results = await enrich_iocs_batch(
            [{"ioc_type": i["type"], "value": i["value"]} for i in enrichable])
        return {"enrichment_results": [r.to_dict() for r in results]}
    except Exception as e:
        return {"errors": [f"Enrichment: {e}"]}


async def node_acquire_samples(state: WorkflowState) -> dict:
    """Download samples — uses VT CLI for bulk (fast) or API for small batches."""
    from backend.services.acquisition.acquirer import acquire_samples_bulk
    hashes = state.get("sample_hashes", [])[:settings.acquisition_max_samples]
    if not hashes:
        return {"acquired_samples": [], "errors": []}
    try:
        r = await acquire_samples_bulk(hashes)
        acquired = [{"sha256": s.sha256, "source": s.source,
                      "file_path": s.file_path, "file_size": s.file_size}
                     for s in r.acquired]
        errors = r.errors + [f"Failed: {h[:16]}" for h in r.failed]
        logger.info("[WF] Acquired %d/%d samples via %s", len(acquired), len(hashes), r.method)
        return {"acquired_samples": acquired, "errors": errors}
    except Exception as e:
        return {"errors": [f"Bulk acquire failed: {e}"]}


async def node_submit_analysis(state: WorkflowState) -> dict:
    """Submit acquired samples to AndroAI and poll for results."""
    from backend.services.androai.adapter import submit_sample
    from backend.services.androai.result_fetcher import poll_until_complete, fetch_result
    samples = state.get("acquired_samples", [])[:settings.androai_max_concurrent]
    results, ry, rs, errors = [], [], [], []
    for s in samples:
        try:
            sub = await submit_sample(s["file_path"], pipeline_source="threatdesk")
            if sub.ok and sub.error != "already_analysed":
                r = await poll_until_complete(sub.sha256, timeout_secs=1800)
            elif sub.error == "already_analysed":
                r = await fetch_result(sub.sha256)
            else:
                errors.append(f"Submit {s['sha256'][:16]}: {sub.error}"); continue
            results.append(r.to_dict()); ry.extend(r.yara_rules); rs.extend(r.snort_rules)
        except Exception as e:
            errors.append(f"Analysis: {e}")
    return {"analysis_results": results, "yara_rules": ry, "snort_rules": rs, "errors": errors}
