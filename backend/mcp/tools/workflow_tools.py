"""MCP tools for end-to-end LangGraph workflows.

All workflow tools accept an optional `ctx: Context` parameter.
FastMCP injects it automatically — it streams real-time progress messages
back to OpenWebUI so the user sees what's happening instead of a spinner.
"""
from __future__ import annotations
try:
    from mcp.server.fastmcp import Context
except ImportError:
    from mcp.server.mcpserver import Context
from backend.mcp.server import mcp
from backend.mcp.progress import progress, emit, warn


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
async def workflow_process_blog(url: str, ctx: Context) -> dict:
    await progress(ctx, 1, 6, f"📰 Fetching and parsing blog: {url}")
    from backend.services.blog.pipeline import process_blog
    blog = await process_blog(url)
    if blog.status == "failed":
        await warn(ctx, f"❌ Blog fetch failed: {blog.error}")
        return {"status": "failed", "error": blog.error}
    await emit(ctx, f"✅ '{blog.title}' — {blog.total_ioc_count} IOCs "
                    f"(regex: {blog.regex_ioc_count}, LLM: {blog.llm_ioc_count})")
    if blog.threat_context.get("malware_family"):
        await emit(ctx, f"🦠 Family: {blog.threat_context['malware_family']} | "
                       f"Type: {blog.threat_context.get('malware_type', '?')}")

    await progress(ctx, 2, 6, "🌐 Enriching IOCs (VT, ThreatFox, URLhaus)...")
    from backend.services.enrichment.enricher import enrich_iocs_batch
    enrichable = [i for i in blog.iocs
                  if i.ioc_type in ("sha256","sha1","md5","domain","ipv4","ipv6")
                  and i.confidence >= 50][:20]
    if enrichable:
        enrichment = await enrich_iocs_batch(
            [{"ioc_type": i.ioc_type, "value": i.value} for i in enrichable])
        malicious = sum(1 for e in enrichment
                       if any(r.verdict == "malicious" for r in e.records if r.found))
        await emit(ctx, f"✅ Enriched {len(enrichable)} IOCs — {malicious} confirmed malicious")

    hashes = [i.value for i in blog.iocs if i.ioc_type == "sha256"]
    acquired = []
    if hashes:
        await progress(ctx, 3, 6, f"⬇️  Downloading {len(hashes)} sample(s)...")
        from backend.services.acquisition.acquirer import acquire_samples_bulk
        acq = await acquire_samples_bulk(hashes)
        acquired = acq.acquired
        await emit(ctx, f"✅ Downloaded {len(acquired)}/{len(hashes)} via {acq.method}")
    else:
        await progress(ctx, 3, 6, "⏭️  No hashes found — skipping download")

    analysis_results, yara_rules, snort_rules = [], [], []
    if acquired:
        await progress(ctx, 4, 6, f"🔬 Submitting {min(len(acquired),3)} sample(s) to AndroAI...")
        from backend.services.androai.adapter import submit_sample
        from backend.services.androai.result_fetcher import poll_until_complete, fetch_result
        for s in acquired[:3]:
            await emit(ctx, f"  ⏳ Analysing {s.sha256[:16]}... (up to 30 min)")
            sub = await submit_sample(s.file_path, pipeline_source="threatdesk")
            if sub.ok and sub.error != "already_analysed":
                r = await poll_until_complete(sub.sha256, timeout_secs=1800)
            elif sub.error == "already_analysed":
                r = await fetch_result(sub.sha256)
            else:
                await warn(ctx, f"  ⚠️  Submit failed: {sub.error}"); continue
            if r.status == "failed":
                await warn(ctx, f"  ⚠️  {r.error}")
            else:
                await emit(ctx, f"  ✅ {s.sha256[:16]} → {r.verdict} "
                               f"(risk {r.risk_score}, {len(r.yara_rules)} YARA rules)")
            analysis_results.append(r.to_dict())
            yara_rules.extend(r.yara_rules)
            snort_rules.extend(r.snort_rules)
    else:
        await progress(ctx, 4, 6, "⏭️  No samples acquired — skipping AndroAI")

    await progress(ctx, 5, 6, "✍️  Generating intelligence summary...")
    from backend.services.llm.client import llm_call
    summary, next_steps = "", ""
    try:
        text = await llm_call(
            f"Summarise: blog='{url}', title='{blog.title}', "
            f"context={blog.threat_context}, iocs={blog.total_ioc_count}, "
            f"samples={len(analysis_results)}, yara={len(yara_rules)}. "
            f"3-5 sentences then 'Next steps:' on new line.", model="deep")
        if "Next steps" in text:
            p = text.split("Next steps", 1)
            summary, next_steps = p[0].strip(), p[1].lstrip(":").strip()
        else:
            summary = text.strip()
    except Exception:
        summary = f"Processed blog with {blog.total_ioc_count} IOCs, {len(analysis_results)} samples analysed."

    await progress(ctx, 6, 6, "✅ Done!")
    return {"status": "done", "title": blog.title, "summary": summary,
            "next_steps": next_steps,
            "stats": {"iocs": blog.total_ioc_count, "samples_downloaded": len(acquired),
                      "samples_analysed": len(analysis_results),
                      "yara_rules": len(yara_rules), "snort_rules": len(snort_rules)},
            "threat_context": blog.threat_context, "errors": []}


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
async def workflow_hunt_family(family_name: str, ctx: Context) -> dict:
    await progress(ctx, 1, 5, f"🔎 Discovering intelligence on: {family_name}")
    await emit(ctx, "  → Searching ThreatFox and MalwareBazaar for known IOCs...")
    await emit(ctx, "  → Asking LLM to find recent blog posts about this family...")

    from backend.workflows.hunt_family import run
    await progress(ctx, 2, 5, "📰 Processing discovered blogs and extracting IOCs...")
    result = await run(family_name)

    n_blogs = len(result.get("blog_results", []))
    n_iocs = len(result.get("iocs", []))
    await emit(ctx, f"✅ Processed {n_blogs} blog(s) — {n_iocs} total IOCs extracted")

    await progress(ctx, 3, 5, f"⬇️  Downloaded {len(result.get('acquired_samples',[]))} sample(s) — submitting to AndroAI...")
    n_done = len(result.get("analysis_results", []))
    n_yara = len(result.get("yara_rules", []))
    if n_done:
        await emit(ctx, f"✅ {n_done} sample(s) analysed, {n_yara} YARA rule(s) generated")

    await progress(ctx, 4, 5, "✍️  Generating final intelligence report...")
    await progress(ctx, 5, 5, "✅ Hunt complete!")

    return {
        "status": result.get("status", "done"),
        "family": family_name,
        "summary": result.get("final_summary", ""),
        "next_steps": result.get("next_steps", ""),
        "stats": {
            "blogs": n_blogs, "iocs": n_iocs,
            "samples_downloaded": len(result.get("acquired_samples", [])),
            "samples_analysed": n_done, "yara_rules": n_yara,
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
async def workflow_investigate_sample(file_hash: str, ctx: Context) -> dict:
    await progress(ctx, 1, 5, f"🔎 Checking local DB and AndroAI for {file_hash[:16]}...")
    from backend.services.androai.ledger_reader import get_sample_from_ledger
    ledger = get_sample_from_ledger(file_hash)
    if ledger:
        await emit(ctx, f"  ✅ Already in AndroAI: verdict={ledger.get('verdict')} "
                       f"family={ledger.get('family')}")
    else:
        await emit(ctx, "  ℹ️  Not in local DB — querying external sources")

    await progress(ctx, 2, 5, "🦠 Getting VirusTotal report + relations...")
    from backend.services.providers.virustotal import get_parsed_report, get_full_file_relations
    report = await get_parsed_report(file_hash)
    if report:
        await emit(ctx, f"  ✅ VT: {report.detection_count}/{report.total_engines} detections "
                       f"| {report.popular_threat_name}")
    relations = await get_full_file_relations(file_hash)
    total_related = sum(len(v) for v in relations.values())
    await emit(ctx, f"  ✅ {total_related} related indicators found")

    await progress(ctx, 3, 5, "⬇️  Downloading sample...")
    from backend.services.acquisition.acquirer import acquire_sample
    acq = await acquire_sample(file_hash)
    if acq.ok:
        await emit(ctx, f"  ✅ Downloaded from {acq.source} ({acq.file_size:,} bytes)")
    else:
        await emit(ctx, f"  ⚠️  Could not download: {acq.error}")

    analysis = None
    if acq.ok:
        await progress(ctx, 4, 5, "🔬 Submitting to AndroAI... (up to 30 minutes)")
        from backend.services.androai.adapter import submit_sample
        from backend.services.androai.result_fetcher import poll_until_complete, fetch_result
        sub = await submit_sample(acq.file_path, pipeline_source="threatdesk")
        if sub.ok and sub.error != "already_analysed":
            await emit(ctx, f"  ⏳ Waiting for analysis of {file_hash[:16]}...")
            analysis = await poll_until_complete(file_hash, timeout_secs=1800)
        elif sub.error == "already_analysed":
            analysis = await fetch_result(file_hash)
        if analysis:
            if analysis.status == "failed":
                await warn(ctx, f"  ⚠️  Analysis failed: {analysis.error}")
            else:
                await emit(ctx, f"  ✅ Verdict: {analysis.verdict} | Risk: {analysis.risk_score}/100 "
                               f"| Family: {analysis.family} | YARA: {len(analysis.yara_rules)}")
    else:
        await progress(ctx, 4, 5, "⏭️  Skipping AndroAI — sample not downloaded")

    await progress(ctx, 5, 5, "✅ Investigation complete!")
    return {
        "status": "done", "sample": file_hash,
        "vt_detections": f"{report.detection_count}/{report.total_engines}" if report else "not found",
        "vt_threat_name": report.popular_threat_name if report else "",
        "relations_found": total_related,
        "downloaded": acq.ok,
        "analysis": analysis.to_dict() if analysis else None,
        "yara_rules": analysis.yara_rules if analysis else [],
        "errors": [],
    }
