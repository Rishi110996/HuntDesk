"""MCP tools for blog/report processing and IOC extraction."""
from __future__ import annotations
from backend.mcp.server import mcp


@mcp.tool(
    name="process_blog",
    description=(
        "Process a threat intelligence blog URL end-to-end. "
        "Fetches the page, extracts article text, runs regex and LLM-assisted "
        "IOC extraction, identifies malware family/context, and returns "
        "structured JSON with all IOCs, threat context, and metadata. "
        "Set skip_llm=true for regex-only extraction (faster, no LLM tokens)."
    ),
)
async def process_blog(url: str, skip_llm: bool = False) -> dict:
    from backend.services.blog.pipeline import process_blog as _process
    result = await _process(url, skip_llm=skip_llm)
    return result.to_dict()


@mcp.tool(
    name="extract_iocs_from_text",
    description=(
        "Extract IOCs from raw text (not a URL). Useful for pasted content, "
        "email bodies, chat messages, or any text containing indicators. "
        "Returns structured IOCs with types, values, confidence, and context."
    ),
)
async def extract_iocs_from_text(text: str) -> dict:
    from backend.services.blog.defang import refang
    from backend.services.blog.regex_extractor import extract_iocs
    from backend.services.blog.normalizer import normalize_and_deduplicate

    refanged = refang(text)
    result = extract_iocs(refanged)
    cleaned = normalize_and_deduplicate(result.iocs)
    return {
        "iocs": [{"type": i.ioc_type, "value": i.value,
                   "confidence": i.confidence, "context": i.context}
                  for i in cleaned],
        "total": len(cleaned),
        "text_length": len(text),
    }
