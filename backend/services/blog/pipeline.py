"""Blog extraction pipeline — orchestrates the full blog-to-structured-JSON flow.

Steps: Fetch → Parse → Refang → Regex extract → LLM extract → Context → Normalize
"""
from __future__ import annotations
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from backend.services.blog.fetcher import fetch_url
from backend.services.blog.html_parser import parse_html
from backend.services.blog.defang import refang, find_defanged_indicators
from backend.services.blog.regex_extractor import extract_iocs, ExtractedIOC
from backend.services.blog.normalizer import normalize_and_deduplicate
from backend.core.config import settings

logger = logging.getLogger(__name__)


@dataclass
class BlogExtractionResult:
    url: str
    title: str = ""
    status: str = "pending"
    error: str | None = None
    iocs: list[ExtractedIOC] = field(default_factory=list)
    threat_context: dict[str, Any] = field(default_factory=dict)
    defanged_mappings: list[dict[str, str]] = field(default_factory=list)
    regex_ioc_count: int = 0
    llm_ioc_count: int = 0
    total_ioc_count: int = 0
    text_length: int = 0
    fetched_at: str = ""
    processed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url, "title": self.title, "status": self.status,
            "error": self.error,
            "iocs": [{"type": i.ioc_type, "value": i.value, "confidence": i.confidence,
                       "context": i.context, "extraction_method": i.extraction_method}
                      for i in self.iocs],
            "threat_context": self.threat_context,
            "defanged_mappings": self.defanged_mappings,
            "stats": {"regex_ioc_count": self.regex_ioc_count,
                      "llm_ioc_count": self.llm_ioc_count,
                      "total_ioc_count": self.total_ioc_count,
                      "text_length": self.text_length},
            "fetched_at": self.fetched_at, "processed_at": self.processed_at,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)


async def process_blog(url: str, *, skip_llm: bool = False) -> BlogExtractionResult:
    """Process a threat intelligence blog URL end-to-end.

    Args:
        url: Blog URL to process.
        skip_llm: If True, skip LLM steps (regex only). For testing or no LLM key.
    """
    result = BlogExtractionResult(url=url)
    now = datetime.now(timezone.utc).isoformat()

    # 1. Fetch
    logger.info("[Pipeline] 1/7 Fetching %s", url)
    fr = await fetch_url(url)
    result.fetched_at = now
    if not fr.ok:
        result.status = "failed"
        result.error = f"Fetch failed: {fr.error}"
        return result

    # 2. Parse HTML
    logger.info("[Pipeline] 2/7 Parsing HTML (%d chars)", len(fr.html))
    article = parse_html(fr.html, url=url)
    result.title = article.title
    if not article.ok:
        result.status = "failed"
        result.error = "HTML parsing produced no usable text"
        return result
    full_text = article.full_text
    result.text_length = len(full_text)

    # 3. Defang detection + refanging
    logger.info("[Pipeline] 3/7 Defang detection")
    result.defanged_mappings = find_defanged_indicators(full_text)
    refanged_text = refang(full_text)

    # 4. Regex extraction
    logger.info("[Pipeline] 4/7 Regex extraction")
    regex_result = extract_iocs(refanged_text)
    result.regex_ioc_count = len(regex_result.iocs)

    # 5. LLM extraction
    llm_iocs: list[ExtractedIOC] = []
    if not skip_llm and settings.llm_configured:
        logger.info("[Pipeline] 5/7 LLM extraction")
        try:
            from backend.services.blog.llm_extractor import extract_iocs_with_llm
            llm_iocs = await extract_iocs_with_llm(refanged_text, regex_result.iocs)
            result.llm_ioc_count = len(llm_iocs)
        except Exception:
            logger.warning("[Pipeline] LLM extraction failed (non-fatal)", exc_info=True)
    else:
        logger.info("[Pipeline] 5/7 LLM skipped")

    # 6. Threat context
    if not skip_llm and settings.llm_configured:
        logger.info("[Pipeline] 6/7 Context extraction")
        try:
            from backend.services.blog.contextual_extractor import extract_threat_context
            ctx = await extract_threat_context(refanged_text)
            result.threat_context = ctx.to_dict()
        except Exception:
            logger.warning("[Pipeline] Context extraction failed (non-fatal)", exc_info=True)
    else:
        logger.info("[Pipeline] 6/7 Context skipped")

    # 7. Normalize + dedup
    logger.info("[Pipeline] 7/7 Normalize & dedup")
    result.iocs = normalize_and_deduplicate(regex_result.iocs, llm_iocs)
    result.total_ioc_count = len(result.iocs)
    result.status = "done"
    result.processed_at = datetime.now(timezone.utc).isoformat()

    logger.info(
        "[Pipeline] ✅ Done: %s — %d IOCs (regex=%d, llm=%d)",
        url, result.total_ioc_count, result.regex_ioc_count, result.llm_ioc_count,
    )
    return result

