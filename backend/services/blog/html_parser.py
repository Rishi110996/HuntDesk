"""HTML parser — extract article text, IOC sections, tables, and code blocks.

Uses trafilatura for main content extraction + BeautifulSoup for IOC appendix
sections that trafilatura often drops as boilerplate.

Adapted from iotMalwarePipeline's ingest.py with enhancements.
"""
from __future__ import annotations
import logging
import re
from dataclasses import dataclass
from bs4 import BeautifulSoup
import trafilatura

logger = logging.getLogger(__name__)

_IOC_HEADING_RE = re.compile(
    r"<h[1-4][^>]*>\s*"
    r"(?:IOCs?|Indicators?\s+of\s+Compromise|File\s+Hash(?:es)?|"
    r"Hashes|Network\s+IOCs?|Hosts?|C2\s+(?:Servers?|Infrastructure)|"
    r"Appendix|SHA-?256|MD5|Samples?)"
    r"\s*</h[1-4]>",
    re.IGNORECASE,
)

_END_MARKERS = [
    "Share this article", "Related Posts", "About the Author",
    "Sign up for", "Subscribe to", "Leave a Reply", "Comments",
    "Tags:", "Filed Under", "Previous Post", "Next Post",
]


@dataclass
class ParsedArticle:
    title: str = ""
    body_text: str = ""
    ioc_appendix_text: str = ""
    tables_text: str = ""
    code_blocks_text: str = ""
    raw_html: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.body_text)

    @property
    def full_text(self) -> str:
        """All extracted text combined for IOC extraction."""
        parts = [self.body_text]
        if self.ioc_appendix_text:
            parts.append("\n--- IOC Appendix ---\n" + self.ioc_appendix_text)
        if self.tables_text:
            parts.append("\n--- Tables ---\n" + self.tables_text)
        if self.code_blocks_text:
            parts.append("\n--- Code Blocks ---\n" + self.code_blocks_text)
        return "\n".join(parts)


def _extract_ioc_appendix(html: str) -> str:
    """Extract IOC appendix sections from raw HTML."""
    matches = list(_IOC_HEADING_RE.finditer(html))
    if not matches:
        return ""
    ioc_html = html[matches[0].start():]
    soup = BeautifulSoup(ioc_html, "html.parser")
    for tag in soup(["script", "style", "nav", "footer"]):
        tag.decompose()
    text = soup.get_text(separator="\n", strip=True)
    for marker in _END_MARKERS:
        idx = text.find(marker)
        if idx > 0:
            text = text[:idx]
            break
    return text.strip()


def _extract_tables(html: str) -> str:
    """Extract text from HTML tables (IOC tables often contain hashes/IPs)."""
    soup = BeautifulSoup(html, "html.parser")
    parts: list[str] = []
    for table in soup.find_all("table"):
        rows: list[str] = []
        for tr in table.find_all("tr"):
            cells = [td.get_text(strip=True) for td in tr.find_all(["td", "th"])]
            if any(cells):
                rows.append(" | ".join(cells))
        if rows:
            parts.append("\n".join(rows))
    return "\n\n".join(parts)


def _extract_code_blocks(html: str) -> str:
    """Extract text from <pre> and <code> blocks."""
    soup = BeautifulSoup(html, "html.parser")
    blocks: list[str] = []
    for tag in soup.find_all(["pre", "code"]):
        text = tag.get_text(strip=True)
        if len(text) > 10:
            blocks.append(text)
    return "\n\n".join(blocks)


def parse_html(html: str, url: str = "") -> ParsedArticle:
    """Parse raw HTML into structured article components."""
    if not html:
        return ParsedArticle()

    # 1. Main content via trafilatura
    body = trafilatura.extract(
        html, include_comments=False, include_tables=True,
        include_links=True, output_format="txt", url=url,
    ) or ""
    title = ""
    meta = trafilatura.extract_metadata(html, default_url=url)
    if meta and meta.title:
        title = meta.title

    # 2. If trafilatura yields too little, fall back to BeautifulSoup
    if len(body) < 300:
        logger.info("[Parser] Trafilatura extracted only %d chars — trying BS4 fallback", len(body))
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["script", "style", "nav", "footer", "header"]):
            tag.decompose()
        bs_text = soup.get_text(separator="\n", strip=True)
        if len(bs_text) > len(body):
            body = bs_text
        if not title:
            t = soup.find("title")
            if t:
                title = t.get_text(strip=True)

    # 3. IOC appendix (often missed by trafilatura)
    ioc_appendix = _extract_ioc_appendix(html)
    if ioc_appendix:
        logger.info("[Parser] IOC appendix: %d chars", len(ioc_appendix))

    # 4. Tables and code blocks
    tables = _extract_tables(html)
    code_blocks = _extract_code_blocks(html)

    logger.info(
        "[Parser] title=%r body=%d ioc_appendix=%d tables=%d code=%d",
        (title or "")[:50], len(body), len(ioc_appendix), len(tables), len(code_blocks),
    )
    return ParsedArticle(
        title=title, body_text=body, ioc_appendix_text=ioc_appendix,
        tables_text=tables, code_blocks_text=code_blocks, raw_html=html,
    )
