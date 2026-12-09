"""Deterministic regex-based IOC extraction.

Extracts: IPv4, IPv6, domains, URLs, hashes (MD5/SHA1/SHA256),
emails, CVEs, MITRE ATT&CK IDs. Returns ExtractedIOC objects with
evidence snippets and extraction_method='regex'.
"""
from __future__ import annotations
import logging
import re
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

# ── Patterns ──────────────────────────────────────────────────────────────────
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)
_IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|"
    r"\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|"
    r"\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b|"
    r"\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b|"
    r"\b[0-9a-fA-F]{1,4}::(?:[0-9a-fA-F]{1,4}:){0,4}[0-9a-fA-F]{1,4}\b"
)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}\b"
)
_URL_RE = re.compile(r"(?:https?|ftp)://[^\s<>\"'\)\]\}]{3,}", re.IGNORECASE)
_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
_SHA1_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,63}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# ── False-positive suppression ────────────────────────────────────────────────
FP_DOMAINS = frozenset({
    "example.com", "example.org", "example.net", "localhost",
    "schema.org", "w3.org", "www.w3.org", "xmlns.com", "purl.org",
    "schemas.microsoft.com", "schemas.xmlsoap.org",
    "github.com", "raw.githubusercontent.com",
    "wordpress.com", "wordpress.org", "wp.com",
    "blogger.com", "blogspot.com",
    "google.com", "www.google.com", "googleapis.com", "gstatic.com",
    "googletagmanager.com", "google-analytics.com",
    "facebook.com", "twitter.com", "linkedin.com",
    "youtube.com", "youtu.be",
    "cloudflare.com", "cdnjs.cloudflare.com",
    "jsdelivr.net", "unpkg.com",
    "fonts.googleapis.com", "fonts.gstatic.com",
    "creativecommons.org",
    "fortinet.com", "www.fortinet.com",
    "talosintelligence.com", "blog.talosintelligence.com",
    "paloaltonetworks.com", "unit42.paloaltonetworks.com",
    "akamai.com", "www.akamai.com",
    "trendmicro.com", "www.trendmicro.com", "securelist.com",
    "virustotal.com", "www.virustotal.com",
    "mitre.org", "attack.mitre.org", "cve.mitre.org",
    "nist.gov", "nvd.nist.gov",
    "abuse.ch", "bazaar.abuse.ch", "urlhaus.abuse.ch", "threatfox.abuse.ch",
})
FP_DOMAIN_SUFFIXES = frozenset({
    ".local", ".service", ".socket", ".timer", ".target",
    ".mount", ".slice", ".scope", ".conf", ".cfg", ".ini", ".log", ".txt",
})
FP_IPS = frozenset({"0.0.0.0", "127.0.0.1", "255.255.255.255"})
FP_HASHES = frozenset({
    "0" * 32, "0" * 40, "0" * 64,
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
})

# ── Data structures ───────────────────────────────────────────────────────────
@dataclass
class ExtractedIOC:
    ioc_type: str
    value: str
    confidence: int = 70
    context: str = ""
    extraction_method: str = "regex"

@dataclass
class ExtractionResult:
    iocs: list[ExtractedIOC] = field(default_factory=list)
    raw_text_length: int = 0
    refanged: bool = False


def _snippet(text: str, match: re.Match, window: int = 80) -> str:
    start = max(0, match.start() - window)
    end = min(len(text), match.end() + window)
    return text[start:end].replace("\n", " ").strip()


def extract_iocs(text: str, *, refang: bool = True) -> ExtractionResult:
    """Extract all IOCs from text using regex patterns."""
    if not text:
        return ExtractionResult()
    original_length = len(text)
    seen: set[tuple[str, str]] = set()
    iocs: list[ExtractedIOC] = []

    def _add(t: str, v: str, m: re.Match, c: int = 70) -> None:
        key = (t, v.lower())
        if key not in seen:
            seen.add(key)
            iocs.append(ExtractedIOC(ioc_type=t, value=v, confidence=c, context=_snippet(text, m)))

    for m in _SHA256_RE.finditer(text):
        v = m.group().lower()
        if v not in FP_HASHES:
            _add("sha256", v, m, 90)
    for m in _SHA1_RE.finditer(text):
        v = m.group().lower()
        if v not in FP_HASHES and not any(v in i.value for i in iocs if i.ioc_type == "sha256"):
            _add("sha1", v, m, 85)
    for m in _MD5_RE.finditer(text):
        v = m.group().lower()
        if v not in FP_HASHES:
            if not any(v in i.value for i in iocs if i.ioc_type in ("sha1", "sha256")):
                _add("md5", v, m, 80)
    for m in _URL_RE.finditer(text):
        _add("url", m.group().rstrip(".,;:!?)"), m, 85)
    for m in _IPV4_RE.finditer(text):
        v = m.group()
        if v not in FP_IPS and not v.startswith(("10.", "192.168.", "172.16.", "172.17.")):
            _add("ipv4", v, m, 75)
    for m in _IPV6_RE.finditer(text):
        v = m.group()
        if v != "::" and not v.startswith(("fe80:", "::1")):
            _add("ipv6", v, m, 70)
    for m in _DOMAIN_RE.finditer(text):
        v = m.group().lower()
        if v in FP_DOMAINS or len(v) <= 4:
            continue
        if any(v.endswith(sfx) for sfx in FP_DOMAIN_SUFFIXES):
            continue
        if any(v in i.value for i in iocs if i.ioc_type in ("url", "email")):
            continue
        _add("domain", v, m, 65)
    for m in _EMAIL_RE.finditer(text):
        _add("email", m.group().lower(), m, 70)
    for m in _CVE_RE.finditer(text):
        _add("cve", m.group().upper(), m, 95)
    for m in _ATTACK_RE.finditer(text):
        _add("attack_technique", m.group(), m, 90)

    logger.info("Regex extracted %d IOCs from %d chars", len(iocs), original_length)
    return ExtractionResult(iocs=iocs, raw_text_length=original_length, refanged=refang)

