"""IOC normalizer — merge, deduplicate, and validate extracted IOCs.

Combines IOCs from regex and LLM extraction, deduplicates by normalized value,
validates format correctness, and produces a clean unified list.
"""
from __future__ import annotations
import hashlib
import logging
import re
from backend.services.blog.regex_extractor import ExtractedIOC

logger = logging.getLogger(__name__)

_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)$"
)
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def _validate_hash(value: str, hash_type: str) -> bool:
    expected_len = _HASH_LENGTHS.get(hash_type, 0)
    return len(value) == expected_len and bool(_HEX_RE.match(value))


def _validate_ipv4(value: str) -> bool:
    return bool(_IPV4_RE.match(value))


def _validate_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(value)) and len(value) > 4


def _validate_url(value: str) -> bool:
    return value.startswith(("http://", "https://", "ftp://")) and len(value) > 10


def _validate_ioc(ioc: ExtractedIOC) -> bool:
    """Basic format validation — does the value look right for its type?"""
    v = ioc.value.strip()
    t = ioc.ioc_type
    if not v:
        return False
    if t in _HASH_LENGTHS:
        return _validate_hash(v.lower(), t)
    if t == "ipv4":
        return _validate_ipv4(v)
    if t == "domain":
        return _validate_domain(v.lower())
    if t == "url":
        return _validate_url(v)
    if t == "cve":
        return v.upper().startswith("CVE-") and len(v) >= 9
    if t == "email":
        return "@" in v and "." in v
    # Technical indicators (filepath, mutex, etc.) — accept as-is
    return True


def _normalize_value(value: str, ioc_type: str) -> str:
    """Normalize an IOC value for deduplication."""
    v = value.strip()
    if ioc_type in _HASH_LENGTHS:
        return v.lower()
    if ioc_type in ("domain", "email"):
        return v.lower()
    if ioc_type == "url":
        return v.rstrip("/")
    if ioc_type == "cve":
        return v.upper()
    return v


def normalize_and_deduplicate(
    *ioc_lists: list[ExtractedIOC],
) -> list[ExtractedIOC]:
    """Merge multiple IOC lists, deduplicate, validate, and return clean results.

    When duplicates are found, the one with higher confidence wins.
    Keeps track of both original and normalized values.
    """
    seen: dict[tuple[str, str], ExtractedIOC] = {}

    for ioc_list in ioc_lists:
        for ioc in ioc_list:
            if not _validate_ioc(ioc):
                logger.debug("[Normalizer] Dropping invalid IOC: %s=%s", ioc.ioc_type, ioc.value[:40])
                continue

            normalized = _normalize_value(ioc.value, ioc.ioc_type)
            key = (ioc.ioc_type, normalized)

            existing = seen.get(key)
            if existing is None or ioc.confidence > existing.confidence:
                seen[key] = ExtractedIOC(
                    ioc_type=ioc.ioc_type,
                    value=normalized,
                    confidence=ioc.confidence,
                    context=ioc.context or (existing.context if existing else ""),
                    extraction_method=ioc.extraction_method,
                )

    result = sorted(seen.values(), key=lambda x: (-x.confidence, x.ioc_type, x.value))
    logger.info("[Normalizer] %d unique valid IOCs after dedup", len(result))
    return result
