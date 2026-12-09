"""Defanging normalization — refang defanged indicators, track originals.

Threat intelligence blogs use defanged indicators to prevent accidental clicks:
    hxxp://evil[.]com  →  http://evil.com
    192[.]168[.]1[.]1  →  192.168.1.1
    domain(.)com       →  domain.com

This module handles all common defanging patterns and preserves the original
form for evidence. Uses ioc_fanger as the core engine plus custom patterns.
"""
from __future__ import annotations

import re
import logging

import ioc_fanger

logger = logging.getLogger(__name__)

# Additional patterns ioc_fanger may not cover
_EXTRA_PATTERNS: list[tuple[re.Pattern, str]] = [
    # hxxps, hXXp variants
    (re.compile(r"\b(hXXps?://)", re.IGNORECASE), lambda m: m.group(1).lower().replace("xx", "tt")),
    # meow:// → http:// (seen in some blogs)
    (re.compile(r"\bmeow://", re.IGNORECASE), "http://"),
    # [at] → @
    (re.compile(r"\[at\]", re.IGNORECASE), "@"),
    # {.} → .
    (re.compile(r"\{\.}", re.IGNORECASE), "."),
    # (dot) → .
    (re.compile(r"\(dot\)", re.IGNORECASE), "."),
    # [dot] → .  (backup if ioc_fanger misses it)
    (re.compile(r"\[dot\]", re.IGNORECASE), "."),
]


def refang(text: str) -> str:
    """Refang all defanged indicators in text.

    Returns the refanged version. Apply this before regex extraction.
    """
    if not text:
        return text

    # Primary: use ioc_fanger (handles hxxp, [.], [:], etc.)
    result = ioc_fanger.fang(text)

    # Secondary: apply extra patterns ioc_fanger may not handle
    for pattern, replacement in _EXTRA_PATTERNS:
        if callable(replacement):
            result = pattern.sub(replacement, result)
        else:
            result = pattern.sub(replacement, result)

    return result


def find_defanged_indicators(text: str) -> list[dict[str, str]]:
    """Find all defanged indicators and return both original and refanged forms.

    Returns a list of dicts: [{"original": "hxxp://evil[.]com", "refanged": "http://evil.com"}, ...]
    """
    results: list[dict[str, str]] = []
    if not text:
        return results

    # Common defanging patterns to search for
    defang_patterns = [
        # hxxp / hXXp URLs
        re.compile(
            r"hxxps?://[^\s<>\"'\)\]\}]{3,}",
            re.IGNORECASE,
        ),
        # Domains/IPs with [.] or (.) or {.}
        re.compile(
            r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
            r"(?:\[\.\]|\(\.\)|\{\.})){1,}"
            r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?",
        ),
        # IPs with [.] notation
        re.compile(
            r"\d{1,3}\[\.\]\d{1,3}\[\.\]\d{1,3}\[\.\]\d{1,3}"
        ),
    ]

    seen: set[str] = set()
    for pattern in defang_patterns:
        for match in pattern.finditer(text):
            original = match.group()
            if original in seen:
                continue
            seen.add(original)
            refanged = refang(original)
            if refanged != original:
                results.append({"original": original, "refanged": refanged})

    return results
