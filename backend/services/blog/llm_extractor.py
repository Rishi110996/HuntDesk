"""LLM-assisted IOC extraction — finds indicators regex misses.

Handles: obfuscated C2s, prose-embedded indicators, file paths,
mutexes, registry keys, User-Agent strings, and other technical indicators.

The LLM is given domain expertise based on the research_focus setting
(default: Android malware). The platform is generic — it extracts from
any malware blog — but the LLM knows what to look for in its focus area.

Uses chunking for long articles and deduplicates against already-found IOCs.
"""
from __future__ import annotations
import logging
from backend.core.config import settings
from backend.services.llm.client import llm_json_call
from backend.services.blog.regex_extractor import ExtractedIOC

logger = logging.getLogger(__name__)

_MAX_CHUNK = 10000  # chars per LLM call

# ── Focus-aware system prompts ────────────────────────────────────────────────
# The platform is generic, but the LLM brings domain expertise.

_SYSTEM_PROMPTS: dict[str, str] = {
    "android": (
        "You are a senior Android malware researcher and threat intelligence analyst. "
        "You have deep expertise in Android banking trojans (Anubis, Cerberus, Hydra, "
        "SharkBot, Xenomorph, etc.), spyware, SMS stealers, overlay attacks, "
        "accessibility service abuse, APK/DEX analysis, and Android-specific IOCs. "
        "You understand Android permissions, intents, broadcast receivers, services, "
        "content providers, and how malware abuses them. You also handle general "
        "malware IOC extraction for any platform when needed."
    ),
    "iot_linux": (
        "You are a senior IoT/Linux malware researcher and threat intelligence analyst. "
        "You have deep expertise in IoT botnets (Mirai, Gafgyt, Mozi, etc.), "
        "ELF binaries, cross-architecture payloads (ARM, MIPS, x86), "
        "embedded device exploitation, and Linux-specific IOCs."
    ),
    "generic": (
        "You are a senior threat intelligence analyst specialising in IOC extraction "
        "across all platforms — Windows, Linux, macOS, Android, IoT."
    ),
}

# ── Focus-aware extraction hints ──────────────────────────────────────────────

_FOCUS_HINTS: dict[str, str] = {
    "android": (
        "Pay special attention to Android-specific indicators:\n"
        "- APK package names (e.g. com.malware.banker)\n"
        "- Android permissions abused (e.g. READ_SMS, BIND_ACCESSIBILITY_SERVICE)\n"
        "- Overlay target apps (banking apps, crypto wallets)\n"
        "- C2 panel URLs and Telegram bot tokens/channels used for exfiltration\n"
        "- DexClassLoader, reflection, or dynamic code loading references\n"
        "- Certificate fingerprints or signer information\n"
        "- Play Store or third-party store distribution URLs\n"
        "- Accessibility service abuse patterns\n"
        "- SMS/call interception commands\n"
        "- WebView injection or phishing overlay URLs\n"
    ),
    "iot_linux": (
        "Pay special attention to IoT/Linux-specific indicators:\n"
        "- ELF dropper paths (/tmp/.nix, /var/run/.bot, /dev/shm/)\n"
        "- Telnet/SSH brute-force credential pairs\n"
        "- Architecture-specific binary names (mips, arm, x86)\n"
        "- Exploit payloads targeting specific CVEs in routers/cameras\n"
        "- DDoS attack commands and protocols\n"
    ),
    "generic": "",
}

_PROMPT_TEMPLATE = """\
Extract ALL Indicators of Compromise (IOCs) and technical indicators from the \
following threat report text. Focus on items that simple regex might miss:

- Defanged or obfuscated IPs, domains, URLs
- File paths used by malware
- Mutex names, registry keys, process names
- User-Agent strings, HTTP headers
- Ports, commands, configuration values
- Any IOC described in prose rather than listed explicitly
{focus_hints}
Already-extracted IOCs (SKIP these): {existing}

Return a JSON array of objects:
  {{"type": "<ioc_type>", "value": "<indicator>", "confidence": <1-100>, "context": "<brief description>"}}

Valid types: ipv4, ipv6, domain, url, sha256, sha1, md5, email, \
filepath, mutex, process_name, registry_key, user_agent, \
http_header, port, command, config_value, \
apk_package_name, android_permission, certificate_fingerprint, \
telegram_token, overlay_target

Text to analyze:
---
{text}
---

Return ONLY the JSON array. No markdown fences, no explanation."""


def _chunk_text(text: str, max_size: int = _MAX_CHUNK) -> list[str]:
    """Split text into chunks that fit within the LLM context limit."""
    if len(text) <= max_size:
        return [text]
    chunks: list[str] = []
    for i in range(0, len(text), max_size):
        chunks.append(text[i:i + max_size])
    return chunks


async def extract_iocs_with_llm(
    text: str,
    existing_iocs: list[ExtractedIOC] | None = None,
) -> list[ExtractedIOC]:
    """Use the LLM to extract IOCs that regex missed.

    Args:
        text: Article text to analyse.
        existing_iocs: IOCs already found by regex (will be skipped).

    Returns:
        List of ExtractedIOC objects found by LLM. Confidence is capped at 85.
    """
    existing_values = {ioc.value.lower() for ioc in (existing_iocs or [])}
    existing_display = ", ".join(list(existing_values)[:30])
    if len(existing_values) > 30:
        existing_display += f" ... ({len(existing_values)} total)"

    # Pick focus-aware system prompt and hints
    focus = settings.research_focus
    system_prompt = _SYSTEM_PROMPTS.get(focus, _SYSTEM_PROMPTS["generic"])
    focus_hints = _FOCUS_HINTS.get(focus, "")
    logger.info("[LLM Extract] Using research focus: %s", focus)

    all_iocs: list[ExtractedIOC] = []
    chunks = _chunk_text(text)

    for i, chunk in enumerate(chunks):
        prompt = _PROMPT_TEMPLATE.format(
            existing=existing_display, text=chunk, focus_hints=focus_hints,
        )
        try:
            logger.info("[LLM Extract] Chunk %d/%d (%d chars)", i + 1, len(chunks), len(chunk))
            parsed = await llm_json_call(prompt, system=system_prompt, model="fast")

            if not isinstance(parsed, list):
                logger.warning("[LLM Extract] Non-list response for chunk %d", i + 1)
                continue

            for item in parsed:
                if not isinstance(item, dict):
                    continue
                value = str(item.get("value", "")).strip()
                ioc_type = str(item.get("type", "")).strip().lower()
                if not value or not ioc_type:
                    continue
                if value.lower() in existing_values:
                    continue
                existing_values.add(value.lower())
                all_iocs.append(ExtractedIOC(
                    ioc_type=ioc_type,
                    value=value,
                    confidence=min(int(item.get("confidence", 60)), 85),
                    context=str(item.get("context", "")),
                    extraction_method="llm",
                ))
        except Exception:
            logger.warning("[LLM Extract] Failed on chunk %d", i + 1, exc_info=True)

    logger.info("[LLM Extract] Found %d additional IOCs across %d chunks", len(all_iocs), len(chunks))
    return all_iocs
