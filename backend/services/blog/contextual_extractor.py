"""Contextual / threat-context extraction via LLM.

Extracts structured intelligence about the threat described in a blog.
The LLM brings domain expertise matching the research_focus setting
(default: Android malware). The ThreatContext schema is generic and
works for any malware type, but includes Android-specific fields when relevant.
"""
from __future__ import annotations
import logging
from dataclasses import dataclass, field
from backend.core.config import settings
from backend.services.llm.client import llm_json_call

logger = logging.getLogger(__name__)

_SYSTEM_PROMPTS: dict[str, str] = {
    "android": (
        "You are a senior Android malware researcher. You have deep expertise in "
        "Android banking trojans, spyware, ransomware, SMS fraud, overlay attacks, "
        "accessibility abuse, APK structure, Dalvik/ART runtime, and the Android "
        "permission model. When analysing reports, you identify Android-specific "
        "attack techniques, abused permissions, targeted banking/crypto apps, "
        "distribution channels, and evasion methods. You also handle general "
        "malware analysis when the report covers non-Android threats."
    ),
    "iot_linux": (
        "You are a senior IoT/Linux malware researcher with expertise in botnets, "
        "ELF analysis, embedded device exploitation, and cross-architecture payloads."
    ),
    "generic": "You are a senior threat intelligence analyst.",
}

_PROMPT = """\
Analyze the following threat report and extract structured threat intelligence.
Return a JSON object with these fields:

- "malware_family": primary family name (e.g. "Anubis", "Mirai", "Cerberus")
- "malware_aliases": list of alternative names
- "malware_type": category ("banking_trojan", "spyware", "ransomware", "botnet", "RAT", "loader", etc.)
- "targeted_platforms": list (e.g. ["Android", "Linux ARM", "Windows"])
- "targeted_devices": list of specific models/types
- "targeted_apps": list of banking/crypto/social apps targeted by overlays (Android-specific)
- "distribution_method": how the malware is distributed (e.g. "phishing SMS", "fake Play Store app", "exploit kit")
- "abused_permissions": list of Android permissions abused (e.g. ["READ_SMS", "BIND_ACCESSIBILITY_SERVICE"])
- "cves_exploited": list of CVE IDs
- "capabilities": list (e.g. ["overlay attack", "SMS interception", "keylogging", "screen recording"])
- "evasion_techniques": list (e.g. ["anti-emulator", "code obfuscation", "dynamic loading", "string encryption"])
- "persistence_mechanisms": list
- "c2_protocol": string (e.g. "HTTP", "TCP raw", "DNS", "Telegram Bot API")
- "c2_infrastructure": list of IPs/domains/Telegram channels used as C2
- "kill_chain_phases": list
- "threat_actor": attribution if mentioned
- "campaign_name": campaign name if mentioned
- "first_seen": date/timeframe if mentioned
- "summary": 2-3 sentence summary of the threat

Only populate fields that are relevant to the report. Leave irrelevant fields empty.
Return ONLY valid JSON. No markdown fences.

Text to analyze:
---
{text}
---"""


@dataclass
class ThreatContext:
    """Generic threat context — works for any malware type.
    Android-specific fields are populated only when relevant.
    """
    malware_family: str = ""
    malware_aliases: list[str] = field(default_factory=list)
    malware_type: str = ""
    targeted_platforms: list[str] = field(default_factory=list)
    targeted_devices: list[str] = field(default_factory=list)
    # Android-specific (populated when relevant, ignored otherwise)
    targeted_apps: list[str] = field(default_factory=list)
    distribution_method: str = ""
    abused_permissions: list[str] = field(default_factory=list)
    evasion_techniques: list[str] = field(default_factory=list)
    # General
    cves_exploited: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    persistence_mechanisms: list[str] = field(default_factory=list)
    c2_protocol: str = ""
    c2_infrastructure: list[str] = field(default_factory=list)
    kill_chain_phases: list[str] = field(default_factory=list)
    threat_actor: str = ""
    campaign_name: str = ""
    first_seen: str = ""
    summary: str = ""

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v}


def _get(d: dict, key: str, default=""):
    """Safe get — returns str for str fields, list for list fields."""
    val = d.get(key, default)
    if isinstance(default, list):
        return val if isinstance(val, list) else []
    return str(val) if val else ""


async def extract_threat_context(text: str) -> ThreatContext:
    """Extract structured threat context from article text via LLM."""
    if not text:
        return ThreatContext()

    focus = settings.research_focus
    system = _SYSTEM_PROMPTS.get(focus, _SYSTEM_PROMPTS["generic"])
    truncated = text[:12000] if len(text) > 12000 else text
    prompt = _PROMPT.format(text=truncated)

    try:
        logger.info("[Context] Extracting context (focus=%s, %d chars)", focus, len(truncated))
        parsed = await llm_json_call(prompt, system=system, model="fast")

        if not isinstance(parsed, dict):
            logger.warning("[Context] LLM returned non-dict: %s", type(parsed))
            return ThreatContext()

        ctx = ThreatContext(
            malware_family=_get(parsed, "malware_family"),
            malware_aliases=_get(parsed, "malware_aliases", []),
            malware_type=_get(parsed, "malware_type"),
            targeted_platforms=_get(parsed, "targeted_platforms", []),
            targeted_devices=_get(parsed, "targeted_devices", []),
            targeted_apps=_get(parsed, "targeted_apps", []),
            distribution_method=_get(parsed, "distribution_method"),
            abused_permissions=_get(parsed, "abused_permissions", []),
            evasion_techniques=_get(parsed, "evasion_techniques", []),
            cves_exploited=_get(parsed, "cves_exploited", []),
            capabilities=_get(parsed, "capabilities", []),
            persistence_mechanisms=_get(parsed, "persistence_mechanisms", []),
            c2_protocol=_get(parsed, "c2_protocol"),
            c2_infrastructure=_get(parsed, "c2_infrastructure", []),
            kill_chain_phases=_get(parsed, "kill_chain_phases", []),
            threat_actor=_get(parsed, "threat_actor"),
            campaign_name=_get(parsed, "campaign_name"),
            first_seen=_get(parsed, "first_seen"),
            summary=_get(parsed, "summary"),
        )
        logger.info("[Context] family=%s type=%s caps=%d perms=%d",
                     ctx.malware_family, ctx.malware_type,
                     len(ctx.capabilities), len(ctx.abused_permissions))
        return ctx
    except Exception:
        logger.warning("[Context] Threat context extraction failed", exc_info=True)
        return ThreatContext()
