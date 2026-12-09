"""ThreatDesk — ZLlama LLM client.

Wraps the OpenAI SDK to call ZLlama (Zscaler's OpenAI-compatible gateway).
Handles guardrail policy errors, JSON parsing, model aliases, token logging.

Usage:
    from backend.services.llm.client import llm_call, llm_json_call

    text = await llm_call("Extract IOCs from: ...", model="fast")
    data = await llm_json_call("Extract IOCs from: ...", model="fast")
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

from openai import AsyncOpenAI, OpenAI

from backend.core.config import settings

logger = logging.getLogger(__name__)

_sync_client = OpenAI(
    api_key=settings.zllama_api_key,
    base_url=settings.zllama_base_url,
    max_retries=0,
)
_async_client = AsyncOpenAI(
    api_key=settings.zllama_api_key,
    base_url=settings.zllama_base_url,
    max_retries=0,
)


def _pick_model(model: str) -> str:
    aliases = {
        "fast": settings.zllama_model_fast,
        "deep": settings.zllama_model_deep,
        "default": settings.zllama_model_default,
    }
    return aliases.get(model, model)


def _is_guardrail_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(m in msg for m in (
        "guardrail", "policy error", "policy violation",
        "violates policy", "content policy", "content_filter",
        "safety system", "blocked by policy",
    ))


def _parse_json_from_text(text: str) -> Any | None:
    """Extract and parse JSON from an LLM response (fenced or raw)."""
    text = (text or "").strip()
    if not text:
        return None
    candidates = [text]
    m = re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL | re.IGNORECASE)
    if m:
        candidates.insert(0, m.group(1).strip())
    for start, end in [
        (text.find("{"), text.rfind("}")),
        (text.find("["), text.rfind("]")),
    ]:
        if start != -1 and end != -1 and end > start:
            candidates.append(text[start:end + 1])
    seen: set[str] = set()
    for candidate in candidates:
        c = candidate.strip()
        if not c or c in seen:
            continue
        seen.add(c)
        try:
            return json.loads(c)
        except Exception:
            continue
    return None


def _build_messages(system: str, user: str, history: list[dict] | None = None) -> list[dict]:
    messages: list[dict] = [{"role": "system", "content": system}]
    if history:
        messages.extend(history)
    messages.append({"role": "user", "content": user})
    return messages


async def llm_call(
    user: str,
    *,
    system: str = "You are a helpful threat intelligence assistant.",
    model: str = "fast",
    history: list[dict] | None = None,
    max_tokens: int = 4096,
) -> str:
    """Async LLM call. Returns the assistant's response as a string."""
    resolved = _pick_model(model)
    messages = _build_messages(system, user, history)

    async def _attempt(metadata: dict | None) -> str:
        kwargs: dict[str, Any] = {
            "model": resolved,
            "messages": messages,
            "max_tokens": max_tokens,
        }
        if metadata:
            kwargs["extra_body"] = {"metadata": metadata}
        resp = await _async_client.chat.completions.create(**kwargs)
        content = resp.choices[0].message.content or ""
        usage = getattr(resp, "usage", None)
        if usage:
            logger.debug(
                "[LLM] model=%s prompt=%s completion=%s",
                resolved,
                getattr(usage, "prompt_tokens", "?"),
                getattr(usage, "completion_tokens", "?"),
            )
        return content

    try:
        return await _attempt(None)
    except Exception as exc:
        if not _is_guardrail_error(exc) or not settings.zllama_disable_guardrails_on_policy_error:
            raise
        logger.warning("[LLM] Guardrail policy error — retrying with guardrails disabled.")
    return await _attempt(settings.zllama_disabled_guardrails_metadata)


async def llm_json_call(
    user: str,
    *,
    system: str = "You are a helpful threat intelligence assistant.",
    model: str = "fast",
    history: list[dict] | None = None,
    max_tokens: int = 4096,
) -> Any | None:
    """Async LLM call with automatic JSON parsing. Returns parsed object or None."""
    sys_prompt = system
    if "json" not in system.lower():
        sys_prompt = system.rstrip() + " Respond ONLY with valid JSON — no prose before or after."
    text = await llm_call(user, system=sys_prompt, model=model, history=history, max_tokens=max_tokens)
    result = _parse_json_from_text(text)
    if result is None:
        logger.warning("[LLM] JSON parse failed. Response snippet: %s", text[:300])
    return result


def llm_call_sync(
    user: str,
    *,
    system: str = "You are a helpful threat intelligence assistant.",
    model: str = "fast",
    max_tokens: int = 4096,
) -> str:
    """Synchronous LLM call for non-async contexts."""
    resolved = _pick_model(model)
    messages = _build_messages(system, user)

    def _attempt(metadata: dict | None) -> str:
        kwargs: dict[str, Any] = {
            "model": resolved,
            "messages": messages,
            "max_tokens": max_tokens,
        }
        if metadata:
            kwargs["extra_body"] = {"metadata": metadata}
        resp = _sync_client.chat.completions.create(**kwargs)
        return resp.choices[0].message.content or ""

    try:
        return _attempt(None)
    except Exception as exc:
        if not _is_guardrail_error(exc) or not settings.zllama_disable_guardrails_on_policy_error:
            raise
        logger.warning("[LLM] Guardrail error (sync) — retrying with guardrails disabled.")
    return _attempt(settings.zllama_disabled_guardrails_metadata)
