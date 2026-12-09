"""AndroAI result fetcher — poll for completion and parse analysis output.

Reads: sample_cache for status, _verdict.json for results,
generated_rules/ for YARA and Suricata rules.
"""
from __future__ import annotations
import asyncio, json, logging
from pathlib import Path
from backend.core.config import settings
from backend.services.androai import ledger_reader
from backend.services.androai.adapter import AnalysisResult

logger = logging.getLogger(__name__)


async def poll_until_complete(
    sha256: str, *, timeout_secs: float = 3600, poll_interval: float = 30,
) -> AnalysisResult:
    """Poll AndroAI's ledger until analysis completes or times out.

    Stops immediately if the AndroAI process has already exited (detected via
    _active set). This prevents infinite loops when AndroAI fails at startup
    (e.g. all LLM keys failed pre-flight check).
    """
    from backend.services.androai.adapter import _active

    sha256 = sha256.strip().lower()
    elapsed = 0.0
    logger.info("[AndroAI Poll] Waiting for %s (timeout=%ds)", sha256[:16], timeout_secs)

    while elapsed < timeout_secs:
        # Check ledger first
        status = ledger_reader.get_sample_status(sha256)
        if status == "done":
            logger.info("[AndroAI Poll] ✓ %s complete after %.0fs", sha256[:16], elapsed)
            return await fetch_result(sha256)
        if status in ("corrupt", "failed"):
            return AnalysisResult(sha256=sha256, status=status,
                                  error=f"AndroAI marked sample as: {status}")

        # If the process already exited (removed from _active) and ledger has
        # no entry yet, the process failed before it could record anything.
        if sha256 not in _active and elapsed > 0:
            # Give it one more ledger check in case of a race condition
            final_status = ledger_reader.get_sample_status(sha256)
            if final_status == "done":
                return await fetch_result(sha256)
            # Process exited without writing to ledger — it failed at startup.
            # Common cause: all LLM API keys failed pre-flight check.
            error_msg = (
                "AndroAI process exited without completing analysis. "
                "Most likely cause: LLM API keys failed pre-flight check "
                "(budget exhausted or authentication error). "
                "Check AndroAI config.json — verify api_key_zllama / llm_api_keys "
                "are valid and have remaining budget. "
                "You can update the keys and resubmit."
            )
            logger.error("[AndroAI Poll] ✗ %s — process exited early: %s",
                         sha256[:16], error_msg)
            return AnalysisResult(sha256=sha256, status="failed", error=error_msg)

        await asyncio.sleep(poll_interval)
        elapsed += poll_interval

    return AnalysisResult(sha256=sha256, status="timeout",
                          error=f"Analysis timed out after {timeout_secs}s")


async def fetch_result(sha256: str) -> AnalysisResult:
    """Fetch the full analysis result for a completed sample."""
    sha256 = sha256.strip().lower()
    result = AnalysisResult(sha256=sha256)

    # 1. Read ledger
    ledger = ledger_reader.get_sample_from_ledger(sha256)
    if not ledger:
        result.status = "not_found"
        result.error = "Not in AndroAI ledger"
        return result
    result.status = "done"
    result.verdict = ledger.get("verdict", "")
    result.risk_score = int(ledger.get("risk_score") or 0)
    result.family = ledger.get("family", "")
    result.report_path = ledger.get("report_path", "")

    # 2. Read verdict JSON
    vj = _find_verdict_json(sha256, ledger.get("report_path", ""))
    if vj:
        result.report_json = vj
        result.summary = vj.get("Summary", "")
        iocs = vj.get("IOCs", [])
        result.iocs = [iocs] if isinstance(iocs, dict) else (iocs or [])

    # 3. YARA rules
    result.yara_rules = _find_yara_rules(sha256)
    # 4. Suricata/Snort rules
    result.snort_rules = _find_snort_rules(sha256)

    logger.info("[AndroAI] %s: verdict=%s score=%d yara=%d snort=%d",
        sha256[:16], result.verdict, result.risk_score,
        len(result.yara_rules), len(result.snort_rules))
    return result


def _find_verdict_json(sha256: str, report_path: str) -> dict | None:
    """Try to find and parse the _verdict.json file for a sample."""
    candidates: list[Path] = []
    if report_path:
        rp = Path(report_path)
        if rp.exists() and rp.is_file():
            candidates.append(rp)
        elif rp.is_dir():
            candidates.extend(rp.glob(f"*{sha256[:8]}*_verdict.json"))
            candidates.extend(rp.glob("*_verdict.json"))
    for base in [settings.reports_dir, settings.androai_base_dir / "samples"]:
        if base.exists():
            candidates.extend(base.rglob(f"*{sha256[:8]}*_verdict.json"))
    for path in candidates:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            continue
    return None


def _find_yara_rules(sha256: str) -> list[dict]:
    """Find YARA rules generated for this sample.

    get_yara_rules_for_sample already searches both the registry DB and
    the yara directory on disk — no need to duplicate that logic here.
    """
    rules: list[dict] = []
    db_rules = ledger_reader.get_yara_rules_for_sample(sha256)
    for rule in db_rules:
        # rule_file_path is the column name in AndroAI's yara_rules table
        fp = rule.get("rule_file_path") or rule.get("file_path") or ""
        # rule_text may already be populated (found_on_disk) or needs reading from file
        rule_text = rule.get("rule_text") or ""
        if not rule_text and fp:
            rule_text = ledger_reader.read_yara_rule_file(fp) or ""
        rules.append({
            "rule_name": rule.get("rule_name", ""),
            "family": rule.get("family", ""),
            "status": rule.get("status", ""),
            "rule_text": rule_text,
            "file_path": fp,
        })
    return rules


def _find_snort_rules(sha256: str) -> list[str]:
    """Find Suricata/Snort rules generated for this sample."""
    rules: list[str] = []
    if not settings.androai_snort_dir.exists():
        return rules
    for f in settings.androai_snort_dir.glob(f"*{sha256[:8]}*.rules"):
        try:
            text = f.read_text(encoding="utf-8").strip()
            if text:
                rules.append(text)
        except Exception:
            pass
    return rules


def get_active_submissions() -> list[str]:
    """Return SHA-256 hashes currently being analysed."""
    from backend.services.androai.adapter import _active
    return list(_active)

