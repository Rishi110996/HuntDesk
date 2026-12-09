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
    """Poll AndroAI's ledger until analysis completes or times out."""
    sha256 = sha256.strip().lower()
    elapsed = 0.0
    logger.info("[AndroAI Poll] Waiting for %s (timeout=%ds)", sha256[:16], timeout_secs)
    while elapsed < timeout_secs:
        status = ledger_reader.get_sample_status(sha256)
        if status == "done":
            logger.info("[AndroAI Poll] ✓ %s complete after %.0fs", sha256[:16], elapsed)
            return await fetch_result(sha256)
        if status in ("corrupt", "failed"):
            return AnalysisResult(sha256=sha256, status=status,
                                  error=f"AndroAI status: {status}")
        await asyncio.sleep(poll_interval)
        elapsed += poll_interval
    return AnalysisResult(sha256=sha256, status="timeout",
                          error=f"Timed out after {timeout_secs}s")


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
    """Find YARA rules generated for this sample."""
    rules: list[dict] = []
    db_rules = ledger_reader.get_yara_rules_for_sample(sha256)
    for rule in db_rules:
        fp = rule.get("rule_file_path") or rule.get("file_path")
        text = ledger_reader.read_yara_rule_file(fp) if fp else None
        rules.append({"rule_name": rule.get("rule_name",""), "family": rule.get("family",""),
                       "status": rule.get("status",""), "rule_text": text or rule.get("rule_text",""),
                       "file_path": fp or ""})
    if not rules and settings.androai_yara_dir.exists():
        for f in settings.androai_yara_dir.glob(f"*{sha256[:8]}*.yara"):
            try:
                rules.append({"rule_name": f.stem, "file_path": str(f),
                               "rule_text": f.read_text(encoding="utf-8"),
                               "family": "", "status": "found_on_disk"})
            except Exception:
                pass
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

