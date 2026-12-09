"""AndroAI adapter — submit samples, poll for completion, fetch results.

Flow: submit_sample() → poll_status() → fetch_result()
Only runs on the Ubuntu server where AndroAI is installed.
"""
from __future__ import annotations
import asyncio, json, logging, platform, shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from backend.core.config import settings
from backend.services.androai import ledger_reader

logger = logging.getLogger(__name__)
_active: set[str] = set()

@dataclass
class SubmissionResult:
    sha256: str; ok: bool; staging_dir: str = ""; report_dir: str = ""
    error: str | None = None

@dataclass
class AnalysisResult:
    sha256: str; status: str = "unknown"
    verdict: str = ""; risk_score: int = 0; family: str = ""
    summary: str = ""; iocs: list[dict] = field(default_factory=list)
    yara_rules: list[dict] = field(default_factory=list)
    snort_rules: list[str] = field(default_factory=list)
    report_json: dict[str, Any] = field(default_factory=dict)
    report_path: str = ""; error: str | None = None
    @property
    def is_complete(self) -> bool:
        return self.status in ("done", "corrupt")
    def to_dict(self) -> dict:
        return {"sha256": self.sha256, "status": self.status, "verdict": self.verdict,
                "risk_score": self.risk_score, "family": self.family, "summary": self.summary,
                "iocs": self.iocs, "yara_count": len(self.yara_rules),
                "snort_count": len(self.snort_rules), "error": self.error}

def _available() -> bool:
    return platform.system() == "Linux" and settings.androai_script.exists()

async def submit_sample(
    sample_path: str, *, pipeline_source: str = "threatdesk",
    generate_rules: bool = True, vt_enrich: bool = True,
) -> SubmissionResult:
    """Submit an APK to AndroAI for analysis (non-blocking)."""
    sample = Path(sample_path)
    sha256 = sample.stem if len(sample.stem) == 64 else sample.name
    if not _available():
        return SubmissionResult(sha256=sha256, ok=False, error="AndroAI not available")
    if not sample.exists():
        return SubmissionResult(sha256=sha256, ok=False, error=f"Not found: {sample_path}")
    if len(_active) >= settings.androai_max_concurrent:
        return SubmissionResult(sha256=sha256, ok=False,
            error=f"Max concurrent ({settings.androai_max_concurrent}) reached")
    existing = ledger_reader.get_sample_status(sha256)
    if existing == "done":
        return SubmissionResult(sha256=sha256, ok=True, error="already_analysed")

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    staging = settings.workbench_dir / f"androai_{ts}_{sha256[:8]}"
    staging.mkdir(parents=True, exist_ok=True)
    report_dir = settings.reports_dir / f"androai_{sha256[:16]}"
    report_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(str(sample), str(staging / sample.name))

    python = str(settings.androai_venv / "bin" / "python")
    cmd = [python, str(settings.androai_script), str(staging),
           "--report-dir", str(report_dir), "--pipeline-source", pipeline_source]
    if generate_rules: cmd.append("--generate-rules")
    if vt_enrich: cmd.append("--vt-enrich")

    try:
        _active.add(sha256)
        logger.info("[AndroAI] Submitting %s", sha256[:16])
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            cwd=str(settings.androai_llm_dir))
        asyncio.create_task(_monitor(sha256, proc))
        return SubmissionResult(sha256=sha256, ok=True,
            staging_dir=str(staging), report_dir=str(report_dir))
    except Exception as e:
        _active.discard(sha256)
        return SubmissionResult(sha256=sha256, ok=False, error=str(e))

async def _monitor(sha256: str, proc: asyncio.subprocess.Process) -> None:
    try:
        _, stderr = await proc.communicate()
        if proc.returncode == 0:
            logger.info("[AndroAI] ✓ Done %s", sha256[:16])
        else:
            logger.warning("[AndroAI] ✗ %s exit %d: %s",
                sha256[:16], proc.returncode, (stderr or b"").decode()[:500])
    except Exception as e:
        logger.error("[AndroAI] Monitor error %s: %s", sha256[:16], e)
    finally:
        _active.discard(sha256)
