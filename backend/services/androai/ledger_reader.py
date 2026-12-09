"""AndroAI ledger reader — read-only access to AndroAI's SQLite databases.

ThreatDesk NEVER writes to these databases. It reads them to check if a
sample has already been analysed, retrieve verdicts, and get generated rules.
"""
from __future__ import annotations
import logging
import sqlite3
from pathlib import Path
from typing import Any
from backend.core.config import settings

logger = logging.getLogger(__name__)


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.exists():
        raise FileNotFoundError(f"AndroAI database not found: {db_path}")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def get_sample_from_ledger(sha256: str) -> dict[str, Any] | None:
    """Look up a sample in AndroAI's analyzed_samples table by SHA-256."""
    sha256 = sha256.strip().lower()
    try:
        conn = _connect_readonly(settings.androai_ledger_db)
        row = conn.execute(
            "SELECT * FROM analyzed_samples WHERE LOWER(sha256) = ? LIMIT 1", (sha256,)
        ).fetchone()
        conn.close()
        return _row_to_dict(row)
    except FileNotFoundError:
        logger.warning("[AndroAI] Ledger DB not found — skipping ledger lookup.")
        return None
    except Exception as exc:
        logger.error("[AndroAI] Ledger lookup error for %s: %s", sha256[:12], exc)
        return None


def get_sample_status(sha256: str) -> str | None:
    """Return sample_cache status: 'done'|'in_progress'|'failed'|'corrupt'|None"""
    sha256 = sha256.strip().lower()
    try:
        conn = _connect_readonly(settings.androai_ledger_db)
        row = conn.execute(
            "SELECT status FROM sample_cache WHERE LOWER(sha256) = ? LIMIT 1", (sha256,)
        ).fetchone()
        conn.close()
        return row["status"] if row else None
    except Exception as exc:
        logger.error("[AndroAI] Status lookup failed for %s: %s", sha256[:12], exc)
        return None


def list_recent_samples(limit: int = 50, pipeline_source: str | None = None) -> list[dict]:
    """Return recently analysed samples. Optionally filter by pipeline_source."""
    try:
        conn = _connect_readonly(settings.androai_ledger_db)
        if pipeline_source:
            rows = conn.execute(
                "SELECT * FROM analyzed_samples WHERE pipeline_source = ? "
                "ORDER BY completed_at DESC LIMIT ?", (pipeline_source, limit)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM analyzed_samples ORDER BY completed_at DESC LIMIT ?", (limit,)
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("[AndroAI] list_recent_samples failed: %s", exc)
        return []


def search_ledger_by_family(family: str, limit: int = 100) -> list[dict]:
    """Find all samples matching a malware family name."""
    try:
        conn = _connect_readonly(settings.androai_ledger_db)
        rows = conn.execute(
            "SELECT * FROM analyzed_samples WHERE LOWER(family) LIKE ? "
            "ORDER BY completed_at DESC LIMIT ?",
            (f"%{family.lower()}%", limit)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("[AndroAI] family search failed: %s", exc)
        return []


def get_yara_rules_for_sample(sha256: str) -> list[dict]:
    """Return YARA rules generated for a specific sample SHA-256."""
    sha256 = sha256.strip().lower()
    try:
        conn = _connect_readonly(settings.androai_yara_registry_db)
        rows = conn.execute(
            "SELECT * FROM yara_rules WHERE LOWER(sha256) = ? "
            "OR rule_name LIKE ? ORDER BY created_at DESC",
            (sha256, f"%{sha256[:8]}%")
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("[AndroAI YARA] Rule lookup failed for %s: %s", sha256[:12], exc)
        return []


def get_yara_rules_for_family(family: str, status: str = "approved") -> list[dict]:
    """Return YARA rules for a malware family."""
    try:
        conn = _connect_readonly(settings.androai_yara_registry_db)
        rows = conn.execute(
            "SELECT * FROM yara_rules WHERE LOWER(family) LIKE ? AND status = ? "
            "ORDER BY created_at DESC",
            (f"%{family.lower()}%", status)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("[AndroAI YARA] Family rule lookup failed: %s", exc)
        return []


def get_all_active_yara_rules(limit: int = 500) -> list[dict]:
    """Return all active/approved YARA rules from AndroAI's registry."""
    try:
        conn = _connect_readonly(settings.androai_yara_registry_db)
        rows = conn.execute(
            "SELECT rule_id, rule_name, family, status, file_path, created_at "
            "FROM yara_rules WHERE status IN ('approved','active','draft') "
            "ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("[AndroAI YARA] get_all_active_yara_rules failed: %s", exc)
        return []


def read_yara_rule_file(rule_file_path: str) -> str | None:
    """Read the actual YARA rule text from a file path on disk."""
    path = Path(rule_file_path)
    if not path.exists():
        logger.warning("[AndroAI YARA] Rule file not found: %s", rule_file_path)
        return None
    try:
        return path.read_text(encoding="utf-8")
    except Exception as exc:
        logger.error("[AndroAI YARA] Failed to read %s: %s", rule_file_path, exc)
        return None
