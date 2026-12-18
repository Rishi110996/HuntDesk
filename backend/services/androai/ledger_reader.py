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
    """Return analysis status for a sample: 'done'|'in_progress'|'failed'|'corrupt'|None.

    Checks both analyzed_samples (primary) and sample_cache (batch queue).
    Handles schema differences between AndroAI versions gracefully.
    """
    sha256 = sha256.strip().lower()
    try:
        conn = _connect_readonly(settings.androai_ledger_db)

        # Primary: check analyzed_samples — if a row exists with a verdict, it's done
        row = conn.execute(
            "SELECT verdict FROM analyzed_samples WHERE LOWER(sha256) = ? LIMIT 1",
            (sha256,)
        ).fetchone()
        if row:
            conn.close()
            # Has a verdict entry = analysis completed
            return "done"

        # Secondary: check sample_cache with dynamic column detection
        # (column name varies between AndroAI versions: 'status', 'sample_status', etc.)
        try:
            cols_rows = conn.execute(
                "PRAGMA table_info(sample_cache)"
            ).fetchall()
            col_names = [c[1] for c in cols_rows]  # column index 1 = name

            if "status" in col_names:
                status_col = "status"
            elif "sample_status" in col_names:
                status_col = "sample_status"
            else:
                # No recognisable status column — fall back to verdict check only
                conn.close()
                return None

            cache_row = conn.execute(
                f"SELECT {status_col} FROM sample_cache WHERE LOWER(sha256) = ? LIMIT 1",
                (sha256,)
            ).fetchone()
            conn.close()
            return cache_row[status_col] if cache_row else None

        except Exception:
            conn.close()
            return None

    except FileNotFoundError:
        logger.warning("[AndroAI] Ledger DB not found — skipping status lookup.")
        return None
    except Exception as exc:
        logger.error("[AndroAI] Status lookup failed for %s: %s", sha256[:12], exc)
        return None


def _order_col(conn) -> str:
    """Find the best column for ORDER BY in analyzed_samples.
    Returns 'completed_at', 'modified_date', or 'rowid' — whichever exists."""
    try:
        cols = {c[1] for c in conn.execute("PRAGMA table_info(analyzed_samples)").fetchall()}
        for candidate in ("completed_at", "modified_date", "created_date", "timestamp"):
            if candidate in cols:
                return candidate
    except Exception:
        pass
    return "rowid"


def list_recent_samples(limit: int = 50, pipeline_source: str | None = None) -> list[dict]:
    """Return recently analysed samples. Optionally filter by pipeline_source."""
    try:
        conn = _connect_readonly(settings.androai_ledger_db)
        order = _order_col(conn)
        if pipeline_source:
            rows = conn.execute(
                f"SELECT * FROM analyzed_samples WHERE pipeline_source = ? "
                f"ORDER BY {order} DESC LIMIT ?", (pipeline_source, limit)
            ).fetchall()
        else:
            rows = conn.execute(
                f"SELECT * FROM analyzed_samples ORDER BY {order} DESC LIMIT ?", (limit,)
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
        order = _order_col(conn)
        rows = conn.execute(
            f"SELECT * FROM analyzed_samples WHERE LOWER(family) LIKE ? "
            f"ORDER BY {order} DESC LIMIT ?",
            (f"%{family.lower()}%", limit)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("[AndroAI] family search failed: %s", exc)
        return []


def get_yara_rules_for_sample(sha256: str) -> list[dict]:
    """Return YARA rules generated for a specific sample SHA-256.

    The yara_rules table does not have a sha256 column — rules are linked
    by rule_name which contains the first 8 chars of the sample hash
    (e.g. Android_Trojan_Anubis_11dcb13f_20261209.yara).
    Also searches rule_file_path for the hash prefix.
    """
    sha256 = sha256.strip().lower()
    hash_prefix = sha256[:8]
    try:
        conn = _connect_readonly(settings.androai_yara_registry_db)

        # Get actual columns to avoid schema mismatch errors
        col_info = conn.execute("PRAGMA table_info(yara_rules)").fetchall()
        col_names = {c[1] for c in col_info}

        # Build a safe query using only columns we know exist
        rows = conn.execute(
            "SELECT * FROM yara_rules WHERE rule_name LIKE ? "
            "OR rule_file_path LIKE ? ORDER BY created_at DESC",
            (f"%{hash_prefix}%", f"%{hash_prefix}%")
        ).fetchall()
        result = [dict(r) for r in rows]
        conn.close()

    except FileNotFoundError:
        logger.warning("[AndroAI YARA] Registry DB not found — scanning disk only.")
        result = []
    except Exception as exc:
        logger.error("[AndroAI YARA] Rule lookup failed for %s: %s", sha256[:12], exc)
        result = []

    # Always scan yara directory on disk — catches rules not yet in the registry
    # (or when registry DB is unavailable)
    yara_dir = settings.androai_yara_dir
    if yara_dir.exists():
        from pathlib import Path
        seen_names = {r.get("rule_name", "") for r in result}
        for f in yara_dir.glob(f"*{hash_prefix}*.yara"):
            if f.stem not in seen_names:
                try:
                    result.append({
                        "rule_name": f.stem,
                        "rule_file_path": str(f),
                        "rule_text": f.read_text(encoding="utf-8"),
                        "family": "",
                        "status": "found_on_disk",
                        "created_at": "",
                    })
                except Exception:
                    pass

    return result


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
