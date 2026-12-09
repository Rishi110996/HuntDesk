"""Tests for Phase 1A — config, database, models, and AndroAI ledger reader."""
from __future__ import annotations

import tempfile
import sqlite3
from pathlib import Path


def test_config_loads():
    """Settings object loads without errors."""
    from backend.core.config import settings
    assert settings.app_env in ("development", "production", "test")
    assert isinstance(settings.threatdesk_storage_root, Path)
    assert isinstance(settings.androai_ledger_db, Path)
    assert settings.zllama_base_url.startswith("http")


def test_config_database_url():
    """database_url is a valid SQLite connection string."""
    from backend.core.config import settings
    assert settings.database_url.startswith("sqlite:///")


def test_config_zllama_metadata():
    """ZLlama disabled guardrails metadata has correct shape."""
    from backend.core.config import settings
    meta = settings.zllama_disabled_guardrails_metadata
    assert "guardrails" in meta
    assert meta["guardrails"]["custom-pre-guard"] is False
    assert meta["guardrails"]["custom-post-guard"] is False


def test_database_init_creates_tables():
    """init_db() creates all ORM tables in a temp SQLite file."""
    import backend.core.config as config_module
    from sqlalchemy import create_engine, event, text

    db_path = Path(tempfile.gettempdir()) / "threatdesk_test_tables.sqlite"
    db_path.unlink(missing_ok=True)

    test_engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(test_engine, "connect")
    def _pragmas(conn, _rec):
        conn.execute("PRAGMA foreign_keys=ON;")

    from backend.models.base import Base
    import backend.models.sample      # noqa
    import backend.models.ioc         # noqa
    import backend.models.analysis    # noqa
    import backend.models.rule        # noqa
    import backend.models.blog_report # noqa
    import backend.models.hunt_job    # noqa

    Base.metadata.create_all(bind=test_engine)

    # Verify tables exist
    with test_engine.connect() as conn:
        tables = {row[0] for row in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'")
        ).fetchall()}

    expected = {"samples", "iocs", "analysis_results", "rules", "blog_reports", "hunt_jobs"}
    assert expected.issubset(tables), f"Missing tables: {expected - tables}"

    # Dispose engine to release file lock (important on Windows)
    test_engine.dispose()
    db_path.unlink(missing_ok=True)


def test_androai_ledger_reader_missing_db():
    """ledger_reader returns None gracefully when AndroAI DB doesn't exist."""
    import backend.core.config as config_module
    from pathlib import Path

    original = config_module.settings.androai_ledger_db
    config_module.settings.androai_ledger_db = Path("/nonexistent/path/androai_ledger.sqlite")

    from backend.services.androai.ledger_reader import get_sample_from_ledger
    result = get_sample_from_ledger("aabbcc" * 10 + "aabb")
    assert result is None  # Should not raise, just return None

    config_module.settings.androai_ledger_db = original


def test_androai_ledger_reader_with_mock_db():
    """ledger_reader correctly queries a mock AndroAI-style SQLite database."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "androai_ledger.sqlite"

        # Create a minimal mock AndroAI ledger
        conn = sqlite3.connect(str(db_path))
        conn.execute("""
            CREATE TABLE analyzed_samples (
                sha256 TEXT PRIMARY KEY,
                verdict TEXT,
                risk_score INTEGER,
                family TEXT,
                pipeline_source TEXT,
                completed_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE sample_cache (
                sha256 TEXT PRIMARY KEY,
                status TEXT
            )
        """)
        conn.execute(
            "INSERT INTO analyzed_samples VALUES (?,?,?,?,?,?)",
            ("a" * 64, "Malicious", 85, "Mirai", "vt_downloader", "2026-11-25T10:00:00")
        )
        conn.execute("INSERT INTO sample_cache VALUES (?,?)", ("a" * 64, "done"))
        conn.commit()
        conn.close()

        # Patch the settings to point to our mock DB
        import backend.core.config as config_module
        original = config_module.settings.androai_ledger_db
        config_module.settings.androai_ledger_db = db_path

        from backend.services.androai import ledger_reader
        import importlib
        importlib.reload(ledger_reader)  # reload to pick up patched settings

        result = ledger_reader.get_sample_from_ledger("a" * 64)
        assert result is not None
        assert result["verdict"] == "Malicious"
        assert result["family"] == "Mirai"
        assert result["risk_score"] == 85

        status = ledger_reader.get_sample_status("a" * 64)
        assert status == "done"

        recent = ledger_reader.list_recent_samples(limit=10)
        assert len(recent) == 1

        family_results = ledger_reader.search_ledger_by_family("mirai")
        assert len(family_results) == 1

        config_module.settings.androai_ledger_db = original
