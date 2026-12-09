"""ThreatDesk — SQLAlchemy database engine and session factory.

Usage:
    from backend.core.database import get_session, init_db

    # Sync context manager
    with get_session() as session:
        session.add(some_model)
        session.commit()

    # At startup — creates all tables
    init_db()
"""
from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from backend.core.config import settings

logger = logging.getLogger(__name__)

# ── Engine ────────────────────────────────────────────────────────────────────
# connect_args: WAL mode allows concurrent reads while ThreatDesk writes.
# check_same_thread=False is required for SQLite with multi-threaded use.
_engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False},
    echo=(settings.app_env == "development"),
)


@event.listens_for(_engine, "connect")
def _set_sqlite_pragmas(dbapi_connection, connection_record):
    """Apply SQLite performance and safety pragmas on every new connection."""
    cursor = dbapi_connection.cursor()
    # WAL mode: readers don't block writers and vice versa
    cursor.execute("PRAGMA journal_mode=WAL;")
    # Foreign key enforcement
    cursor.execute("PRAGMA foreign_keys=ON;")
    # Reasonable cache size (16 MB)
    cursor.execute("PRAGMA cache_size=-16000;")
    # Synchronous=NORMAL balances safety and speed (WAL makes this safe)
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.close()


# ── Session factory ───────────────────────────────────────────────────────────
_SessionFactory = sessionmaker(bind=_engine, autoflush=False, autocommit=False)


@contextmanager
def get_session() -> Generator[Session, None, None]:
    """Provide a transactional SQLAlchemy session.

    Commits on clean exit, rolls back on exception.
    """
    session: Session = _SessionFactory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_engine():
    """Return the shared SQLAlchemy engine (for Alembic migrations etc.)."""
    return _engine


def init_db() -> None:
    """Create all tables defined in the ORM models.

    Import all models before calling this so SQLAlchemy knows about them.
    Safe to call multiple times — only creates tables that don't exist yet.
    """
    # Import models to register them with the metadata
    from backend.models import base  # noqa: F401 — registers Base
    import backend.models.sample      # noqa: F401
    import backend.models.ioc         # noqa: F401
    import backend.models.analysis    # noqa: F401
    import backend.models.rule        # noqa: F401
    import backend.models.blog_report # noqa: F401
    import backend.models.hunt_job    # noqa: F401

    from backend.models.base import Base

    # Ensure the directory exists before SQLite creates the file
    settings.threatdesk_db_path.parent.mkdir(parents=True, exist_ok=True)

    Base.metadata.create_all(bind=_engine)
    logger.info("ThreatDesk database initialised at %s", settings.threatdesk_db_path)
