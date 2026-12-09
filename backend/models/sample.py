"""Central sample registry — every sample seen across all pipelines lives here."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.models.base import Base


class Sample(Base):
    """One row per unique sample (deduplicated by SHA-256).

    pipeline_source tags where this sample first came from:
        'threatdesk'   — discovered / downloaded by ThreatDesk
        'androai'      — imported from AndroAI's ledger
        'vt_downloader'— downloaded via VT downloader pipeline
        'manual'       — manually submitted
        'crawler'      — discovered by the crawler pipeline
    """
    __tablename__ = "samples"
    __table_args__ = (UniqueConstraint("sha256", name="uq_samples_sha256"),)

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    # Hashes
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sha1: Mapped[str | None] = mapped_column(String(40))
    md5: Mapped[str | None] = mapped_column(String(32))

    # File metadata
    file_name: Mapped[str | None] = mapped_column(String(512))
    file_size: Mapped[int | None] = mapped_column(Integer)
    file_type: Mapped[str | None] = mapped_column(String(255))
    architecture: Mapped[str | None] = mapped_column(String(64))

    # Classification
    family: Mapped[str | None] = mapped_column(String(255), index=True)
    verdict: Mapped[str | None] = mapped_column(String(64), index=True)
    # e.g. Malicious / Suspicious / Clean / Unknown
    risk_score: Mapped[int | None] = mapped_column(Integer)

    # Where ThreatDesk stored the sample file on disk
    local_path: Mapped[str | None] = mapped_column(Text)

    # Pipeline provenance
    pipeline_source: Mapped[str | None] = mapped_column(String(128), index=True)
    # e.g. blog URL, hunt job ID, VT search query
    source_reference: Mapped[str | None] = mapped_column(Text)

    # VT metadata (denormalised for fast access)
    vt_detection_count: Mapped[int | None] = mapped_column(Integer)
    vt_total_engines: Mapped[int | None] = mapped_column(Integer)
    vt_popular_threat_name: Mapped[str | None] = mapped_column(String(255))
    vt_first_submission: Mapped[str | None] = mapped_column(String(64))

    # Timestamps
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<Sample sha256={self.sha256[:12]}… family={self.family} verdict={self.verdict}>"
