"""Blog/report ingestion records — tracks every blog ThreatDesk has processed."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.models.base import Base


class BlogReport(Base):
    """One row per ingested blog URL or report.

    Tracks what was fetched, when, and what was extracted from it.
    """
    __tablename__ = "blog_reports"
    __table_args__ = (UniqueConstraint("url", name="uq_blog_reports_url"),)

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str | None] = mapped_column(Text)

    # Extraction status
    status: Mapped[str] = mapped_column(String(64), default="pending", index=True)
    # pending / done / failed / partial

    # Counts of what was extracted
    ioc_count: Mapped[int] = mapped_column(Integer, default=0)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)

    # Identified malware families / campaigns mentioned
    families_mentioned: Mapped[str | None] = mapped_column(Text)
    # JSON list of family names

    # Where the cached extracted text lives on disk
    cached_text_path: Mapped[str | None] = mapped_column(Text)

    # Pipeline that triggered this ingestion
    pipeline_source: Mapped[str | None] = mapped_column(String(128))
    # Related hunt job (if triggered as part of a hunt)
    hunt_job_id: Mapped[str | None] = mapped_column(String(36), index=True)

    error_message: Mapped[str | None] = mapped_column(Text)

    fetched_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<BlogReport url={self.url[:60]}… status={self.status}>"
