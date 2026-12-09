"""Analysis results — one row per analysis run of a sample.

A sample may be analysed multiple times (re-analysis, different pipelines).
Each run gets its own row here, linked to the sample by sha256.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.models.base import Base


class Analysis(Base):
    """Stores the result of one analysis run (from AndroAI or any future analyser)."""
    __tablename__ = "analysis_results"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    # Links back to Sample.sha256 (not a FK — AndroAI samples may not be in our DB yet)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Which analyser produced this result
    analyser: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    # e.g. 'androai', 'hybrid_analysis', 'manual'

    # Pipeline that triggered this analysis
    pipeline_source: Mapped[str | None] = mapped_column(String(128), index=True)

    # Result fields
    verdict: Mapped[str | None] = mapped_column(String(64), index=True)
    # Malicious / Suspicious / Clean / Error
    risk_score: Mapped[int | None] = mapped_column(Integer)
    family: Mapped[str | None] = mapped_column(String(255), index=True)
    summary: Mapped[str | None] = mapped_column(Text)

    # Raw JSON report stored as text (for full detail retrieval)
    report_json: Mapped[str | None] = mapped_column(Text)

    # Path to the full report file on disk (if applicable)
    report_file_path: Mapped[str | None] = mapped_column(Text)

    # Where the generated rules ended up
    yara_rule_path: Mapped[str | None] = mapped_column(Text)
    snort_rule_path: Mapped[str | None] = mapped_column(Text)

    # Status of this analysis run
    status: Mapped[str] = mapped_column(String(64), default="pending", index=True)
    # pending / running / done / failed / error

    # For polling — the external job/process identifier
    external_job_id: Mapped[str | None] = mapped_column(String(255))

    # Timestamps
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return (
            f"<Analysis sha256={self.sha256[:12]}… "
            f"analyser={self.analyser} verdict={self.verdict} status={self.status}>"
        )
