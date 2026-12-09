"""Hunt jobs — tracks end-to-end threat hunting workflow runs."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.models.base import Base


class HuntJob(Base):
    """One row per hunt or workflow execution.

    A HuntJob is the top-level record for any multi-step operation:
      - 'hunt_family': hunt for a malware family (Anubis, Mirai, etc.)
      - 'process_blog': ingest a blog end-to-end
      - 'investigate_sample': deep-dive on a specific hash
      - 'manual': ad-hoc investigation
    """
    __tablename__ = "hunt_jobs"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    job_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # hunt_family | process_blog | investigate_sample | manual

    # Human-readable description of what was hunted
    description: Mapped[str | None] = mapped_column(Text)

    # Input that triggered this job
    input_query: Mapped[str | None] = mapped_column(Text)
    # e.g. family name, blog URL, hash, search string

    status: Mapped[str] = mapped_column(String(64), default="pending", index=True)
    # pending / running / done / failed / partial

    # Result summary counts
    blogs_processed: Mapped[int] = mapped_column(Integer, default=0)
    iocs_extracted: Mapped[int] = mapped_column(Integer, default=0)
    samples_found: Mapped[int] = mapped_column(Integer, default=0)
    samples_analysed: Mapped[int] = mapped_column(Integer, default=0)
    rules_generated: Mapped[int] = mapped_column(Integer, default=0)

    # Final summary / findings from LLM or workflow
    final_summary: Mapped[str | None] = mapped_column(Text)
    next_steps: Mapped[str | None] = mapped_column(Text)

    # Full workflow state JSON (for resume / debugging)
    workflow_state_json: Mapped[str | None] = mapped_column(Text)

    error_message: Mapped[str | None] = mapped_column(Text)

    started_at: Mapped[datetime | None] = mapped_column(DateTime)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return (
            f"<HuntJob {self.job_type} query={str(self.input_query or '')[:40]} "
            f"status={self.status}>"
        )
