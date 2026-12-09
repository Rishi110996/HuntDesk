"""Detection rules — YARA and Suricata/Snort rules across all pipelines."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.models.base import Base


class Rule(Base):
    """Stores YARA, Suricata/Snort and other detection rules.

    Rules may come from:
      - AndroAI (generated during analysis)
      - ThreatDesk workflows (generated from blog IOCs or hunting)
      - Imported from iotMalwarePipeline or other sources
    """
    __tablename__ = "rules"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    rule_name: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # 'yara' | 'suricata' | 'snort' | 'sigma'

    rule_text: Mapped[str] = mapped_column(Text, nullable=False)

    # What this rule detects
    family: Mapped[str | None] = mapped_column(String(255), index=True)
    category: Mapped[str | None] = mapped_column(String(255))
    # e.g. 'Ransomware', 'Spyware', 'Trojan'

    # Links to the sample that generated this rule (if applicable)
    related_sample_sha256: Mapped[str | None] = mapped_column(
        String(64), index=True
    )
    # Links to the analysis run that produced this rule
    related_analysis_id: Mapped[str | None] = mapped_column(String(36))

    # Where the rule file lives on disk
    file_path: Mapped[str | None] = mapped_column(Text)

    # Lifecycle
    status: Mapped[str] = mapped_column(String(64), default="active", index=True)
    # active / superseded / rejected / pending_review

    # Quality metrics
    fp_count: Mapped[int] = mapped_column(Integer, default=0)
    # False positive hit count from retrohunts

    # Pipeline provenance
    pipeline_source: Mapped[str | None] = mapped_column(String(128), index=True)
    # e.g. 'androai', 'threatdesk', 'manual'

    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<Rule {self.rule_type}:{self.rule_name} family={self.family}>"
