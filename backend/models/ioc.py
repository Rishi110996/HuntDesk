"""IOC store — all indicators of compromise with provenance."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.models.base import Base


class IOC(Base):
    """One row per unique (ioc_type, normalized_value) pair.

    ioc_type values:
        ipv4, ipv6, domain, url, md5, sha1, sha256,
        email, cve, attack_technique,
        mutex, registry_key, file_path, user_agent,
        http_header, port, command, config_value
    """
    __tablename__ = "iocs"
    __table_args__ = (
        UniqueConstraint("ioc_type", "normalized_value", name="uq_iocs_type_value"),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    ioc_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Original value as it appeared in the source (may be defanged)
    raw_value: Mapped[str] = mapped_column(Text, nullable=False)
    # Cleaned / normalised value used for deduplication and lookups
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False, index=True)

    # Context — where this IOC was found
    source_type: Mapped[str | None] = mapped_column(String(64))
    # e.g. 'blog', 'vt_behaviour', 'androai_report', 'manual'
    source_ref: Mapped[str | None] = mapped_column(Text)
    # URL, file path, or report ID
    evidence_snippet: Mapped[str | None] = mapped_column(Text)
    # Surrounding text from the source
    extraction_method: Mapped[str | None] = mapped_column(String(64))
    # 'regex', 'llm', 'contextual', 'androai', 'vt'

    # Classification
    confidence: Mapped[int | None] = mapped_column(Integer)
    # 0-100; deterministic regex = 90, LLM-inferred = 60-80
    is_malicious: Mapped[bool | None] = mapped_column()
    # None = unknown, True = confirmed malicious, False = benign/FP

    # Related sample (optional — not all IOCs come from a specific sample)
    related_sample_sha256: Mapped[str | None] = mapped_column(
        String(64), index=True
    )

    # Pipeline provenance
    pipeline_source: Mapped[str | None] = mapped_column(String(128), index=True)

    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<IOC {self.ioc_type}={self.normalized_value[:40]}>"
