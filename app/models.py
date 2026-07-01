from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    source: Mapped[str] = mapped_column(String(50), nullable=False)
    vuln_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)

    title: Mapped[str | None] = mapped_column(String(500), nullable=True)

    description_raw: Mapped[str | None] = mapped_column(Text, nullable=True)
    description_ai: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendation_ai: Mapped[str | None] = mapped_column(Text, nullable=True)

    severity: Mapped[str | None] = mapped_column(String(50), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(255), nullable=True)

    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    references: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    affected: Mapped[list | None] = mapped_column(JSONB, nullable=True)

    exploit_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    exploit_references: Mapped[list | None] = mapped_column(JSONB, nullable=True)

    raw_data: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    sent_to_telegram: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    stored_updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    __table_args__ = (
        UniqueConstraint("source", "vuln_id", name="uq_source_vuln_id"),
    )
