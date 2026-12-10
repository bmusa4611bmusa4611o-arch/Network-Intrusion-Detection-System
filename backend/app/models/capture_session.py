from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import Boolean, DateTime, Enum as SqlEnum, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.core.database import Base


class CaptureSessionStatus(str, Enum):
    running = "running"
    stopped = "stopped"
    failed = "failed"


class CaptureSession(Base):
    __tablename__ = "capture_sessions"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    interface: Mapped[str] = mapped_column(String(128), index=True)
    simulate: Mapped[bool] = mapped_column(Boolean, default=False)
    fallback_reason: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    status: Mapped[CaptureSessionStatus] = mapped_column(
        SqlEnum(CaptureSessionStatus), default=CaptureSessionStatus.running, index=True
    )
    packets_captured: Mapped[int] = mapped_column(Integer, default=0)
    packets_dropped: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    packets = relationship("Packet", back_populates="capture_session")
    connections = relationship("Connection", back_populates="capture_session")
