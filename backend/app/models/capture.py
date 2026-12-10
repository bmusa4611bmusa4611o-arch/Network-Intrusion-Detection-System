from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import DateTime, Enum as SqlEnum, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.core.database import Base


class CaptureStatus(str, Enum):
    pending = "pending"
    running = "running"
    stopped = "stopped"
    failed = "failed"


class Capture(Base):
    __tablename__ = "captures"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    interface: Mapped[str] = mapped_column(String(128))
    capture_filter: Mapped[str | None] = mapped_column(String(512))
    status: Mapped[CaptureStatus] = mapped_column(
        SqlEnum(CaptureStatus), default=CaptureStatus.pending, index=True
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    packets = relationship("Packet", back_populates="capture")
    connections = relationship("Connection", back_populates="capture")
