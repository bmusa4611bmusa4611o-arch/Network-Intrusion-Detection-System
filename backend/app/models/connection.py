from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.core.database import Base


class Connection(Base):
    __tablename__ = "connections"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("captures.id"), index=True)
    capture_session_id: Mapped[int | None] = mapped_column(
        ForeignKey("capture_sessions.id"), index=True
    )
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str] = mapped_column(String(45), index=True)
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(32), index=True)
    packet_count: Mapped[int] = mapped_column(Integer, default=0)
    byte_count: Mapped[int] = mapped_column(Integer, default=0)
    state: Mapped[str | None] = mapped_column(String(32))
    first_seen_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    total_packets: Mapped[int] = mapped_column(Integer, default=0)
    forward_packets: Mapped[int] = mapped_column(Integer, default=0)
    backward_packets: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    capture = relationship("Capture", back_populates="connections")
    capture_session = relationship("CaptureSession", back_populates="connections")
