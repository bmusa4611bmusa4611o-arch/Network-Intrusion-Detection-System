from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.core.database import Base


class Packet(Base):
    __tablename__ = "packets"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("captures.id"), index=True)
    capture_session_id: Mapped[int | None] = mapped_column(
        ForeignKey("capture_sessions.id"), index=True
    )
    connection_id: Mapped[int | None] = mapped_column(ForeignKey("connections.id"), index=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str] = mapped_column(String(45), index=True)
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(32), index=True)
    length_bytes: Mapped[int] = mapped_column(Integer)
    ttl: Mapped[int | None] = mapped_column(Integer)
    tcp_flags: Mapped[str | None] = mapped_column(String(32))
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )

    capture = relationship("Capture", back_populates="packets")
    capture_session = relationship("CaptureSession", back_populates="packets")
    connection = relationship("Connection")
