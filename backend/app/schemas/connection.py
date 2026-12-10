from datetime import datetime, timezone
import ipaddress

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.app.schemas.common import normalize_utc


class ConnectionCreate(BaseModel):
    capture_id: int | None = None
    source_ip: str = Field(min_length=2, max_length=45)
    destination_ip: str = Field(min_length=2, max_length=45)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=32)
    packet_count: int = Field(default=0, ge=0)
    byte_count: int = Field(default=0, ge=0)
    state: str | None = Field(default=None, max_length=32)
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    ended_at: datetime | None = None

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @field_validator("started_at", "ended_at")
    @classmethod
    def normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return normalize_utc(value) if value is not None else None

    @model_validator(mode="after")
    def validate_time_range(self):
        if self.ended_at is not None and self.started_at is not None:
            if self.ended_at < self.started_at:
                raise ValueError("ended_at must be greater than or equal to started_at")
        return self


class ConnectionRead(ConnectionCreate):
    id: int
    started_at: datetime
    capture_session_id: int | None = None
    first_seen_timestamp: datetime | None = None
    last_seen_timestamp: datetime | None = None
    total_packets: int
    forward_packets: int
    backward_packets: int
    status: str

    model_config = ConfigDict(from_attributes=True)

    @field_validator("first_seen_timestamp", "last_seen_timestamp")
    @classmethod
    def normalize_flow_timestamps(cls, value: datetime | None) -> datetime | None:
        return normalize_utc(value) if value is not None else None
