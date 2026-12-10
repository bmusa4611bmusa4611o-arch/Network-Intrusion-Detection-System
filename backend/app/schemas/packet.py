from datetime import datetime, timezone
import ipaddress

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.schemas.common import normalize_utc


class PacketCreate(BaseModel):
    capture_id: int | None = None
    capture_session_id: int | None = Field(default=None, ge=1)
    connection_id: int | None = Field(default=None, ge=1)
    source_ip: str = Field(min_length=2, max_length=45)
    destination_ip: str = Field(min_length=2, max_length=45)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=32)
    length_bytes: int = Field(ge=0)
    ttl: int | None = Field(default=None, ge=0, le=255)
    tcp_flags: str | None = Field(default=None, max_length=32)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, value: datetime) -> datetime:
        return normalize_utc(value)


class PacketRead(PacketCreate):
    id: int

    model_config = ConfigDict(from_attributes=True)
