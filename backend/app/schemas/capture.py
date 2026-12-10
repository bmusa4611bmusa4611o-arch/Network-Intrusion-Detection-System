from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.schemas.common import normalize_utc


class CaptureStatus(str, Enum):
    pending = "pending"
    running = "running"
    stopped = "stopped"
    failed = "failed"


class CaptureCreate(BaseModel):
    interface: str = Field(min_length=1, max_length=128)
    capture_filter: str | None = Field(default=None, max_length=512)


class CaptureRead(BaseModel):
    id: int
    interface: str
    capture_filter: str | None
    status: CaptureStatus
    started_at: datetime
    ended_at: datetime | None

    model_config = ConfigDict(from_attributes=True)

    @field_validator("started_at", "ended_at")
    @classmethod
    def normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return normalize_utc(value) if value is not None else None
