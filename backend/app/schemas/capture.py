from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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


class CaptureStartRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=128)
    simulate: bool = False

    @field_validator("interface")
    @classmethod
    def normalize_interface(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("interface must not be blank")
        return value


class CaptureStopRequest(BaseModel):
    session_id: int | None = Field(default=None, ge=1)
    interface: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("interface")
    @classmethod
    def normalize_interface(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("interface must not be blank")
        return value

    @model_validator(mode="after")
    def require_session_selector(self):
        if self.session_id is None and self.interface is None:
            raise ValueError("provide session_id or interface")
        return self


class CaptureSessionRead(BaseModel):
    id: int
    interface: str
    simulate: bool
    fallback_reason: str | None
    error_message: str | None
    status: CaptureStatus
    started_at: datetime
    stopped_at: datetime | None
    packets_captured: int
    packets_dropped: int

    model_config = ConfigDict(from_attributes=True)

    @field_validator("started_at", "stopped_at")
    @classmethod
    def normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return normalize_utc(value) if value is not None else None


class CaptureSessionStatus(BaseModel):
    session: CaptureSessionRead
    elapsed_seconds: float


class CaptureStatusResponse(BaseModel):
    sessions: list[CaptureSessionStatus]
