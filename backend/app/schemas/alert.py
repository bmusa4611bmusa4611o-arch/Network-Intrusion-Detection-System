from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.schemas.common import normalize_utc


class AlertSeverity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class AlertStatus(str, Enum):
    open = "open"
    acknowledged = "acknowledged"
    resolved = "resolved"


class AlertRead(BaseModel):
    id: int
    capture_id: int | None
    connection_id: int | None
    title: str
    description: str
    severity: AlertSeverity
    status: AlertStatus
    source_ip: str | None
    destination_ip: str | None
    detection_metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("created_at", "updated_at")
    @classmethod
    def normalize_timestamps(cls, value: datetime) -> datetime:
        return normalize_utc(value)


class AlertUpdate(BaseModel):
    status: AlertStatus = Field(...)
