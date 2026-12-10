from datetime import datetime
from enum import Enum
import ipaddress
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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


class NotificationStatus(str, Enum):
    pending = "pending"
    sent = "sent"
    failed = "failed"


class AlertCreate(BaseModel):
    connection_id: int | None = Field(default=None, ge=1)
    severity: AlertSeverity
    summary: str = Field(min_length=1, max_length=4000)
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    capture_id: int | None = Field(default=None, ge=1)
    detection_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value))

    @field_validator("summary")
    @classmethod
    def normalize_summary(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("summary must not be blank")
        return value


class AlertRead(BaseModel):
    alert_id: int
    id: int
    capture_id: int | None
    connection_id: int | None
    title: str
    description: str
    severity: AlertSeverity
    status: AlertStatus
    timestamp: datetime
    summary: str
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    notification_status: NotificationStatus
    detection_metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("created_at", "updated_at", "timestamp")
    @classmethod
    def normalize_timestamps(cls, value: datetime) -> datetime:
        return normalize_utc(value)


class AlertUpdate(BaseModel):
    status: AlertStatus | None = None
    notification_status: NotificationStatus | None = None

    @model_validator(mode="after")
    def require_update(self):
        if self.status is None and self.notification_status is None:
            raise ValueError("provide status or notification_status")
        return self
