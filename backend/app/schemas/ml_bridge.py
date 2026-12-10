from typing import Any
import ipaddress

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_label: str = Field(min_length=1, max_length=100)
    confidence: float = Field(ge=0.0, le=1.0)
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    protocol: str | None = Field(default=None, max_length=32)
    capture_id: int | None = Field(default=None, ge=1)
    connection_id: int | None = Field(default=None, ge=1)
    features: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value))


class AnalysisResponse(BaseModel):
    is_threat: bool
    confidence_threshold: float
    alert_id: int | None = None
