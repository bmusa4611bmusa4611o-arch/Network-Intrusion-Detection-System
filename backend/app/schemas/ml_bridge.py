from typing import Any
import ipaddress

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.app.schemas.alert import AlertSeverity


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


class PredictionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connection_id: int | None = Field(default=None, ge=1)
    protocol: str | None = Field(default=None, min_length=1, max_length=32)
    total_packets: int | None = Field(default=None, ge=0)
    forward_packets: int | None = Field(default=None, ge=0)
    backward_packets: int | None = Field(default=None, ge=0)
    packet_size: float | None = Field(default=None, ge=0)
    duration: float | None = Field(default=None, ge=0)
    unique_destination_ports: int | None = Field(default=None, ge=0)
    syn_packets: int | None = Field(default=None, ge=0)
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    features: dict[str, Any] = Field(default_factory=dict)
    auto_alert: bool = True

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value))

    @model_validator(mode="after")
    def require_flow_input(self):
        if self.connection_id is None and not any(
            value is not None
            for value in (
                self.protocol,
                self.total_packets,
                self.forward_packets,
                self.backward_packets,
                self.packet_size,
                self.duration,
                self.unique_destination_ports,
                self.syn_packets,
            )
        ) and not self.features:
            raise ValueError("provide connection_id or flow features")
        return self


class PredictionResponse(BaseModel):
    label: str
    confidence: float
    severity: AlertSeverity
    summary: str
    auto_alert: bool
    alert_id: int | None = None
