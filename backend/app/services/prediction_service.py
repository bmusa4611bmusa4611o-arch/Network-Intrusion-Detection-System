from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from backend.app.models.alert import AlertSeverity
from backend.app.models.connection import Connection
from backend.app.schemas.ml_bridge import PredictionRequest, PredictionResponse
from backend.app.services.alerting_service import AlertingService


@dataclass(frozen=True)
class Prediction:
    label: str
    confidence: float
    severity: AlertSeverity
    summary: str


class HeuristicFlowClassifier:
    """Replaceable baseline classifier for normalized flow features."""

    def predict(self, features: dict[str, Any]) -> Prediction:
        packet_count = int(features.get("total_packets", 0) or 0)
        forward = int(features.get("forward_packets", 0) or 0)
        backward = int(features.get("backward_packets", 0) or 0)
        packet_size = float(features.get("packet_size", 0) or 0)
        duration = float(features.get("duration", 0) or 0)
        destination_ports = int(features.get("unique_destination_ports", 0) or 0)
        syn_packets = int(features.get("syn_packets", 0) or 0)
        protocol = str(features.get("protocol", "")).upper()
        packet_rate = packet_count / max(duration, 0.001)
        forward_ratio = forward / max(forward + backward, 1)

        if destination_ports >= 10 and (syn_packets >= 3 or protocol == "TCP"):
            severity = AlertSeverity.critical if destination_ports >= 50 else AlertSeverity.high
            return Prediction(
                "malicious",
                min(0.99, 0.90 + min(destination_ports, 90) / 1000),
                severity,
                f"Possible TCP port scan across {destination_ports} destination ports.",
            )
        if (
            packet_count >= 100
            and packet_rate >= 50
            and forward_ratio >= 0.9
            and (packet_size == 0 or packet_size <= 200)
            and (syn_packets >= 10 or protocol == "TCP")
        ):
            severity = AlertSeverity.critical if packet_rate >= 500 else AlertSeverity.high
            return Prediction(
                "malicious",
                min(0.99, 0.90 + min(packet_rate, 90) / 1000),
                severity,
                f"Possible TCP SYN flood: {packet_rate:.1f} packets/second with "
                f"{forward_ratio:.0%} forward traffic.",
            )
        return Prediction(
            "benign",
            0.90,
            AlertSeverity.low,
            "No configured baseline flow heuristic was triggered.",
        )


class PredictionService:
    def __init__(
        self,
        db: Session,
        classifier: HeuristicFlowClassifier | None = None,
        alerting_service: AlertingService | None = None,
    ):
        self.db = db
        self.classifier = classifier or HeuristicFlowClassifier()
        self.alerting_service = alerting_service or AlertingService(db)

    def predict(self, request: PredictionRequest) -> PredictionResponse:
        connection = None
        if request.connection_id is not None:
            connection = self.db.get(Connection, request.connection_id)
            if connection is None:
                raise LookupError(f"Connection {request.connection_id} not found")

        features = dict(request.features)
        explicit = request.model_dump(
            exclude={"connection_id", "features", "auto_alert"},
            exclude_none=True,
        )
        features.update(explicit)
        if connection is not None:
            features.setdefault("protocol", connection.protocol)
            features.setdefault("total_packets", connection.total_packets or connection.packet_count)
            features.setdefault("forward_packets", connection.forward_packets)
            features.setdefault("backward_packets", connection.backward_packets)
            features.setdefault(
                "packet_size",
                connection.byte_count / max(connection.total_packets or connection.packet_count, 1),
            )
            if "duration" not in features:
                first_seen = connection.first_seen_timestamp or connection.started_at
                last_seen = connection.last_seen_timestamp or connection.ended_at or first_seen
                features["duration"] = max(
                    0.0, (_as_utc(last_seen) - _as_utc(first_seen)).total_seconds()
                )
            features.setdefault("source_ip", connection.source_ip)
            features.setdefault("destination_ip", connection.destination_ip)
            features.setdefault("source_port", connection.source_port)
            features.setdefault("destination_port", connection.destination_port)

        prediction = self.classifier.predict(features)
        alert_id = None
        if prediction.label == "malicious" and request.auto_alert:
            alert = self.alerting_service.create_prediction_alert(
                connection_id=request.connection_id,
                severity=prediction.severity,
                summary=prediction.summary,
                source_ip=features.get("source_ip"),
                destination_ip=features.get("destination_ip"),
                source_port=features.get("source_port"),
                destination_port=features.get("destination_port"),
                detection_metadata={
                    "classifier": "heuristic-v1",
                    "label": prediction.label,
                    "confidence": prediction.confidence,
                    "features": features,
                },
            )
            alert_id = alert.alert_id

        return PredictionResponse(
            label=prediction.label,
            confidence=prediction.confidence,
            severity=prediction.severity,
            summary=prediction.summary,
            auto_alert=request.auto_alert,
            alert_id=alert_id,
        )


def _as_utc(value: datetime) -> datetime:
    from datetime import timezone

    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
