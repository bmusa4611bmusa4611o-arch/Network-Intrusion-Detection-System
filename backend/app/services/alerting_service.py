from sqlalchemy.orm import Session

from backend.app.models.alert import Alert, AlertSeverity
from backend.app.schemas.ml_bridge import AnalysisRequest


class AlertingService:
    def __init__(self, db: Session):
        self.db = db

    def create_detection_alert(self, result: AnalysisRequest) -> Alert:
        label = result.model_label.strip()
        severity = AlertSeverity.critical if result.confidence >= 0.95 else AlertSeverity.high
        alert = Alert(
            capture_id=result.capture_id,
            connection_id=result.connection_id,
            title=f"Detected network threat: {label}",
            description=(
                f"Upstream model classified traffic as '{label}' "
                f"with confidence {result.confidence:.4f}."
            ),
            severity=severity,
            source_ip=result.source_ip,
            destination_ip=result.destination_ip,
            detection_metadata={
                "model_label": label,
                "confidence": result.confidence,
                "protocol": result.protocol,
                "features": result.features,
            },
        )
        self.db.add(alert)
        self.db.commit()
        self.db.refresh(alert)
        return alert
