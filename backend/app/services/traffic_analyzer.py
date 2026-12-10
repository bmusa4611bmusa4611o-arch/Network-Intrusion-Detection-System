from sqlalchemy.orm import Session

from backend.app.schemas.ml_bridge import AnalysisRequest, AnalysisResponse
from backend.app.services.alerting_service import AlertingService


class TrafficAnalyzer:
    MALICIOUS_LABELS = {"malicious", "attack", "intrusion"}

    def __init__(self, db: Session, confidence_threshold: float):
        self.db = db
        self.confidence_threshold = confidence_threshold

    def analyze(self, result: AnalysisRequest) -> AnalysisResponse:
        is_threat = (
            result.model_label.strip().casefold() in self.MALICIOUS_LABELS
            and result.confidence >= self.confidence_threshold
        )
        alert = AlertingService(self.db).create_detection_alert(result) if is_threat else None
        return AnalysisResponse(
            is_threat=is_threat,
            confidence_threshold=self.confidence_threshold,
            alert_id=alert.id if alert is not None else None,
        )
