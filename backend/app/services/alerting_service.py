import logging
from typing import Protocol

from sqlalchemy.orm import Session

from backend.app.models.alert import (
    Alert,
    AlertSeverity,
    AlertStatus,
    NotificationStatus,
)
from backend.app.schemas.alert import AlertCreate
from backend.app.schemas.ml_bridge import AnalysisRequest

logger = logging.getLogger(__name__)


class NotificationDispatcher(Protocol):
    def dispatch(self, alert: Alert) -> NotificationStatus: ...


class StubNotificationDispatcher:
    """Replace with an email/SMS adapter; no external messages are sent here."""

    def dispatch(self, alert: Alert) -> NotificationStatus:
        logger.info("Notification queued by stub dispatcher for alert %s", alert.alert_id)
        return NotificationStatus.pending


class AlertingService:
    def __init__(
        self,
        db: Session,
        dispatcher: NotificationDispatcher | None = None,
    ):
        self.db = db
        self.dispatcher = dispatcher or notification_dispatcher

    def create(self, payload: AlertCreate) -> Alert:
        summary = payload.summary
        alert = Alert(
            connection_id=payload.connection_id,
            capture_id=payload.capture_id,
            severity=payload.severity,
            summary=summary,
            title=summary[:200],
            description=summary,
            source_ip=payload.source_ip,
            destination_ip=payload.destination_ip,
            source_port=payload.source_port,
            destination_port=payload.destination_port,
            status=AlertStatus.open,
            detection_metadata=payload.detection_metadata,
        )
        self.db.add(alert)
        self.db.commit()
        self.db.refresh(alert)
        self._dispatch(alert)
        self.db.refresh(alert)
        return alert

    def create_detection_alert(self, result: AnalysisRequest) -> Alert:
        label = result.model_label.strip()
        summary = (
            f"Upstream model classified traffic as '{label}' "
            f"with confidence {result.confidence:.4f}."
        )
        severity = AlertSeverity.critical if result.confidence >= 0.95 else AlertSeverity.high
        payload = AlertCreate(
            capture_id=result.capture_id,
            connection_id=result.connection_id,
            severity=severity,
            summary=summary,
            source_ip=result.source_ip,
            destination_ip=result.destination_ip,
            detection_metadata={
                "model_label": label,
                "confidence": result.confidence,
                "protocol": result.protocol,
                "features": result.features,
            },
        )
        return self.create(payload)

    def create_prediction_alert(
        self,
        *,
        connection_id: int | None,
        severity: AlertSeverity,
        summary: str,
        source_ip: str | None,
        destination_ip: str | None,
        source_port: int | None,
        destination_port: int | None,
        detection_metadata: dict,
    ) -> Alert:
        return self.create(
            AlertCreate(
                connection_id=connection_id,
                severity=severity,
                summary=summary,
                source_ip=source_ip,
                destination_ip=destination_ip,
                source_port=source_port,
                destination_port=destination_port,
                detection_metadata=detection_metadata,
            )
        )

    def _dispatch(self, alert: Alert) -> None:
        try:
            alert.notification_status = self.dispatcher.dispatch(alert)
        except Exception as exc:
            logger.exception("Notification dispatch failed for alert %s", alert.alert_id)
            alert.notification_status = NotificationStatus.failed
            alert.detection_metadata = {
                **(alert.detection_metadata or {}),
                "notification_error": str(exc),
            }
        self.db.commit()


notification_dispatcher: NotificationDispatcher = StubNotificationDispatcher()
