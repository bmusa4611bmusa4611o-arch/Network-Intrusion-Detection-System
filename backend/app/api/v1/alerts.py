from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.alert import Alert, AlertSeverity, AlertStatus
from backend.app.models.capture import Capture
from backend.app.models.connection import Connection
from backend.app.schemas.alert import AlertCreate, AlertRead, AlertUpdate
from backend.app.services.alerting_service import AlertingService

router = APIRouter()


@router.post("", response_model=AlertRead, status_code=status.HTTP_201_CREATED)
def create_alert(payload: AlertCreate, db: Session = Depends(get_db)):
    if payload.connection_id is not None and db.get(Connection, payload.connection_id) is None:
        raise HTTPException(status_code=404, detail="Connection not found")
    if payload.capture_id is not None and db.get(Capture, payload.capture_id) is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    return AlertingService(db).create(payload)


@router.get("", response_model=list[AlertRead])
def list_alerts(
    status_filter: AlertStatus | None = Query(default=None, alias="status"),
    severity: AlertSeverity | None = None,
    connection_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = select(Alert)
    if status_filter is not None:
        query = query.where(Alert.status == status_filter)
    if severity is not None:
        query = query.where(Alert.severity == severity)
    if connection_id is not None:
        query = query.where(Alert.connection_id == connection_id)
    return db.scalars(query.order_by(Alert.timestamp.desc(), Alert.alert_id.desc()).limit(limit).offset(offset)).all()


@router.get("/{alert_id}", response_model=AlertRead)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertRead)
def update_alert(alert_id: int, payload: AlertUpdate, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if payload.status is not None:
        alert.status = payload.status
    if payload.notification_status is not None:
        alert.notification_status = payload.notification_status
    db.commit()
    db.refresh(alert)
    return alert
