from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.alert import Alert, AlertStatus
from backend.app.models.capture import Capture
from backend.app.models.connection import Connection
from backend.app.models.packet import Packet
from backend.app.schemas.statistics import StatisticsSummary

router = APIRouter()


@router.get("/summary", response_model=StatisticsSummary)
def get_summary(db: Session = Depends(get_db)):
    alert_counts = db.execute(
        select(Alert.status, func.count(Alert.id)).group_by(Alert.status)
    ).all()
    by_status = {status.value: 0 for status in AlertStatus}
    by_status.update({alert_status.value: count for alert_status, count in alert_counts})
    return StatisticsSummary(
        packet_count=db.scalar(select(func.count(Packet.id))) or 0,
        connection_count=db.scalar(select(func.count(Connection.id))) or 0,
        capture_count=db.scalar(select(func.count(Capture.id))) or 0,
        alert_count=db.scalar(select(func.count(Alert.id))) or 0,
        alerts_by_status=by_status,
    )
