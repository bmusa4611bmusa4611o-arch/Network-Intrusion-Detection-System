from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.alert import Alert, AlertStatus
from backend.app.models.capture import Capture
from backend.app.models.capture_session import CaptureSession, CaptureSessionStatus
from backend.app.models.connection import Connection
from backend.app.models.packet import Packet
from backend.app.schemas.statistics import (
    ProtocolStatistic,
    ProtocolStatistics,
    StatisticsOverview,
    StatisticsSummary,
    TalkerStatistic,
    TimelineBucket,
    TimelineResponse,
    TopTalkers,
)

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


@router.get("/overview", response_model=StatisticsOverview)
def get_overview(db: Session = Depends(get_db)):
    alert_counts = db.execute(
        select(Alert.status, func.count(Alert.id)).group_by(Alert.status)
    ).all()
    by_status = {status.value: 0 for status in AlertStatus}
    by_status.update({alert_status.value: count for alert_status, count in alert_counts})
    return StatisticsOverview(
        packet_count=db.scalar(select(func.count(Packet.id))) or 0,
        connection_count=db.scalar(select(func.count(Connection.id))) or 0,
        capture_session_count=db.scalar(select(func.count(CaptureSession.id))) or 0,
        active_capture_sessions=db.scalar(
            select(func.count(CaptureSession.id)).where(
                CaptureSession.status == CaptureSessionStatus.running
            )
        ) or 0,
        alerts_by_status=by_status,
    )


@router.get("/protocols", response_model=ProtocolStatistics)
def get_protocol_statistics(db: Session = Depends(get_db)):
    packet_counts = db.execute(
        select(func.upper(Packet.protocol), func.count(Packet.id)).group_by(
            func.upper(Packet.protocol)
        )
    ).all()
    connection_counts = db.execute(
        select(func.upper(Connection.protocol), func.count(Connection.id)).group_by(
            func.upper(Connection.protocol)
        )
    ).all()
    counts: dict[str, dict[str, int]] = {}
    for protocol, count in packet_counts:
        counts.setdefault(protocol or "OTHER", {"packet_count": 0, "connection_count": 0})[
            "packet_count"
        ] = count
    for protocol, count in connection_counts:
        counts.setdefault(protocol or "OTHER", {"packet_count": 0, "connection_count": 0})[
            "connection_count"
        ] = count
    return ProtocolStatistics(
        protocols=[
            ProtocolStatistic(protocol=protocol, **values)
            for protocol, values in sorted(counts.items())
        ]
    )


@router.get("/top-talkers", response_model=TopTalkers)
def get_top_talkers(
    limit: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db),
):
    sources = db.execute(
        select(
            Packet.source_ip,
            func.count(Packet.id).label("packet_count"),
            func.coalesce(func.sum(Packet.length_bytes), 0).label("byte_count"),
        )
        .group_by(Packet.source_ip)
        .order_by(func.count(Packet.id).desc(), func.sum(Packet.length_bytes).desc())
        .limit(limit)
    ).all()
    destinations = db.execute(
        select(
            Packet.destination_ip,
            func.count(Packet.id).label("packet_count"),
            func.coalesce(func.sum(Packet.length_bytes), 0).label("byte_count"),
        )
        .group_by(Packet.destination_ip)
        .order_by(func.count(Packet.id).desc(), func.sum(Packet.length_bytes).desc())
        .limit(limit)
    ).all()
    return TopTalkers(
        sources=[
            TalkerStatistic(ip=ip, packet_count=count, byte_count=byte_count)
            for ip, count, byte_count in sources
        ],
        destinations=[
            TalkerStatistic(ip=ip, packet_count=count, byte_count=byte_count)
            for ip, count, byte_count in destinations
        ],
    )


@router.get("/timeline", response_model=TimelineResponse)
def get_timeline(
    window_minutes: int = Query(default=60, ge=1, le=10080),
    bucket_minutes: int = Query(default=5, ge=1, le=1440),
    db: Session = Depends(get_db),
):
    if bucket_minutes > window_minutes:
        raise HTTPException(
            status_code=422, detail="bucket_minutes must not exceed window_minutes"
        )
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(minutes=window_minutes)
    bucket_seconds = bucket_minutes * 60
    bucket_count = (window_minutes + bucket_minutes - 1) // bucket_minutes
    counts = [
        {"packet_count": 0, "connection_count": 0}
        for _ in range(bucket_count)
    ]

    packet_rows = db.execute(
        select(Packet.timestamp).where(Packet.timestamp >= window_start)
    ).all()
    for (timestamp,) in packet_rows:
        index = _bucket_index(timestamp, window_start, bucket_seconds, bucket_count)
        if index is not None:
            counts[index]["packet_count"] += 1

    connection_timestamp = func.coalesce(
        Connection.first_seen_timestamp, Connection.started_at
    )
    connection_rows = db.execute(
        select(connection_timestamp).where(connection_timestamp >= window_start)
    ).all()
    for (timestamp,) in connection_rows:
        index = _bucket_index(timestamp, window_start, bucket_seconds, bucket_count)
        if index is not None:
            counts[index]["connection_count"] += 1

    buckets = [
        TimelineBucket(
            timestamp=window_start + timedelta(seconds=index * bucket_seconds),
            **values,
        )
        for index, values in enumerate(counts)
    ]
    return TimelineResponse(
        window_minutes=window_minutes,
        bucket_minutes=bucket_minutes,
        buckets=buckets,
    )


def _bucket_index(
    timestamp: datetime, start: datetime, bucket_seconds: int, bucket_count: int
) -> int | None:
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = timestamp.astimezone(timezone.utc)
    elapsed = (timestamp - start).total_seconds()
    if elapsed < 0:
        return None
    index = int(elapsed // bucket_seconds)
    return min(index, bucket_count - 1) if index < bucket_count else None
