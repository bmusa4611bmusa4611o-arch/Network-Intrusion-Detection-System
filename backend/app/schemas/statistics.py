from pydantic import BaseModel
from datetime import datetime


class StatisticsSummary(BaseModel):
    packet_count: int
    connection_count: int
    capture_count: int
    alert_count: int
    alerts_by_status: dict[str, int]


class StatisticsOverview(BaseModel):
    packet_count: int
    connection_count: int
    capture_session_count: int
    active_capture_sessions: int
    alerts_by_status: dict[str, int]


class ProtocolStatistic(BaseModel):
    protocol: str
    packet_count: int
    connection_count: int


class ProtocolStatistics(BaseModel):
    protocols: list[ProtocolStatistic]


class TalkerStatistic(BaseModel):
    ip: str
    packet_count: int
    byte_count: int


class TopTalkers(BaseModel):
    sources: list[TalkerStatistic]
    destinations: list[TalkerStatistic]


class TimelineBucket(BaseModel):
    timestamp: datetime
    packet_count: int
    connection_count: int


class TimelineResponse(BaseModel):
    window_minutes: int
    bucket_minutes: int
    buckets: list[TimelineBucket]
