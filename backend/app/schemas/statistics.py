from pydantic import BaseModel


class StatisticsSummary(BaseModel):
    packet_count: int
    connection_count: int
    capture_count: int
    alert_count: int
    alerts_by_status: dict[str, int]
