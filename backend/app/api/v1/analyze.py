from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.database import get_db
from backend.app.models.capture import Capture
from backend.app.models.connection import Connection
from backend.app.schemas.ml_bridge import AnalysisRequest, AnalysisResponse
from backend.app.services.traffic_analyzer import TrafficAnalyzer

router = APIRouter()


@router.post("", response_model=AnalysisResponse)
def analyze_traffic(payload: AnalysisRequest, db: Session = Depends(get_db)):
    if payload.capture_id is not None and db.get(Capture, payload.capture_id) is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if payload.connection_id is not None and db.get(Connection, payload.connection_id) is None:
        raise HTTPException(status_code=404, detail="Connection not found")
    analyzer = TrafficAnalyzer(db, get_settings().alert_confidence_threshold)
    return analyzer.analyze(payload)
