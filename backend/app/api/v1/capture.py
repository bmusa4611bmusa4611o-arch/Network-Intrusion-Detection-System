from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.capture import Capture, CaptureStatus
from backend.app.schemas.capture import CaptureCreate, CaptureRead

router = APIRouter()


@router.post("", response_model=CaptureRead, status_code=status.HTTP_201_CREATED)
def create_capture(payload: CaptureCreate, db: Session = Depends(get_db)):
    capture = Capture(**payload.model_dump())
    db.add(capture)
    db.commit()
    db.refresh(capture)
    return capture


@router.get("", response_model=list[CaptureRead])
def list_captures(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    return db.scalars(select(Capture).order_by(Capture.started_at.desc()).limit(limit).offset(offset)).all()


@router.get("/{capture_id}", response_model=CaptureRead)
def get_capture(capture_id: int, db: Session = Depends(get_db)):
    capture = db.get(Capture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    return capture


@router.post("/{capture_id}/stop", response_model=CaptureRead)
def stop_capture(capture_id: int, db: Session = Depends(get_db)):
    capture = db.get(Capture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if capture.status in (CaptureStatus.pending, CaptureStatus.running):
        capture.status = CaptureStatus.stopped
        capture.ended_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(capture)
    return capture
