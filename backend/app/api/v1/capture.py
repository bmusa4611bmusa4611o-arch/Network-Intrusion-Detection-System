from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.capture import Capture, CaptureStatus
from backend.app.schemas.capture import CaptureCreate, CaptureRead
from backend.app.schemas.capture import (
    CaptureSessionRead,
    CaptureStartRequest,
    CaptureStatusResponse,
    CaptureStopRequest,
)
from backend.app.services.sniffer import CaptureAlreadyRunning, capture_manager

router = APIRouter()
live_router = APIRouter()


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


@live_router.post("/start", response_model=CaptureSessionRead, status_code=status.HTTP_201_CREATED)
def start_live_capture(payload: CaptureStartRequest, db: Session = Depends(get_db)):
    try:
        return capture_manager.start(db, payload.interface, payload.simulate)
    except CaptureAlreadyRunning as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@live_router.post("/stop", response_model=CaptureSessionRead)
def stop_live_capture(
    payload: CaptureStopRequest | None = Body(default=None),
):
    try:
        return capture_manager.stop(
            session_id=payload.session_id if payload is not None else None,
            interface=payload.interface if payload is not None else None,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except CaptureAlreadyRunning as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@live_router.get("/status", response_model=CaptureStatusResponse)
def get_live_capture_status(
    interface: str | None = Query(default=None, min_length=1, max_length=128),
    db: Session = Depends(get_db),
):
    return {"sessions": capture_manager.status(db, interface)}
