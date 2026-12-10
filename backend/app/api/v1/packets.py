from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.capture import Capture
from backend.app.models.capture_session import CaptureSession
from backend.app.models.connection import Connection
from backend.app.models.packet import Packet
from backend.app.schemas.packet import PacketCreate, PacketRead

router = APIRouter()


@router.post("", response_model=PacketRead, status_code=status.HTTP_201_CREATED)
def create_packet(payload: PacketCreate, db: Session = Depends(get_db)):
    if payload.capture_id is not None and db.get(Capture, payload.capture_id) is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if (
        payload.capture_session_id is not None
        and db.get(CaptureSession, payload.capture_session_id) is None
    ):
        raise HTTPException(status_code=404, detail="Capture session not found")
    if payload.connection_id is not None and db.get(Connection, payload.connection_id) is None:
        raise HTTPException(status_code=404, detail="Connection not found")
    packet = Packet(**payload.model_dump(exclude_unset=True))
    db.add(packet)
    db.commit()
    db.refresh(packet)
    return packet


@router.get("", response_model=list[PacketRead])
def list_packets(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    return db.scalars(select(Packet).order_by(Packet.timestamp.desc()).limit(limit).offset(offset)).all()


@router.get("/{packet_id}", response_model=PacketRead)
def get_packet(packet_id: int, db: Session = Depends(get_db)):
    packet = db.get(Packet, packet_id)
    if packet is None:
        raise HTTPException(status_code=404, detail="Packet not found")
    return packet
