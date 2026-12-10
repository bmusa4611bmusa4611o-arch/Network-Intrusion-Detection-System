from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.capture import Capture
from backend.app.models.connection import Connection
from backend.app.schemas.connection import ConnectionCreate, ConnectionRead

router = APIRouter()


@router.post("", response_model=ConnectionRead, status_code=status.HTTP_201_CREATED)
def create_connection(payload: ConnectionCreate, db: Session = Depends(get_db)):
    if payload.capture_id is not None and db.get(Capture, payload.capture_id) is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    values = payload.model_dump(exclude_unset=True)
    values["total_packets"] = payload.packet_count
    connection = Connection(**values)
    db.add(connection)
    db.commit()
    db.refresh(connection)
    return connection


@router.get("", response_model=list[ConnectionRead])
def list_connections(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    return db.scalars(
        select(Connection).order_by(Connection.started_at.desc()).limit(limit).offset(offset)
    ).all()


@router.get("/{connection_id}", response_model=ConnectionRead)
def get_connection(connection_id: int, db: Session = Depends(get_db)):
    connection = db.get(Connection, connection_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="Connection not found")
    return connection
