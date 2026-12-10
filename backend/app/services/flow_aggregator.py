import logging
import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy.orm import Session, sessionmaker

from backend.app.models.capture_session import CaptureSession
from backend.app.models.connection import Connection
from backend.app.models.packet import Packet

logger = logging.getLogger(__name__)
_STOP = object()


@dataclass(frozen=True)
class PacketEvent:
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int | None
    destination_port: int | None
    protocol: str
    packet_size: int
    ttl: int | None
    tcp_flags: str | None = None


@dataclass
class _Flow:
    origin: tuple[str, int]
    connection_id: int
    first_seen: datetime
    last_seen: datetime
    total_packets: int = 0
    forward_packets: int = 0
    backward_packets: int = 0
    byte_count: int = 0
    status: str = "active"


def _endpoint(ip: str, port: int | None) -> tuple[str, int]:
    return ip, -1 if port is None else port


class FlowAggregator:
    """Consumes packet callbacks off-thread and persists packet/flow batches."""

    def __init__(
        self,
        capture_session_id: int,
        session_factory: Callable[[], Session],
        on_drop: Callable[[int], None],
        get_dropped_count: Callable[[], int],
        idle_timeout_seconds: float = 60.0,
        queue_size: int = 10000,
        batch_size: int = 250,
        batch_window_seconds: float = 0.01,
    ):
        self.capture_session_id = capture_session_id
        self.session_factory = session_factory
        self.on_drop = on_drop
        self.get_dropped_count = get_dropped_count
        self.idle_timeout = timedelta(seconds=idle_timeout_seconds)
        self.batch_size = batch_size
        self.batch_window_seconds = batch_window_seconds
        self._queue: queue.Queue[PacketEvent | object] = queue.Queue(maxsize=queue_size)
        self._flows: dict[tuple[tuple[str, int], tuple[str, int], str], _Flow] = {}
        self._accept_lock = threading.Lock()
        self._accepting = True
        self._worker_error: Exception | None = None
        self._thread = threading.Thread(
            target=self._run, name=f"flow-writer-{capture_session_id}", daemon=True
        )

    def start(self) -> None:
        self._thread.start()

    def submit(self, event: PacketEvent) -> bool:
        with self._accept_lock:
            if not self._accepting or self._worker_error is not None:
                self.on_drop(1)
                return False
            try:
                self._queue.put_nowait(event)
                return True
            except queue.Full:
                self.on_drop(1)
                return False

    def stop(self, timeout: float = 30.0) -> None:
        with self._accept_lock:
            self._accepting = False
        deadline = time.monotonic() + timeout
        while self._thread.is_alive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Flow persistence queue did not drain in time")
            try:
                self._queue.put(_STOP, timeout=min(0.1, remaining))
                break
            except queue.Full:
                continue
        self._thread.join(max(0.0, deadline - time.monotonic()))
        if self._thread.is_alive():
            raise TimeoutError("Flow persistence worker did not stop in time")
        if self._worker_error is not None:
            raise RuntimeError("Flow persistence worker failed") from self._worker_error

    @property
    def error_message(self) -> str | None:
        return str(self._worker_error) if self._worker_error is not None else None

    def _run(self) -> None:
        try:
            stopping = False
            while not stopping:
                try:
                    first = self._queue.get(timeout=0.25)
                except queue.Empty:
                    self._close_idle_flows()
                    continue
                if first is _STOP:
                    break
                batch = [first]
                batch_deadline = time.monotonic() + self.batch_window_seconds
                while len(batch) < self.batch_size:
                    remaining = batch_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        item = self._queue.get(timeout=remaining)
                    except queue.Empty:
                        break
                    if item is _STOP:
                        stopping = True
                        break
                    batch.append(item)
                self._persist(batch)
                self._close_idle_flows()
            self._close_all_flows()
        except Exception as exc:
            self._worker_error = exc
            logger.exception("Capture %s persistence worker failed", self.capture_session_id)

    def _persist(self, events: list[PacketEvent | object]) -> None:
        with self.session_factory() as db:
            capture_session = db.get(CaptureSession, self.capture_session_id)
            if capture_session is None:
                raise RuntimeError(f"Capture session {self.capture_session_id} no longer exists")
            touched: dict[int, Connection] = {}
            for item in events:
                if not isinstance(item, PacketEvent):
                    continue
                event = item
                source = _endpoint(event.source_ip, event.source_port)
                destination = _endpoint(event.destination_ip, event.destination_port)
                low, high = sorted((source, destination))
                key = (low, high, event.protocol)
                flow = self._flows.get(key)
                if (
                    flow is not None
                    and flow.status == "active"
                    and event.timestamp - flow.last_seen >= self.idle_timeout
                ):
                    expired_connection = db.get(Connection, flow.connection_id)
                    if expired_connection is None:
                        raise RuntimeError(f"Connection {flow.connection_id} no longer exists")
                    flow.status = "closed"
                    expired_connection.status = "closed"
                    expired_connection.ended_at = flow.last_seen
                if flow is None or flow.status == "closed":
                    connection = Connection(
                        capture_session_id=self.capture_session_id,
                        source_ip=event.source_ip,
                        destination_ip=event.destination_ip,
                        source_port=event.source_port,
                        destination_port=event.destination_port,
                        protocol=event.protocol,
                        packet_count=0,
                        byte_count=0,
                        total_packets=0,
                        forward_packets=0,
                        backward_packets=0,
                        status="active",
                        started_at=event.timestamp,
                        first_seen_timestamp=event.timestamp,
                        last_seen_timestamp=event.timestamp,
                    )
                    db.add(connection)
                    db.flush()
                    flow = _Flow(
                        origin=source,
                        connection_id=connection.id,
                        first_seen=event.timestamp,
                        last_seen=event.timestamp,
                    )
                    self._flows[key] = flow
                    touched[connection.id] = connection
                else:
                    connection = touched.get(flow.connection_id)
                    if connection is None:
                        connection = db.get(Connection, flow.connection_id)
                    if connection is None:
                        raise RuntimeError(f"Connection {flow.connection_id} no longer exists")
                    touched[flow.connection_id] = connection

                flow.total_packets += 1
                flow.byte_count += event.packet_size
                flow.first_seen = min(flow.first_seen, event.timestamp)
                flow.last_seen = max(flow.last_seen, event.timestamp)
                if source == flow.origin:
                    flow.forward_packets += 1
                else:
                    flow.backward_packets += 1

                connection.packet_count = flow.total_packets
                connection.byte_count = flow.byte_count
                connection.total_packets = flow.total_packets
                connection.forward_packets = flow.forward_packets
                connection.backward_packets = flow.backward_packets
                connection.first_seen_timestamp = flow.first_seen
                connection.last_seen_timestamp = flow.last_seen
                connection.started_at = flow.first_seen
                connection.ended_at = None
                connection.status = "active"
                db.add(
                    Packet(
                        capture_session_id=self.capture_session_id,
                        connection_id=flow.connection_id,
                        source_ip=event.source_ip,
                        destination_ip=event.destination_ip,
                        source_port=event.source_port,
                        destination_port=event.destination_port,
                        protocol=event.protocol,
                        length_bytes=event.packet_size,
                        ttl=event.ttl,
                        tcp_flags=event.tcp_flags,
                        timestamp=event.timestamp,
                    )
                )
                capture_session.packets_captured += 1
            capture_session.packets_dropped = self.get_dropped_count()
            db.commit()

    def _close_idle_flows(self) -> None:
        cutoff = datetime.now(timezone.utc) - self.idle_timeout
        expired_keys = [
            key
            for key, flow in self._flows.items()
            if flow.status == "active" and flow.last_seen <= cutoff
        ]
        self._close_flows(self._flows[key] for key in expired_keys)
        for key in expired_keys:
            self._flows.pop(key, None)

    def _close_all_flows(self) -> None:
        self._close_flows(
            flow for flow in self._flows.values() if flow.status == "active"
        )

    def _close_flows(self, flows) -> None:
        to_close = list(flows)
        if not to_close:
            return
        with self.session_factory() as db:
            for flow in to_close:
                connection = db.get(Connection, flow.connection_id)
                if connection is None:
                    raise RuntimeError(f"Connection {flow.connection_id} no longer exists")
                flow.status = "closed"
                connection.status = "closed"
                connection.ended_at = flow.last_seen
            capture_session = db.get(CaptureSession, self.capture_session_id)
            if capture_session is not None:
                capture_session.packets_dropped = self.get_dropped_count()
            db.commit()

