import logging
import threading
import time
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.database import SessionLocal
from backend.app.models.capture_session import CaptureSession, CaptureSessionStatus
from backend.app.services.flow_aggregator import FlowAggregator, PacketEvent

logger = logging.getLogger(__name__)


def packet_to_event(packet) -> PacketEvent | None:
    from scapy.layers.inet import IP, ICMP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        source_ip = ip_layer.src
        destination_ip = ip_layer.dst
        ttl = int(ip_layer.ttl)
        protocol_number = int(ip_layer.proto)
    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
        source_ip = ip_layer.src
        destination_ip = ip_layer.dst
        ttl = int(ip_layer.hlim)
        protocol_number = int(ip_layer.nh)
    else:
        return None

    source_port = None
    destination_port = None
    tcp_flags = None
    if packet.haslayer(TCP):
        transport = packet[TCP]
        protocol = "TCP"
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
        tcp_flags = str(transport.flags)
    elif packet.haslayer(UDP):
        transport = packet[UDP]
        protocol = "UDP"
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
    elif packet.haslayer(ICMP) or protocol_number in (1, 58):
        protocol = "ICMP"
    else:
        protocol = "OTHER"

    packet_time = getattr(packet, "time", None)
    timestamp = (
        datetime.fromtimestamp(float(packet_time), tz=timezone.utc)
        if packet_time is not None
        else datetime.now(timezone.utc)
    )
    return PacketEvent(
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
        packet_size=len(packet),
        ttl=ttl,
        tcp_flags=tcp_flags,
    )


def _simulated_packets() -> list[PacketEvent]:
    now = datetime.now(timezone.utc)
    events: list[PacketEvent] = []

    def add(src, dst, sport, dport, protocol, size, flags=None, ttl=64):
        events.append(
            PacketEvent(
                timestamp=now,
                source_ip=src,
                destination_ip=dst,
                source_port=sport,
                destination_port=dport,
                protocol=protocol,
                packet_size=size,
                ttl=ttl,
                tcp_flags=flags,
            )
        )

    client, server = "192.0.2.10", "198.51.100.20"
    add(client, server, 53000, 80, "TCP", 60, "S")
    add(server, client, 80, 53000, "TCP", 60, "SA")
    add(client, server, 53000, 80, "TCP", 52, "A")
    add(client, server, 53000, 80, "TCP", 420, "PA")
    add(server, client, 80, 53000, "TCP", 900, "PA", ttl=58)
    add(client, server, 53001, 443, "TCP", 60, "S")
    add(server, client, 443, 53001, "TCP", 60, "SA")
    add(client, server, 53001, 443, "TCP", 700, "PA")
    add(server, client, 443, 53001, "TCP", 1100, "PA", ttl=58)
    add(client, "203.0.113.53", 53002, 53, "UDP", 72)
    add("203.0.113.53", client, 53, 53002, "UDP", 128, ttl=58)

    # Synthetic reconnaissance and SYN bursts are records only; no packets are sent.
    scanner = "203.0.113.50"
    for port in range(20, 36):
        add(scanner, server, 41000 + port, port, "TCP", 60, "S", ttl=51)
    attacker = "203.0.113.66"
    for index in range(24):
        add(attacker, server, 42000 + index, 443, "TCP", 60, "S", ttl=49)
    return events


class PacketSniffer:
    def __init__(self, interface: str, on_packet: Callable[[PacketEvent], None]):
        self.interface = interface
        self.on_packet = on_packet
        self.simulation_mode = False
        self.fallback_reason: str | None = None
        self._stop_event = threading.Event()
        self._simulation_thread: threading.Thread | None = None
        self._sniffer = None

    def start(self, simulate: bool = False) -> None:
        if simulate:
            self.simulation_mode = True
            self._start_simulation()
            return
        try:
            self._start_live()
        except Exception as exc:
            self.fallback_reason = f"{type(exc).__name__}: {exc}"
            self.simulation_mode = True
            logger.warning(
                "Live capture unavailable on %s; falling back to simulation: %s",
                self.interface,
                self.fallback_reason,
            )
            self._start_simulation()

    def _start_live(self) -> None:
        from scapy.sendrecv import AsyncSniffer

        ready = threading.Event()
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            prn=self._handle_scapy_packet,
            store=False,
            started_callback=ready.set,
        )
        self._sniffer.start()
        deadline = time.monotonic() + 3.0
        while not ready.is_set():
            thread = getattr(self._sniffer, "thread", None)
            if thread is not None and not thread.is_alive():
                exception = getattr(self._sniffer, "exception", None)
                if exception is not None:
                    raise RuntimeError(f"Scapy could not start capture: {exception}") from exception
                raise RuntimeError("Scapy capture thread exited before initialization")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._stop_live()
                raise RuntimeError("Scapy did not initialize packet capture within 3 seconds")
            ready.wait(timeout=min(0.05, remaining))

    def _handle_scapy_packet(self, packet) -> None:
        try:
            event = packet_to_event(packet)
            if event is not None:
                self.on_packet(event)
        except Exception:
            logger.exception("Could not decode captured packet on %s", self.interface)

    def _start_simulation(self) -> None:
        self._simulation_thread = threading.Thread(
            target=self._simulation_loop,
            name=f"traffic-simulator-{self.interface}",
            daemon=True,
        )
        self._simulation_thread.start()

    def _simulation_loop(self) -> None:
        while not self._stop_event.is_set():
            for event in _simulated_packets():
                if self._stop_event.is_set():
                    break
                self.on_packet(event)
            self._stop_event.wait(0.25)

    def stop(self, timeout: float = 10.0) -> None:
        self._stop_event.set()
        if self._sniffer is not None:
            self._stop_live(timeout)
        if self._simulation_thread is not None:
            self._simulation_thread.join(timeout)
            if self._simulation_thread.is_alive():
                raise TimeoutError("Traffic simulation thread did not stop in time")

    def _stop_live(self, timeout: float = 10.0) -> None:
        if self._sniffer is None:
            return
        thread = getattr(self._sniffer, "thread", None)
        if (
            thread is not None
            and thread.is_alive()
            and getattr(self._sniffer, "running", False)
        ):
            self._sniffer.stop(join=False)
        if thread is not None:
            thread.join(timeout)
            if thread.is_alive():
                raise TimeoutError("Scapy packet capture thread did not stop in time")


class CaptureAlreadyRunning(Exception):
    pass


class CaptureManager:
    def __init__(self, session_factory: sessionmaker = SessionLocal):
        self.session_factory = session_factory
        self._lock = threading.RLock()
        self._active: dict[int, _CaptureRuntime] = {}
        self._interfaces: dict[str, int] = {}

    def recover_stale_sessions(self) -> None:
        with self.session_factory() as db:
            stale_sessions = db.scalars(
                select(CaptureSession).where(
                    CaptureSession.status == CaptureSessionStatus.running
                )
            ).all()
            for session in stale_sessions:
                session.status = CaptureSessionStatus.failed
                session.stopped_at = datetime.now(timezone.utc)
                session.error_message = "Process restarted while capture was active"
            if stale_sessions:
                db.commit()

    def start(
        self, db: Session, interface: str, simulate: bool = False
    ) -> CaptureSession:
        interface_key = interface.casefold()
        with self._lock:
            if interface_key in self._interfaces:
                raise CaptureAlreadyRunning(f"Capture already active on {interface}")
            session = CaptureSession(
                interface=interface,
                simulate=simulate,
                status=CaptureSessionStatus.running,
                packets_captured=0,
                packets_dropped=0,
            )
            db.add(session)
            db.commit()
            db.refresh(session)
            session_id = session.id
            db.commit()
            runtime = _CaptureRuntime(session_id, interface, simulate, self.session_factory)
            self._active[session_id] = runtime
            self._interfaces[interface_key] = session_id
            try:
                runtime.start()
            except Exception as exc:
                self._active.pop(session_id, None)
                self._interfaces.pop(interface_key, None)
                self._mark_failed(session_id, runtime, exc)
                raise

        with self.session_factory() as session_db:
            persisted = session_db.get(CaptureSession, session_id)
            if persisted is None:
                raise RuntimeError(f"Capture session {session_id} disappeared during startup")
            persisted.simulate = runtime.sniffer.simulation_mode
            persisted.fallback_reason = runtime.sniffer.fallback_reason
            session_db.commit()
            session_db.refresh(persisted)
            return persisted

    def stop(
        self, session_id: int | None = None, interface: str | None = None
    ) -> CaptureSession:
        with self._lock:
            if session_id is None and interface is not None:
                session_id = self._interfaces.get(interface.casefold())
            if session_id is None and interface is None:
                if len(self._active) == 1:
                    session_id = next(iter(self._active))
                elif len(self._active) > 1:
                    raise CaptureAlreadyRunning(
                        "Specify session_id or interface when multiple captures are active"
                    )
            runtime = self._active.get(session_id) if session_id is not None else None
            if runtime is None:
                raise KeyError("No active capture session matched the selector")
            if runtime.stopping:
                raise CaptureAlreadyRunning("Capture session is already stopping")
            runtime.stopping = True

        failure: Exception | None = None
        try:
            runtime.sniffer.stop()
        except Exception as exc:
            failure = exc
            logger.exception("Could not stop packet source for capture %s", session_id)
        try:
            runtime.aggregator.stop()
        except Exception as exc:
            if failure is None:
                failure = exc
            logger.exception("Could not flush capture session %s", session_id)

        try:
            with self.session_factory() as session_db:
                session = session_db.get(CaptureSession, session_id)
                if session is None:
                    raise RuntimeError(f"Capture session {session_id} no longer exists")
                session.packets_captured = runtime.packets_captured
                session.packets_dropped = runtime.packets_dropped
                session.stopped_at = datetime.now(timezone.utc)
                session.status = (
                    CaptureSessionStatus.failed if failure else CaptureSessionStatus.stopped
                )
                session.error_message = str(failure) if failure else None
                session_db.commit()
                session_db.refresh(session)
                result = session
        finally:
            with self._lock:
                self._active.pop(session_id, None)
                self._interfaces.pop(runtime.interface.casefold(), None)
        if failure is not None:
            raise RuntimeError(f"Capture session {session_id} did not stop cleanly") from failure
        return result

    def status(self, db: Session, interface: str | None = None):
        with self._lock:
            runtimes = list(self._active.values())
        if interface is not None:
            runtimes = [item for item in runtimes if item.interface.casefold() == interface.casefold()]
        sessions = []
        for runtime in runtimes:
            session = db.get(CaptureSession, runtime.session_id)
            if session is None:
                continue
            elapsed = max(
                0.0, (datetime.now(timezone.utc) - _as_utc(session.started_at)).total_seconds()
            )
            sessions.append(
                {
                    "session": {
                        "id": session.id,
                        "interface": session.interface,
                        "simulate": runtime.sniffer.simulation_mode,
                        "fallback_reason": runtime.sniffer.fallback_reason,
                        "error_message": runtime.aggregator.error_message,
                        "status": session.status,
                        "started_at": session.started_at,
                        "stopped_at": session.stopped_at,
                        "packets_captured": runtime.packets_captured,
                        "packets_dropped": runtime.packets_dropped,
                    },
                    "elapsed_seconds": elapsed,
                }
            )
        return sessions

    def stop_all(self) -> None:
        with self._lock:
            session_ids = list(self._active)
        for session_id in session_ids:
            try:
                self.stop(session_id=session_id)
            except Exception:
                logger.exception("Failed to stop capture session %s during shutdown", session_id)

    def _mark_failed(
        self, session_id: int, runtime: "_CaptureRuntime", error: Exception
    ) -> None:
        try:
            runtime.sniffer.stop()
        except Exception:
            logger.exception("Failed to stop partially started capture %s", session_id)
        try:
            runtime.aggregator.stop()
        except Exception:
            logger.exception("Failed to flush partially started capture %s", session_id)
        with self.session_factory() as session_db:
            session = session_db.get(CaptureSession, session_id)
            if session is not None:
                session.status = CaptureSessionStatus.failed
                session.error_message = str(error)
                session.stopped_at = datetime.now(timezone.utc)
                session.packets_captured = runtime.packets_captured
                session.packets_dropped = runtime.packets_dropped
                session_db.commit()


class _CaptureRuntime:
    def __init__(
        self,
        session_id: int,
        interface: str,
        simulate: bool,
        session_factory: sessionmaker,
    ):
        self.session_id = session_id
        self.interface = interface
        self.requested_simulation = simulate
        self.session_factory = session_factory
        self.packets_captured = 0
        self.packets_dropped = 0
        self._counter_lock = threading.Lock()
        self.stopping = False
        self.aggregator = FlowAggregator(
            session_id,
            session_factory,
            on_drop=self.record_drop,
            get_dropped_count=self.dropped_count,
        )
        self.sniffer = PacketSniffer(interface, self.on_packet)

    def start(self) -> None:
        self.aggregator.start()
        self.sniffer.start(simulate=self.requested_simulation)

    def on_packet(self, event: PacketEvent) -> None:
        with self._counter_lock:
            self.packets_captured += 1
        self.aggregator.submit(event)

    def record_drop(self, count: int) -> None:
        with self._counter_lock:
            self.packets_dropped += count

    def dropped_count(self) -> int:
        with self._counter_lock:
            return self.packets_dropped


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


capture_manager = CaptureManager()
