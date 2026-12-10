import os
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

_database_path = Path(tempfile.gettempdir()) / f"nids-phase2-{uuid.uuid4().hex}.db"
os.environ["NIDS_DATABASE_URL"] = "sqlite:///" + str(_database_path).replace("\\", "/")

from fastapi.testclient import TestClient
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Raw

from backend.app.core.database import SessionLocal, engine
from backend.app.main import app
from backend.app.models.alert import Alert, AlertSeverity, AlertStatus, NotificationStatus
from backend.app.models.capture_session import CaptureSession, CaptureSessionStatus
from backend.app.models.connection import Connection
from backend.app.models.packet import Packet
from backend.app.services.flow_aggregator import FlowAggregator, PacketEvent
from backend.app.services.sniffer import packet_to_event


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client
    engine.dispose()
    _database_path.unlink(missing_ok=True)


def test_simulated_capture_persists_bidirectional_flows_and_statistics(client):
    started = client.post(
        "/api/v1/capture/start",
        json={"interface": "sim-test0", "simulate": True},
    )
    assert started.status_code == 201, started.text
    session_id = started.json()["id"]
    assert started.json()["simulate"] is True
    assert started.json()["status"] == "running"

    duplicate = client.post(
        "/api/v1/capture/start",
        json={"interface": "sim-test0", "simulate": True},
    )
    assert duplicate.status_code == 409

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status_response = client.get("/api/v1/capture/status?interface=sim-test0")
        assert status_response.status_code == 200, status_response.text
        sessions = status_response.json()["sessions"]
        if sessions and sessions[0]["session"]["packets_captured"] >= 30:
            break
        time.sleep(0.05)
    assert sessions[0]["elapsed_seconds"] >= 0
    live_overview = client.get("/api/v1/statistics/overview")
    assert live_overview.json()["active_capture_sessions"] == 1

    stopped = client.post("/api/v1/capture/stop")
    assert stopped.status_code == 200, stopped.text
    assert stopped.json()["status"] == "stopped"
    assert stopped.json()["packets_captured"] >= 30

    with SessionLocal() as db:
        capture_session = db.get(CaptureSession, session_id)
        assert capture_session is not None
        assert capture_session.status == CaptureSessionStatus.stopped
        assert capture_session.packets_captured >= 30
        packets = db.query(Packet).filter(Packet.capture_session_id == session_id).all()
        connections = (
            db.query(Connection).filter(Connection.capture_session_id == session_id).all()
        )

    assert packets
    assert all(packet.ttl is not None for packet in packets)
    assert connections
    assert any(connection.forward_packets > 0 for connection in connections)
    assert any(connection.backward_packets > 0 for connection in connections)
    assert any(
        connection.forward_packets > 0 and connection.backward_packets > 0
        for connection in connections
    )
    assert all(connection.status == "closed" for connection in connections)

    overview = client.get("/api/v1/statistics/overview")
    assert overview.status_code == 200, overview.text
    assert overview.json()["packet_count"] >= len(packets)
    assert overview.json()["connection_count"] >= len(connections)
    assert overview.json()["capture_session_count"] >= 1
    assert overview.json()["active_capture_sessions"] == 0


def test_unavailable_interface_falls_back_to_simulation(client):
    started = client.post(
        "/api/v1/capture/start",
        json={"interface": f"missing-{uuid.uuid4().hex[:8]}"},
    )
    assert started.status_code == 201, started.text
    assert started.json()["simulate"] is True
    assert started.json()["fallback_reason"]

    stopped = client.post(
        "/api/v1/capture/stop", json={"session_id": started.json()["id"]}
    )
    assert stopped.status_code == 200, stopped.text
    assert stopped.json()["status"] == "stopped"


def test_flow_is_closed_after_idle_timeout():
    with SessionLocal() as db:
        capture_session = CaptureSession(
            interface="idle-test",
            simulate=True,
            status=CaptureSessionStatus.running,
        )
        db.add(capture_session)
        db.commit()
        db.refresh(capture_session)
        session_id = capture_session.id

    aggregator = FlowAggregator(
        capture_session_id=session_id,
        session_factory=SessionLocal,
        on_drop=lambda _count: None,
        get_dropped_count=lambda: 0,
        idle_timeout_seconds=0.1,
    )
    aggregator.start()
    aggregator.submit(
        PacketEvent(
            timestamp=datetime.now(timezone.utc),
            source_ip="192.0.2.1",
            destination_ip="198.51.100.1",
            source_port=50000,
            destination_port=443,
            protocol="TCP",
            packet_size=60,
            ttl=64,
            tcp_flags="S",
        )
    )

    deadline = time.monotonic() + 3
    status = None
    while time.monotonic() < deadline:
        with SessionLocal() as db:
            connection = (
                db.query(Connection)
                .filter(Connection.capture_session_id == session_id)
                .first()
            )
            status = connection.status if connection is not None else None
        if status == "closed":
            break
        time.sleep(0.05)

    aggregator.stop()
    assert status == "closed"


def test_packet_decoder_extracts_network_and_transport_metadata():
    tcp_packet = IP(src="192.0.2.1", dst="198.51.100.1", ttl=37) / TCP(
        sport=12345, dport=443, flags="S"
    )
    tcp_event = packet_to_event(tcp_packet)
    assert tcp_event is not None
    assert (tcp_event.source_ip, tcp_event.destination_ip) == (
        "192.0.2.1",
        "198.51.100.1",
    )
    assert (tcp_event.source_port, tcp_event.destination_port) == (12345, 443)
    assert tcp_event.protocol == "TCP"
    assert tcp_event.ttl == 37
    assert tcp_event.packet_size == len(tcp_packet)

    udp_event = packet_to_event(IP() / UDP(sport=53000, dport=53))
    icmp_event = packet_to_event(IP() / ICMP())
    other_event = packet_to_event(IP(proto=99) / Raw(load=b"test"))
    assert udp_event is not None and udp_event.protocol == "UDP"
    assert icmp_event is not None and icmp_event.protocol == "ICMP"
    assert other_event is not None and other_event.protocol == "OTHER"


def test_alert_prediction_and_statistics_endpoints(client):
    connection_response = client.post(
        "/api/v1/connections",
        json={
            "source_ip": "192.0.2.44",
            "destination_ip": "198.51.100.80",
            "source_port": 51000,
            "destination_port": 443,
            "protocol": "TCP",
            "packet_count": 8,
            "byte_count": 3200,
        },
    )
    assert connection_response.status_code == 201, connection_response.text
    connection_id = connection_response.json()["id"]

    benign = client.post(
        "/api/analyze/predict",
        json={
            "connection_id": connection_id,
            "protocol": "TCP",
            "total_packets": 8,
            "forward_packets": 4,
            "backward_packets": 4,
            "packet_size": 400,
            "duration": 15,
            "auto_alert": True,
        },
    )
    assert benign.status_code == 200, benign.text
    assert benign.json()["label"] == "benign"
    assert benign.json()["alert_id"] is None

    malicious = client.post(
        "/api/analyze/predict",
        json={
            "connection_id": connection_id,
            "protocol": "TCP",
            "total_packets": 1200,
            "forward_packets": 1190,
            "backward_packets": 10,
            "packet_size": 60,
            "duration": 2,
            "syn_packets": 1180,
            "auto_alert": True,
        },
    )
    assert malicious.status_code == 200, malicious.text
    assert malicious.json()["label"] == "malicious"
    assert malicious.json()["severity"] in {"high", "critical"}
    assert malicious.json()["alert_id"] is not None

    created = client.post(
        "/api/alerts",
        json={
            "connection_id": connection_id,
            "severity": "medium",
            "summary": "Manual incident test",
            "source_ip": "192.0.2.44",
            "destination_ip": "198.51.100.80",
            "source_port": 51000,
            "destination_port": 443,
        },
    )
    assert created.status_code == 201, created.text
    manual = created.json()
    assert manual["alert_id"] == manual["id"]
    assert manual["notification_status"] == "pending"
    assert manual["timestamp"]
    packet_response = client.post(
        "/api/v1/packets",
        json={
            "connection_id": connection_id,
            "source_ip": "192.0.2.44",
            "destination_ip": "198.51.100.80",
            "source_port": 51000,
            "destination_port": 443,
            "protocol": "TCP",
            "length_bytes": 320,
        },
    )
    assert packet_response.status_code == 201, packet_response.text

    assert client.post(
        "/api/alerts",
        json={
            "connection_id": 999999,
            "severity": "high",
            "summary": "invalid connection",
        },
    ).status_code == 404
    listed = client.get(
        f"/api/alerts?severity=medium&connection_id={connection_id}&limit=10&offset=0"
    )
    assert listed.status_code == 200, listed.text
    assert [item["alert_id"] for item in listed.json()] == [manual["alert_id"]]

    updated = client.patch(
        f"/api/alerts/{manual['alert_id']}",
        json={"notification_status": "sent", "status": "acknowledged"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["notification_status"] == "sent"
    assert updated.json()["status"] == "acknowledged"

    protocols = client.get("/api/statistics/protocols")
    assert protocols.status_code == 200, protocols.text
    assert any(item["protocol"] == "TCP" for item in protocols.json()["protocols"])
    talkers = client.get("/api/statistics/top-talkers?limit=100")
    assert talkers.status_code == 200, talkers.text
    assert any(item["ip"] == "192.0.2.44" for item in talkers.json()["sources"])
    timeline = client.get("/api/statistics/timeline?window_minutes=60&bucket_minutes=5")
    assert timeline.status_code == 200, timeline.text
    assert len(timeline.json()["buckets"]) == 12
    assert sum(bucket["packet_count"] for bucket in timeline.json()["buckets"]) > 0
    assert client.get("/api/statistics/timeline?window_minutes=2&bucket_minutes=3").status_code == 422

    with SessionLocal() as db:
        db_alert = db.get(Alert, manual["alert_id"])
        assert db_alert is not None
        assert db_alert.connection_id == connection_id
        assert db_alert.severity == AlertSeverity.medium
        assert db_alert.notification_status == NotificationStatus.sent
        assert db_alert.status == AlertStatus.acknowledged
