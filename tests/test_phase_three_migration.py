from sqlalchemy import create_engine, inspect, text

from backend.app.core.database import Base
from backend.app.core.phase_three_migration import migrate_phase_three_schema
from backend.app.core.schema_migrations import migrate_phase_two_schema
from backend.app.models import alert, capture, capture_session, connection, packet


def test_phase_three_migrates_existing_alerts_and_is_idempotent(tmp_path):
    database_path = tmp_path / "phase-two.db"
    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as db:
            db.execute(text("DROP TABLE alerts"))
            db.execute(
                text(
                    "CREATE TABLE alerts ("
                    "id INTEGER PRIMARY KEY, connection_id INTEGER REFERENCES connections(id), "
                    "capture_id INTEGER, title VARCHAR(200) NOT NULL, description TEXT NOT NULL, "
                    "severity VARCHAR(16) NOT NULL, status VARCHAR(16) NOT NULL, "
                    "source_ip VARCHAR(45), destination_ip VARCHAR(45), "
                    "detection_metadata JSON NOT NULL, created_at DATETIME NOT NULL, "
                    "updated_at DATETIME NOT NULL)"
                )
            )
            db.execute(
                text(
                    "INSERT INTO connections "
                    "(id, source_ip, destination_ip, protocol, packet_count, byte_count, "
                    "total_packets, forward_packets, backward_packets, status, started_at) "
                    "VALUES (1, '192.0.2.1', '198.51.100.1', 'TCP', 2, 120, 2, 1, 1, "
                    "'closed', '2026-01-01 00:00:00')"
                )
            )
            db.execute(
                text(
                    "INSERT INTO alerts "
                    "(id, connection_id, capture_id, title, description, severity, status, "
                    "source_ip, destination_ip, detection_metadata, created_at, updated_at) "
                    "VALUES (41, 1, NULL, 'Legacy alert', 'Legacy summary', 'high', 'open', "
                    "'192.0.2.1', '198.51.100.1', '{}', '2026-01-01 00:00:00', "
                    "'2026-01-01 00:00:00')"
                )
            )

        migrate_phase_three_schema(engine)
        migrate_phase_three_schema(engine)
        columns = {column["name"] for column in inspect(engine).get_columns("alerts")}
        assert {
            "alert_id",
            "connection_id",
            "timestamp",
            "summary",
            "source_port",
            "destination_port",
            "notification_status",
        } <= columns

        with engine.connect() as db:
            migrated = db.execute(
                text(
                    "SELECT alert_id, connection_id, severity, summary, title, description, "
                    "notification_status FROM alerts"
                )
            ).one()
        assert migrated.alert_id == 41
        assert migrated.connection_id == 1
        assert migrated.severity == "high"
        assert migrated.summary == "Legacy summary"
        assert migrated.title == "Legacy alert"
        assert migrated.description == "Legacy summary"
        assert migrated.notification_status == "pending"
    finally:
        engine.dispose()
