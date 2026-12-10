from sqlalchemy import create_engine, inspect, text

from backend.app.core.database import Base
from backend.app.core.schema_migrations import migrate_phase_two_schema
from backend.app.models import alert, capture, capture_session, connection, packet


def test_phase_two_migration_extends_existing_telemetry_tables(tmp_path):
    database_path = tmp_path / "phase-one.db"
    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    try:
        with engine.begin() as db:
            db.execute(
                text(
                    "CREATE TABLE captures (id INTEGER PRIMARY KEY, interface VARCHAR(128), "
                    "capture_filter VARCHAR(512), status VARCHAR(16), started_at DATETIME, "
                    "ended_at DATETIME)"
                )
            )
            db.execute(
                text(
                    "CREATE TABLE connections (id INTEGER PRIMARY KEY, capture_id INTEGER, "
                    "source_ip VARCHAR(45), destination_ip VARCHAR(45), source_port INTEGER, "
                    "destination_port INTEGER, protocol VARCHAR(32), packet_count INTEGER, "
                    "byte_count INTEGER, state VARCHAR(32), started_at DATETIME, ended_at DATETIME)"
                )
            )
            db.execute(
                text(
                    "CREATE TABLE packets (id INTEGER PRIMARY KEY, capture_id INTEGER, "
                    "source_ip VARCHAR(45), destination_ip VARCHAR(45), source_port INTEGER, "
                    "destination_port INTEGER, protocol VARCHAR(32), length_bytes INTEGER, "
                    "tcp_flags VARCHAR(32), timestamp DATETIME)"
                )
            )
            db.execute(
                text(
                    "INSERT INTO connections (id, packet_count, started_at) "
                    "VALUES (1, 7, '2026-01-01 00:00:00')"
                )
            )

        Base.metadata.create_all(engine)
        migrate_phase_two_schema(engine)
        migrate_phase_two_schema(engine)

        connection_columns = {
            column["name"] for column in inspect(engine).get_columns("connections")
        }
        assert {
            "capture_session_id",
            "first_seen_timestamp",
            "last_seen_timestamp",
            "total_packets",
            "forward_packets",
            "backward_packets",
            "status",
        } <= connection_columns

        with engine.connect() as db:
            migrated = db.execute(
                text(
                    "SELECT total_packets, status, first_seen_timestamp, last_seen_timestamp "
                    "FROM connections WHERE id = 1"
                )
            ).one()
        assert migrated.total_packets == 7
        assert migrated.status == "closed"
        assert migrated.first_seen_timestamp is not None
        assert migrated.last_seen_timestamp is not None
    finally:
        engine.dispose()
