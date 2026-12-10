from sqlalchemy import Engine, inspect, text

from backend.app.models.alert import Alert


def migrate_phase_three_schema(engine: Engine) -> None:
    """Upgrade the legacy Phase 1/2 alert table without dropping alert history."""
    inspector = inspect(engine)
    if "alerts" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("alerts")}
    if "alert_id" in columns:
        return
    if engine.dialect.name != "sqlite":
        raise RuntimeError(
            "The legacy alert-table migration is currently implemented for SQLite"
        )

    with engine.begin() as connection:
        indexes = inspect(connection).get_indexes("alerts")
        connection.execute(text("ALTER TABLE alerts RENAME TO alerts_phase_one"))
        for index in indexes:
            connection.execute(text(f'DROP INDEX IF EXISTS "{index["name"]}"'))

        Alert.__table__.create(connection, checkfirst=False)
        connection.execute(
            text(
                """
                INSERT INTO alerts (
                    alert_id, connection_id, capture_id, timestamp, severity, summary,
                    source_ip, destination_ip, source_port, destination_port,
                    notification_status, title, description, status,
                    detection_metadata, created_at, updated_at
                )
                SELECT
                    id, connection_id, capture_id, created_at, severity, description,
                    source_ip, destination_ip, NULL, NULL, 'pending', title, description,
                    status, detection_metadata, created_at, updated_at
                FROM alerts_phase_one
                """
            )
        )
        connection.execute(text("DROP TABLE alerts_phase_one"))
