from sqlalchemy import Engine, inspect, text


def migrate_phase_two_schema(engine: Engine) -> None:
    """Apply the additive telemetry-column migration for existing databases."""
    timestamp_type = (
        "TIMESTAMP WITH TIME ZONE"
        if engine.dialect.name in {"postgresql", "cockroachdb"}
        else "DATETIME"
    )
    additions = {
        "packets": {
            "capture_session_id": "INTEGER REFERENCES capture_sessions(id)",
            "connection_id": "INTEGER REFERENCES connections(id)",
            "ttl": "INTEGER",
        },
        "connections": {
            "capture_session_id": "INTEGER REFERENCES capture_sessions(id)",
            "first_seen_timestamp": timestamp_type,
            "last_seen_timestamp": timestamp_type,
            "total_packets": "INTEGER NOT NULL DEFAULT 0",
            "forward_packets": "INTEGER NOT NULL DEFAULT 0",
            "backward_packets": "INTEGER NOT NULL DEFAULT 0",
            "status": "VARCHAR(16) NOT NULL DEFAULT 'closed'",
        },
        "capture_sessions": {"error_message": "TEXT"},
    }
    indexes = (
        ("ix_packets_capture_session_id", "packets", "capture_session_id"),
        ("ix_packets_connection_id", "packets", "connection_id"),
        ("ix_connections_capture_session_id", "connections", "capture_session_id"),
        ("ix_connections_status", "connections", "status"),
    )

    with engine.begin() as connection:
        inspector = inspect(connection)
        existing_tables = set(inspector.get_table_names())
        added_columns: dict[str, set[str]] = {}
        for table_name, columns in additions.items():
            if table_name not in existing_tables:
                continue
            existing_columns = {
                column["name"] for column in inspector.get_columns(table_name)
            }
            for column_name, declaration in columns.items():
                if column_name not in existing_columns:
                    connection.execute(
                        text(
                            f"ALTER TABLE {table_name} ADD COLUMN "
                            f"{column_name} {declaration}"
                        )
                    )
                    added_columns.setdefault(table_name, set()).add(column_name)

        if "total_packets" in added_columns.get("connections", set()):
            connection.execute(
                text(
                    "UPDATE connections SET total_packets = packet_count "
                    "WHERE total_packets = 0 AND packet_count > 0"
                )
            )
        if "first_seen_timestamp" in added_columns.get("connections", set()):
            connection.execute(
                text(
                    "UPDATE connections SET first_seen_timestamp = started_at "
                    "WHERE first_seen_timestamp IS NULL"
                )
            )
        if "last_seen_timestamp" in added_columns.get("connections", set()):
            connection.execute(
                text(
                    "UPDATE connections SET last_seen_timestamp = "
                    "COALESCE(ended_at, started_at) WHERE last_seen_timestamp IS NULL"
                )
            )

        for index_name, table_name, column_name in indexes:
            if table_name not in existing_tables:
                continue
            existing_indexes = {
                index["name"] for index in inspector.get_indexes(table_name)
            }
            if index_name not in existing_indexes:
                if_not_exists = (
                    " IF NOT EXISTS"
                    if engine.dialect.name in {"sqlite", "postgresql"}
                    else ""
                )
                connection.execute(
                    text(
                        f"CREATE INDEX{if_not_exists} {index_name} "
                        f"ON {table_name} ({column_name})"
                    )
                )
                existing_indexes.add(index_name)
