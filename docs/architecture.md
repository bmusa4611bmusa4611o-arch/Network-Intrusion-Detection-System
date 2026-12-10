# System Architecture

## Scope and components

The backend is organized as a synchronous, versioned HTTP service:

1. **API layer** (`backend/app/api/v1`) validates requests and exposes telemetry,
   analysis, statistics, capture-control, and alert operations.
2. **Schema layer** (`backend/app/schemas`) defines the external Pydantic v2
   contracts. These are deliberately separate from persistence entities.
3. **Service layer** (`backend/app/services`) coordinates analysis decisions and
   alert creation. The current analyzer consumes a classifier result supplied
   by a trusted upstream ML bridge; it is not itself a trained model.
4. **Persistence layer** (`backend/app/models`, `backend/app/core/database.py`)
   stores packet summaries, flow summaries, capture jobs, and alerts through
   SQLAlchemy.

The intended traffic path is:

```text
network sensor -> capture adapter -> packet/flow records -> ML bridge
                                                      -> POST /analyze
                                                        -> alert store
```

Packet payloads are intentionally not part of the default schema. Persist
metadata and flow summaries unless a separately reviewed retention and privacy
policy explicitly requires payload capture.

## Data ownership and relationships

- A capture groups packet and connection records.
- A packet optionally references its capture.
- A connection optionally references its capture and summarizes a flow.
- An alert optionally references a capture and/or connection. Detection details
  are stored as structured JSON, not as arbitrary executable content.

All timestamps are timezone-aware UTC values at the API boundary. IP addresses
are represented as strings to keep the schema portable; callers should supply
valid IPv4 or IPv6 addresses. The database currently applies basic column and
foreign-key constraints; production deployments should add migrations and
database-specific indexes/partitioning after measuring ingest volume.

## API and runtime boundaries

All application endpoints are mounted under `/api/v1`; `/health` is a small
process health check. Capture endpoints manage capture-job state only. They do
not open interfaces or execute capture filters. Integrate an OS-specific sensor
as a separately permissioned worker rather than granting packet-capture
privileges to the API process.

Analysis accepts a normalized inference result (`model_label`, `confidence`,
and feature metadata). A threat is raised when the label is malicious or the
configured confidence threshold is met. This baseline does not provide
classifier calibration, model loading, or asynchronous job processing.

## Production hardening

Before production use:

- Replace startup `Base.metadata.create_all` with reviewed, versioned migrations.
- Add authentication, role-based authorization, TLS termination, rate limits,
  request-size limits, and audit events.
- Use a managed database, connection-pool sizing, backups, retention controls,
  and indexes/partitioning suitable for telemetry volume.
- Put packet capture and model inference behind isolated, least-privilege
  workers/queues; add idempotency and retry handling for delivery.
- Define alert deduplication, escalation, acknowledgement SLAs, and retention.
- Add metrics, structured logs, tracing, and operational readiness checks.
