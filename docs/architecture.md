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
4. **Capture service** (`backend/app/services/sniffer.py`) owns Scapy capture
   threads, simulation fallback, and process-local capture-session state.
5. **Flow/persistence worker** (`backend/app/services/flow_aggregator.py`)
   consumes a bounded queue, aggregates bidirectional flows, and persists packet
   metadata and flow counters using independent SQLAlchemy sessions.
6. **Detection and alert layer** (`backend/app/services/prediction_service.py`,
   `backend/app/services/alerting_service.py`) applies a replaceable heuristic
   classifier, persists alert history, and invokes a pluggable notification
   dispatcher.
7. **Statistics layer** (`backend/app/api/v1/statistics.py`) derives protocol,
   top-talker, timeline, and overview reports from stored packet and flow data.
8. **Persistence layer** (`backend/app/models`, `backend/app/core/database.py`)
   stores packet summaries, flow summaries, capture jobs/sessions, and alerts.

The intended traffic path is:

```text
network interface -> Scapy AsyncSniffer -> bounded packet queue
simulation mode ------------------------> bounded packet queue
                                           -> flow/persistence worker
                                           -> packet + bidirectional flow rows
                                           -> ML bridge -> /analyze/predict
                                           -> alert store -> notification dispatcher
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
process health check. The legacy `/captures` endpoints manage capture-job
metadata. The live `/capture/start`, `/capture/stop`, and `/capture/status`
endpoints manage in-process Scapy sessions. Live capture requires OS-level
packet-capture privileges; startup failures fall back to a synthetic simulator
which records documentation-address traffic and never transmits packets. The
capture callback does no database work; a bounded queue and worker thread
isolate persistence. The repository currently has a synchronous `SessionLocal`
factory (no async session factory); the dedicated worker owns each SQLAlchemy
session so database writes do not block Scapy's callback thread.

Analysis accepts a normalized inference result (`model_label`, `confidence`,
and feature metadata). A threat is raised only when the label is malicious and
the configured confidence threshold is met. This baseline does not provide
classifier calibration, model loading, or distributed capture ownership.
Capture-session deduplication is process-local; run a single API worker or add a
shared lock/lease before deploying multiple workers.

The alert model retains its original Phase 1 fields while adding `alert_id`,
UTC event timestamp, summary, endpoint ports, and notification state. Startup
performs an additive Phase 2 migration and rebuilds the legacy SQLite alert
table while preserving existing rows. API operations are exposed at both
`/api/v1` and the compatibility `/api` prefix. The baseline predictor uses
explicit TCP scan/SYN-rate rules; replace `HeuristicFlowClassifier` with a
versioned model adapter after calibration and validation. The default
notification dispatcher is intentionally a stub and does not send email or SMS.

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
