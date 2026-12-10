# Network Intrusion Detection System

A versioned FastAPI backend scaffold for recording network telemetry, requesting
traffic analysis, and managing security alerts.

## Quick start

Requires Python 3.10 or later.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn backend.app.main:app --reload
```

The API is available at `http://127.0.0.1:8000`; interactive OpenAPI
documentation is at `/docs`. The default database is a local SQLite file named
`nids.db`. Set `NIDS_DATABASE_URL` to use another SQLAlchemy-supported database.

## Live capture and simulation

Start a capture session with:

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/capture/start `
  -H "Content-Type: application/json" `
  -d '{"interface":"eth0","simulate":true}'
```

Set `simulate` to `false` (the default) to try live Scapy capture. Live capture
requires an accessible interface and raw-socket privileges (Npcap on Windows,
or suitable Linux capabilities/root). If Scapy cannot initialize the interface,
the service logs the reason and switches that session to simulation. Simulation
creates packet/flow records using documentation-only IP ranges; it does not
transmit packets.

Inspect active sessions at `GET /api/v1/capture/status` and stop a session with
`POST /api/v1/capture/stop` and `{"session_id":1}` (or `{"interface":"eth0"}`).
Capture callbacks enqueue decoded packet metadata for a separate persistence
worker, which writes packets and bidirectional flows through SQLAlchemy. The
simulation includes HTTP/HTTPS/DNS-like exchanges and synthetic scan/SYN-burst
observations.

## Alerts, predictions, and network statistics

Phase 3 endpoints are available under both `/api/...` and `/api/v1/...`:

- `POST /api/alerts` creates an alert linked to an optional `connection_id`;
  fields include severity, summary, endpoint IPs/ports, and detection metadata.
- `GET /api/alerts?severity=high&connection_id=1&limit=100&offset=0` lists
  newest alerts first. `PATCH /api/alerts/{alert_id}` updates alert workflow
  `status` and/or notification delivery status (`pending`, `sent`, `failed`).
- `POST /api/analyze/predict` accepts a saved flow ID or normalized flow
  features. It returns a `benign`/`malicious` label, confidence, severity, and
  summary; `auto_alert` defaults to true for malicious predictions.
- `GET /api/statistics/overview` reports aggregate counts.
- `GET /api/statistics/protocols` reports packet and flow counts by protocol.
- `GET /api/statistics/top-talkers?limit=10` ranks source and destination IPs
  by packet count and byte volume.
- `GET /api/statistics/timeline?window_minutes=60&bucket_minutes=5` returns
  packet/flow counts in UTC time buckets.

The initial predictor is a replaceable heuristic baseline for TCP port scans
and high-rate SYN-like flows; it is not a trained or calibrated ML model.
Notification delivery uses a pluggable stub dispatcher that records `pending`
and sends no email or SMS. Replace it with a delivery adapter to send
notifications. Existing Phase 1 alert fields and `/api/v1` routes remain
supported. On startup, the SQLite migration preserves existing alert rows and
maps them into the expanded alert schema.

For development tests, install `requirements-dev.txt` and run
`python -m pytest`. The service still does not ship an ML model; a trusted
inference service should call `POST /api/v1/analyze`.

## Project layout

- `backend/app/api/v1/`: HTTP endpoints and versioned router
- `backend/app/models/`: SQLAlchemy persistence entities
- `backend/app/schemas/`: Pydantic request and response contracts
- `backend/app/services/`: traffic-analysis and alert orchestration
- `docs/`: architecture and API reference

## Development notes

Tables are initialized on application startup to make the scaffold runnable.
Use versioned migrations (for example Alembic) instead of `create_all` before
deploying schema changes to production. Configure authentication, authorization,
TLS, rate limits, retention, and audit logging before exposing the API beyond a
trusted network.
