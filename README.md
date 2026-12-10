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

This repository provides API and persistence foundations. It does not capture
packets from a network interface or ship an ML model. A capture adapter should
feed the packet/connection APIs, and a trusted inference service should call
`POST /api/v1/analyze`.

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
