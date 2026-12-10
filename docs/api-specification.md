# API Specification

Base path: `/api/v1`. Requests and responses use JSON. Resource identifiers are
integers. Timestamps are ISO 8601 UTC. Invalid request bodies return FastAPI's
standard `422` response; missing records return `404`.

## Packets

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/packets` | Store a packet metadata record |
| `GET` | `/packets?limit=100&offset=0` | List packet records |
| `GET` | `/packets/{packet_id}` | Retrieve a packet record |

Packet records include source/destination IP and optional ports, protocol,
packet length, timestamp, optional capture reference, and optional TCP flags.
Payload bytes are not accepted or persisted.

## Connections

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/connections` | Store a flow/connection summary |
| `GET` | `/connections?limit=100&offset=0` | List connection summaries |
| `GET` | `/connections/{connection_id}` | Retrieve a connection |

Summaries include endpoints, protocol, packet/byte counters, start/end times,
and optional state and capture reference.

## Captures

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/captures` | Create a capture job in `pending` state |
| `GET` | `/captures?limit=100&offset=0` | List capture jobs |
| `GET` | `/captures/{capture_id}` | Retrieve a capture job |
| `POST` | `/captures/{capture_id}/stop` | Mark a pending/running job stopped |

These are control-plane records. Creating a capture does not start a system
capture process.

## Analysis

`POST /analyze` accepts normalized inference output:

```json
{
  "model_label": "malicious",
  "confidence": 0.97,
  "source_ip": "192.0.2.10",
  "destination_ip": "198.51.100.20",
  "protocol": "tcp",
  "capture_id": 1,
  "connection_id": 12,
  "features": {"flow_duration_ms": 4300}
}
```

It returns `is_threat`, the applied threshold, and an optional newly created
alert. This API records an upstream model's decision; it does not run inference.
Labels `malicious`, `attack`, and `intrusion` are treated as malicious
case-insensitively, and an alert is raised only when the label is malicious and
its confidence is equal to or above the configured threshold.

## Statistics

`GET /statistics/summary` returns counts for packets, connections, captures, and
alerts, including alerts grouped by status.

## Alerts

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/alerts?status=open&severity=high&limit=100&offset=0` | Search alerts |
| `GET` | `/alerts/{alert_id}` | Retrieve an alert |
| `PATCH` | `/alerts/{alert_id}` | Change alert status |

Alert states are `open`, `acknowledged`, and `resolved`. Severities are
`low`, `medium`, `high`, and `critical`.

## Operational behavior

`GET /health` returns `{"status":"ok"}`. This is a process check, not a database
readiness check. API authentication and tenant isolation are not included in
this scaffold; do not expose it publicly without adding them.
