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
Capture records also retain TTL, connection ID, and live capture-session ID.
Payload bytes are not accepted or persisted.

## Connections

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/connections` | Store a flow/connection summary |
| `GET` | `/connections?limit=100&offset=0` | List connection summaries |
| `GET` | `/connections/{connection_id}` | Retrieve a connection |

Summaries include endpoints, protocol, packet/byte counters, start/end times,
first/last seen times, total/forward/backward packet counters, an `active` or
`closed` flow status, and optional capture references.

## Captures

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/captures` | Create a capture job in `pending` state |
| `GET` | `/captures?limit=100&offset=0` | List capture jobs |
| `GET` | `/captures/{capture_id}` | Retrieve a capture job |
| `POST` | `/captures/{capture_id}/stop` | Mark a pending/running job stopped |

These legacy job endpoints remain separate from live capture sessions.

## Live packet capture

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/capture/start` | Start a live or simulated capture session |
| `POST` | `/capture/stop` | Stop a session, flush queued packets/flows, and close active flows |
| `GET` | `/capture/status?interface=eth0` | Return active sessions and live counters |

Start request:

```json
{"interface":"eth0","simulate":false}
```

The `simulate` flag defaults to `false`. Scapy `AsyncSniffer` attempts live
capture; if it cannot initialize raw capture on the selected interface, that
session automatically switches to simulation and returns `simulate: true` plus
a `fallback_reason`. Simulation writes documentation-address packet records
only—it does not send network traffic. It includes bidirectional HTTP/HTTPS/DNS
examples and synthetic port-scan/SYN-burst observations.

Starting an already-active interface returns `409`. Stop accepts an optional
`session_id` or `interface` body; with no body, it stops the sole active session
and returns `409` if multiple sessions are active. Status returns a `sessions`
array with session state, elapsed seconds, captured packet count, and dropped
packet count.

Decoded packet records include UTC timestamp, endpoints, protocol (`TCP`, `UDP`,
`ICMP`, `OTHER`), size, TTL, and optional TCP flags. Bidirectional flow keys
normalize the endpoint/port pair and protocol; connection records track first
and last seen, total/forward/backward packets, and active/closed status. A
bounded queue feeds a dedicated database worker so the Scapy callback does not
perform SQL writes. Persisted counters may lag the live status counter until
the worker drains its queue or the session is stopped.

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

`POST /analyze/predict` (also available at `/api/analyze/predict`) accepts either
a `connection_id` or flow features:

```json
{
  "connection_id": 12,
  "protocol": "TCP",
  "total_packets": 1200,
  "forward_packets": 1190,
  "backward_packets": 10,
  "packet_size": 60,
  "duration": 2,
  "syn_packets": 1180,
  "auto_alert": true
}
```

Feature fields may also be placed in a `features` object. The response includes
`label`, `confidence`, `severity`, `summary`, `auto_alert`, and optional
`alert_id`. The baseline flags high-rate, predominantly forward TCP/SYN traffic
and scans across multiple destination ports; ordinary flows return `benign`.
This is a deterministic heuristic implementation with a replaceable classifier
interface, not a trained Random Forest/XGBoost model. Malicious predictions
create an alert by default; set `auto_alert` false to disable that behavior.

## Statistics

`GET /statistics/summary` returns counts for packets, connections, legacy
captures, and alerts. `GET /statistics/overview` returns telemetry counts,
capture-session totals, active session count, and alert counts grouped by
status: `packet_count`, `connection_count`, `capture_session_count`,
`active_capture_sessions`, and `alerts_by_status`.

Additional endpoints are:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/statistics/protocols` | Packet and connection counts grouped by protocol |
| `GET` | `/statistics/top-talkers?limit=10` | Top packet sources/destinations with packet and byte totals |
| `GET` | `/statistics/timeline?window_minutes=60&bucket_minutes=5` | UTC packet/connection counts by time bucket |

Timeline `window_minutes` is 1–10080 and `bucket_minutes` is 1–1440; bucket size
must not exceed the window. Top-talker `limit` is 1–100.

## Alerts

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/alerts` | Create an alert and queue a notification |
| `GET` | `/alerts?status=open&severity=high&connection_id=12&limit=100&offset=0` | Search alerts |
| `GET` | `/alerts/{alert_id}` | Retrieve an alert |
| `PATCH` | `/alerts/{alert_id}` | Update workflow or notification status |

Alert states are `open`, `acknowledged`, and `resolved`. Severities are
`low`, `medium`, `high`, and `critical`. Creation requires `severity` and
non-empty `summary`; `connection_id`, endpoint addresses/ports, and
`detection_metadata` are optional. `alert_id` is the primary key. Notification
states are `pending`, `sent`, and `failed`; the default pluggable dispatcher is
a stub and does not send external messages. The older `id`, `title`, and
`description` fields remain in responses for compatibility.

The same alert, analysis, and statistics routes are mounted at both `/api/...`
and `/api/v1/...`.

## Operational behavior

`GET /health` returns `{"status":"ok"}`. This is a process check, not a database
readiness check. API authentication and tenant isolation are not included in
this scaffold; do not expose it publicly without adding them.
