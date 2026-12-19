# NetScope API

Base URL: `http://127.0.0.1:8000`. All REST routes are versioned under `/api/v1`.
Interactive OpenAPI documentation is served at `/docs`, the schema at `/openapi.json`. The
OpenAPI schema is the authoritative field list; this page explains behavior.

## Conventions

* JSON everywhere except the file upload (raw bytes) and the CSV export.
* Timestamps are ISO 8601 in UTC.
* Errors use FastAPI's shape: `{"detail": "message"}`, `{"detail": {"code": "...", "message": "..."}}`
  for capture errors, or a list of validation errors (HTTP 422).
* "Session" parameters default to the **most recent** session when omitted. An unknown
  `session_id` is HTTP 404.
* No authentication: the API binds to `127.0.0.1` and is meant for the local user. See
  [security.md](security.md) before exposing it.

### Request protection

| Check | Behavior |
|---|---|
| Host header | Must be in `NETSCOPE_ALLOWED_HOSTS` (default `127.0.0.1`, `localhost`), otherwise HTTP 400. Applies to WebSocket too (DNS rebinding). |
| Cross-site writes | `POST`, `PUT`, `PATCH`, `DELETE` with an `Origin` header that is not in `NETSCOPE_CORS_ORIGINS` are rejected with HTTP 403. Requests without `Origin` (curl, scripts) are allowed. |
| CORS | Only `NETSCOPE_CORS_ORIGINS` may read responses; methods GET/POST/PATCH/PUT/DELETE, header `Content-Type`. |
| Upload type | `/capture/import` requires `Content-Type: application/octet-stream` (or a pcap type), which forces a CORS preflight. |

## Health

### `GET /api/v1/health`

| HTTP | `status` | Meaning |
|---|---|---|
| 200 | `ok` | All components healthy |
| 200 | `degraded` | API and database fine; engine binary missing or failing |
| 503 | `error` | Database unreachable |

```json
{
  "status": "ok",
  "environment": "development",
  "server_time": "2026-12-16T10:00:00Z",
  "uptime_seconds": 2.1,
  "components": {
    "api": { "status": "ok", "version": "1.0.0" },
    "database": { "status": "ok", "dialect": "sqlite", "detail": null },
    "engine": {
      "status": "ok",
      "binary": "netscope-engine.exe",
      "detail": null,
      "info": {
        "name": "netscope-engine",
        "version": "1.0.0",
        "ipc_protocol_version": 2,
        "build": { "compiler": "clang 22.1.8", "platform": "windows", "architecture": "x86_64",
                   "cxx_standard": 202002, "build_type": "release" },
        "capabilities": {
          "pcap_backend": "none",
          "pcap_version": null,
          "live_capture": false,
          "live_capture_detail": "Npcap is not installed (wpcap.dll not found). Install it from https://npcap.com to enable live capture.",
          "offline_capture": true
        }
      }
    }
  }
}
```

* `pcap_backend` is the capture library the engine **loaded at runtime** (`npcap`, `libpcap` or
  `none`). `live_capture` is true only when it loaded; `live_capture_detail` says why not.
* Engine probe results are cached for `NETSCOPE_ENGINE_PROBE_CACHE_SECONDS` (30 s).
* File-system paths are never returned; they appear only in the API log.

## Capture

| Method and path | Purpose |
|---|---|
| `GET /api/v1/interfaces` | Interfaces the engine can capture on, with addresses and flags. `available: false` plus `detail` when no capture library is installed. |
| `GET /api/v1/capture/status` | Whether a session is running, its row, live counters (elapsed, packets, bytes, drops, last-second throughput) and capability flags. |
| `POST /api/v1/capture/start` | Start a live capture. Body: `{"interface": "...", "filter": "tcp port 443", "promiscuous": false, "duration_seconds": 600}`. HTTP 202 with the new session. |
| `POST /api/v1/capture/stop` | Ask the engine to stop and wait for the session to finish. Returns the final session. |
| `POST /api/v1/capture/import?filename=x.pcap&filter=...` | Upload a `.pcap`/`.pcapng` file as the raw body (`Content-Type: application/octet-stream`, max `NETSCOPE_MAX_UPLOAD_BYTES`, 512 MiB). The file must start with a pcap/pcapng magic number. HTTP 202 with the session; analysis continues in the background and the file is deleted afterwards. |

Only one session runs at a time. Capture errors:

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `unknown_interface` | Not one of `GET /interfaces` |
| 409 | `capture_running` | Another session is running |
| 409 | `no_capture` | Stop requested but nothing runs |
| 503 | `capture_unavailable` | No capture library (Npcap/libpcap) |
| 503 | `engine_unavailable` | Engine binary not found |
| 500 | `engine_failed` | The engine process could not be started |

Upload errors: 413 (too large), 415 (wrong content type or not a capture file), 400 (empty).

A filter that the capture library rejects, or a capture/file error during the session, ends the
session with `status: "failed"` and the engine's message in `error`.

## Sessions

| Method and path | Purpose |
|---|---|
| `GET /api/v1/sessions?limit=50&offset=0&kind=live\|file` | Sessions, newest first, with `total` |
| `GET /api/v1/sessions/{id}` | One session |
| `DELETE /api/v1/sessions/{id}` | Delete the session and everything collected in it (HTTP 204; 409 while it runs) |

Session fields include `status` (`starting`, `running`, `completed`, `stopped`, `failed`),
`end_reason`, `packets`, `bytes`, `dropped_kernel` (driver), `dropped_queue` (engine ring),
`packets_stored`, `packets_suppressed` (summaries not stored: over the rate limit, or dropped by
the engine's output under live backpressure), `malformed`, `first_packet_at`, `last_packet_at`,
`packets_purged` (packet metadata removed by retention).

## Packets

| Method and path | Purpose |
|---|---|
| `GET /api/v1/packets` | Stored packet summaries, newest first |
| `GET /api/v1/packets/{id}` | One packet |
| `GET /api/v1/packets/export.csv` | The same filters, streamed as CSV (cells starting with `= + - @` are prefixed with `'` to prevent formula injection) |

Query parameters: `session_id`, `protocol` (any layer, case-insensitive, e.g. `dns`, `TCP`,
`ARP`), `ip` (source or destination), `port` (source or destination), `q` (substring of info,
name, address or MAC), `malformed` (`true`/`false`), `limit` (≤ 500), `before_id` (keyset
pagination: pass the previous page's `next_before_id`). `total_estimate` is the stored count for
unfiltered queries, otherwise `null`.

Packet fields: `ts`, `length`, `caplen`, `proto`, `network`, `transport`, `app`, `src`, `dst`,
`sport`, `dport`, `src_mac`, `dst_mac`, `ttl`, `flags`, `vlan`, `name` (DNS name, TLS SNI, HTTP
Host or DHCP hostname), `info`, `malformed`, `truncated`. There is no payload and no URL path.

## Traffic and protocols

| Method and path | Purpose |
|---|---|
| `GET /api/v1/traffic/summary?session_id=` | Totals, duration, average and peak throughput, protocol shares |
| `GET /api/v1/traffic/history?session_id=&bucket_seconds=&last_seconds=` | Throughput points (bytes, packets, drops per bucket) and bytes per bucket for the top 6 protocols. The bucket is chosen automatically (1 s up to a "nice" size that keeps ≤ 360 points) unless given. |
| `GET /api/v1/protocols?session_id=` | Application-level and transport-level protocol statistics |

## Devices and endpoints

| Method and path | Purpose |
|---|---|
| `GET /api/v1/devices?q=&sort=last_seen\|first_seen\|packets\|hostname\|ip&limit=&offset=` | Local devices learnt passively from ARP, NDP, DHCP and local traffic: MAC, hostname, IPv4/IPv6, all addresses, sources, first/last seen, `locally_administered` (randomized MAC) |
| `GET /api/v1/devices/{id}` | One device |
| `GET /api/v1/endpoints?q=&scope=all\|local\|remote&sort=bytes\|packets\|last_seen\|first_seen\|ip` | IP endpoints across sessions with bytes/packets in and out, names from DNS/SNI/HTTP/DHCP, number of sessions |

## Alerts

| Method and path | Purpose |
|---|---|
| `GET /api/v1/alerts?status=open\|acknowledged\|all&severity=&session_id=&limit=&offset=` | Alerts, newest first, with `total` and `open_by_severity` |
| `GET /api/v1/alerts/{id}` | One alert |
| `PATCH /api/v1/alerts/{id}/acknowledge` | Acknowledge |
| `PATCH /api/v1/alerts/{id}/reopen` | Reopen |
| `POST /api/v1/alerts/acknowledge-all` | Acknowledge every open alert; returns `{"acknowledged": n}` |

Alert fields: `rule`, `severity` (`info`, `low`, `medium`, `high`), `subject`, `title`,
`description`, `evidence` (rule-specific counts, thresholds and samples), `first_seen`,
`last_seen`, `count` (repeats within 5 minutes are merged), `status`. Rules are listed in
[architecture.md § 3.6](architecture.md#36-detection).

## Reports

`GET /api/v1/reports/sessions/{id}?top=20`: one document with the session, summary, transport
statistics, top talkers, top names (DNS, SNI, HTTP Host, DHCP), top conversations (client,
server, protocol, port, service), devices seen, alerts and notes about data limits.

## Settings

`GET /api/v1/settings` and `PUT /api/v1/settings` (the full object; unknown fields are
rejected). Settings apply to the next session.

| Field | Default | Meaning |
|---|---|---|
| `packet_rate_live` | 200 | Packet summaries stored per second of live capture (0–10 000) |
| `packet_rate_file` | 2000 | Packet summaries stored per second of traffic in a file (0–100 000) |
| `retention_packet_hours` | 24 | Packet metadata kept after the session started |
| `retention_session_days` | 30 | Sessions, samples and alerts kept |
| `default_interface`, `default_filter`, `promiscuous` | none, none, false | Capture page defaults |
| `detection.*` | see [architecture.md § 3.6](architecture.md#36-detection) | Rule thresholds and on/off switches |

## WebSocket `/ws/live`

The single real-time channel, protocol version **2**. JSON text frames.

* **Origin check**: browsers do not apply CORS to WebSockets, so handshakes whose `Origin` is not
  in `NETSCOPE_CORS_ORIGINS` are closed (1008). Clients without `Origin` are accepted.
* **Connection limit**: at most `NETSCOPE_WS_MAX_CONNECTIONS` (16); more are closed with 1013
  ("try again later").
* Frames larger than `NETSCOPE_WS_MAX_MESSAGE_BYTES` (64 KiB) close the connection (1009).
* Each client has a bounded queue; a slow client loses its oldest messages.

Server → client:

| `type` | Fields | When |
|---|---|---|
| `hello` | `protocol` (2), `api_version`, `server_time`, `heartbeat_seconds`, `capture: {active, session_id}` | On connect |
| `heartbeat` | `server_time` | Every `NETSCOPE_WS_HEARTBEAT_SECONDS` (5) |
| `pong` | `server_time` | Reply to `ping` |
| `capture_state` | `session_id`, `status`, `kind`, `source`, `error` | Session starting, running, and finished |
| `stats` | `session_id`, `ts`, `duration`, `packets`, `bytes`, `protocols`, `top_endpoints` (5), `capture` (drops), `totals` | Every second of a **live** session |
| `capture_progress` | `session_id`, `packets`, `bytes`, `packet_time` | Up to four times a second during a **file** import |
| `packets` | `session_id`, `items` (`ts`, `proto`, `src`, `dst`, `sport`, `dport`, `len`, `info`) | Sampled summaries, at most `NETSCOPE_WS_PACKETS_PER_SECOND` (25) per second |
| `alert` | `id`, `session_id`, `rule`, `severity`, `subject`, `title`, `description`, `first_seen` | A new alert (not repeats) |
| `error` | `code` (`invalid_json`, `unsupported_message`, `binary_not_supported`), `message` | Bad client message; the connection stays open |

Client → server: `{"type": "ping"}`.
