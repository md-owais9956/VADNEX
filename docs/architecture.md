# NetScope Architecture

> Status: version 1.0.0. All seven milestones are implemented. Sections marked **(not
> implemented)** describe designs that are documented for the future but do not exist in the code.

## 1. Goals and non-goals

NetScope captures real packets on an interface the operator is authorized to monitor (or
reads a capture file), parses protocol headers safely, aggregates traffic into one-second
windows, stores bounded history, detects explainable anomalies and presents all of it in a
web dashboard.

Non-goals: payload storage or inspection beyond protocol metadata, TLS decryption,
credential extraction, active scanning of any kind, and any internet-facing capture service.
NetScope is passive: it never sends packets.

## 2. Component overview

```mermaid
flowchart LR
    NIC[(Network interface)] -->|Npcap / libpcap, loaded at runtime| CAP
    PCAP[(.pcap / .pcapng file)] --> CAP
    subgraph ENGINE[netscope-engine  C++20  minimum privilege]
        CAP[Capture source] -->|SPSC ring, drops when full| PAR[Parser]
        PAR --> AGG[Aggregator 1 s windows]
        AGG --> OUT[stdout writer thread]
    end
    OUT -->|NDJSON over stdout pipe| SUP
    SUP -->|control over stdin pipe| CAP
    subgraph API[FastAPI backend  unprivileged]
        SUP[Capture manager + engine supervisor] --> ING[Session ingestor]
        ING --> DET[Detection rules]
        ING --> WR[Batched DB writer thread]
        ING --> BUS[Event bus]
        BUS --> WS[/ws/live]
        REST[REST /api/v1]
        RET[Retention job]
    end
    WR --> DB[(SQLite WAL)]
    REST --> DB
    RET --> DB
    WS --> WEB[Next.js dashboard]
    REST --> WEB
```

| Layer | Component | Language | Responsibility |
|---|---|---|---|
| A | Capture (`engine/src/capture`) | C++20 | Runtime loading of Npcap/libpcap, interface enumeration, live capture with BPF filters and drop statistics, dependency-free `.pcap`/`.pcapng` reader |
| B | Parser (`engine/src/parser`) | C++20 | Bounds-checked decoding: Ethernet (+VLAN), Linux SLL/SLL2, raw IP, BSD loopback, ARP, IPv4 (+fragments), IPv6 (+extension headers), TCP, UDP, ICMP, ICMPv6/NDP, DNS, DHCP, TLS ClientHello (SNI, versions), HTTP request method and Host |
| C | Aggregator and session (`engine/src/core`) | C++20 | Per-second windows (protocols, transport, endpoints, conversations, neighbors, DNS, SNI, HTTP hosts, malformed counts, capture counters), rate-limited packet summaries, NDJSON output |
| D | Backend API (`apps/api/app/api`, `app/websocket`) | Python / FastAPI | Capture sessions, engine supervision, file upload, REST, WebSocket fan-out, validation, CSRF and Host checks |
| E | Storage (`apps/api/app/models`, `apps/api/migrations`) | SQLAlchemy 2 + Alembic | Sessions, packet metadata (no payload), 1 s traffic samples, per-session tables, devices, endpoints, alerts, settings |
| F | Analytics and detection (`apps/api/app/services`) | Python | Rule-based detection, bucketed history, protocol statistics, reports, retention |
| G | Dashboard (`apps/web`) | Next.js + TypeScript + Tailwind | Overview, capture, live traffic, packet explorer, protocols, devices, endpoints, alerts, reports, settings |

## 3. Key decisions

### 3.1 Engine ⇄ backend IPC: child process with anonymous pipes

The API spawns `netscope-engine` as a child process (`subprocess` with an argument vector,
never a shell) and talks to it over the child's **stdin/stdout pipes**:

* **stdout**: newline-delimited JSON (NDJSON), protocol version 2: `hello`, `stats` (one per
  1 s window), `packets` (batches of packet *summaries*), `error`, `bye`, `pong`.
  The exact schema is in [packet-engine.md](packet-engine.md) and is validated on the API side
  by pydantic models (`app/schemas/engine_events.py`); invalid lines are counted and ignored.
* **stdin**: NDJSON control commands `{"type":"stop"}` and `{"type":"ping"}`.
* **stderr**: human-readable diagnostics. The API keeps the last lines for error reports.

Anonymous pipes have **no listening endpoint**, so no other local user or remote host can
connect to the engine. This works the same way on Windows and Linux.

Not implemented: an "engine connects out to the API with a per-session token" mode for
installations where only an elevated process may capture.

### 3.2 Privilege separation

* **Windows**: with Npcap installed without the *"Restrict Npcap driver's access to
  Administrators only"* option, nothing needs elevation. The engine loads `wpcap.dll` with
  `LoadLibraryExW` from `System32\Npcap` at runtime; when Npcap is missing it still starts and
  reports `live_capture: false` with the reason.
* **Linux**: grant capabilities to the engine binary only:
  `sudo setcap cap_net_raw,cap_net_admin=eip engine/build/linux/netscope-engine`. The API and web
  run as a normal user. `libpcap.so` is loaded with `dlopen` at runtime.
* File analysis needs no capture library and no privileges. BPF filters on files do need the
  pcap library (the engine uses `pcap_compile` through the same runtime binding).

### 3.3 Capture abstraction

```cpp
class CaptureSource {                       // engine/include/netscope/capture.hpp
  public:
    virtual NextStatus next(RawPacket& out) = 0;  // Packet / Timeout / EndOfInput / Error
    virtual CaptureStats stats() const = 0;       // received, dropped_kernel, filtered_out
    virtual std::uint32_t link_type() const = 0;
    ...
};
```

Implementations: `PcapLiveSource` (Npcap and libpcap share the pcap API, bound at runtime) and
`PcapFileSource`, a dependency-free reader for classic pcap (both byte orders, micro- and
nanosecond timestamps) and pcapng (SHB/IDB/EPB/SPB/PB; other blocks skipped; per-interface
timestamp resolution). Reader limits: 256 KiB per record, 16 MiB per block.

### 3.4 Threading and backpressure in the engine

```
live:  capture thread ──► SPSC ring (fixed, preallocated) ──► parse+aggregate thread ──► stdout writer thread
file:  read + parse + aggregate inline (no ring, no drops) ──────────────────────────► stdout writer thread
```

* **Live**: the ring has a fixed capacity (`--queue`, default 8192). When it is full the capture
  thread **drops and counts** instead of blocking, so the driver buffer is never stalled by
  downstream work. Windows are wall-clock seconds and are emitted even when idle.
* **Live reads never block indefinitely.** On several platforms (Linux TPACKET_V3 among them)
  the pcap read timeout starts only when a packet arrives, so a blocking read on an idle
  interface may never return. The capture thread therefore uses non-blocking reads and waits on
  the handle itself (`poll` on the selectable descriptor, or the Npcap read event) for at most
  100 ms, and `pcap_breakloop` wakes it at shutdown. `--duration` and `stop` take effect within
  about 100 ms even when no traffic arrives.
* **File**: windows follow packet timestamps; no idle windows are invented.
* At most `--packet-rate` packet summaries are produced per window (live default 200/s, file
  default 2000 per second of traffic); the rest are counted as `packets_suppressed`. Statistics
  always count every packet.
* The stdout writer queues events. During **live capture**, if the API reads too slowly, it
  drops `packets` batches (counted per summary as `output_dropped`) and never drops `stats`,
  `error` or lifecycle events. When **reading a file** it waits instead, so no summary is lost.
* Counters: received, processed, dropped by kernel/driver, dropped by the ring, queue high
  water mark, summaries emitted/suppressed, output drops.

### 3.5 Backend data flow

* `CaptureManager` starts one engine process per session (one session at a time). Reader
  threads pass stdout lines to the event loop through a bounded queue, so a slow API blocks
  the pipe instead of growing memory.
* `SessionIngestor` validates each event, updates totals, runs the detection rules on each
  `stats` window, collects device/endpoint/name observations and publishes live events
  (`capture_state`, `stats`, `capture_progress`, `packets` limited to 25 summaries/s, `alert`) to
  the `EventBus`. Each WebSocket subscriber has a bounded queue that drops its oldest messages.
* Database writes are batched (every `db_flush_seconds` = 1 s or `db_flush_rows` = 5000 rows)
  and run in a worker thread using Core `executemany` inserts.
* When a session ends, the row records the final status (`completed`, `stopped`, `failed`), the
  end reason and the engine's error, if any. Sessions left `running` by a crashed API are marked
  `failed` at the next start.
* Retention (every 10 min): packet metadata is deleted `retention_packet_hours` (24 h) after
  its session started; sessions with their samples, tables and alerts after
  `retention_session_days` (30 d). Devices and endpoints whose last session is gone are removed.
  One-second samples are not rolled up into coarser buckets; history queries bucket them on read.

### 3.6 Detection

Rules run per one-second window in `app/services/detection.py` and are fully explainable:
each alert stores its rule, subject, a human-readable description and the evidence (counts,
thresholds, samples). Repeats of the same rule and subject within 5 minutes increment the
existing alert's `count`.

| Rule | Severity | Trigger (defaults, editable in Settings) |
|---|---|---|
| `port_scan` | high | one host sends SYNs to ≥ 50 distinct ports in 1 s |
| `host_sweep` | medium | one host probes (SYN / ICMP echo) ≥ 30 distinct hosts in 1 s |
| `arp_scan` | medium | one host ARP-requests ≥ 30 distinct addresses in 1 s |
| `syn_flood` | high | ≥ 500 SYNs/s from one host |
| `traffic_spike` | medium | throughput ≥ 5 × the EWMA baseline and ≥ 1 MB/s (after 30 windows of baseline) |
| `dns_failures` | low | ≥ 30 NXDOMAIN responses/s |
| `malformed_traffic` | low | ≥ 100 malformed packets/s |
| `arp_conflict` | high | one IP claimed by two MACs via ARP/NDP |
| `capture_drops` | low | the driver or the engine dropped packets |
| `new_device` | info | live capture only: a MAC not seen in any earlier session |

These are heuristics. They can miss slow scans and can fire on legitimate bursts.

### 3.7 Storage

SQLAlchemy 2 with Alembic migrations (`apps/api/migrations`). SQLite in WAL mode with
`synchronous=NORMAL` and one batched writer. Timestamps are stored as UTC. The database URL is a
single setting (`NETSCOPE_DATABASE_URL`); only SQLite is tested.

Tables: `capture_sessions`, `packets` (header metadata only), `traffic_samples` (one row per
1 s window with protocol/transport JSON), `session_endpoints`, `session_names`,
`session_conversations`, `devices`, `endpoints`, `alerts`, `settings`.

### 3.8 Frontend

Next.js App Router with client components. One `LiveProvider` owns the only WebSocket, reduces
its messages into shared state (capture state, the last 120 s of statistics, a packet sample
buffer, recent alerts) and reconnects with exponential backoff, including when the socket stays
open but no heartbeat arrives for three intervals. REST data is loaded with a small `useApi` hook
that keeps the previous data on errors.

Charts are hand-written SVG (no chart library), following one set of rules: one y axis, 2 px
lines, hairline grid, a crosshair tooltip that lists every series (keyboard accessible), a legend
for two or more series, a table view for every chart, and categorical colors validated for
color-vision deficiency on the dark surface. A protocol keeps its color for the page's lifetime.

### 3.9 Remote dashboard mode (not implemented)

An agent on the monitored machine would make an **outbound** TLS WebSocket connection to a
central dashboard and push only aggregates. A hosted dashboard cannot capture from a user's
network without a locally installed agent.

## 4. Repository layout

```
NetScope/
├── apps/
│   ├── api/            FastAPI backend (app/, migrations/, tests/)
│   └── web/            Next.js dashboard (src/app, src/components, src/lib)
├── engine/             C++20 engine (include/, src/{capture,parser,core}, tests/)
├── docs/               Architecture, API, engine, setup, security, benchmarks
├── scripts/            PowerShell helpers and the fixture generator
├── tests/fixtures/pcap Deterministic sample captures (scripts/make_fixtures.py)
├── .github/workflows   CI (Windows + Linux)
├── docker-compose.yml  API + web containers (the engine runs on the host)
└── .env.example
```

## 5. Technical risks

| Risk | Impact | Mitigation |
|---|---|---|
| Npcap not installed or admin-only on Windows | No live capture | Runtime loading: the engine still runs, reports why, and file analysis keeps working |
| Docker Desktop cannot capture host traffic on Windows | Containerized engine sees only VM traffic | The engine is not containerized; compose runs only API and web |
| High packet rates overwhelm Python | Lag and memory growth | Aggregation in C++, bounded queues on both sides, rate-limited summaries ([benchmarks.md](benchmarks.md)) |
| Malformed or hostile packets | Memory-safety bugs | Bounds-checked `ByteReader` with sticky failure, DNS pointer limits, size limits in the file reader, random and bit-flip fuzz tests, ASan/UBSan preset in CI |
| SQLite write contention | API stalls | WAL, one batched writer thread, 30 s busy timeout |
| Sensitive metadata (IPs, hostnames, DNS names) | Privacy | No payloads or URL paths stored, retention limits, loopback-only binding |
| Heuristic detection | False positives / negatives | Every alert shows its rule, threshold and evidence; thresholds are configurable |

## 6. Milestones

1. **Bootstrap**: monorepo, engine health/version CLI, API health and WebSocket, dashboard shell.
2. **Packet engine**: capture abstraction, runtime pcap loading, pcap/pcapng reader, parsers, fixtures, fuzz tests.
3. **Backend integration**: supervisor, NDJSON v2, sessions, models and migration, REST, file import.
4. **Monitoring dashboard**: overview, capture control, live traffic, packet explorer, protocol analytics.
5. **Devices and endpoints**: passive discovery (ARP, NDP, DHCP, local traffic), search, session reports.
6. **Anomaly detection**: rule engine, alert persistence, deduplication, acknowledgement.
7. **Hardening**: benchmarks and performance fixes, cross-site write protection, WebSocket limits, CI, release docs.
