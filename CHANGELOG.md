# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-16

All seven milestones of [docs/architecture.md](docs/architecture.md#6-milestones) are implemented.
Live capture with Npcap on Windows is implemented but **untested** (no Npcap on the development
machine); it was tested on Linux with libpcap.

### Added

- **Packet engine (M2):** capture abstraction; Npcap/libpcap loaded at runtime (no SDK needed to
  build); interface listing; live capture with BPF filter, promiscuous mode, duration and packet
  limits; dependency-free `.pcap`/`.pcapng` reader; bounds-checked parsers for Ethernet, VLAN,
  Linux cooked capture, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6/NDP, DNS, mDNS, DHCP, TLS
  ClientHello SNI and HTTP request lines; per-second aggregation (protocols, endpoints,
  conversations, DNS, neighbours); NDJSON protocol version 2 with `stop`/`ping` control; fuzz and
  fixture tests; `netscope_bench`.
- **Backend (M3):** engine supervisor, capture sessions (live and file import), event bus,
  batched ingest into SQLite, REST endpoints for capture, sessions, packets (filters, cursor
  paging, CSV export), protocols, traffic series, inventory, alerts, reports and settings; live
  WebSocket v2 messages; retention job; Alembic migration.
- **Dashboard (M4):** Overview, Capture, Live Traffic, Packet Explorer and Protocol Analytics
  pages; accessible SVG charts with tooltips, legends and table views; a protocol keeps its colour
  for the whole session.
- **Devices and endpoints (M5):** passive discovery from ARP, NDP, DHCP and local traffic;
  device and endpoint pages with search; per-session historical reports (print / JSON).
- **Anomaly detection (M6):** explainable rules (port scan, host sweep, ARP scan, SYN flood,
  traffic spike, DNS failures, malformed packets, ARP/NDP address conflict, capture drops, new
  device) with configurable thresholds, deduplication, evidence and acknowledgement.
- **Hardening (M7):** [benchmarks](docs/benchmarks.md); cross-site write protection; WebSocket
  connection limit; production Content-Security-Policy; upload validation; CSV formula
  escaping; CI workflow for Windows and Linux (not yet run); `windows-zig-release` preset;
  `scripts/make_bench_capture.py`.

### Fixed

- File imports silently lost most packet summaries when the API read slower than the engine
  wrote; file reads now apply backpressure instead of dropping.
- A live capture on an idle interface could never end (`--duration`, `stop`), because a blocking
  pcap read does not time out before the first packet on some platforms.
- Packet ingest was about 3× slower than necessary (per-row `INSERT`s).
- Packet-explorer protocol filter is case-insensitive.
- GCC `-Wsign-conversion` errors on Linux.
- Audit findings P2-1, P3-2, P3-3, P3-9 and P3-12 (see
  [ENGINEERING_AUDIT.md §8](docs/ENGINEERING_AUDIT.md#8-follow-up-in-version-100-2026-12-16)).

### Changed

- Version 1.0.0 for engine, API and dashboard. Engine IPC protocol version 2 (the dashboard
  warns when the API speaks another version).
- The API prefers the release engine build when both exist.

## [0.1.0] - Milestone 1

### Fixed: engineering audit (see docs/ENGINEERING_AUDIT.md)

- Engine no longer reports `live_capture: true` just because the Npcap/libpcap SDK was linked;
  capability flags are true only for implemented features (P1-1).
- PowerShell scripts no longer abort under Windows PowerShell 5.1 when their output is redirected
  and a native tool writes to stderr (P1-2).
- `/ws/live` answers binary frames with a `binary_not_supported` error instead of crashing (P2-2).
- API rejects unexpected `Host` headers (`NETSCOPE_ALLOWED_HOSTS`) to prevent DNS rebinding (P2-3).
- `npm start` works without the standalone-output warning; standalone output is enabled only for
  the Docker image (P2-4).
- Corrected documentation that overstated security controls, CI and Npcap DLL handling (P2-5).
- Tests no longer depend on `NETSCOPE_*` variables in the shell; added migration, real-engine
  contract, Host-header and binary-frame tests (P3-6, P3-8). `migrations/versions/` is tracked (P3-7).

### Added: Milestone 1 (project bootstrap)

- Monorepo layout: `engine/` (C++20), `apps/api` (FastAPI), `apps/web` (Next.js), `docs/`, `scripts/`.
- Engine: CMake project with presets for MSVC, an admin-free Zig/clang toolchain, Linux and
  Linux+ASan; optional Npcap/libpcap detection; `--health`/`--version`/`--help` CLI reporting
  build and capture capabilities as JSON; doctest unit tests and ctest smoke tests.
- API: settings via `NETSCOPE_*` environment variables, SQLAlchemy 2 database layer (SQLite WAL),
  Alembic migration setup, `GET /api/v1/health` (API, database, engine), `/ws/live` WebSocket
  with origin check, hello, heartbeat and ping/pong; pytest suite.
- Dashboard: dark-first shell with navigation, Overview page with live system status and an
  honest empty state, WebSocket connection indicator with backoff reconnects; Vitest suite.
- Docker Compose for API + dashboard (loopback-only ports).
- Documentation: architecture, API, engine, Windows/Linux setup, security.
