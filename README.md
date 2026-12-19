# NetScope
---

**Understand Your Network. See Every Connection.**



NetScope is an open-source network monitoring platform: a C++20 packet engine, a FastAPI backend
and a Next.js dashboard. It captures traffic live or analyses capture files, and shows protocols,
devices, endpoints, throughput and explainable alerts. It is meant for networks you are
authorized to monitor.

> **Version 1.0.0.** All seven planned milestones are implemented and tested (see
> [Testing](#testing)). Live capture on Windows needs [Npcap](https://npcap.com) and has **not been
> tested** with Npcap yet; it was tested on Linux with libpcap. Capture-file analysis works
> everywhere without extra software. NetScope never shows simulated numbers as real traffic.

## Features

| Area | What you get |
|---|---|
| Capture | Live capture on a chosen interface (BPF filter, duration, promiscuous mode) or import of `.pcap`/`.pcapng` files up to 512 MiB. One session at a time, with drop counters at every stage |
| Decoding | Ethernet, VLAN, Linux cooked capture, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6/NDP, DNS, mDNS, DHCP, TLS SNI, HTTP request line. Headers only: payloads are never stored |
| Overview and Live Traffic | Throughput, packet rate and protocol mix, live (per second) or for any past session |
| Packet Explorer | Sampled packet summaries with filters (protocol, IP, port, text, malformed), details, CSV export |
| Protocol Analytics | Bytes and packets by application protocol and transport, protocols over time |
| Devices and Endpoints | Passive discovery from ARP, NDP, DHCP and local traffic; device names from DHCP; local/remote endpoints with names from DNS answers and traffic totals |
| Alerts | Rule-based detection: port scan, host sweep, ARP scan, SYN flood, traffic spike, DNS failures, malformed packets, address conflicts, capture drops, new device. Each alert states its rule, threshold and evidence |
| Reports | Per-session summary: totals, protocols, top talkers, names, devices, alerts; print or JSON |
| Settings | Capture defaults, summary rates, retention and every detection threshold, stored in the database |

Every chart has a table view, colours are checked for colour-vision deficiencies, and status is
never shown by colour alone.

## Architecture

```mermaid
flowchart LR
    NIC[(Interface / .pcap)] --> E[netscope-engine<br/>C++20 · capture · parse · aggregate]
    E -- NDJSON over stdout pipe --> A[FastAPI backend<br/>sessions · storage · detection]
    A -- control over stdin pipe --> E
    A --> DB[(SQLite)]
    A -- REST /api/v1 --> W[Next.js dashboard]
    A -- WebSocket /ws/live --> W
```

* The engine is the only component that needs capture rights, and it never listens on a socket.
  It aggregates every packet in C++ and sends per-second statistics plus a rate-limited sample of
  packet summaries.
* The API stores sessions, runs detection and fans out live events. The browser never receives
  the raw packet stream.

Details: [docs/architecture.md](docs/architecture.md).

## Technology

| Layer | Stack |
|---|---|
| Engine | C++20, CMake ≥ 3.24, Npcap (Windows) / libpcap (Linux) loaded at runtime, nlohmann/json, doctest |
| Backend | Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, Uvicorn |
| Frontend | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS 4, hand-written SVG charts, Vitest |
| Storage | SQLite (WAL). `NETSCOPE_DATABASE_URL` accepts other SQLAlchemy URLs, but only SQLite is tested |

## Quick start (Windows, PowerShell)

```powershell
.\scripts\bootstrap-toolchain.ps1                       # admin-free CMake + Ninja + clang
.\scripts\build-engine.ps1 -Preset windows-zig-release  # build + test the engine
.\scripts\setup.ps1                                     # API venv, migrations, npm ci

.\scripts\dev-api.ps1               # terminal 1 → http://127.0.0.1:8000/docs
.\scripts\dev-web.ps1               # terminal 2 → http://127.0.0.1:3000
```

Then open **Capture**, import a capture file (try `tests\fixtures\pcap\mixed.pcap` or
`portscan.pcap`) or, with Npcap installed, start a live capture.

Full instructions, including Npcap and troubleshooting: [docs/windows-setup.md](docs/windows-setup.md).
Linux: [docs/linux-setup.md](docs/linux-setup.md).

## API

REST under `/api/v1`: `health`, `interfaces`, `capture/{status,start,stop,import}`, `sessions`,
`traffic/{summary,history}`, `packets` (+ `export.csv`), `protocols`, `devices`, `endpoints`,
`alerts`, `reports/sessions/{id}`, `settings`. WebSocket: `/ws/live`.

Reference: [docs/api.md](docs/api.md). Interactive docs: `http://127.0.0.1:8000/docs`.
Engine CLI and NDJSON protocol: [docs/packet-engine.md](docs/packet-engine.md).

## Performance

On an Intel i5-12500H the engine parses and aggregates 2.8–3.5 M packets/s on one thread and
reads a 1 M-packet file in 0.4–1.6 s depending on how many summaries are kept. Importing it
through the API with every packet stored takes about 70 s (SQLite writes). Live-capture
throughput has not been measured. Method and full numbers: [docs/benchmarks.md](docs/benchmarks.md).

## Testing

```powershell
.\scripts\test-all.ps1
```

Runs the engine build and ctest (warnings as errors), ruff and pytest for the API, and tsc and
Vitest for the dashboard. The engine tests include fixture captures, a parser fuzz test and
live-session tests with simulated sources.

Verified for 1.0.0: all suites on Windows 11; the engine with GCC 13 (`linux`, `linux-asan`) on
Ubuntu 24.04 under WSL 2; live capture with libpcap on Linux loopback; the production dashboard
in headless Chrome against a real API. The CI workflow in `.github/workflows` has not run yet.

## Security and privacy

NetScope does not decrypt TLS, store payloads, extract credentials or send any packets;
discovery is passive. Everything binds to `127.0.0.1` by default, the API has **no
authentication** (do not expose it on a network), and no component needs administrator rights.
See [docs/security.md](docs/security.md) and [SECURITY.md](SECURITY.md).

## Limitations

* Live capture with Npcap on Windows is untested; please report results.
* No authentication: the API must stay on loopback.
* Passive discovery only finds devices that send traffic the capture can see. On switched
  networks that is mostly your own machine, broadcasts and multicast.
* Encrypted traffic is classified by port and TLS SNI only.
* Packet summaries are sampled (default 200/s live, 2000 per second of traffic for files);
  statistics count every packet.
* On Windows, Docker cannot capture host traffic, so the engine always runs natively. Docker
  images have not been built in testing.
* Only SQLite has been tested. MSVC builds have not been tested.

## Roadmap

See [docs/architecture.md § Milestones](docs/architecture.md#6-milestones) and the
[CHANGELOG](CHANGELOG.md).


## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Author

NetScope is designed and developed by **MOHD OWAIS**.


## License

[MIT](LICENSE)
