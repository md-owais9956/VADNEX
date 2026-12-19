# Benchmarks

Measured numbers for NetScope 1.0.0, so that performance claims elsewhere in the docs can be
checked. All figures come from one machine and are **not** a guarantee for other hardware.
Live-capture throughput was **not** measured (see [Not measured](#not-measured)).

## Test machine

| | |
|---|---|
| CPU | Intel Core i5-12500H (laptop, mains power) |
| Memory | 16 GB |
| OS | Windows 11 |
| Engine build | `windows-zig-release` preset (clang 22, `-O3`), version 1.0.0 |
| API | Python 3.12, SQLite (WAL) on the same NVMe drive as the capture file |

## Inputs

* **Parser benchmark**: the frames of `tests/fixtures/pcap/mixed.pcap` and `portscan.pcap`,
  replayed from memory. These are mixed Ethernet/ARP/IPv4/IPv6/TCP/UDP/ICMP/DNS/DHCP/TLS/HTTP
  frames, including malformed and truncated ones.
* **File benchmark**: a synthetic 1,000,000-packet capture (109.6 MB, 600 s of traffic) that
  repeats the frames of `mixed.pcap`:

  ```powershell
  python scripts\make_bench_capture.py $env:TEMP\big.pcap
  ```

  The file is a benchmark input only. Synthetic traffic is never shown as real traffic.

## 1. Engine processing thread (no I/O)

```powershell
.\scripts\build-engine.ps1 -Preset windows-zig-release
.\engine\build\windows-zig-release\tests\netscope_bench.exe 200000
```

| Stage | Throughput |
|---|---|
| Parse + aggregate (statistics, endpoints, conversations, DNS, detectors' inputs) | 2.8–3.5 M packets/s (190–236 MB/s) |
| Packet summary → JSON, through an `nlohmann::json` tree (reference) | ≈ 75 k summaries/s |
| Packet summary → JSON, direct writer (used by the engine) | ≈ 330 k summaries/s (341 bytes each) |

The direct writer is tested against the reference for every fixture packet and for fuzzed input
(`test_capture.cpp`, `test_robustness.cpp`), so both produce the same JSON.

## 2. Engine reading a capture file

`netscope-engine --read big.pcap --packet-rate N > NUL` (best of two runs). `--packet-rate`
limits how many packet summaries per second **of traffic** are emitted; statistics always count
every packet.

| `--packet-rate` | Summaries emitted | Time | Throughput |
|---|---|---|---|
| 0 (statistics only) | 0 | 0.36 s | 2.8 M packets/s |
| 200 | 120,000 | 0.52 s | 1.9 M packets/s |
| 2000 (import default) | 1,000,000 | 1.60 s | 626 k packets/s |

## 3. Full import through the API

The file uploaded with `POST /api/v1/capture/import`, timed until the session reports `completed`.
This includes the engine, NDJSON parsing, aggregation, detection and SQLite writes.

| Summary rate (Settings → *Packet summaries per second of traffic (files)*) | Time | Packet rows stored |
|---|---|---|
| 0 | 1.1 s | 0 |
| 200 | 9.6 s | 120,000 |
| 2000 (default) | 70 s | 1,000,000 |

After that import (1,000,000 stored rows, database 276 MB):

| Query | Time |
|---|---|
| `GET /api/v1/packets?protocol=dns&limit=100` (filtered page) | 18 ms |
| `GET /api/v1/reports/sessions/{id}` (full report) | 0.36 s |

The bottleneck of a large import is SQLite inserts (≈ 70 µs per stored packet row). Lower the
file summary rate if you mostly need statistics.

## Changes made because of these measurements

| Finding | Fix |
|---|---|
| Summary serialization through a JSON tree limited file reads to ≈ 130 k packets/s at full rate | Direct JSON writer: 4.4× faster |
| During file import the engine's output queue **dropped about 97% of the summaries**, and the drops were not reported | File reads now block instead of dropping (live capture still drops, and counts it); `output_dropped` is included in the session's *suppressed* count |
| The ORM bulk insert issued one `INSERT` per row: 239 s for 1 M rows | SQLAlchemy Core `executemany` and 5000-row batches (`NETSCOPE_DB_FLUSH_ROWS`): 70 s |

## Not measured

* **Live capture throughput.** Npcap is not installed on the test machine. Live capture was
  checked functionally on Linux (libpcap 1.10.4, loopback, inside an unprivileged user
  namespace): packets were decoded, `--duration` and the `stop` command ended the session
  promptly on an idle interface. Kernel drop rates under load were not measured.
* PostgreSQL. All numbers use SQLite.
* Dashboard rendering performance beyond the 200-packet live buffer.

## Reproducing

1. Build the release engine and run `netscope_bench` (section 1).
2. Generate `big.pcap` and time the engine (section 2).
3. Start the API with a throw-away database (`NETSCOPE_DATABASE_URL=sqlite:///C:/tmp/bench.db`),
   import `big.pcap` from the Capture page or with `POST /api/v1/capture/import`, and time it
   (section 3).
