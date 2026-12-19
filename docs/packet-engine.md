# Packet engine

`engine/` is a C++20 program, `netscope-engine`, built with CMake. It is the only NetScope
component that touches network interfaces. It is normally started by the API, one process per
capture session.

## Layout

```
engine/
├── CMakeLists.txt          project, options, targets
├── CMakePresets.json       windows-msvc | windows-zig | windows-zig-release | linux | linux-asan
├── cmake/
│   ├── NetScopeDependencies.cmake  nlohmann/json 3.11.3, doctest 2.4.11 (SHA-256 pinned)
│   ├── NetScopeWarnings.cmake      warning flags, sanitizers
│   └── toolchains/zig.cmake        admin-free clang toolchain
├── include/netscope/       public headers (byte_reader, net_types, packet, capture,
│                           ring_buffer, aggregator, session, stdio_sink, cli, build_info)
├── src/
│   ├── main.cpp            argv → parse_cli → run_cli / streaming session
│   ├── capture/            pcap_runtime (runtime binding), pcap_live, pcap_file
│   ├── parser/             parser.cpp (link/network/transport), application.cpp (DNS, TLS, HTTP, DHCP)
│   └── core/               aggregator, session, stdio_sink, cli, build_info, net_types
└── tests/                  doctest unit + fuzz tests, ctest CLI tests, netscope_bench
```

`netscope_core` is a static library containing everything except `main()`, so the tests link
exactly the code that ships. There is **no build-time dependency on Npcap or libpcap**.

## CMake options

| Option | Default | Effect |
|---|---|---|
| `NETSCOPE_BUILD_TESTS` | `ON` | Build `netscope_engine_tests`, `netscope_bench` and the ctest tests |
| `NETSCOPE_WARNINGS_AS_ERRORS` | `OFF` (`ON` in `windows-zig*`) | `-Werror` / `/WX` |
| `NETSCOPE_ENABLE_SANITIZERS` | `OFF` (`ON` in `linux-asan`) | ASan + UBSan |

## CLI

```
netscope-engine --health                 one line of JSON (build + capabilities), exit 0
netscope-engine --version                "1.0.0", exit 0
netscope-engine --help                   usage, exit 0
netscope-engine --list-interfaces        JSON list of interfaces (needs Npcap/libpcap)
netscope-engine --capture <interface>    live capture, NDJSON on stdout
netscope-engine --read <file>            analyze a .pcap/.pcapng file, NDJSON on stdout

Options for --capture and --read:
  --filter <expr>       BPF filter (needs Npcap/libpcap, also for files)
  --max-packets <n>     stop after n packets
  --packet-rate <n>     packet summaries per second of traffic (default 200, 0 = none)
  --top <n>             endpoints listed per stats window (default 100)
Options for --capture only:
  --snaplen <bytes>     64-262144 (default 65535)
  --promisc             promiscuous mode
  --duration <seconds>  stop after this many seconds
  --queue <slots>       capture ring size, 256-1048576 (default 8192)
```

| Exit code | Meaning |
|---|---|
| 0 | Success (including a session that was stopped or reached its limit) |
| 1 | Unexpected internal error |
| 2 | Usage error (unknown argument, bad value) |
| 3 | Unavailable: capture library missing, file not found, interface cannot be opened |
| 4 | Capture or file error during the session (for example a corrupt file) |

### Capability flags (`--health`)

`capabilities.pcap_backend` is the capture library the engine **loaded at runtime**: `npcap`,
`libpcap` or `none`. `live_capture` is `true` only when it loaded; otherwise
`live_capture_detail` explains why (for example "Npcap is not installed (wpcap.dll not
found)…"). `offline_capture` is always `true`: the file reader has no dependencies.

### Loading Npcap / libpcap

* **Windows**: `wpcap.dll` lives in `%SystemRoot%\System32\Npcap`, outside the default DLL search
  path. The engine loads it with `LoadLibraryExW` from that directory
  (`LOAD_WITH_ALTERED_SEARCH_PATH`, so `Packet.dll` resolves next to it), never from the current
  directory or `PATH`; then `System32` only (Npcap's WinPcap-compatible mode). A normally
  linked binary would fail to start without Npcap
  (STATUS_DLL_NOT_FOUND, ENGINEERING_AUDIT P2-1); this one starts and degrades.
* **Linux**: `dlopen` of `libpcap.so.1`, `libpcap.so`, then older sonames.
* Only the functions NetScope uses are resolved. A library missing one of them counts as absent.
  `pcap_setnonblock`, `pcap_breakloop` and `pcap_get_selectable_fd` / `pcap_getevent` are
  optional: they give live reads a bounded wait (see architecture.md §3.4); without them reads
  fall back to the pcap read timeout.

**Test status.** Live capture was tested on Linux with libpcap 1.10.4 (loopback, in an
unprivileged user namespace): interface listing, decoding, `--duration`, `stop` on an idle
interface, and permission errors, also with ASan/UBSan. **Live capture with Npcap on Windows has
not been tested** because the development machine has no Npcap; the Windows code differs only in
how the library is loaded and in waiting on the Npcap read event.

## NDJSON protocol (version 2)

One JSON object per line on stdout. The API validates every line against
`apps/api/app/schemas/engine_events.py` and ignores lines that do not match.

| `type` | Content |
|---|---|
| `hello` | `protocol`, `engine_version`, `source` (`kind` live/file, `name`, `link_type`, `link_name`, `snaplen`) |
| `stats` | One window: `ts` (Unix seconds), `duration`, `packets`, `bytes`, `truncated`, `protocols` and `transport` (packets/bytes per name), `malformed` (count per layer), `endpoints` (top N by bytes plus every host with scanner-like behavior; per host `bytes_in/out`, `packets_in/out`, `mac`, `syn_out`, `syn_ports`, `probe_hosts`, `arp_targets`), `endpoints_total`, `conversations` (top client/server/proto/port), `neighbors` (MAC, IP, hostname, `source` = arp/ndp/dhcp/ip), `dns` (queries, responses, NXDOMAIN, top names, answers), `tls_sni`, `http_hosts`, `capture` (counters below) |
| `packets` | `items`: packet summaries (`ts_us`, `len`, `caplen`, `proto`, `network`, `transport`, `app`, MACs, addresses, ports, `ttl`, `flags`, `vlan`, `name`, `info`, `malformed`, `truncated`) |
| `error` | `code`, `message` (for example an invalid filter or a corrupt file) |
| `bye` | `reason` (`end_of_input`, `stopped`, `duration`, `max_packets`, `error`, `output_closed`) and final `totals` |
| `pong` | Answer to a `ping` on stdin |

Capture counters: `received`, `processed`, `bytes`, `dropped_kernel` (driver), `dropped_queue`
(ring full), `filtered_out`, `queue_high_water`, `packets_emitted`, `packets_suppressed` (over
`--packet-rate`), `output_dropped` (summaries dropped by the stdout writer under live
backpressure).

Live sessions emit a window every wall-clock second, idle or not. File sessions emit windows
by packet time and never invent idle windows. A file is read inline without the ring, so
`dropped_queue` is always 0, and the writer waits for the reader instead of dropping.

Commands on stdin: `{"type":"stop"}` (finish the current window, emit `bye`, exit 0) and
`{"type":"ping"}`. End of stdin is not a stop request.

Example (`--read tests/fixtures/pcap/mixed.pcap --packet-rate 1`, shortened):

```json
{"engine_version":"1.0.0","protocol":2,"source":{"kind":"file","link_name":"ethernet","link_type":1,"name":"mixed.pcap","snaplen":65535},"type":"hello"}
{"items":[{"ts_us":1765000000000000,"len":42,"proto":"ARP","src":"192.168.1.10","dst":"192.168.1.1","info":"Who has 192.168.1.1? Tell 192.168.1.10", "...": "..."}],"type":"packets"}
{"type":"stats","ts":1765000001,"packets":5,"bytes":431,"protocols":{"HTTP":{"bytes":132,"packets":1},"TLS":{"bytes":299,"packets":4}},"tls_sni":[{"count":1,"name":"example.com"}],"http_hosts":[{"count":1,"name":"example.com"}], "...": "..."}
{"reason":"end_of_input","totals":{"processed":19,"packets_emitted":3,"packets_suppressed":16, "...": 0},"type":"bye"}
```

## Decoded protocols

| Layer | Protocols |
|---|---|
| Link | Ethernet II with 802.1Q/802.1ad VLAN tags, Linux cooked capture (SLL, SLL2), raw IPv4/IPv6, BSD loopback/null |
| Network | ARP, IPv4 (header checks, fragments: only the first fragment is decoded further), IPv6 (hop-by-hop, routing, fragment, destination options) |
| Transport | TCP (flags, data offset), UDP, ICMP, ICMPv6 (including NDP neighbor solicitation/advertisement → neighbor table) |
| Application | DNS over UDP (queries, answers A/AAAA/CNAME…, response codes, compression), DHCP (client MAC, requested IP, hostname), TLS ClientHello (SNI, offered versions), HTTP/1.x request (method and Host only) |
| Fallback | A service name from a well-known port table (e.g. `SSH`, `QUIC`, `mDNS`) when nothing was decoded |

## Parsing safety rules

* All parsing goes through `ByteReader`, a bounds-checked reader over a byte span with
  **sticky failure**: once a read fails, every later read fails too, so a parser cannot act on
  half-read fields. No `reinterpret_cast` of packet memory and no unaligned loads.
* Length fields (IHL, TCP data offset, IPv6 extension lengths, DNS counts, TLS lengths) are
  checked against the captured length and sane maxima before use.
* DNS name decompression follows only **backward** pointers, at most 16 hops, 255 bytes per name.
* A layer that fails validation sets `malformed_layer` and stops decoding that packet. A
  packet cut short by the snap length is reported as `truncated`, not malformed.
* Strings taken from packets (DNS names, SNI, Host, DHCP hostname) are reduced to printable
  ASCII and length-limited before they leave the engine.
* No payload bytes leave the engine, and no HTTP path, query string, cookie or header other
  than Host.
* Tests: hand-built packets for every decoder, three encodings of one fixture that must
  decode identically, corrupted files, and fuzz tests (random bytes and bit flips of valid
  packets) that check the parser never crashes and the JSON writer always emits valid JSON.

## Building and testing

```powershell
.\scripts\build-engine.ps1                         # windows-zig (Debug), runs ctest
.\scripts\build-engine.ps1 -Preset windows-msvc    # Visual Studio 2022 (not verified by CI)
```

```bash
cmake --preset windows-zig-release && cmake --build --preset windows-zig-release   # optimized
cmake --preset linux && cmake --build --preset linux && ctest --test-dir build/linux
```

`tests/fixtures/pcap/` is generated deterministically by `scripts/make_fixtures.py`.
Performance figures: [benchmarks.md](benchmarks.md).
