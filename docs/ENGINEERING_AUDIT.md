# NetScope Engineering Audit

| | |
|---|---|
| Audit date | 2026-12-12 |
| Audited revision | `3537ba6` (branch `milestone-1-bootstrap`): "Bootstrap NetScope monorepo (milestone 1)" |
| Scope | Entire repository: engine, API, dashboard, scripts, Docker, docs |
| Environment | Windows 11 Home 10.0.26300, Windows PowerShell 5.1, Python 3.12.6, Node 20.18.0, CMake 4.5.1, Ninja 1.13.2, Zig 0.17.1 (clang 22.1.8). Docker Desktop installed but the daemon was **not running**. Npcap driver **not installed**. No MSVC. No Linux machine available |

## 1. Executive summary

NetScope is at the end of **Milestone 1 (bootstrap)**. The three components build, start and
talk to each other, and every automated suite passes. **None of the network features exist
yet:** packet capture, protocol parsing, aggregation, devices, endpoints, anomaly detection
and all data endpoints are *not implemented*. The code does not pretend otherwise. There is no
fake or hard-coded traffic data anywhere in production code, with one exception: the engine's
capability report claimed live-capture support that does not exist (P1-1).

The audit found **no P0 issues**, **2 P1 issues**, **9 P2 issues** and **13 P3 issues**. Both P1
issues, five P2 issues (P2-1 to P2-5) and four P3 issues were fixed in this pass and retested,
including from a fresh clone (§7). The remaining open items need MSVC, Linux, a browser, CI
or Docker, or belong to later milestones.

## 2. Method

Every claim below comes from code inspection **and** execution unless marked otherwise.
Commands that were run:

| Check | Command / method | Result |
|---|---|---|
| Engine build + tests (working tree) | `.\scripts\build-engine.ps1` (Zig/clang, `-Werror`) | PASS: builds clean, 3/3 ctest |
| Engine build against the real **Npcap SDK 1.17** | `cmake --preset windows-zig -B build/audit-npcap -DNPCAP_SDK_DIR=…` | PASS: builds, FAIL: reports `live_capture: true` (P1-1) |
| wpcap.dll runtime loading | small C probe calling `pcap_lib_version()` linked to `wpcap.lib` | FAIL: exit `0xC0000135` STATUS_DLL_NOT_FOUND (P2-1) |
| **Fresh clone** end to end | `git clone` → `bootstrap-toolchain.ps1` → `build-engine.ps1` → `setup.ps1` | PASS: engine; FAIL: `setup.ps1` fails when output is redirected (P1-2) |
| API tests + lint | `pytest`, `ruff check`, `ruff format --check` | PASS: 22 passed, clean |
| API tests with a developer `NETSCOPE_*` env var set | `NETSCOPE_HOST=0.0.0.0 pytest` | FAIL: 1 failure (P3-6) |
| API runtime probes against a live server | Python `websockets` client + `curl` | see P2-2, P2-3, P3-3 |
| Dashboard | `npm run typecheck`, `npm test`, `npm run build`, `npm start`, `npm run dev` | PASS (warning on `npm start`, P2-4) |
| Browser integration | CORS headers checked with `curl -H Origin`, WebSocket checked with a client sending the dashboard origin | PASS (no real browser available: see P2-8) |
| Docker | `docker compose config` | PASS: valid; images **not built** (daemon not running) |

## 3. Feature classification

Legend: **Verified** = fully implemented and verified by execution · **Unverified** =
implemented but not verified · **Partial** · **Placeholder** · **Not implemented** ·
**Broken**.

### 3.1 Architecture and structure

| Item | Status | Notes |
|---|---|---|
| Monorepo layout (engine / apps/api / apps/web / docs / scripts) | Verified | Clear boundaries; `database/` folder intentionally replaced by `apps/api/migrations` (documented) |
| Engine ⇄ API IPC (child process, NDJSON over pipes) | Not implemented | Designed (architecture.md §3.1), planned for M3 |
| Capture abstraction (`CaptureSource`) | Not implemented | Designed only, M2 |
| Top-level `tests/` integration suite, pcap fixtures | Not implemented | M2/M3 |

### 3.2 C++ engine: compilation and memory safety

| Item | Status | Notes |
|---|---|---|
| CMake project, C++20, presets | Verified (Zig/clang) · Unverified (MSVC, Linux, Linux-ASan) | No MSVC or Linux machine |
| Warnings as errors (`windows-zig`) | Verified | 0 warnings |
| Dependency pinning (URL + SHA-256) | Verified | Downloaded at configure time, so configuring needs network (P3-10) |
| `--health` / `--version` / `--help` CLI | Verified | Unit + smoke tests |
| Capability report | Broken → fixed | Reported `live_capture: true` whenever the SDK was linked (P1-1) |
| Npcap/libpcap detection (`FindPCAP.cmake`) | Verified (Npcap SDK 1.17) · Unverified (libpcap) | |
| wpcap.dll runtime loading strategy | Not implemented | Comment claimed it existed (P2-1) |
| Memory safety | No issues | Engine has no buffer handling yet. Only std containers and string_views; exception guard in `main` |

### 3.3 Packet capture, 3.4 protocol parsing

| Item | Status |
|---|---|
| Interface enumeration | Not implemented (M2) |
| Live capture, BPF filters, count/duration limits, drop statistics | Not implemented (M2/M3) |
| Offline `.pcap` reading | Not implemented (M2). The engine correctly reports `offline_capture: false` |
| Ethernet II, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS parsing | Not implemented (M2) |
| HTTP / TLS metadata | Not implemented (M3–4) |

Parsing accuracy therefore **cannot be evaluated**: no parser code exists. The safety rules
the parsers must follow are documented in `docs/packet-engine.md`.

### 3.5 Python backend

| Item | Status | Notes |
|---|---|---|
| App factory, lifespan, settings (`NETSCOPE_*`, `.env`) | Verified | `.env.example` parses |
| Loopback default bind, explicit CORS, `*` rejected | Verified | |
| Engine probe (argv, no shell, timeout, schema validation, cache) | Verified | Fake-engine tests + real binary end to end |
| Host-header validation (DNS rebinding) | Not implemented → fixed | P2-3 |
| Capture session management, analytics, detection | Not implemented | M3–M6 |

### 3.6 Frontend ⇄ backend integration

| Item | Status | Notes |
|---|---|---|
| Typed health client, polling, error/empty/loading states | Verified (unit tests, SSR HTML) | |
| CORS for `localhost:3000` and `127.0.0.1:3000` | Verified (curl) | |
| WebSocket indicator with backoff reconnect | Verified (unit tests with fake socket) · Unverified in a real browser | P2-8 |
| Navigation: unavailable sections non-interactive | Verified | No dead buttons or links |
| Fake / hard-coded data | None found | Fixtures only under `src/test` |

### 3.7 REST API

| Endpoint | Status |
|---|---|
| `GET /api/v1/health` | Verified (200 ok / 200 degraded / 503 error paths tested) |
| `/docs`, `/openapi.json` | Verified |
| interfaces, capture, packets, traffic, protocols, devices, endpoints, alerts, settings | Not implemented (M3–M6), and documented as planned in `docs/api.md` |

### 3.8 WebSocket `/ws/live`

| Item | Status | Notes |
|---|---|---|
| hello / heartbeat / ping-pong / JSON errors | Verified | Tests + live client |
| Origin check | Verified | Foreign origin gets HTTP 403 |
| Frame size limit (64 KiB) | Verified | 200 KB frame closed with 1009 |
| Abrupt client disconnect | Verified | No server error |
| Binary frames | Broken → fixed | Unhandled `KeyError: 'text'` (P2-2) |
| Connection limit | Not implemented | 200 concurrent sockets accepted (P3-3) |
| Traffic events (`stats`, `packets`, `alert`) | Not implemented (M3–M6) | |

### 3.9 Database

| Item | Status | Notes |
|---|---|---|
| Engine/session factory, SQLite WAL pragmas, health query | Verified | |
| Alembic configuration | Verified | `upgrade head` works on a fresh DB |
| `migrations/versions/` tracked in git | Missing → fixed | Empty folder not committed (P3-7) |
| Models (CaptureSession, PacketMetadata, …), retention, batching | Not implemented (M3) | |
| Migration test | Missing → added | P3-8 |

### 3.10 Error handling

Verified for: engine usage errors (exit 2), engine crash/timeout/garbage output, DB
unreachable (503), API unreachable in the UI, invalid JSON on the WebSocket.
Broken: binary WebSocket frames (P2-2). Broken: PowerShell scripts under redirected output (P1-2).

### 3.11 Security and privacy, 3.12 Performance

See §5. Performance cannot be meaningfully evaluated: no packet path exists. The existing
code has no hot loops. Health polling spawns at most one engine process per 30 s.

### 3.13 Test coverage

| Suite | Tests | Gaps found |
|---|---|---|
| Engine (doctest + ctest) | 3 ctest entries (12 doctest cases) | Capability test enforced the P1-1 bug; `WILL_FAIL` smoke test also passes on a crash (P3-9) |
| API (pytest) | 22 | No migration test, no real-engine contract test, no binary-frame or Host-header test, env leakage (P3-6) |
| Dashboard (Vitest) | 22 | No real-browser test; `useHealth` polling interval untested |
| Scripts | none | The P1-2 failure went unnoticed |
| CI | none | P2-9 |

### 3.14 Windows compatibility

Verified: engine, API and dashboard on Windows 11 / PowerShell 5.1 / Node 20.18.
Broken: setup and dev scripts fail with redirected output (P1-2). Unverified: MSVC preset, which also
hard-codes the `Visual Studio 17 2022` generator (P2-6).

### 3.15 Documentation accuracy

See P2-5 and P3-11 to P3-13. The README feature table matched the code. Inaccuracies were in
comments and secondary docs.

## 4. Issues by severity

### P0: critical security or data integrity

**None found.** The API is loopback-only, stores no captured data, holds no secrets and
executes no user input.

### P1: core functionality broken

| ID | Issue | Evidence | Status |
|---|---|---|---|
| P1-1 | Engine reports `"live_capture": true` whenever it is built with the Npcap/libpcap SDK, although no capture code exists. The dashboard would then display "Live capture: Supported". The unit test `live_capture_supported == (pcap_backend != "none")` enforced the wrong behaviour | Built against Npcap SDK 1.17: `--health` → `"live_capture":true,"pcap_backend":"npcap"` | Fixed |
| P1-2 | All PowerShell scripts abort with `NativeCommandError` under Windows PowerShell 5.1 whenever their output is redirected (CI, `*> log.txt`, `2>&1`): `$ErrorActionPreference='Stop'` turns any stderr line from a native tool (alembic's INFO log) into a terminating error | Fresh clone: `setup.ps1` → exit 0 interactively, exit 1 with `*> setup.log` | Fixed |

### P2: important functionality incomplete or incorrect

| ID | Issue | Status |
|---|---|---|
| P2-1 | `FindPCAP.cmake` comment claims the engine adds `System32\Npcap` to its DLL search path. Nothing does. Once M2 calls pcap functions, a normally linked engine will not start at all (STATUS_DLL_NOT_FOUND, demonstrated), not even for `--health` or offline mode, on machines without Npcap **and** on machines with Npcap (the DLL is not on the default path) | Comment and docs corrected; delay-load / `LoadLibrary` design recorded as an M2 requirement |
| P2-2 | A binary WebSocket frame raises an unhandled `KeyError: 'text'` in `/ws/live` (traceback in the server log; that connection drops). `docs/security.md` claimed unknown messages were rejected | Fixed |
| P2-3 | No Host-header validation. A DNS-rebinding page can read `GET /api/v1/health` from a victim's browser (`curl -H "Host: attacker.example"` → 200). Low impact today (build info only), but it becomes **P0** as soon as capture control and packet metadata endpoints exist (M3) | Fixed (TrustedHost allow-list) |
| P2-4 | `npm start` warns `"next start" does not work with "output: standalone"`; standalone output is only needed for the Docker image | Fixed (opt-in via `NETSCOPE_STANDALONE=1`) |
| P2-5 | Docs overstate controls: security.md says engine output is size-capped (it is truncated only *after* being read fully); packet-engine.md / architecture.md mention "CI" and "sanitizers in Linux CI" that do not exist | Fixed |
| P2-6 | MSVC preset never built and hard-codes the `Visual Studio 17 2022` generator; VS 2026 installations need a different generator | Open, needs an MSVC machine |
| P2-7 | Linux build/run instructions never executed | Open, needs a Linux machine (M7) |
| P2-8 | Dashboard ⇄ API never exercised in a real browser (only SSR HTML, curl CORS checks and unit tests) | Open, add Playwright in M4 |
| P2-9 | No continuous integration; every check is manual | Open, recommended before M3 |

### P3: improvements and polish

| ID | Issue | Status |
|---|---|---|
| P3-1 | Docker images never built (daemon not running) | Open |
| P3-2 | No Content-Security-Policy header on the dashboard | Open (M4, with charts) |
| P3-3 | Unlimited concurrent WebSocket connections (200 accepted) | Open (M3, with the event bus) |
| P3-4 | Engine probe reads the full child output before truncating it (the binary is trusted, so memory risk is low) | Open, docs corrected |
| P3-5 | `CachedEngineProbe` holds its lock while the probe runs (≤ 5 s), so concurrent health requests serialize | Open |
| P3-6 | API tests read `NETSCOPE_*` variables from the developer's shell (`NETSCOPE_HOST=0.0.0.0` → 1 failure) | Fixed |
| P3-7 | Empty `apps/api/migrations/versions/` not tracked in git | Fixed (`.gitkeep`) |
| P3-8 | No test applies the Alembic migrations, and no test runs the real engine binary through the probe | Fixed (2 tests added; the engine test is skipped when the engine is not built) |
| P3-9 | ctest `engine_cli_rejects_unknown_arg` uses `WILL_FAIL`, which also passes on a crash | Open (unit test `run_cli reports usage errors` covers exit code 2) |
| P3-10 | Engine configure downloads dependencies (needs network; no offline mirror) | Open, documented |
| P3-11 | `CONTRIBUTING.md` refers to `.clang-format` conventions but there is no `.clang-format` | Fixed (wording) |
| P3-12 | Live indicator never notices a half-open connection (heartbeats are not checked for staleness) | Open (M4) |
| P3-13 | pytest warning: Starlette deprecates `httpx` in `TestClient` | Open, monitor upstream |

## 5. Security and privacy review

| Area | Finding |
|---|---|
| Exposure | API `127.0.0.1`, dashboard `127.0.0.1`, Docker ports published on `127.0.0.1` (OK) |
| CORS / WebSocket origin | Explicit list, `*` rejected, foreign origin 403 (OK) |
| DNS rebinding | Missing: no Host validation (P2-3) → fixed |
| Input validation | Settings validated, WS frame size capped (OK); binary frames crashed the handler (P2-2) → fixed |
| Command execution | Engine run with fixed argv, `shell=False`, timeout (OK). No user input reaches a process (OK) |
| Privilege | Nothing requires elevation; `dev-api.ps1` warns when elevated (OK) |
| Data handling | No packet data collected or stored (OK). Health hides file paths (OK) |
| Secrets | None in repository; `.env` ignored (OK) |
| Supply chain | C++ deps hash-pinned, npm exact versions, lockfile committed (OK) |
| Containers | Non-root users (unverified: images not built) |
| Authentication | None. Acceptable while loopback-only; required before any non-loopback or remote mode (planned M7) |

## 6. Fake or hard-coded data

None in production code. Searched `apps/web/src` (excluding tests), `apps/api/app` and
`engine/src` for literal metrics and sample values. The only non-measured value displayed
was the engine's `live_capture` capability (P1-1). Test fixtures live in `apps/web/src/test`
and `apps/api/tests` only.

## 7. Fixes applied in this audit

Committed as `c78af15` on `milestone-1-bootstrap`. No features were added and no working
component was rewritten.

| ID | Change | Files |
|---|---|---|
| P1-1 | `live_capture` / `offline_capture` are hard `false` until implemented, with a comment saying they may only change in the commit that implements and tests them. `pcap_backend` keeps meaning "SDK linked". The wrong unit test was replaced by a regression test. The dashboard label now reads "Capture SDK linked", and a dashboard test covers "SDK linked, capture unsupported" | `engine/src/core/build_info.cpp`, `engine/include/netscope/build_info.hpp`, `engine/tests/test_build_info.cpp`, `apps/web/src/components/overview/SystemStatus.tsx`, `apps/web/src/lib/api.ts`, `Overview.test.tsx` |
| P1-2 | New `scripts/_common.ps1` → `Invoke-Native`: runs native tools with stderr treated as text and fails on a non-zero exit code or a genuine PowerShell error. Used by every build/setup step. The long-running servers keep the console (not piped) and run with `ErrorActionPreference=Continue` | `scripts/*.ps1` |
| P2-1 | Removed the false claim. Documented the verified STATUS_DLL_NOT_FOUND behaviour and the required M2 loading strategy | `engine/cmake/FindPCAP.cmake`, `docs/packet-engine.md`, `docs/architecture.md` |
| P2-2 | `/ws/live` uses `receive()`: binary frames get `{"code": "binary_not_supported"}` and the connection stays open; a disconnect frame ends the loop | `apps/api/app/websocket/live.py` |
| P2-3 | `TrustedHostMiddleware` (outermost) with new setting `NETSCOPE_ALLOWED_HOSTS` (default `127.0.0.1`, `localhost`; wildcards and empty lists rejected) | `apps/api/app/core/config.py`, `apps/api/app/main.py`, `.env.example` |
| P2-4 | `output: "standalone"` only when `NETSCOPE_STANDALONE=1`, which the web Dockerfile sets | `apps/web/next.config.ts`, `apps/web/Dockerfile` |
| P2-5 / P3-11 | Corrected statements about output capping, CI, sanitizers, `.clang-format` and offline mode. Documented Host validation, the binary-frame error code and the capability semantics | `docs/*.md`, `CONTRIBUTING.md`, `CHANGELOG.md` |
| P3-6 | Autouse fixture removes `NETSCOPE_*` variables and clears the settings cache | `apps/api/tests/conftest.py` |
| P3-7 | `migrations/versions/.gitkeep` | |
| P3-8 | `test_integration.py` (Alembic upgrade on a fresh DB; real engine binary against the health schema) and `test_security.py` (Host header, WebSocket Host, wildcard validation, binary frame) | `apps/api/tests/` |

### 7.1 Retest results (after the fixes)

| Check | Result |
|---|---|
| `test-all.ps1` with output redirected (`*> log`), working tree | PASS: exit 0. Engine 3/3 ctest (0 warnings, `-Werror`), API **33 passed** (was 22) + ruff clean, web **23 passed** (was 22) + tsc clean |
| **Fresh clone**, each script with output redirected: `bootstrap-toolchain`, `build-engine`, `setup`, `test-all` | PASS: all exit 0 (setup previously failed with exit 1) |
| API tests with `NETSCOPE_HOST=0.0.0.0` and `NETSCOPE_ALLOWED_HOSTS` set in the shell | PASS: 33 passed (previously 1 failure) |
| Engine built against Npcap SDK 1.17 | PASS: `"pcap_backend":"npcap","live_capture":false`, 3/3 ctest |
| Live API: `Host: attacker.example` (HTTP) | PASS: 400 `Invalid host header` (was 200) |
| Live API: raw WebSocket upgrade with `Host: attacker.example` / `127.0.0.1:8000` | PASS: 400 / 101 |
| Live API: binary frame, then ping | PASS: `binary_not_supported` error, then `pong`; **0** server exceptions (was `KeyError: 'text'`) |
| Live API: `127.0.0.1` and `localhost` hosts, dashboard origin WebSocket | PASS: 200 / 200 / hello |
| `npm run build` with and without `NETSCOPE_STANDALONE=1` | PASS: `.next/standalone/server.js` only in standalone mode |
| `npm start` | PASS: serves 200, no standalone warning |

### 7.2 Still open (by design or environment)

P2-6 (MSVC), P2-7 (Linux), P2-8 (real-browser tests), P2-9 (CI) and P3-1 (Docker images) need
an environment that was not available or are scheduled with later milestones. P3-2, P3-3, P3-4,
P3-5, P3-9, P3-10, P3-12 and P3-13 are tracked above. **Recommended before starting M3:** add
CI (P2-9) running `scripts/test-all.ps1` on Windows and the `linux` / `linux-asan` presets on
Ubuntu. That would also close P2-7.

### 7.3 Note on a generated file

`next dev` (Next.js 16) creates `apps/web/AGENTS.md` (managed guidance for coding agents).
It appeared during this audit's dev-server check. It was **not** committed; decide whether to
commit it or add it to `.gitignore`.

## 8. Follow-up in version 1.0.0 (2026-12-16)

Status of the open findings after Milestones 2–7. The table rows above are left as they were
recorded on 2026-12-12.

| ID | Status in 1.0.0 | Evidence |
|---|---|---|
| P2-1 | **Fixed.** The engine never links Npcap/libpcap; it loads `wpcap.dll` from `System32\Npcap` (then `System32`) or `libpcap.so` at runtime. `FindPCAP.cmake` was removed | `--health` on this machine (no Npcap): starts, `live_capture: false` with the reason; Linux: detects libpcap 1.10.4 |
| P2-6 | Open | No MSVC machine |
| P2-7 | **Engine verified, rest open.** `linux` and `linux-asan` presets build with GCC 13.3 and `-Werror` and pass all tests on Ubuntu 24.04 (WSL 2); live capture tested with libpcap 1.10.4 on loopback. The API and dashboard were not run on Linux | WSL build and test logs |
| P2-8 | **Partly addressed.** The production dashboard build was loaded in headless Chrome against a real API with imported captures; all 10 pages rendered real data under the production CSP. No automated browser tests exist | Screenshots, manual check |
| P2-9 | **Workflow added, never run.** `.github/workflows/ci.yml`: Windows (`test-all.ps1` + `next build`) and Linux (`linux`, `linux-asan`, API tests) | Runs on the first push |
| P3-1 | Open | Docker daemon not running |
| P3-2 | **Fixed.** Production builds send a Content-Security-Policy (`default-src 'self'`, `connect-src` limited to the API, `frame-ancestors 'none'`); `'unsafe-inline'` remains for Next.js inline bootstrap scripts | Header checked on `next start` |
| P3-3 | **Fixed.** At most `NETSCOPE_WS_MAX_CONNECTIONS` (16) concurrent `/ws/live` connections; further ones are closed with code 1013 | `test_api_hardening.py` |
| P3-4, P3-5 | Open | Unchanged code paths |
| P3-9 | **Fixed.** The ctest runs the engine through `expect_exit.cmake`, which requires exit code exactly 2; a crash fails | `engine/tests/CMakeLists.txt` |
| P3-10 | Open, documented | |
| P3-12 | **Fixed.** The dashboard's single live connection has a staleness watchdog: no message for 3 heartbeat intervals marks it stale and reconnects | `liveSocket.test.ts` |
| P3-13 | Open, upstream | |

### 8.1 New findings during Milestones 2–7, all fixed

| Finding | Severity | Fix |
|---|---|---|
| During file import the engine's output queue silently dropped about 97% of packet summaries (1 M-packet file: 32 k stored) | P1 (data loss) | File reads block instead of dropping; drops during live capture are counted (`output_dropped`) and reported as suppressed |
| Live capture on an idle interface never ended: a blocking `pcap_next_ex` did not return (Linux TPACKET_V3 starts the read timeout only after the first packet), so `--duration`, `stop` and the final `bye` hung | P1 | Non-blocking reads with a bounded wait on the handle, `pcap_breakloop` at shutdown, regression test with a source that blocks until interrupted |
| Packet rows inserted one `INSERT` per row through the ORM (1 M rows: 239 s) | P2 (performance) | Core `executemany`, 5000-row batches: 70 s |
| Packet-explorer protocol filter was case-sensitive (`dns` found nothing) | P3 | Case-insensitive comparison |
| GCC-only `-Wsign-conversion` errors in the pcapng option parser and netmask conversion (clang accepted them) | P3 (build) | Fixed; Linux CI matrix added |
| Capture page never pre-filled defaults when loading settings failed | P3 | Pre-fill waits for loading to finish, not for success |
