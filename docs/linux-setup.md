# Linux setup

Linux is a secondary platform. The commands below are for Debian/Ubuntu; package names differ
slightly on other distributions.

**What has been verified** (Ubuntu 24.04 under WSL 2, GCC 13.3, CMake 3.31, Ninja 1.12):
the engine builds with `-Werror` in the `linux` and `linux-asan` presets and all engine tests pass,
including the fuzz test under ASan/UBSan. With libpcap 1.10.4 the engine detects the library,
lists interfaces and captures and decodes live loopback traffic; `--duration` and the `stop`
command end an idle capture promptly. The API and dashboard have been tested on Windows only; the
CI workflow runs the API tests on Linux but has not run yet.

## 1. Prerequisites

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build git python3 python3-venv libpcap0.8
# Node.js 22 LTS: https://nodejs.org/en/download (or your distribution's nodesource repo)
```

Requires GCC 11+ or Clang 14+ for C++20 and CMake 3.24+. If your distribution's CMake is older,
use `python3 -m pip install --user cmake ninja`.

`libpcap-dev` is **not** needed: the engine loads `libpcap.so` at runtime. Without libpcap the
engine still analyses capture files and reports why live capture is unavailable.

## 2. Build and test the engine

```bash
cd engine
cmake --preset linux
cmake --build --preset linux
ctest --preset linux
./build/linux/netscope-engine --health      # "live_capture": true, "pcap_backend": "libpcap"
```

Sanitizer build: `cmake --preset linux-asan && cmake --build --preset linux-asan && ctest --preset linux-asan`.

The `linux` preset is a debug build. For an optimised engine add a release build directory, for
example `cmake --preset linux -B build/linux-release -DCMAKE_BUILD_TYPE=Release`, and point the API
at it with `NETSCOPE_ENGINE_PATH`.

## 3. Capture permissions (least privilege)

Do not run NetScope as root. Grant raw-capture capabilities to the **engine binary only**:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip engine/build/linux/netscope-engine
getcap engine/build/linux/netscope-engine
```

Rebuilding replaces the binary and clears the capabilities, so re-run `setcap` after every build.
Without them, starting a live capture fails with a clear permission error; file analysis is
unaffected.

## 4. API and dashboard

```bash
cd apps/api
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/alembic upgrade head
.venv/bin/python -m app                       # http://127.0.0.1:8000

cd ../web
npm ci
npm run dev                                   # http://127.0.0.1:3000
```

The API finds the engine in `engine/build/linux/` automatically. Capture files are imported and
live capture is started on the dashboard's **Capture** page (see
[windows-setup.md §5](windows-setup.md#5-running); the steps are the same).

## 5. Tests

```bash
(cd engine && ctest --preset linux)
(cd apps/api && .venv/bin/ruff check . && .venv/bin/pytest)
(cd apps/web && npm run typecheck && npm test)
```

## 6. Docker

On Linux the engine *could* capture from a container started with `network_mode: host` and
`cap_add: [NET_RAW, NET_ADMIN]`. This is not provided. Running the engine natively with `setcap`
is simpler and grants fewer privileges.
