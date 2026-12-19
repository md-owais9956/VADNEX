# Windows setup

Tested on Windows 11 with PowerShell 5.1. All commands are PowerShell, run from the
repository root in a **normal (non-elevated)** shell unless stated otherwise.

## 1. Prerequisites

| Tool | Version | Needed for | Install |
|---|---|---|---|
| Git | any recent | source control | `winget install --id Git.Git -e` |
| Python | 3.11+ (3.12 tested) | API, and the admin-free C++ toolchain | `winget install --id Python.Python.3.12 -e` |
| Node.js | 20.9+ (22 LTS recommended; 20.18 tested) | dashboard | `winget install --id OpenJS.NodeJS.LTS -e` |
| C++20 compiler | MSVC 19.30+ **or** the Zig toolchain below | engine | see §2 |
| Npcap | latest | **live** capture only | see §3 |
| Docker Desktop | optional | containerized API + web | https://docs.docker.com/desktop/setup/install/windows-install/ |

> Node 20 reached end-of-life in April 2026. NetScope's frontend dependencies are pinned
> to versions that still run on 20.9+ (Tailwind CSS 4.2.x, Vite 6, Vitest 3). Tailwind 4.3+
> needs Node ≥ 20.19 because it relies on `require(esm)`. Upgrade to Node 22 LTS when you can.

## 2. C++ toolchain (choose one)

### Option A: Visual Studio 2022 Build Tools (recommended for releases)

Requires administrator rights for the installer:

```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Then build with `.\scripts\build-engine.ps1 -Preset windows-msvc` (CMake 3.24+ must be on
PATH, or run `.\scripts\bootstrap-toolchain.ps1` once to get a local CMake).

### Option B: admin-free Zig/clang toolchain (default in the scripts)

```powershell
.\scripts\bootstrap-toolchain.ps1
```

This installs CMake, Ninja and Zig (which bundles clang 22 and lld) from PyPI into the
git-ignored `.tools\` folder and writes compiler wrappers to `.tools\bin`. Nothing is installed
system-wide. Versions are pinned in `scripts/toolchain-requirements.txt`.

> The old MinGW GCC 6.x found on some machines (`C:\MinGW`) cannot compile C++20.
> CMake ignores it when you use the presets.

## 3. Npcap (live capture only)

Analysing `.pcap`/`.pcapng` files does not need Npcap, and building the engine never needs the
Npcap SDK: the engine loads `wpcap.dll` at runtime when it is installed.

1. Download the installer from https://npcap.com/#download and run it (this needs admin rights
   once).
2. Leave **"Restrict Npcap driver's access to Administrators only"** *unchecked*. Then the engine
   can capture as a normal user, and neither the API nor the dashboard ever needs admin rights.
3. "Install Npcap in WinPcap API-compatible mode" is optional; NetScope does not need it.
4. Check:

   ```powershell
   .\engine\build\windows-zig-release\netscope-engine.exe --health   # "live_capture": true, "pcap_backend": "npcap"
   .\engine\build\windows-zig-release\netscope-engine.exe --list-interfaces
   ```

   The dashboard's *System status* card shows the same information, with the reason when live
   capture is unavailable.

> Live capture on Windows has **not** been tested by the project yet: the development machine
> has no Npcap. The same code path was tested on Linux with libpcap. Please report results.

## 4. First-time setup

```powershell
git clone <your-fork-url> NetScope
cd NetScope
.\scripts\bootstrap-toolchain.ps1        # skip if using MSVC + a system CMake
.\scripts\build-engine.ps1               # configure, build and test the engine (debug)
.\scripts\build-engine.ps1 -Preset windows-zig-release   # optimised engine; the API prefers it
.\scripts\setup.ps1                      # API venv + deps, DB migrations, npm ci
```

If script execution is blocked, allow local scripts for your user once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## 5. Running

Two terminals:

```powershell
.\scripts\dev-api.ps1      # http://127.0.0.1:8000  (OpenAPI docs at /docs)
.\scripts\dev-web.ps1      # http://127.0.0.1:3000
```

The API automatically finds the engine in `engine\build\<preset>\` (the release build first).
Set `NETSCOPE_ENGINE_PATH` to override this.

### Analysing a capture file

Open **Capture** in the dashboard, choose a `.pcap` or `.pcapng` file (up to 512 MiB) and press
*Import and analyze*. The session appears in the session list; Overview, Traffic, Packets,
Protocols, Devices, Endpoints, Alerts and Reports then show its data. From the command line:

```powershell
Invoke-RestMethod -Method Post -ContentType application/octet-stream `
  -InFile .\tests\fixtures\pcap\mixed.pcap "http://127.0.0.1:8000/api/v1/capture/import?filename=mixed.pcap"
```

### Live capture

With Npcap installed (§3), pick an interface on the **Capture** page, optionally a BPF filter
and a duration, and press *Start live capture*. Capture only networks you are authorized to monitor.

Quick check:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health | ConvertTo-Json -Depth 6
.\engine\build\windows-zig\netscope-engine.exe --health
```

## 6. Tests

```powershell
.\scripts\test-all.ps1                       # engine + API + web, with a summary
.\scripts\build-engine.ps1                   # engine only (build + ctest)
cd apps\api; .\.venv\Scripts\python.exe -m pytest; cd ..\..
cd apps\web; npm test; npm run typecheck; cd ..\..
```

## 7. Docker (optional)

```powershell
docker compose up --build
```

Runs the API and dashboard on `127.0.0.1`. The engine is **not** containerized because Docker
Desktop runs Linux containers in a VM that cannot see your Wi-Fi or Ethernet traffic, so the
dashboard reports the engine as *unavailable* in this mode.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `cmake: The term 'cmake' is not recognized` | Run `.\scripts\bootstrap-toolchain.ps1`; `build-engine.ps1` adds `.tools\venv\Scripts` to PATH itself. |
| `Zig toolchain wrapper not found` | Run `.\scripts\bootstrap-toolchain.ps1`, then delete `engine\build\windows-zig` and rebuild. |
| CMake `Generator: Visual Studio 17 2022 could not find any instance` | Build Tools not installed: use `-Preset windows-zig` or install them (§2A). |
| Engine `--health` shows `"live_capture": false` | Read `live_capture_detail`. Usually Npcap is not installed (§3). File import still works. |
| Live capture fails with a permission error | Npcap was installed in admin-only mode. Re-run the Npcap installer and uncheck that option (§3). |
| Dashboard shows **Backend unavailable** | API not running or a different port/host. Check `NEXT_PUBLIC_NETSCOPE_API_URL` in `apps\web\.env.local`. |
| Live indicator stays **offline** | The dashboard origin is not in `NETSCOPE_CORS_ORIGINS` (the WebSocket origin check returns HTTP 403). Add the exact origin, e.g. `http://localhost:3000`. |
| `next build`: `require() of ES Module ... magic-string` | Tailwind ≥ 4.3 on Node < 20.19. Keep the pinned Tailwind 4.2.x or upgrade Node. Delete `apps\web\.next` after changing versions. |
| API answers `400 Invalid host header` | You reached it through a host name that is not in `NETSCOPE_ALLOWED_HOSTS`. Use `127.0.0.1`/`localhost` or add that exact name. |
| Script fails with `NativeCommandError` when output is redirected | Fixed in the audit (scripts use `Invoke-Native` from `scripts\_common.ps1`). Update your checkout. |
| `running scripts is disabled on this system` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| Engine health check times out | Antivirus scanning a freshly built exe. Raise `NETSCOPE_ENGINE_PROBE_TIMEOUT_SECONDS` or add a scan exclusion for `engine\build`. |
