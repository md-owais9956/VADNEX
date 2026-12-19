# Security and privacy design

NetScope observes network traffic, so it handles sensitive metadata: who talks to whom, DNS
names, timing and volumes. This document lists the controls that exist in version 1.0.0 and the
ones that do not exist yet. Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

## Intended use

Monitoring networks and machines **you own or are explicitly authorized to monitor**, and
education. NetScope must not be used for covert monitoring of other people.

## What NetScope does not do

* Decrypt TLS/HTTPS, or extract passwords, cookies, tokens or application payloads. The engine
  reads protocol headers only (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, DNS, DHCP, mDNS, the TLS
  ClientHello SNI and the HTTP request line and Host header). Payload bytes are never stored or
  sent to the API.
* Send any packet. Capture is receive-only and device discovery is **passive**: a device appears
  only after it has sent traffic the capture could see. There is no active scanning of any kind.
* Execute user-supplied shell commands. The engine is started with a fixed argument list
  (`shell=False`); a capture filter is passed as one argument and compiled by `pcap_compile`.

## Controls in place

| Area | Control |
|---|---|
| Network exposure | API and dashboard bind `127.0.0.1` by default; Docker ports are published on `127.0.0.1` only |
| DNS rebinding | `Host` header checked against `NETSCOPE_ALLOWED_HOSTS` (default `127.0.0.1`, `localhost`; wildcards rejected) for HTTP and WebSocket |
| CORS | Explicit origin list; `*` is rejected at startup; credentials disabled |
| Cross-site requests (CSRF) | `POST`/`PATCH`/`PUT`/`DELETE` carrying an `Origin` that is not a configured dashboard origin get HTTP 403. Uploads must be `application/octet-stream`, which forces a CORS preflight |
| WebSocket hijacking | `Origin` checked against the allow-list (browsers do not apply CORS to WebSockets) |
| WebSocket limits | Frames capped at 64 KiB; binary frames and unknown messages answered with an error; at most 16 concurrent connections (`NETSCOPE_WS_MAX_CONNECTIONS`, close code 1013) |
| Capture start | The interface must be one the engine itself listed; filters are limited to 1024 characters without control characters, and invalid filters are reported by `pcap_compile` |
| File upload | Size limit (512 MiB default, checked while streaming); first bytes must be a pcap or pcapng magic number; stored under a random name, never the client's file name; deleted after analysis |
| Parsing | All engine parsers are bounds-checked and never trust length fields; a fuzz test feeds random and mutated frames under ASan/UBSan (`linux-asan` preset) |
| Engine output | Every NDJSON line from the engine is size-limited and schema-checked by the API before use |
| CSV export | Cells starting with `=`, `+`, `-` or `@` are prefixed with `'` (spreadsheet formula injection) |
| Information disclosure | Health endpoint omits file-system paths and database file names; database errors are exposed only as an exception class |
| Privilege | No component requires elevation; `dev-api.ps1` warns when run elevated |
| Frontend | React escapes all rendered text; no `dangerouslySetInnerHTML`. Headers: `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, and in production builds a Content-Security-Policy (`default-src 'self'`, `connect-src` limited to the configured API, `frame-ancestors 'none'`, `object-src 'none'`) |
| Data retention | Automatic, configurable in Settings (see below) |
| Supply chain | C++ dependencies pinned by version and SHA-256; npm versions exact (`package-lock.json`); Python ranges compatible (`~=`) |
| Containers | API and web run as non-root users |

The Content-Security-Policy allows `'unsafe-inline'` scripts and styles because Next.js inlines
its bootstrap code in statically generated pages. A nonce-based policy would require dynamic
rendering and is not implemented.

## Privilege separation

Only `netscope-engine` needs capture rights, and only for live capture. File analysis needs none.

* **Windows**: install Npcap **without** "Restrict Npcap driver's access to Administrators only";
  the engine then captures as a normal user.
* **Linux**: `sudo setcap cap_net_raw,cap_net_admin=eip` on the engine binary only.

The engine is a child process of the API connected by anonymous pipes (NDJSON on stdout, control
commands on stdin). It does not listen on any socket, so no other process can control capture.
Npcap/libpcap is loaded at runtime from the system directory (`System32\Npcap` first on Windows),
not from the working directory.

## Not implemented

* **Authentication.** Anyone who can reach the API can use it. This is why it binds to loopback.
  Do not expose it on a network interface. An API token for non-loopback use is not implemented.
* Rate limiting of API requests (only one capture can run at a time, and WebSocket connections
  are limited).
* A single "purge all captured data" action. Sessions can be deleted one by one from the
  Capture page (`DELETE /api/v1/sessions/{id}`), which removes their packets, statistics and
  alerts; retention removes old data automatically.
* Encryption of the database at rest. Protect the data folder with operating-system permissions
  (`apps/api/data` by default).
* Remote agents.

## Data handled

| Data | Stored? | Default retention (Settings) |
|---|---|---|
| Packet payloads | Never | n/a |
| Packet header metadata (sampled summaries) | Yes | 24 hours after the session started |
| Sessions with per-second statistics, endpoints, conversations, DNS/TLS/HTTP names | Yes | 30 days |
| Alerts | Yes | Deleted with their session |
| Devices and endpoints (IP, MAC, hostname, first/last seen) | Yes | Removed when no remaining session has seen them |
| Uploaded capture files | Only during analysis | Deleted when analysis ends |

The retention job runs every 10 minutes (`NETSCOPE_RETENTION_INTERVAL_SECONDS`).
