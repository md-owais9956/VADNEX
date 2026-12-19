import type { HealthResponse } from "@/lib/api";
import type { AlertList, CaptureSession, SessionList, TrafficHistory, TrafficSummary } from "@/lib/types";

/** Test fixtures shaped like real API responses. Used only in tests. */
export function healthFixture(overrides: Partial<HealthResponse> = {}): HealthResponse {
  return {
    status: "ok",
    environment: "test",
    server_time: "2026-12-12T10:00:00Z",
    uptime_seconds: 42.5,
    components: {
      api: { status: "ok", version: "1.0.0" },
      database: { status: "ok", dialect: "sqlite", detail: null },
      engine: {
        status: "ok",
        binary: "netscope-engine.exe",
        detail: null,
        info: {
          name: "netscope-engine",
          version: "1.0.0",
          ipc_protocol_version: 2,
          build: {
            compiler: "clang 22.1.8",
            platform: "windows",
            architecture: "x86_64",
            cxx_standard: 202002,
            build_type: "debug",
          },
          capabilities: {
            pcap_backend: "none",
            pcap_version: null,
            live_capture: false,
            live_capture_detail: "Npcap is not installed.",
            offline_capture: true,
          },
        },
      },
    },
    ...overrides,
  };
}

export function degradedHealthFixture(): HealthResponse {
  const base = healthFixture();
  return {
    ...base,
    status: "degraded",
    components: {
      ...base.components,
      engine: {
        status: "unavailable",
        binary: null,
        detail: "Engine binary not found. Build it with scripts/build-engine.ps1 or set NETSCOPE_ENGINE_PATH.",
        info: null,
      },
    },
  };
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export function sessionFixture(overrides: Partial<CaptureSession> = {}): CaptureSession {
  return {
    id: 3,
    kind: "file",
    source: "upload",
    source_label: "mixed.pcap",
    filter: null,
    status: "completed",
    started_at: "2026-12-12T10:00:00Z",
    ended_at: "2026-12-12T10:00:02Z",
    first_packet_at: "2025-12-06T05:46:40Z",
    last_packet_at: "2025-12-06T05:46:42Z",
    link_type: "ethernet",
    packets: 19,
    bytes: 1834,
    dropped_kernel: 0,
    dropped_queue: 0,
    packets_stored: 19,
    packets_suppressed: 0,
    malformed: 1,
    end_reason: "end_of_input",
    error: null,
    packets_purged: false,
    ...overrides,
  };
}

export function sessionListFixture(items: CaptureSession[] = [sessionFixture()]): SessionList {
  return { items, total: items.length };
}

export function summaryFixture(session: CaptureSession | null = sessionFixture()): TrafficSummary {
  if (!session) {
    return {
      session: null,
      packets: 0,
      bytes: 0,
      duration_seconds: 0,
      avg_bytes_per_second: 0,
      avg_packets_per_second: 0,
      peak_bytes_per_second: 0,
      protocols: [],
    };
  }
  return {
    session,
    packets: 19,
    bytes: 1834,
    duration_seconds: 3,
    avg_bytes_per_second: 611.3,
    avg_packets_per_second: 6.3,
    peak_bytes_per_second: 900,
    protocols: [
      { name: "TLS", packets: 5, bytes: 700, share_bytes: 0.38, share_packets: 0.26 },
      { name: "DNS", packets: 3, bytes: 300, share_bytes: 0.16, share_packets: 0.16 },
    ],
  };
}

export function historyFixture(): TrafficHistory {
  return {
    session_id: 3,
    bucket_seconds: 1,
    points: [
      { ts: "2025-12-06T05:46:40Z", packets: 6, bytes: 900, dropped: 0 },
      { ts: "2025-12-06T05:46:41Z", packets: 7, bytes: 500, dropped: 0 },
      { ts: "2025-12-06T05:46:42Z", packets: 6, bytes: 434, dropped: 0 },
    ],
    protocols: ["TLS", "DNS"],
    protocol_series: { TLS: [400, 200, 100], DNS: [100, 100, 100] },
  };
}

export function alertListFixture(): AlertList {
  return {
    items: [
      {
        id: 7,
        session_id: 3,
        rule: "port_scan",
        severity: "high",
        subject: "192.168.1.66",
        title: "Port scan from 192.168.1.66",
        description: "192.168.1.66 sent SYNs to 100 distinct ports of 192.168.1.20 within one second.",
        evidence: { ports: 100, threshold: 50, targets: ["192.168.1.20"] },
        created_at: "2026-12-12T10:00:01Z",
        first_seen: "2025-12-06T05:46:40Z",
        last_seen: "2025-12-06T05:46:40Z",
        count: 1,
        status: "open",
        acknowledged_at: null,
      },
    ],
    total: 1,
    open_by_severity: { high: 1, medium: 0, low: 0, info: 0 },
  };
}
