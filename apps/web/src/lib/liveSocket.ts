import type { SessionStatus, Severity } from "./types";

/** WebSocket protocol version this dashboard understands (apps/api/app/websocket/live.py). */
export const SUPPORTED_WS_PROTOCOL = 2;

export interface LiveStats {
  type: "stats";
  session_id: number;
  /** Window start, Unix seconds. */
  ts: number;
  duration: number;
  packets: number;
  bytes: number;
  protocols: Record<string, { packets: number; bytes: number }>;
  top_endpoints: { ip: string; bytes: number; packets: number }[];
  capture: { dropped_kernel: number; dropped_queue: number; processed: number };
  totals: { packets: number; bytes: number };
}

export interface LivePacket {
  /** Unix seconds with fraction. */
  ts: number;
  proto: string;
  src: string | null;
  dst: string | null;
  sport: number | null;
  dport: number | null;
  len: number;
  info: string;
}

export interface LiveAlert {
  type: "alert";
  id: number;
  session_id: number | null;
  rule: string;
  severity: Severity;
  subject: string;
  title: string;
  description: string;
  first_seen: string;
}

/** Messages the API sends on /ws/live. */
export type LiveMessage =
  | {
      type: "hello";
      protocol: number;
      api_version: string;
      server_time: string;
      heartbeat_seconds: number;
      capture?: { active: boolean; session_id: number | null };
    }
  | { type: "heartbeat"; server_time: string }
  | { type: "pong"; server_time: string }
  | { type: "error"; code: string; message: string }
  | {
      type: "capture_state";
      session_id: number;
      status: SessionStatus;
      kind: "live" | "file";
      source: string;
      error?: string | null;
    }
  | { type: "capture_progress"; session_id: number; packets: number; bytes: number; packet_time: number }
  | LiveStats
  | { type: "packets"; session_id: number; items: LivePacket[] }
  | LiveAlert;

const KNOWN_TYPES = new Set([
  "hello",
  "heartbeat",
  "pong",
  "error",
  "capture_state",
  "capture_progress",
  "stats",
  "packets",
  "alert",
]);

/** Parses one frame. Unknown or malformed frames return null and are ignored. */
export function parseLiveMessage(raw: unknown): LiveMessage | null {
  if (typeof raw !== "string" || raw.length > 1_000_000) return null;
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  if (typeof v.type !== "string" || !KNOWN_TYPES.has(v.type)) return null;
  // Shape checks for the messages whose fields the dashboard reads directly.
  if (v.type === "stats" && (typeof v.ts !== "number" || typeof v.bytes !== "number" || typeof v.protocols !== "object"))
    return null;
  if (v.type === "packets" && !Array.isArray(v.items)) return null;
  if ((v.type === "capture_state" || v.type === "capture_progress") && typeof v.session_id !== "number") return null;
  if (v.type === "alert" && (typeof v.id !== "number" || typeof v.title !== "string")) return null;
  return value as LiveMessage;
}

/** Exponential backoff with a cap: 1s, 2s, 4s, ... 30s. */
export function reconnectDelayMs(attempt: number): number {
  return Math.min(30_000, 1_000 * 2 ** Math.max(0, attempt));
}

/**
 * A connection is stale when nothing (not even a heartbeat) arrived for three
 * heartbeat intervals: the socket may still look open after a sleep/resume or a
 * silently dropped network path, so the client reconnects (audit P3-12).
 */
export function isStale(lastMessageAt: number | null, heartbeatSeconds: number, now: number): boolean {
  if (lastMessageAt === null) return false;
  return now - lastMessageAt > Math.max(3 * heartbeatSeconds, 10) * 1000;
}
