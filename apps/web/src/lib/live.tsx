"use client";

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

import { LIVE_WS_URL } from "./config";
import type { LiveAlert, LiveMessage, LivePacket, LiveStats } from "./liveSocket";
import type { SessionStatus } from "./types";
import { useLiveSocket, type LiveConnection } from "./useLiveSocket";

/** Seconds of per-second statistics kept in the browser for the live charts. */
export const LIVE_WINDOW_SECONDS = 120;
/** Packet summaries kept for the live packet ticker. */
export const LIVE_PACKET_BUFFER = 200;

export interface LiveCapture {
  /** True while a session is starting or running. */
  active: boolean;
  sessionId: number | null;
  status: SessionStatus | null;
  kind: "live" | "file" | null;
  source: string | null;
  error: string | null;
  /** File imports: progress counters (packets / bytes processed so far). */
  progress: { packets: number; bytes: number } | null;
}

export interface LiveState {
  connection: LiveConnection;
  capture: LiveCapture;
  /** Per-second windows of the current live session, oldest first. */
  stats: LiveStats[];
  /** Sampled packet summaries of the current session, newest first. */
  packets: LivePacket[];
  /** Alerts raised since the page was opened, newest first (max 20). */
  recentAlerts: LiveAlert[];
  /** Increments on every capture lifecycle change: use it to refetch REST data. */
  captureVersion: number;
  /** Increments on every new alert. */
  alertVersion: number;
}

const NO_CAPTURE: LiveCapture = {
  active: false,
  sessionId: null,
  status: null,
  kind: null,
  source: null,
  error: null,
  progress: null,
};

interface DataState {
  capture: LiveCapture;
  stats: LiveStats[];
  packets: LivePacket[];
  recentAlerts: LiveAlert[];
  captureVersion: number;
  alertVersion: number;
}

const INITIAL_DATA: DataState = {
  capture: NO_CAPTURE,
  stats: [],
  packets: [],
  recentAlerts: [],
  captureVersion: 0,
  alertVersion: 0,
};

/** Pure reducer for live messages (exported for tests). */
export function reduceLive(state: DataState, msg: LiveMessage): DataState {
  switch (msg.type) {
    case "hello": {
      const c = msg.capture;
      if (!c) return state;
      if (c.active && c.session_id !== null) {
        if (state.capture.sessionId === c.session_id && state.capture.active) return state;
        return {
          ...state,
          capture: { ...NO_CAPTURE, active: true, sessionId: c.session_id, status: "running" },
          stats: [],
          packets: [],
          captureVersion: state.captureVersion + 1,
        };
      }
      if (!state.capture.active) return state;
      return { ...state, capture: { ...state.capture, active: false }, captureVersion: state.captureVersion + 1 };
    }
    case "capture_state": {
      const sameSession = state.capture.sessionId === msg.session_id;
      const active = msg.status === "starting" || msg.status === "running";
      return {
        ...state,
        capture: {
          active,
          sessionId: msg.session_id,
          status: msg.status,
          kind: msg.kind,
          source: msg.source,
          error: msg.error ?? null,
          progress: sameSession ? state.capture.progress : null,
        },
        stats: sameSession ? state.stats : [],
        packets: sameSession ? state.packets : [],
        captureVersion: state.captureVersion + 1,
      };
    }
    case "capture_progress":
      if (state.capture.sessionId !== null && state.capture.sessionId !== msg.session_id) return state;
      return {
        ...state,
        capture: { ...state.capture, sessionId: msg.session_id, progress: { packets: msg.packets, bytes: msg.bytes } },
      };
    case "stats": {
      if (state.capture.sessionId !== null && state.capture.sessionId !== msg.session_id) {
        // A session we have not seen start (e.g. page opened mid-capture): adopt it.
        return {
          ...state,
          capture: { ...NO_CAPTURE, active: true, sessionId: msg.session_id, status: "running", kind: "live" },
          stats: [msg],
          packets: [],
        };
      }
      const stats = [...state.stats.filter((s) => s.ts !== msg.ts), msg];
      const cutoff = msg.ts - LIVE_WINDOW_SECONDS;
      return {
        ...state,
        capture: state.capture.sessionId === null ? { ...state.capture, sessionId: msg.session_id } : state.capture,
        stats: stats.filter((s) => s.ts > cutoff),
      };
    }
    case "packets": {
      if (state.capture.sessionId !== null && state.capture.sessionId !== msg.session_id) return state;
      const incoming = [...msg.items].reverse();
      return { ...state, packets: [...incoming, ...state.packets].slice(0, LIVE_PACKET_BUFFER) };
    }
    case "alert":
      return {
        ...state,
        recentAlerts: [msg, ...state.recentAlerts].slice(0, 20),
        alertVersion: state.alertVersion + 1,
      };
    default:
      return state;
  }
}

const LiveContext = createContext<LiveState | null>(null);

/** One WebSocket for the whole dashboard; pages read from it via useLive(). */
export function LiveProvider({ children, url = LIVE_WS_URL }: { children: ReactNode; url?: string }) {
  const [data, setData] = useState<DataState>(INITIAL_DATA);
  const onMessage = useCallback((msg: LiveMessage) => {
    setData((s) => reduceLive(s, msg));
  }, []);
  const connection = useLiveSocket(url, onMessage);
  const value = useMemo<LiveState>(() => ({ connection, ...data }), [connection, data]);
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}

export function useLive(): LiveState {
  const ctx = useContext(LiveContext);
  if (!ctx) throw new Error("useLive() must be used inside <LiveProvider>");
  return ctx;
}
