"use client";

import { useEffect, useRef, useState } from "react";

import { LIVE_WS_URL } from "./config";
import { isStale, parseLiveMessage, reconnectDelayMs, type LiveMessage } from "./liveSocket";

export type LiveConnection = {
  status: "connecting" | "open" | "closed";
  apiVersion: string | null;
  protocol: number | null;
  lastMessageAt: Date | null;
  reconnectAttempt: number;
};

const INITIAL: LiveConnection = {
  status: "connecting",
  apiVersion: null,
  protocol: null,
  lastMessageAt: null,
  reconnectAttempt: 0,
};

const STALE_CHECK_MS = 5_000;

/**
 * Maintains one /ws/live connection with automatic, backed-off reconnects and
 * a staleness watchdog. Every parsed message is passed to `onMessage`.
 */
export function useLiveSocket(
  url: string = LIVE_WS_URL,
  onMessage?: (message: LiveMessage) => void,
): LiveConnection {
  const [conn, setConn] = useState<LiveConnection>(INITIAL);
  const attempt = useRef(0);
  const handler = useRef(onMessage);
  useEffect(() => {
    handler.current = onMessage;
  }, [onMessage]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let timer: number | undefined;
    let disposed = false;
    let lastMessage: number | null = null;
    let heartbeatSeconds = 5;

    const connect = () => {
      if (disposed) return;
      setConn((c) => ({ ...c, status: "connecting", reconnectAttempt: attempt.current }));
      const ws = new WebSocket(url);
      socket = ws;
      lastMessage = null;

      ws.onopen = () => {
        attempt.current = 0;
        lastMessage = Date.now();
        setConn((c) => ({ ...c, status: "open", reconnectAttempt: 0 }));
      };

      ws.onmessage = (event: MessageEvent) => {
        lastMessage = Date.now();
        const msg = parseLiveMessage(event.data);
        if (!msg) return;
        if (msg.type === "hello" && Number.isFinite(msg.heartbeat_seconds)) heartbeatSeconds = msg.heartbeat_seconds;
        // Only re-render the connection state for messages that change it; the
        // data messages are handled by the consumer.
        if (msg.type === "hello" || msg.type === "heartbeat" || msg.type === "pong") {
          setConn((c) => ({
            ...c,
            lastMessageAt: new Date(),
            ...(msg.type === "hello" ? { apiVersion: msg.api_version, protocol: msg.protocol } : {}),
          }));
        }
        handler.current?.(msg);
      };

      ws.onclose = () => {
        if (disposed || socket !== ws) return;
        socket = null;
        setConn((c) => ({ ...c, status: "closed" }));
        timer = window.setTimeout(connect, reconnectDelayMs(attempt.current));
        attempt.current += 1;
      };
    };

    // Watchdog: a socket that stopped delivering heartbeats is closed and
    // replaced, even if the browser still reports it as open.
    const watchdog = window.setInterval(() => {
      if (socket && isStale(lastMessage, heartbeatSeconds, Date.now())) {
        const stale = socket;
        socket = null;
        stale.onclose = null;
        stale.close();
        setConn((c) => ({ ...c, status: "closed" }));
        window.clearTimeout(timer);
        timer = window.setTimeout(connect, 0);
      }
    }, STALE_CHECK_MS);

    connect();
    return () => {
      disposed = true;
      window.clearTimeout(timer);
      window.clearInterval(watchdog);
      socket?.close();
    };
  }, [url]);

  return conn;
}
