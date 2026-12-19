"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, fetchHealth, type HealthResponse } from "./api";

export type HealthState =
  | { kind: "loading" }
  | { kind: "ready"; data: HealthResponse; fetchedAt: Date }
  | { kind: "error"; message: string; lastData: HealthResponse | null };

export const HEALTH_POLL_MS = 10_000;

export function useHealth(pollMs: number = HEALTH_POLL_MS) {
  const [state, setState] = useState<HealthState>({ kind: "loading" });
  const lastData = useRef<HealthResponse | null>(null);
  const inflight = useRef<AbortController | null>(null);

  const refresh = useCallback(async () => {
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    try {
      const data = await fetchHealth(controller.signal);
      lastData.current = data;
      setState({ kind: "ready", data, fetchedAt: new Date() });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      const message = err instanceof ApiError ? err.message : "Unexpected error while checking API health";
      setState({ kind: "error", message, lastData: lastData.current });
    }
  }, []);

  useEffect(() => {
    void refresh();
    const id = window.setInterval(() => void refresh(), pollMs);
    return () => {
      window.clearInterval(id);
      inflight.current?.abort();
    };
  }, [refresh, pollMs]);

  return { state, refresh };
}
