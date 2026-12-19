"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError } from "./api";

export type ApiState<T> =
  | { kind: "loading"; data: null; error: null }
  | { kind: "ready"; data: T; error: null }
  | { kind: "error"; data: T | null; error: ApiError };

function toApiError(err: unknown): ApiError {
  if (err instanceof ApiError) return err;
  return new ApiError(err instanceof Error ? err.message : "Unexpected error", null);
}

/**
 * Loads `fetcher` when the key changes, optionally polling. Keeps the last
 * good data while a refresh fails so a page does not blank out on a blip.
 * Pass key = null to skip loading.
 */
export function useApi<T>(
  key: string | null,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: { pollMs?: number } = {},
) {
  const [state, setState] = useState<ApiState<T>>({ kind: "loading", data: null, error: null });
  const fetcherRef = useRef(fetcher);
  const inflight = useRef<AbortController | null>(null);
  const lastData = useRef<T | null>(null);

  useEffect(() => {
    fetcherRef.current = fetcher;
  }, [fetcher]);

  const load = useCallback(async () => {
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    try {
      const data = await fetcherRef.current(controller.signal);
      if (controller.signal.aborted) return;
      lastData.current = data;
      setState({ kind: "ready", data, error: null });
    } catch (err) {
      if (controller.signal.aborted || (err instanceof DOMException && err.name === "AbortError")) return;
      setState({ kind: "error", data: lastData.current, error: toApiError(err) });
    }
  }, []);

  useEffect(() => {
    if (key === null) return;
    lastData.current = null;
    setState({ kind: "loading", data: null, error: null });
    void load();
    const id = options.pollMs ? window.setInterval(() => void load(), options.pollMs) : undefined;
    return () => {
      window.clearInterval(id);
      inflight.current?.abort();
    };
  }, [key, load, options.pollMs]);

  return { state, data: state.data, error: state.error, loading: state.kind === "loading", reload: load };
}
