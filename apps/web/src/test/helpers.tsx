import { render, type RenderOptions } from "@testing-library/react";
import type { ReactElement, ReactNode } from "react";
import { vi } from "vitest";

import { LiveProvider } from "@/lib/live";
import { jsonResponse } from "./fixtures";

/** Minimal controllable WebSocket stand-in. */
export class FakeSocket {
  static instances: FakeSocket[] = [];
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((e: MessageEvent) => void) | null = null;
  closed = false;
  constructor(readonly url: string) {
    FakeSocket.instances.push(this);
  }
  close() {
    this.closed = true;
  }
  /** Delivers a server message. */
  emit(message: unknown) {
    this.onmessage?.({ data: JSON.stringify(message) } as MessageEvent);
  }
}

export function installFakeSocket() {
  FakeSocket.instances = [];
  vi.stubGlobal("WebSocket", FakeSocket);
}

export function renderWithLive(ui: ReactElement, options?: RenderOptions) {
  const Wrapper = ({ children }: { children: ReactNode }) => <LiveProvider>{children}</LiveProvider>;
  return render(ui, { wrapper: Wrapper, ...options });
}

type Route = [pattern: RegExp, body: unknown | ((url: string, init?: RequestInit) => unknown), status?: number];

/**
 * fetch mock that answers by URL pattern (first match wins). Unmatched URLs
 * return 404 so a missing route shows up as a test failure, not a hang.
 */
export function routeFetch(routes: Route[]) {
  const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    for (const [pattern, body, status] of routes) {
      if (pattern.test(url)) {
        const value = typeof body === "function" ? (body as (u: string, i?: RequestInit) => unknown)(url, init) : body;
        if (status === 204) return new Response(null, { status: 204 });
        return jsonResponse(value, status ?? 200);
      }
    }
    return jsonResponse({ detail: `no route for ${url}` }, 404);
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}
