import { act, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { LiveIndicator } from "./LiveIndicator";
import { FakeSocket, installFakeSocket, renderWithLive } from "@/test/helpers";

beforeEach(() => {
  installFakeSocket();
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("LiveIndicator", () => {
  it("goes connecting → connected → offline → reconnecting", () => {
    renderWithLive(<LiveIndicator />);
    expect(screen.getByText("Connecting…")).toBeInTheDocument();
    expect(FakeSocket.instances[0]?.url).toBe("ws://127.0.0.1:8000/ws/live");

    act(() => FakeSocket.instances[0]?.onopen?.());
    expect(screen.getByText("Live channel connected")).toBeInTheDocument();

    act(() => FakeSocket.instances[0]?.onclose?.());
    expect(screen.getByText("Live channel offline")).toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it("reconnects when the connection goes silent (stale)", () => {
    renderWithLive(<LiveIndicator />);
    const first = FakeSocket.instances[0]!;
    act(() => {
      first.onopen?.();
      first.emit({ type: "hello", protocol: 2, api_version: "1.0.0", server_time: "t", heartbeat_seconds: 5 });
    });
    // No heartbeat for well over 3 intervals: the watchdog replaces the socket.
    act(() => {
      vi.advanceTimersByTime(25_000);
    });
    expect(first.closed).toBe(true);
    expect(FakeSocket.instances.length).toBeGreaterThanOrEqual(2);
  });

  it("keeps a socket that receives heartbeats", () => {
    renderWithLive(<LiveIndicator />);
    const first = FakeSocket.instances[0]!;
    act(() => first.onopen?.());
    for (let i = 0; i < 6; i += 1) {
      act(() => {
        vi.advanceTimersByTime(5_000);
        first.emit({ type: "heartbeat", server_time: "t" });
      });
    }
    expect(first.closed).toBe(false);
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it("shows the running capture and warns about a protocol mismatch", () => {
    renderWithLive(<LiveIndicator />);
    const s = FakeSocket.instances[0]!;
    act(() => {
      s.onopen?.();
      s.emit({ type: "hello", protocol: 9, api_version: "9", server_time: "t", heartbeat_seconds: 5, capture: { active: false, session_id: null } });
      s.emit({ type: "capture_state", session_id: 2, status: "running", kind: "live", source: "eth0" });
    });
    expect(screen.getByText(/Capturing · eth0/)).toBeInTheDocument();
    expect(screen.getByText(/API protocol 9, dashboard expects 2/)).toBeInTheDocument();
  });

  it("closes the socket on unmount", () => {
    const { unmount } = renderWithLive(<LiveIndicator />);
    unmount();
    expect(FakeSocket.instances[0]?.closed).toBe(true);
  });
});
