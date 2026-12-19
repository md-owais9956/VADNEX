import { act, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { Sidebar } from "./Sidebar";
import { NAV_ITEMS } from "@/lib/navigation";
import { FakeSocket, installFakeSocket, renderWithLive } from "@/test/helpers";

vi.mock("next/navigation", () => ({ usePathname: () => "/" }));

beforeEach(installFakeSocket);
afterEach(() => vi.unstubAllGlobals());

describe("Sidebar", () => {
  it("links every dashboard section and marks the current page", () => {
    renderWithLive(<Sidebar />);
    const links = screen.getAllByRole("link");
    expect(links).toHaveLength(NAV_ITEMS.length);
    for (const item of NAV_ITEMS) {
      expect(screen.getByRole("link", { name: item.label })).toHaveAttribute("href", item.href);
    }
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Devices" })).not.toHaveAttribute("aria-current");
  });

  it("flags a running capture and new alerts from the live channel", () => {
    renderWithLive(<Sidebar />);
    const socket = FakeSocket.instances[0]!;
    act(() => {
      socket.onopen?.();
      socket.emit({ type: "capture_state", session_id: 4, status: "running", kind: "live", source: "eth0" });
      socket.emit({
        type: "alert",
        id: 1,
        session_id: 4,
        rule: "port_scan",
        severity: "high",
        subject: "10.0.0.9",
        title: "Port scan",
        description: "d",
        first_seen: "2026-12-12T10:00:00Z",
      });
    });
    expect(screen.getByRole("link", { name: /Capture/ })).toHaveTextContent("Active");
    expect(screen.getByRole("link", { name: /Alerts/ })).toHaveTextContent("1 new");
  });
});
