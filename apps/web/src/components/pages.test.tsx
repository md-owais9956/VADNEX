import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AlertsPage } from "./alerts/AlertsPage";
import { PacketsPage } from "./packets/PacketsPage";
import { ReportsPage } from "./reports/ReportsPage";
import { SettingsPage } from "./settings/SettingsPage";
import { TrafficPage, liveSeries } from "./traffic/TrafficPage";
import type { LiveStats } from "@/lib/liveSocket";
import type { Packet, RuntimeSettings } from "@/lib/types";
import {
  alertListFixture,
  historyFixture,
  sessionFixture,
  sessionListFixture,
  summaryFixture,
} from "@/test/fixtures";
import { FakeSocket, installFakeSocket, renderWithLive, routeFetch } from "@/test/helpers";

beforeEach(installFakeSocket);
afterEach(() => vi.unstubAllGlobals());

function packet(id: number, overrides: Partial<Packet> = {}): Packet {
  return {
    id,
    session_id: 3,
    ts: "2025-12-06T05:46:40.123Z",
    length: 74,
    caplen: 74,
    proto: "DNS",
    network: "IPv4",
    transport: "UDP",
    app: "DNS",
    src: "192.168.1.10",
    dst: "192.168.1.1",
    sport: 51000,
    dport: 53,
    src_mac: "02:00:00:00:00:10",
    dst_mac: "02:00:00:00:00:01",
    ttl: 64,
    flags: null,
    vlan: null,
    name: "example.com",
    info: `Query A example.com #${id}`,
    malformed: null,
    truncated: false,
    ...overrides,
  };
}

describe("PacketsPage", () => {
  it("lists packets, pages backwards with before_id, applies filters and shows details", async () => {
    const fetchMock = routeFetch([
      [/\/sessions/, sessionListFixture()],
      [
        /\/packets\?/,
        (url: string) => {
          const q = new URL(url).searchParams;
          if (q.get("before_id") === "2") return { items: [packet(1)], next_before_id: null, total_estimate: null };
          if (q.get("protocol") === "tcp") return { items: [packet(5, { proto: "TCP", info: "SYN", flags: "S" })], next_before_id: null, total_estimate: null };
          return { items: [packet(3), packet(2, { malformed: "IPv4" })], next_before_id: 2, total_estimate: 19 };
        },
      ],
    ]);
    renderWithLive(<PacketsPage />);
    expect(await screen.findByText("Query A example.com #3")).toBeInTheDocument();
    expect(screen.getByText("2 shown of 19 stored")).toBeInTheDocument();
    expect(screen.getByText("malformed")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Load older packets" }));
    expect(await screen.findByText("Query A example.com #1")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load older packets" })).toBeNull();

    await userEvent.click(screen.getByText("Query A example.com #3"));
    const detail = screen.getByRole("region", { name: "Packet #3" });
    expect(within(detail).getByText("IPv4 › UDP › DNS")).toBeInTheDocument();
    expect(within(detail).getByText(/Payload bytes are never stored/)).toBeInTheDocument();

    await userEvent.type(screen.getByPlaceholderText("Protocol"), "tcp");
    await userEvent.click(screen.getByRole("button", { name: "Apply" }));
    expect(await screen.findByText("SYN")).toBeInTheDocument();
    const last = fetchMock.mock.calls.map(([u]) => String(u)).filter((u) => u.includes("/packets?")).pop()!;
    expect(new URL(last).searchParams.get("protocol")).toBe("tcp");
    expect(screen.getByRole("link", { name: "Export CSV" }).getAttribute("href")).toContain("export.csv?protocol=tcp");
  });

  it("shows the empty state when nothing was captured", async () => {
    routeFetch([
      [/\/sessions/, sessionListFixture([])],
      [/\/packets\?/, { items: [], next_before_id: null, total_estimate: 0 }],
    ]);
    renderWithLive(<PacketsPage />);
    expect(await screen.findByText("No capture packets yet.")).toBeInTheDocument();
  });
});

describe("AlertsPage", () => {
  it("shows severity with a label, expands evidence and acknowledges", async () => {
    const fetchMock = routeFetch([
      [/\/alerts\/7\/acknowledge/, { ...alertListFixture().items[0], status: "acknowledged" }],
      [/\/alerts/, alertListFixture()],
    ]);
    renderWithLive(<AlertsPage />);
    const row = await screen.findByRole("button", { name: /Port scan from 192\.168\.1\.66/ });
    expect(within(row).getByText("High")).toBeInTheDocument();
    await userEvent.click(row);
    expect(screen.getByText(/sent SYNs to 100 distinct ports/)).toBeInTheDocument();
    expect(screen.getByText("threshold")).toBeInTheDocument();
    expect(screen.getByText("192.168.1.20")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([u, init]) => String(u).endsWith("/alerts/7/acknowledge") && init?.method === "PATCH"),
      ).toBe(true),
    );
  });

  it("refetches when the live channel announces an alert", async () => {
    const fetchMock = routeFetch([[/\/alerts/, alertListFixture()]]);
    renderWithLive(<AlertsPage />);
    await screen.findByText("Port scan from 192.168.1.66");
    const before = fetchMock.mock.calls.length;
    act(() =>
      FakeSocket.instances[0]!.emit({
        type: "alert",
        id: 8,
        session_id: 3,
        rule: "host_sweep",
        severity: "medium",
        subject: "x",
        title: "Host sweep",
        description: "",
        first_seen: "t",
      }),
    );
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(before));
  });
});

describe("SettingsPage", () => {
  const settings: RuntimeSettings = {
    packet_rate_live: 200,
    packet_rate_file: 2000,
    retention_packet_hours: 24,
    retention_session_days: 30,
    default_interface: null,
    default_filter: null,
    promiscuous: false,
    detection: {
      port_scan_ports: 50,
      host_sweep_hosts: 30,
      arp_scan_targets: 30,
      syn_flood_rate: 500,
      traffic_spike_factor: 5,
      traffic_spike_min_bytes: 1_000_000,
      dns_nxdomain_rate: 30,
      malformed_rate: 100,
      new_device_alerts: true,
      arp_conflict_alerts: true,
      capture_drop_alerts: true,
    },
  };

  it("saves edited values and reports validation errors from the API", async () => {
    let fail = false;
    const fetchMock = routeFetch([
      [
        /\/settings$/,
        (_url: string, init?: RequestInit) => {
          if (init?.method !== "PUT") return settings;
          if (fail) return { detail: [{ loc: ["body", "detection", "port_scan_ports"], msg: "too small" }] };
          return JSON.parse(String(init.body));
        },
      ],
    ]);
    renderWithLive(<SettingsPage />);
    const ports = await screen.findByRole("spinbutton", { name: /Port scan: distinct ports/ });
    await userEvent.clear(ports);
    await userEvent.type(ports, "80");
    await userEvent.click(screen.getByRole("checkbox", { name: /New device alerts/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save settings" }));
    expect(await screen.findByText("Settings saved.")).toBeInTheDocument();
    const put = fetchMock.mock.calls.find(([, init]) => init?.method === "PUT")!;
    const body = JSON.parse(String(put[1]!.body)) as RuntimeSettings;
    expect(body.detection.port_scan_ports).toBe(80);
    expect(body.detection.new_device_alerts).toBe(false);

    fail = true;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: [{ loc: ["body", "detection", "port_scan_ports"], msg: "too small" }] }), {
          status: 422,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    await userEvent.click(screen.getByRole("button", { name: "Save settings" }));
    expect(await screen.findByText("detection.port_scan_ports: too small")).toBeInTheDocument();
  });
});

describe("TrafficPage", () => {
  function stats(ts: number): LiveStats {
    return {
      type: "stats",
      session_id: 4,
      ts,
      duration: 1,
      packets: 100,
      bytes: 125_000,
      protocols: { TLS: { packets: 80, bytes: 100_000 }, DNS: { packets: 20, bytes: 25_000 } },
      top_endpoints: [{ ip: "10.0.0.5", bytes: 125_000, packets: 100 }],
      capture: { dropped_kernel: 0, dropped_queue: 0, processed: 100 },
      totals: { packets: ts * 100, bytes: ts * 125_000 },
    };
  }

  it("leaves gaps for missing seconds instead of inventing values", () => {
    const s = liveSeries([stats(10), stats(11), stats(13)]);
    expect(s.times).toEqual([10_000, 11_000, 12_000, 13_000]);
    expect(s.bytes).toEqual([125_000, 125_000, null, 125_000]);
  });

  it("streams live statistics while a capture runs and shows stored history", async () => {
    routeFetch([
      [/\/sessions/, sessionListFixture()],
      [/\/traffic\/summary/, summaryFixture()],
      [/\/traffic\/history/, historyFixture()],
    ]);
    renderWithLive(<TrafficPage />);
    expect(await screen.findByText(/No live capture is running/)).toBeInTheDocument();
    expect(await screen.findByRole("region", { name: "Protocols over time" })).toBeInTheDocument();

    const socket = FakeSocket.instances[0]!;
    // Async act: capture_state makes the session picker and history refetch;
    // let those requests settle inside act.
    await act(async () => {
      socket.onopen?.();
      socket.emit({ type: "capture_state", session_id: 4, status: "running", kind: "live", source: "eth0" });
      socket.emit(stats(100));
      socket.emit(stats(101));
      socket.emit({ type: "packets", session_id: 4, items: [{ ts: 101.5, proto: "TLS", src: "10.0.0.5", dst: "1.1.1.1", sport: 50000, dport: 443, len: 1400, info: "Client Hello" }] });
    });
    expect(screen.getByText(/Streaming one-second statistics from session #4/)).toBeInTheDocument();
    expect(screen.getAllByText("1.00 Mbit/s").length).toBeGreaterThan(0);
    expect(screen.getByText("Client Hello")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Endpoints by bytes" })).toHaveTextContent("10.0.0.5");
  });
});

describe("ReportsPage", () => {
  it("builds the report for the most recent session", async () => {
    const session = sessionFixture();
    routeFetch([
      [
        /\/reports\/sessions\/3/,
        {
          generated_at: "2026-12-12T10:00:00Z",
          session,
          summary: summaryFixture(session),
          transport: [],
          top_talkers: [{ ip: "192.168.1.10", hostname: "lab-laptop", is_local: true, bytes_in: 900, bytes_out: 700, packets_in: 9, packets_out: 8 }],
          top_domains: [{ name: "example.com", count: 4, sources: ["dns", "tls_sni"] }],
          conversations: [{ client: "192.168.1.10", server: "93.184.216.34", proto: "TCP", port: 443, service: "https", packets: 5, bytes: 700 }],
          devices: [],
          alerts: [],
          notes: ["Endpoint and conversation totals include the busiest endpoints of each second (top 100 per second)."],
        },
      ],
      [/\/api\/v1\/sessions/, sessionListFixture([session])],
    ]);
    renderWithLive(<ReportsPage />);
    expect(await screen.findByText("lab-laptop")).toBeInTheDocument();
    expect(screen.getByText("example.com")).toBeInTheDocument();
    expect(screen.getByText("TCP/443 (https)")).toBeInTheDocument();
    expect(screen.getByText("No alerts were raised in this session.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download JSON" })).toBeInTheDocument();
  });
});
