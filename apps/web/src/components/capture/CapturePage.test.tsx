import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CapturePage } from "./CapturePage";
import { sessionFixture, sessionListFixture } from "@/test/fixtures";
import { installFakeSocket, renderWithLive, routeFetch } from "@/test/helpers";

const idleStatus = {
  active: false,
  session: null,
  live: null,
  live_capture_available: false,
  live_capture_detail: "Npcap is not installed.",
  offline_capture_available: true,
};

const settings = {
  packet_rate_live: 200,
  packet_rate_file: 2000,
  retention_packet_hours: 24,
  retention_session_days: 30,
  default_interface: "eth1",
  default_filter: "not port 22",
  promiscuous: false,
  detection: {},
};

beforeEach(installFakeSocket);
afterEach(() => vi.unstubAllGlobals());

describe("CapturePage", () => {
  it("explains why live capture is unavailable and still offers file import", async () => {
    routeFetch([
      [/\/capture\/status/, idleStatus],
      [/\/interfaces/, { available: false, detail: "Npcap is not installed.", pcap_backend: null, pcap_version: null, interfaces: [] }],
      [/\/settings/, settings],
      [/\/sessions/, sessionListFixture()],
    ]);
    renderWithLive(<CapturePage />);
    expect(await screen.findByText("Live capture is unavailable on this machine.")).toBeInTheDocument();
    expect(screen.getAllByText("Npcap is not installed.").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Import and analyze" })).toBeDisabled();
    const sessions = await screen.findByRole("region", { name: "Sessions" });
    expect(await within(sessions).findByText("mixed.pcap")).toBeInTheDocument();
    expect(within(sessions).getByRole("link", { name: "Report" })).toHaveAttribute("href", "/reports?session=3");
  });

  it("prefills defaults and starts a live capture with the chosen options", async () => {
    const fetchMock = routeFetch([
      [/\/capture\/status/, idleStatus],
      [
        /\/interfaces/,
        {
          available: true,
          detail: null,
          pcap_backend: "npcap",
          pcap_version: "Npcap version 1.80",
          interfaces: [
            { name: "eth0", description: "Ethernet", addresses: [], loopback: false, up: true, running: true, wireless: false },
            { name: "eth1", description: "Wi-Fi", addresses: [{ address: "192.168.1.5", prefix_length: 24 }], loopback: false, up: true, running: true, wireless: true },
          ],
        },
      ],
      [/\/settings/, settings],
      [/\/capture\/start/, sessionFixture({ kind: "live", source: "eth1", status: "starting" }), 202],
      [/\/sessions/, sessionListFixture([])],
    ]);
    renderWithLive(<CapturePage />);
    const select = await screen.findByRole("combobox", { name: "Interface" });
    await waitFor(() => expect(select).toHaveValue("eth1"));
    expect(screen.getByText(/192\.168\.1\.5\/24/)).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: /Capture filter/ })).toHaveValue("not port 22");

    await userEvent.click(screen.getByRole("checkbox", { name: "Promiscuous mode" }));
    await userEvent.type(screen.getByRole("spinbutton"), "60");
    await userEvent.click(screen.getByRole("button", { name: "Start live capture" }));

    const call = fetchMock.mock.calls.find(([u]) => String(u).endsWith("/capture/start"));
    expect(call).toBeDefined();
    expect(JSON.parse(String(call![1]!.body))).toEqual({
      interface: "eth1",
      filter: "not port 22",
      promiscuous: true,
      duration_seconds: 60,
    });
  });

  it("shows the API's reason when a start is refused", async () => {
    routeFetch([
      [/\/capture\/status/, idleStatus],
      [
        /\/interfaces/,
        {
          available: true,
          detail: null,
          pcap_backend: "libpcap",
          pcap_version: null,
          interfaces: [{ name: "lo", description: "", addresses: [], loopback: true, up: true, running: true, wireless: false }],
        },
      ],
      [/\/settings/, { ...settings, default_interface: null, default_filter: null }],
      [/\/capture\/start/, { detail: { code: "permission_denied", message: "The engine may not open lo." } }, 403],
      [/\/sessions/, sessionListFixture([])],
    ]);
    renderWithLive(<CapturePage />);
    await userEvent.click(await screen.findByRole("button", { name: "Start live capture" }));
    expect(await screen.findByText("The engine may not open lo.")).toBeInTheDocument();
  });

  it("shows counters and a stop button for a running session", async () => {
    const running = sessionFixture({ id: 9, kind: "live", source: "eth0", status: "running" });
    const fetchMock = routeFetch([
      [
        /\/capture\/status/,
        {
          ...idleStatus,
          active: true,
          session: running,
          live: {
            session_id: 9,
            kind: "live",
            source: "eth0",
            elapsed_seconds: 12,
            packets: 1500,
            bytes: 900000,
            dropped_kernel: 3,
            dropped_queue: 0,
            packets_stored: 400,
            last_window_packets: 100,
            last_window_bytes: 125000,
            stop_requested: false,
          },
        },
      ],
      [/\/interfaces/, { available: false, detail: "x", pcap_backend: null, pcap_version: null, interfaces: [] }],
      [/\/settings/, settings],
      [/\/capture\/stop/, { ...running, status: "stopped" }],
      [/\/sessions/, sessionListFixture([running])],
    ]);
    renderWithLive(<CapturePage />);
    const current = await screen.findByRole("region", { name: "Current session" });
    expect(await within(current).findByText("1,500")).toBeInTheDocument();
    expect(within(current).getByText("1.00 Mbit/s")).toBeInTheDocument();
    expect(within(current).getByText(/^3 \(kernel 3, queue 0\)$/)).toBeInTheDocument();
    await userEvent.click(within(current).getByRole("button", { name: "Stop capture" }));
    expect(fetchMock.mock.calls.some(([u, init]) => String(u).endsWith("/capture/stop") && init?.method === "POST")).toBe(true);
  });
});
