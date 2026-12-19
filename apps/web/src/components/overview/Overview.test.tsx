import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { Overview } from "./Overview";
import {
  alertListFixture,
  degradedHealthFixture,
  healthFixture,
  historyFixture,
  summaryFixture,
} from "@/test/fixtures";
import { installFakeSocket, renderWithLive, routeFetch } from "@/test/helpers";

beforeEach(installFakeSocket);
afterEach(() => vi.unstubAllGlobals());

function apiRoutes(health: unknown = healthFixture(), withData = true) {
  return routeFetch([
    [/\/health$/, health],
    [/\/traffic\/summary/, summaryFixture(withData ? undefined : null)],
    [/\/traffic\/history/, withData ? historyFixture() : { session_id: null, bucket_seconds: 1, points: [], protocols: [], protocol_series: {} }],
    [/\/alerts/, withData ? alertListFixture() : { items: [], total: 0, open_by_severity: { high: 0, medium: 0, low: 0, info: 0 } }],
    [/\/devices/, { items: [], total: withData ? 4 : 0 }],
  ]);
}

describe("Overview", () => {
  it("shows a loading state, then healthy component details", async () => {
    apiRoutes();
    renderWithLive(<Overview />);

    expect(screen.getByRole("status")).toHaveTextContent("Checking system status");

    const engine = await screen.findByRole("region", { name: "Capture engine" });
    expect(within(engine).getByText("clang 22.1.8 · C++20")).toBeInTheDocument();
    expect(within(engine).getByText("Not installed")).toBeInTheDocument();
    expect(within(engine).getByText("Unavailable")).toBeInTheDocument();
    expect(within(engine).getByText("Available")).toBeInTheDocument();
    expect(within(engine).getByText("Npcap is not installed.")).toBeInTheDocument();
    expect(screen.getByText("All components healthy")).toBeInTheDocument();
  });

  it("reports live capture from the engine's runtime capability, not the library name", async () => {
    const health = healthFixture();
    const info = health.components.engine.info!;
    info.capabilities = { pcap_backend: "npcap", pcap_version: "Npcap version 1.80", live_capture: false, offline_capture: true };
    apiRoutes(health);
    renderWithLive(<Overview />);

    const engine = await screen.findByRole("region", { name: "Capture engine" });
    expect(within(engine).getByText("Npcap version 1.80")).toBeInTheDocument();
    expect(within(engine).getByText("Unavailable")).toBeInTheDocument();
  });

  it("explains a missing engine instead of hiding it", async () => {
    apiRoutes(degradedHealthFixture());
    renderWithLive(<Overview />);

    const engine = await screen.findByRole("region", { name: "Capture engine" });
    expect(within(engine).getByText(/Engine not found/)).toBeInTheDocument();
    expect(within(engine).getByText(/NETSCOPE_ENGINE_PATH/)).toBeInTheDocument();
    expect(screen.getByText("Degraded: capture engine unavailable")).toBeInTheDocument();
  });

  it("shows an error state and no traffic numbers when the API is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    renderWithLive(<Overview />);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Backend unavailable");
    expect(alert).toHaveTextContent("Cannot reach the NetScope API");
    expect(screen.queryByRole("region", { name: "Throughput" })).toBeNull();
  });

  it("shows the honest empty state, and no fake numbers, before any capture", async () => {
    apiRoutes(healthFixture(), false);
    renderWithLive(<Overview />);

    const traffic = await screen.findByRole("region", { name: "Traffic" });
    expect(within(traffic).getByText("No capture data has been collected.")).toBeInTheDocument();
    expect(within(traffic).getByRole("link", { name: "Go to Capture" })).toHaveAttribute("href", "/capture");
    expect(screen.queryByText(/bit\/s|packets\/s/i)).toBeNull();
  });

  it("summarizes the latest session with real numbers when one exists", async () => {
    apiRoutes();
    renderWithLive(<Overview />);

    expect(await screen.findByText(/Latest session · #3 · mixed\.pcap/)).toBeInTheDocument();
    expect(screen.getByText("19")).toBeInTheDocument();
    expect(await screen.findByRole("region", { name: "Throughput" })).toBeInTheDocument();
    expect(await screen.findByText("Port scan from 192.168.1.66")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Top protocols by bytes" })).toHaveTextContent("TLS");
  });

  it("refresh button re-fetches health", async () => {
    const fetchMock = apiRoutes();
    renderWithLive(<Overview />);
    await screen.findByRole("region", { name: "Capture engine" });
    const healthCalls = () => fetchMock.mock.calls.filter(([u]) => String(u).endsWith("/health")).length;
    expect(healthCalls()).toBe(1);

    await userEvent.click(screen.getByRole("button", { name: "Refresh status" }));
    expect(healthCalls()).toBe(2);
  });
});
