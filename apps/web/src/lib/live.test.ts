import { describe, expect, it } from "vitest";

import { LIVE_PACKET_BUFFER, LIVE_WINDOW_SECONDS, reduceLive } from "./live";
import type { LiveMessage, LiveStats } from "./liveSocket";

type State = Parameters<typeof reduceLive>[0];

const initial: State = {
  capture: { active: false, sessionId: null, status: null, kind: null, source: null, error: null, progress: null },
  stats: [],
  packets: [],
  recentAlerts: [],
  captureVersion: 0,
  alertVersion: 0,
};

function stats(ts: number, session_id = 1): LiveStats {
  return {
    type: "stats",
    session_id,
    ts,
    duration: 1,
    packets: 10,
    bytes: 1000,
    protocols: { DNS: { packets: 10, bytes: 1000 } },
    top_endpoints: [],
    capture: { dropped_kernel: 0, dropped_queue: 0, processed: 10 },
    totals: { packets: 10, bytes: 1000 },
  };
}

function run(messages: LiveMessage[], state: State = initial): State {
  return messages.reduce(reduceLive, state);
}

describe("reduceLive", () => {
  it("tracks the capture lifecycle and bumps the version", () => {
    const s = run([
      { type: "capture_state", session_id: 1, status: "starting", kind: "live", source: "eth0" },
      { type: "capture_state", session_id: 1, status: "running", kind: "live", source: "eth0" },
    ]);
    expect(s.capture).toMatchObject({ active: true, sessionId: 1, status: "running", source: "eth0" });
    expect(s.captureVersion).toBe(2);
    const done = reduceLive(s, { type: "capture_state", session_id: 1, status: "failed", kind: "live", source: "eth0", error: "boom" });
    expect(done.capture).toMatchObject({ active: false, error: "boom" });
  });

  it("keeps a bounded window of per-second stats", () => {
    const msgs: LiveMessage[] = [{ type: "capture_state", session_id: 1, status: "running", kind: "live", source: "eth0" }];
    for (let t = 1000; t < 1000 + LIVE_WINDOW_SECONDS + 30; t += 1) msgs.push(stats(t));
    const s = run(msgs);
    expect(s.stats).toHaveLength(LIVE_WINDOW_SECONDS);
    expect(s.stats[s.stats.length - 1]?.ts).toBe(1000 + LIVE_WINDOW_SECONDS + 29);
  });

  it("resets buffers when a new session starts and ignores other sessions' packets", () => {
    let s = run([
      { type: "capture_state", session_id: 1, status: "running", kind: "live", source: "eth0" },
      stats(1),
      { type: "packets", session_id: 1, items: [{ ts: 1, proto: "DNS", src: "a", dst: "b", sport: 1, dport: 53, len: 60, info: "q" }] },
    ]);
    expect(s.packets).toHaveLength(1);
    s = reduceLive(s, { type: "packets", session_id: 99, items: [{ ts: 2, proto: "X", src: null, dst: null, sport: null, dport: null, len: 1, info: "" }] });
    expect(s.packets).toHaveLength(1);
    s = reduceLive(s, { type: "capture_state", session_id: 2, status: "starting", kind: "live", source: "eth0" });
    expect(s.stats).toHaveLength(0);
    expect(s.packets).toHaveLength(0);
  });

  it("caps the packet buffer, newest first", () => {
    const items = Array.from({ length: 150 }, (_, i) => ({ ts: i, proto: "TCP", src: null, dst: null, sport: null, dport: null, len: 1, info: "" }));
    const s = run([
      { type: "packets", session_id: 1, items },
      { type: "packets", session_id: 1, items },
    ]);
    expect(s.packets).toHaveLength(LIVE_PACKET_BUFFER);
    expect(s.packets[0]?.ts).toBe(149);
  });

  it("adopts a capture that was already running on connect", () => {
    const s = reduceLive(initial, {
      type: "hello",
      protocol: 2,
      api_version: "1.0.0",
      server_time: "t",
      heartbeat_seconds: 5,
      capture: { active: true, session_id: 5 },
    });
    expect(s.capture).toMatchObject({ active: true, sessionId: 5 });
  });

  it("collects alerts", () => {
    const s = reduceLive(initial, {
      type: "alert",
      id: 1,
      session_id: 1,
      rule: "port_scan",
      severity: "high",
      subject: "10.0.0.1",
      title: "Port scan",
      description: "",
      first_seen: "t",
    });
    expect(s.recentAlerts).toHaveLength(1);
    expect(s.alertVersion).toBe(1);
  });
});
