import { describe, expect, it } from "vitest";

import { isStale, parseLiveMessage, reconnectDelayMs } from "./liveSocket";

describe("parseLiveMessage", () => {
  it("accepts known message types", () => {
    expect(parseLiveMessage('{"type":"heartbeat","server_time":"t"}')).toEqual({ type: "heartbeat", server_time: "t" });
  });

  it.each([
    ["not json", "{oops"],
    ["unknown type", '{"type":"exec","cmd":"x"}'],
    ["array", "[1,2]"],
    ["null", "null"],
    ["binary frame", new ArrayBuffer(4)],
  ])("ignores %s", (_name, raw) => {
    expect(parseLiveMessage(raw)).toBeNull();
  });
});

describe("reconnectDelayMs", () => {
  it("backs off exponentially and caps at 30s", () => {
    expect(reconnectDelayMs(0)).toBe(1000);
    expect(reconnectDelayMs(3)).toBe(8000);
    expect(reconnectDelayMs(20)).toBe(30000);
  });
});

describe("v2 live messages", () => {
  it("accepts data messages with the expected shape", () => {
    expect(parseLiveMessage('{"type":"stats","session_id":1,"ts":1,"bytes":5,"protocols":{}}')).not.toBeNull();
    expect(parseLiveMessage('{"type":"packets","session_id":1,"items":[]}')).not.toBeNull();
    expect(parseLiveMessage('{"type":"capture_state","session_id":1,"status":"running"}')).not.toBeNull();
  });

  it("rejects data messages with a broken shape", () => {
    expect(parseLiveMessage('{"type":"stats","session_id":1}')).toBeNull();
    expect(parseLiveMessage('{"type":"packets","items":"nope"}')).toBeNull();
    expect(parseLiveMessage('{"type":"alert","id":"x"}')).toBeNull();
  });

  it("detects a stale connection after three missed heartbeats", () => {
    expect(isStale(null, 5, 1_000_000)).toBe(false);
    expect(isStale(0, 5, 14_000)).toBe(false);
    expect(isStale(0, 5, 16_000)).toBe(true);
    expect(isStale(0, 1, 9_000)).toBe(false); // floor of 10 s
  });
});
