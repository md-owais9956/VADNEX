import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, api, apiRequest, buildQuery, describeErrorBody, fetchHealth } from "./api";
import { toWebSocketUrl } from "./config";
import { healthFixture, jsonResponse } from "@/test/fixtures";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("fetchHealth", () => {
  it("returns a parsed health response", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(healthFixture())));
    const health = await fetchHealth(undefined, "http://api.test");
    expect(health.status).toBe("ok");
    expect(fetch).toHaveBeenCalledWith("http://api.test/api/v1/health", expect.objectContaining({ cache: "no-store" }));
  });

  it("treats 503 as a valid (error) health body", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(healthFixture({ status: "error" }), 503)));
    await expect(fetchHealth(undefined, "http://api.test")).resolves.toMatchObject({ status: "error" });
  });

  it("throws ApiError when the API is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(fetchHealth(undefined, "http://api.test")).rejects.toBeInstanceOf(ApiError);
  });

  it("throws on unexpected status and malformed bodies", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({}, 500)));
    await expect(fetchHealth(undefined, "http://api.test")).rejects.toThrow("HTTP 500");

    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ status: "ok" })));
    await expect(fetchHealth(undefined, "http://api.test")).rejects.toThrow("unexpected");
  });
});

describe("toWebSocketUrl", () => {
  it("maps http/https to ws/wss", () => {
    expect(toWebSocketUrl("http://127.0.0.1:8000", "/ws/live")).toBe("ws://127.0.0.1:8000/ws/live");
    expect(toWebSocketUrl("https://netscope.example/", "/ws/live")).toBe("wss://netscope.example/ws/live");
  });
});

describe("apiRequest", () => {
  it("surfaces the server's error message and code", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ detail: { code: "capture_running", message: "A capture session is already running." } }, 409)),
    );
    const err = (await apiRequest("/capture/start", { method: "POST", body: {}, baseUrl: "http://api.test" }).catch(
      (e: unknown) => e,
    )) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe("A capture session is already running.");
    expect(err.code).toBe("capture_running");
    expect(err.status).toBe(409);
  });

  it("summarizes validation errors", () => {
    const body = { detail: [{ loc: ["body", "interface"], msg: "String should have at least 1 character" }] };
    expect(describeErrorBody(body, 422).message).toBe("interface: String should have at least 1 character");
  });

  it("sends JSON bodies and handles 204", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(apiRequest("/sessions/3", { method: "DELETE", baseUrl: "http://api.test" })).resolves.toBeUndefined();
    await apiRequest("/settings", { method: "PUT", body: { a: 1 }, baseUrl: "http://api.test" });
    const [, init] = fetchMock.mock.calls[1]!;
    expect(init).toMatchObject({ method: "PUT", body: '{"a":1}', headers: { "Content-Type": "application/json" } });
  });

  it("builds queries without empty values", () => {
    expect(buildQuery({ a: 1, b: undefined, c: "", d: null, e: false, f: "x y" })).toBe("?a=1&e=false&f=x+y");
    expect(buildQuery({})).toBe("");
    expect(api.packetsCsvUrl({ session_id: 2, protocol: "DNS", before_id: 9, limit: 5 }, "http://api.test")).toBe(
      "http://api.test/api/v1/packets/export.csv?session_id=2&protocol=DNS",
    );
  });
});
