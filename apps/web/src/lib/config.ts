/**
 * Runtime endpoints. NEXT_PUBLIC_* variables are inlined at build time.
 * The API binds to loopback by default, so the defaults target 127.0.0.1.
 */
const DEFAULT_API_URL = "http://127.0.0.1:8000";

function stripTrailingSlash(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

export const API_URL = stripTrailingSlash(process.env.NEXT_PUBLIC_NETSCOPE_API_URL ?? DEFAULT_API_URL);

export function toWebSocketUrl(httpUrl: string, path: string): string {
  const url = new URL(path, `${stripTrailingSlash(httpUrl)}/`);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

export const LIVE_WS_URL = process.env.NEXT_PUBLIC_NETSCOPE_WS_URL ?? toWebSocketUrl(API_URL, "/ws/live");
