import type { NextConfig } from "next";

const DEFAULT_API_URL = "http://127.0.0.1:8000";

function origin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return "";
  }
}

/**
 * Content-Security-Policy for production builds (audit P3-2). The dashboard
 * only talks to its own origin and the NetScope API (HTTP + WebSocket).
 * Next.js inlines small bootstrap scripts, hence 'unsafe-inline' for scripts;
 * there are no third-party scripts, fonts or images. Development keeps no CSP
 * because the dev server needs eval for hot reloading.
 */
function contentSecurityPolicy(): string {
  const api = origin(process.env.NEXT_PUBLIC_NETSCOPE_API_URL ?? DEFAULT_API_URL);
  const wsSource = process.env.NEXT_PUBLIC_NETSCOPE_WS_URL ? origin(process.env.NEXT_PUBLIC_NETSCOPE_WS_URL) : "";
  const ws = api.replace(/^http/, "ws");
  const connect = ["'self'", api, ws, wsSource.replace(/^http/, "ws")].filter(Boolean).join(" ");
  return [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    `connect-src ${connect}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  ...(process.env.NODE_ENV === "production" ? [{ key: "Content-Security-Policy", value: contentSecurityPolicy() }] : []),
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // Standalone output is only for the Docker image (apps/web/Dockerfile sets
  // NETSCOPE_STANDALONE=1). With it enabled, `next start` warns that it does
  // not work (audit P2-4).
  output: process.env.NETSCOPE_STANDALONE === "1" ? "standalone" : undefined,
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
