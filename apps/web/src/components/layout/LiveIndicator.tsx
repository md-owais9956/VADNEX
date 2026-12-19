"use client";

import { StatusDot, type Tone } from "@/components/ui/StatusDot";
import { useLive } from "@/lib/live";
import { SUPPORTED_WS_PROTOCOL } from "@/lib/liveSocket";

const LABEL = { open: "Live channel connected", connecting: "Connecting…", closed: "Live channel offline" } as const;
const TONE: Record<keyof typeof LABEL, Tone> = { open: "ok", connecting: "warn", closed: "error" };

export function LiveIndicator() {
  const { connection: conn, capture } = useLive();
  const mismatch = conn.protocol !== null && conn.protocol !== SUPPORTED_WS_PROTOCOL;
  return (
    <div className="flex items-center gap-4 text-xs text-ns-muted">
      {capture.active && (
        <span className="flex items-center gap-1.5">
          <StatusDot tone="ok" label="Capture running" />
          Capturing{capture.source ? ` · ${capture.source}` : ""}
        </span>
      )}
      <div className="flex items-center gap-2" aria-live="polite">
        <StatusDot tone={mismatch ? "warn" : TONE[conn.status]} label={LABEL[conn.status]} />
        <span>{LABEL[conn.status]}</span>
        {conn.status === "closed" && conn.reconnectAttempt > 0 && <span className="text-ns-faint">(retrying)</span>}
        {mismatch && (
          <span className="text-ns-warn">
            (API protocol {conn.protocol}, dashboard expects {SUPPORTED_WS_PROTOCOL})
          </span>
        )}
      </div>
    </div>
  );
}
