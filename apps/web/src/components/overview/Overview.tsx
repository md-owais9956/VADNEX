"use client";

import { TrafficOverview } from "./TrafficOverview";
import { SystemStatus } from "./SystemStatus";
import { useHealth } from "@/lib/useHealth";

export function Overview() {
  const { state, refresh } = useHealth();

  return (
    <div className="space-y-4">
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-lg font-semibold">Overview</h1>
          <p className="text-sm text-ns-muted">System status and capture summary</p>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="rounded border border-ns-border-strong px-3 py-1 text-xs text-ns-muted hover:border-ns-accent hover:text-ns-text"
        >
          Refresh status
        </button>
      </div>

      {state.kind === "loading" && (
        <p role="status" className="text-sm text-ns-muted">
          Checking system status…
        </p>
      )}

      {state.kind === "error" && (
        <div role="alert" className="rounded-md border border-ns-error/40 bg-ns-error/10 px-4 py-3 text-sm">
          <p className="font-medium text-ns-error">Backend unavailable</p>
          <p className="mt-1 text-ns-muted">{state.message}</p>
          <p className="mt-1 text-xs text-ns-faint">
            Start it with <code className="font-mono">.\scripts\dev-api.ps1</code>. Retrying every 10 seconds.
          </p>
        </div>
      )}

      {state.kind === "ready" && <SystemStatus health={state.data} />}

      <TrafficOverview />
    </div>
  );
}
