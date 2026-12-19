"use client";

import { useCallback, useState } from "react";

import { Panel } from "@/components/ui/Panel";
import { ErrorBanner, PageHeader, SeverityBadge, StatTile, buttonClass, inputClass } from "@/components/ui/common";
import { ApiError, api } from "@/lib/api";
import { formatDateTime, formatNumber, formatRelative } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { Alert, Severity } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const SEVERITIES: Severity[] = ["high", "medium", "low", "info"];

export const RULE_LABELS: Record<string, string> = {
  port_scan: "Port scan",
  host_sweep: "Host sweep",
  arp_scan: "ARP scan",
  syn_flood: "SYN flood",
  traffic_spike: "Traffic spike",
  dns_failures: "DNS failures",
  malformed_traffic: "Malformed traffic",
  arp_conflict: "Address conflict",
  capture_drops: "Capture drops",
  new_device: "New device",
};

function formatEvidenceValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (Array.isArray(value)) {
    const shown = value.slice(0, 20).map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v)));
    return value.length > 20 ? `${shown.join(", ")} … (+${value.length - 20})` : shown.join(", ");
  }
  if (typeof value === "object") return JSON.stringify(value);
  if (typeof value === "number") return value.toLocaleString("en-US", { maximumFractionDigits: 2 });
  return String(value);
}

function AlertRow({ alert, onChanged }: { alert: Alert; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const toggle = async () => {
    setBusy(true);
    setError(null);
    try {
      if (alert.status === "open") await api.acknowledgeAlert(alert.id);
      else await api.reopenAlert(alert.id);
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError(String(err), null));
    } finally {
      setBusy(false);
    }
  };

  const evidence = Object.entries(alert.evidence ?? {});
  return (
    <li className={`border-b border-ns-border/60 py-3 last:border-0 ${alert.status === "acknowledged" ? "opacity-70" : ""}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <button
          type="button"
          className="min-w-0 flex-1 text-left"
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
        >
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <SeverityBadge severity={alert.severity} />
            <span className="text-sm font-medium text-ns-text">{alert.title}</span>
            {alert.count > 1 && (
              <span className="rounded border border-ns-border-strong px-1 font-mono text-[10px] text-ns-muted">
                ×{formatNumber(alert.count)}
              </span>
            )}
          </span>
          <span className="mt-1 block text-xs text-ns-faint">
            {RULE_LABELS[alert.rule] ?? alert.rule} · <span className="font-mono">{alert.subject}</span> ·{" "}
            <span title={formatDateTime(alert.last_seen)}>last seen {formatRelative(alert.last_seen)}</span>
            {alert.session_id !== null && ` · session #${alert.session_id}`}
          </span>
        </button>
        <div className="flex items-center gap-2">
          {alert.status === "acknowledged" && <span className="text-[11px] text-ns-faint">Acknowledged</span>}
          <button type="button" className={buttonClass} disabled={busy} onClick={() => void toggle()}>
            {alert.status === "open" ? "Acknowledge" : "Reopen"}
          </button>
        </div>
      </div>
      {error && (
        <div className="mt-2">
          <ErrorBanner error={error} />
        </div>
      )}
      {open && (
        <div className="mt-3 space-y-2 rounded border border-ns-border bg-ns-bg/60 px-3 py-2">
          <p className="text-sm text-ns-muted">{alert.description}</p>
          {evidence.length > 0 && (
            <dl className="grid grid-cols-[minmax(8rem,auto)_1fr] gap-x-4 gap-y-1 text-xs">
              {evidence.map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="text-ns-faint">{k.replaceAll("_", " ")}</dt>
                  <dd className="break-all font-mono text-ns-text">{formatEvidenceValue(v)}</dd>
                </div>
              ))}
            </dl>
          )}
          <p className="text-[11px] text-ns-faint">
            First seen {formatDateTime(alert.first_seen)} · last seen {formatDateTime(alert.last_seen)}
            {alert.acknowledged_at && ` · acknowledged ${formatDateTime(alert.acknowledged_at)}`}
          </p>
        </div>
      )}
    </li>
  );
}

export function AlertsPage() {
  const { alertVersion, captureVersion } = useLive();
  const [status, setStatus] = useState<"open" | "acknowledged" | "all">("open");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [version, setVersion] = useState(0);
  const [ackAllError, setAckAllError] = useState<ApiError | null>(null);
  const bump = useCallback(() => setVersion((v) => v + 1), []);
  const fetcher = useCallback(
    (s: AbortSignal) => api.alerts({ status, severity: severity || undefined, limit: 500 }, s),
    [status, severity],
  );
  const { data, error } = useApi(`alerts-${status}-${severity}-${version}-${alertVersion}-${captureVersion}`, fetcher);

  const openTotal = data ? Object.values(data.open_by_severity).reduce((a, b) => a + b, 0) : 0;

  const ackAll = async () => {
    if (!window.confirm(`Acknowledge all ${openTotal} open alerts?`)) return;
    setAckAllError(null);
    try {
      await api.acknowledgeAll();
      bump();
    } catch (err) {
      setAckAllError(err instanceof ApiError ? err : new ApiError(String(err), null));
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Alerts"
        subtitle="Explainable, rule-based detections. Each alert lists the rule, threshold and evidence that raised it."
        actions={
          <button type="button" className={buttonClass} disabled={openTotal === 0} onClick={() => void ackAll()}>
            Acknowledge all open
          </button>
        }
      />
      {data && (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {SEVERITIES.map((s) => (
            <StatTile
              key={s}
              label={`Open · ${s}`}
              value={
                <span className="flex items-center gap-2">
                  <SeverityBadge severity={s} />
                  <span>{formatNumber(data.open_by_severity[s] ?? 0)}</span>
                </span>
              }
            />
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <div role="group" aria-label="Status" className="flex rounded border border-ns-border text-xs">
          {(["open", "acknowledged", "all"] as const).map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={status === s}
              onClick={() => setStatus(s)}
              className={`px-2.5 py-1 capitalize ${status === s ? "bg-ns-raised text-ns-text" : "text-ns-faint hover:text-ns-text"}`}
            >
              {s}
            </button>
          ))}
        </div>
        <label className="flex items-center gap-2 text-xs text-ns-muted">
          Severity
          <select className={inputClass} value={severity} onChange={(e) => setSeverity(e.target.value as Severity | "")}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s[0]?.toUpperCase()}
                {s.slice(1)}
              </option>
            ))}
          </select>
        </label>
      </div>
      {(error && !data) && <ErrorBanner error={error} />}
      {ackAllError && <ErrorBanner error={ackAllError} title="Could not acknowledge alerts" />}
      <Panel title="Alerts" aside={data && <span className="text-[11px] text-ns-faint">{formatNumber(data.total)} matching</span>}>
        {!data ? (
          <p className="text-sm text-ns-muted">Loading…</p>
        ) : data.items.length === 0 ? (
          <p className="py-4 text-sm text-ns-muted">
            {status === "open" ? "No open alerts." : "No alerts match these filters."}{" "}
            <span className="text-ns-faint">Thresholds are adjustable under Settings → Detection.</span>
          </p>
        ) : (
          <ul>
            {data.items.map((a) => (
              <AlertRow key={a.id} alert={a} onChanged={bump} />
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
