"use client";

import Link from "next/link";
import { useCallback, useMemo } from "react";

import { CaptureEmptyState } from "./CaptureEmptyState";
import { BarList } from "@/components/charts/BarList";
import { ChartCard } from "@/components/charts/ChartCard";
import { TimeSeriesChart } from "@/components/charts/TimeSeriesChart";
import { historySeries } from "@/components/traffic/TrafficPage";
import { StatTile, SeverityBadge, SessionStatusBadge } from "@/components/ui/common";
import { Panel } from "@/components/ui/Panel";
import { api } from "@/lib/api";
import {
  formatBitRate,
  formatBytes,
  formatCompact,
  formatDateTime,
  formatDuration,
  formatNumber,
  formatPercent,
  formatRelative,
} from "@/lib/format";
import { useLive } from "@/lib/live";
import type { Severity } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const SEVERITIES: Severity[] = ["high", "medium", "low", "info"];
const formatBits = (v: number) => formatBitRate(v / 8);

/** Summary of the most recent session. Renders the empty state when nothing was captured. */
export function TrafficOverview() {
  const { captureVersion, alertVersion, capture } = useLive();
  const poll = capture.active ? 5000 : 30000;
  const fetchSummary = useCallback((s: AbortSignal) => api.trafficSummary(null, s), []);
  const fetchHistory = useCallback((s: AbortSignal) => api.trafficHistory({}, s), []);
  const fetchAlerts = useCallback((s: AbortSignal) => api.alerts({ status: "open", limit: 5 }, s), []);
  const fetchDevices = useCallback((s: AbortSignal) => api.devices({ limit: 1 }, s), []);
  const summary = useApi(`ov-summary-${captureVersion}`, fetchSummary, { pollMs: poll });
  const history = useApi(`ov-history-${captureVersion}`, fetchHistory, { pollMs: poll });
  const alerts = useApi(`ov-alerts-${alertVersion}-${captureVersion}`, fetchAlerts, { pollMs: 30000 });
  const devices = useApi(`ov-devices-${captureVersion}`, fetchDevices);
  const chart = useMemo(() => (history.data ? historySeries(history.data) : null), [history.data]);

  // While loading, or if the API is down, say nothing about traffic: the
  // system status panel above already reports backend problems.
  if (!summary.data) return null;
  const s = summary.data.session;
  if (!s) return <CaptureEmptyState />;

  const openTotal = alerts.data ? Object.values(alerts.data.open_by_severity).reduce((a, b) => a + b, 0) : null;
  const top = summary.data.protocols.slice(0, 6).map((p) => ({
    key: p.name,
    label: p.name,
    value: p.bytes,
    detail: `${formatPercent(p.share_bytes)} of bytes · ${formatNumber(p.packets)} packets`,
  }));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-ns-text">
          Latest session · #{s.id} · {s.kind === "file" ? (s.source_label ?? s.source) : s.source}
        </h2>
        <span className="flex items-center gap-3 text-xs text-ns-faint">
          <SessionStatusBadge status={s.status} />
          started {formatRelative(s.started_at)}
          <Link href="/reports" className="text-ns-accent hover:underline">
            Full report
          </Link>
        </span>
      </div>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          label="Packets"
          value={formatCompact(summary.data.packets)}
          caption={`${formatBytes(summary.data.bytes)} in ${formatDuration(summary.data.duration_seconds)}`}
        />
        <StatTile
          label="Average throughput"
          value={formatBitRate(summary.data.avg_bytes_per_second)}
          caption={`peak ${formatBitRate(summary.data.peak_bytes_per_second)}`}
        />
        <StatTile
          label="Devices discovered"
          value={formatNumber(devices.data?.total)}
          caption={<Link href="/devices" className="hover:underline">across all sessions</Link>}
        />
        <StatTile
          label="Open alerts"
          value={formatNumber(openTotal)}
          caption={
            alerts.data ? (
              <span className="flex flex-wrap gap-x-2">
                {SEVERITIES.filter((sev) => (alerts.data?.open_by_severity[sev] ?? 0) > 0).map((sev) => (
                  <span key={sev} className="flex items-center gap-1">
                    <SeverityBadge severity={sev} /> {alerts.data?.open_by_severity[sev]}
                  </span>
                ))}
              </span>
            ) : undefined
          }
        />
      </div>
      <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
        {chart && history.data && (
          <ChartCard
            title="Throughput"
            subtitle={`${history.data.bucket_seconds} s buckets · bits per second`}
            columns={[
              { key: "t", header: "Bucket start", cell: (r: (typeof history.data.points)[number]) => formatDateTime(r.ts), mono: true },
              { key: "b", header: "Bytes", cell: (r) => formatBytes(r.bytes), align: "right", mono: true },
              { key: "p", header: "Packets", cell: (r) => formatNumber(r.packets), align: "right", mono: true },
            ]}
            rows={history.data.points}
            rowKey={(r) => r.ts}
          >
            <TimeSeriesChart
              times={chart.times}
              series={chart.throughput}
              label="Latest session throughput"
              formatValue={formatBits}
              formatAxis={(v) => formatBits(v).replace("bit/s", "b/s")}
              height={200}
            />
          </ChartCard>
        )}
        <ChartCard
          title="Top protocols"
          subtitle="By bytes"
          columns={[
            { key: "n", header: "Protocol", cell: (r: (typeof top)[number]) => r.label, mono: true },
            { key: "b", header: "Bytes", cell: (r) => formatBytes(r.value), align: "right", mono: true },
          ]}
          rows={top}
          rowKey={(r) => r.key}
        >
          <BarList items={top} formatValue={formatBytes} label="Top protocols by bytes" />
        </ChartCard>
      </div>
      {alerts.data && alerts.data.items.length > 0 && (
        <Panel title="Recent open alerts" aside={<Link href="/alerts" className="text-xs text-ns-accent hover:underline">All alerts</Link>}>
          <ul className="space-y-1.5">
            {alerts.data.items.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-x-3 text-sm">
                <SeverityBadge severity={a.severity} />
                <span className="text-ns-text">{a.title}</span>
                <span className="text-xs text-ns-faint">{formatRelative(a.last_seen)}</span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
