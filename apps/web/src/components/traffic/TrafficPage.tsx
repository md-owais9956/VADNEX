"use client";

import { useCallback, useMemo, useState } from "react";

import { BarList } from "@/components/charts/BarList";
import { ChartCard } from "@/components/charts/ChartCard";
import { protocolColors, OTHER_COLOR } from "@/components/charts/palette";
import { TimeSeriesChart, type TimeSeries } from "@/components/charts/TimeSeriesChart";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { NoData } from "@/components/ui/NoData";
import { Panel } from "@/components/ui/Panel";
import { SessionPicker } from "@/components/ui/SessionPicker";
import { ErrorBanner, Loading, PageHeader, StatTile } from "@/components/ui/common";
import { api } from "@/lib/api";
import {
  formatBitRate,
  formatBytes,
  formatCompact,
  formatDateTime,
  formatDuration,
  formatHostPort,
  formatNumber,
  formatTime,
} from "@/lib/format";
import { useLive } from "@/lib/live";
import type { LivePacket, LiveStats } from "@/lib/liveSocket";
import type { TrafficHistory } from "@/lib/types";
import { useApi } from "@/lib/useApi";

/** Builds a gap-aware per-second time axis from live windows (missing seconds stay null). */
export function liveSeries(stats: readonly LiveStats[]) {
  if (stats.length === 0) return { times: [] as number[], bytes: [] as (number | null)[], packets: [] as (number | null)[] };
  const byTs = new Map(stats.map((s) => [s.ts, s]));
  const first = stats[0]!.ts;
  const last = stats[stats.length - 1]!.ts;
  const times: number[] = [];
  const bytes: (number | null)[] = [];
  const packets: (number | null)[] = [];
  for (let t = first; t <= last; t += 1) {
    const s = byTs.get(t);
    times.push(t * 1000);
    bytes.push(s ? s.bytes / Math.max(1, s.duration || 1) : null);
    packets.push(s ? s.packets / Math.max(1, s.duration || 1) : null);
  }
  return { times, bytes, packets };
}

function LiveSection() {
  const { stats, packets, capture } = useLive();
  const series = useMemo(() => liveSeries(stats), [stats]);
  const latest = stats[stats.length - 1];

  // Protocol mix and top endpoints over the last 10 seconds.
  const recent = stats.slice(-10);
  const protoTotals = new Map<string, { bytes: number; packets: number }>();
  const endpointTotals = new Map<string, { bytes: number; packets: number }>();
  for (const s of recent) {
    for (const [name, v] of Object.entries(s.protocols)) {
      const cur = protoTotals.get(name) ?? { bytes: 0, packets: 0 };
      protoTotals.set(name, { bytes: cur.bytes + v.bytes, packets: cur.packets + v.packets });
    }
    for (const e of s.top_endpoints) {
      const cur = endpointTotals.get(e.ip) ?? { bytes: 0, packets: 0 };
      endpointTotals.set(e.ip, { bytes: cur.bytes + e.bytes, packets: cur.packets + e.packets });
    }
  }
  const protoItems = [...protoTotals.entries()]
    .sort((a, b) => b[1].bytes - a[1].bytes)
    .slice(0, 10)
    .map(([name, v]) => ({
      key: name,
      label: name,
      value: v.bytes,
      detail: `${formatNumber(v.packets)} packets`,
    }));
  const endpointItems = [...endpointTotals.entries()]
    .sort((a, b) => b[1].bytes - a[1].bytes)
    .slice(0, 8)
    .map(([ip, v]) => ({ key: ip, label: ip, value: v.bytes, detail: `${formatNumber(v.packets)} packets` }));

  const throughput: TimeSeries[] = [{ key: "bps", label: "Throughput", color: "var(--color-ns-series-1)", values: series.bytes }];
  const drops = latest ? latest.capture.dropped_kernel + latest.capture.dropped_queue : 0;

  const packetColumns: Column<LivePacket>[] = [
    { key: "ts", header: "Time", cell: (p) => formatTime(p.ts * 1000, true), mono: true, className: "text-ns-muted" },
    { key: "proto", header: "Protocol", cell: (p) => p.proto, mono: true },
    { key: "src", header: "Source", cell: (p) => formatHostPort(p.src, p.sport), mono: true },
    { key: "dst", header: "Destination", cell: (p) => formatHostPort(p.dst, p.dport), mono: true },
    { key: "len", header: "Length", cell: (p) => formatNumber(p.len), align: "right", mono: true },
    { key: "info", header: "Info", cell: (p) => p.info, className: "max-w-md truncate text-ns-muted" },
  ];

  if (stats.length === 0) {
    return (
      <Panel title={`Live · session #${capture.sessionId ?? "…"}`}>
        <p className="text-sm text-ns-muted">
          {capture.kind === "file"
            ? `Analyzing ${capture.source ?? "file"}… ${capture.progress ? `${formatNumber(capture.progress.packets)} packets so far.` : ""}`
            : "Waiting for the first one-second statistics window…"}
        </p>
      </Panel>
    );
  }

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile label="Throughput (last second)" value={formatBitRate(latest ? latest.bytes / Math.max(1, latest.duration) : null)} />
        <StatTile
          label="Packets per second"
          value={formatCompact(latest ? latest.packets / Math.max(1, latest.duration) : null)}
        />
        <StatTile
          label="Captured this session"
          value={formatCompact(latest?.totals.packets)}
          caption={`${formatBytes(latest?.totals.bytes)} total`}
        />
        <StatTile
          label="Dropped packets"
          value={formatNumber(drops)}
          caption={drops > 0 ? "Capture could not keep up; statistics are a lower bound" : "No drops reported"}
        />
      </div>
      <ChartCard
        title="Throughput"
        subtitle={`Last ${series.times.length} seconds · bits per second`}
        columns={[
          { key: "t", header: "Time", cell: (r: { t: number; b: number | null; p: number | null }) => formatTime(r.t), mono: true },
          { key: "b", header: "Throughput", cell: (r) => formatBitRate(r.b), align: "right", mono: true },
          { key: "p", header: "Packets/s", cell: (r) => formatNumber(r.p), align: "right", mono: true },
        ]}
        rows={series.times.map((t, i) => ({ t, b: series.bytes[i] ?? null, p: series.packets[i] ?? null })).reverse()}
        rowKey={(r) => r.t}
      >
        <TimeSeriesChart
          times={series.times}
          series={throughput}
          label="Throughput over the last two minutes"
          formatValue={formatBitRate}
          formatAxis={(v) => formatBitRate(v).replace("bit/s", "b/s")}
        />
      </ChartCard>
      <div className="grid gap-4 xl:grid-cols-2">
        <ChartCard
          title="Protocols"
          subtitle="Bytes in the last 10 seconds"
          columns={[
            { key: "n", header: "Protocol", cell: (r: (typeof protoItems)[number]) => r.label, mono: true },
            { key: "b", header: "Bytes", cell: (r) => formatBytes(r.value), align: "right", mono: true },
            { key: "d", header: "Packets", cell: (r) => r.detail, align: "right", mono: true },
          ]}
          rows={protoItems}
          rowKey={(r) => r.key}
        >
          <BarList items={protoItems} formatValue={formatBytes} label="Protocols by bytes" />
        </ChartCard>
        <ChartCard
          title="Top endpoints"
          subtitle="Bytes sent and received in the last 10 seconds"
          columns={[
            { key: "ip", header: "Address", cell: (r: (typeof endpointItems)[number]) => r.label, mono: true },
            { key: "b", header: "Bytes", cell: (r) => formatBytes(r.value), align: "right", mono: true },
            { key: "d", header: "Packets", cell: (r) => r.detail, align: "right", mono: true },
          ]}
          rows={endpointItems}
          rowKey={(r) => r.key}
        >
          <BarList items={endpointItems} formatValue={formatBytes} label="Endpoints by bytes" />
        </ChartCard>
      </div>
      <Panel
        title="Packet sample"
        aside={<span className="text-[11px] text-ns-faint">Rate-limited sample, newest first. Full list in Packet Explorer.</span>}
      >
        <DataTable columns={packetColumns} rows={packets.slice(0, 50)} rowKey={(p, i) => `${p.ts}-${i}`} dense maxHeight={360} />
      </Panel>
    </div>
  );
}

/** Protocol byte series plus an "Other" remainder, coloured by entity. */
export function historySeries(history: TrafficHistory): { times: number[]; throughput: TimeSeries[]; protocols: TimeSeries[] } {
  const times = history.points.map((p) => new Date(p.ts).getTime());
  const bucket = Math.max(1, history.bucket_seconds);
  protocolColors.register(history.protocols);
  const protocols: TimeSeries[] = Object.entries(history.protocol_series).map(([name, values]) => ({
    key: name,
    label: name,
    color: protocolColors.color(name),
    values: values.map((v) => (v * 8) / bucket),
  }));
  const other = history.points.map((p, i) => {
    let named = 0;
    for (const values of Object.values(history.protocol_series)) named += values[i] ?? 0;
    return Math.max(0, p.bytes - named);
  });
  if (other.some((v) => v > 0)) {
    protocols.push({ key: "__other", label: "Other", color: OTHER_COLOR, values: other.map((v) => (v * 8) / bucket) });
  }
  return {
    times,
    throughput: [
      {
        key: "bytes",
        label: "Throughput",
        color: "var(--color-ns-series-1)",
        values: history.points.map((p) => (p.bytes * 8) / bucket),
      },
    ],
    protocols,
  };
}

const formatBits = (v: number) => formatBitRate(v / 8);
const formatBitsAxis = (v: number) => formatBitRate(v / 8).replace("bit/s", "b/s");

function HistorySection() {
  const { captureVersion, capture } = useLive();
  const [sessionId, setSessionId] = useState<number | null>(null);
  const fetchSummary = useCallback((signal: AbortSignal) => api.trafficSummary(sessionId, signal), [sessionId]);
  const fetchHistory = useCallback(
    (signal: AbortSignal) => api.trafficHistory({ session_id: sessionId }, signal),
    [sessionId],
  );
  const poll = capture.active ? 5000 : undefined;
  const summary = useApi(`summary-${sessionId}-${captureVersion}`, fetchSummary, { pollMs: poll });
  const history = useApi(`history-${sessionId}-${captureVersion}`, fetchHistory, { pollMs: poll });

  const chart = useMemo(() => (history.data ? historySeries(history.data) : null), [history.data]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-ns-text">Session history</h2>
        <SessionPicker value={sessionId} onChange={setSessionId} />
      </div>
      {summary.error && !summary.data && <ErrorBanner error={summary.error} />}
      {summary.loading && <Loading />}
      {summary.data && !summary.data.session && <NoData what="sessions" />}
      {summary.data?.session && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatTile
              label="Packets"
              value={formatCompact(summary.data.packets)}
              caption={`Session #${summary.data.session.id} · ${formatDateTime(summary.data.session.started_at)}`}
            />
            <StatTile label="Bytes" value={formatBytes(summary.data.bytes)} caption={`over ${formatDuration(summary.data.duration_seconds)} of traffic`} />
            <StatTile label="Average throughput" value={formatBitRate(summary.data.avg_bytes_per_second)} />
            <StatTile label="Peak (1 s)" value={formatBitRate(summary.data.peak_bytes_per_second)} />
          </div>
          {chart && history.data && (
            <div className="grid gap-4 2xl:grid-cols-2">
              <ChartCard
                title="Throughput"
                subtitle={`${history.data.bucket_seconds} s buckets · bits per second`}
                dim={history.loading}
                columns={[
                  { key: "t", header: "Bucket start", cell: (r: (typeof history.data.points)[number]) => formatDateTime(r.ts), mono: true },
                  { key: "b", header: "Bytes", cell: (r) => formatBytes(r.bytes), align: "right", mono: true },
                  { key: "p", header: "Packets", cell: (r) => formatNumber(r.packets), align: "right", mono: true },
                  { key: "d", header: "Dropped", cell: (r) => formatNumber(r.dropped), align: "right", mono: true },
                ]}
                rows={history.data.points}
                rowKey={(r) => r.ts}
              >
                <TimeSeriesChart
                  times={chart.times}
                  series={chart.throughput}
                  label="Session throughput over time"
                  formatValue={formatBits}
                  formatAxis={formatBitsAxis}
                />
              </ChartCard>
              <ChartCard
                title="Protocols over time"
                subtitle="Top protocols by bytes · bits per second"
                dim={history.loading}
                columns={[
                  {
                    key: "t",
                    header: "Bucket start",
                    cell: (r: { t: number; i: number }) => formatDateTime(r.t),
                    mono: true,
                  },
                  ...chart.protocols.map((s) => ({
                    key: s.key,
                    header: s.label,
                    cell: (r: { t: number; i: number }) => formatBits(s.values[r.i] ?? 0),
                    align: "right" as const,
                    mono: true,
                  })),
                ]}
                rows={chart.times.map((t, i) => ({ t, i }))}
                rowKey={(r) => r.t}
              >
                <TimeSeriesChart
                  times={chart.times}
                  series={chart.protocols}
                  label="Protocol throughput over time"
                  formatValue={formatBits}
                  formatAxis={formatBitsAxis}
                />
              </ChartCard>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function TrafficPage() {
  const { capture, stats } = useLive();
  const showLive = (capture.active && capture.kind !== "file") || (capture.active && stats.length > 0);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Live Traffic"
        subtitle={
          showLive
            ? `Streaming one-second statistics from session #${capture.sessionId}`
            : "No live capture is running. Showing stored session statistics."
        }
      />
      {showLive && <LiveSection />}
      <HistorySection />
    </div>
  );
}
