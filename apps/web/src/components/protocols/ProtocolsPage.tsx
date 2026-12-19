"use client";

import { useCallback, useMemo, useState } from "react";

import { BarList } from "@/components/charts/BarList";
import { ChartCard } from "@/components/charts/ChartCard";
import { TimeSeriesChart } from "@/components/charts/TimeSeriesChart";
import { historySeries } from "@/components/traffic/TrafficPage";
import { NoData } from "@/components/ui/NoData";
import { SessionPicker } from "@/components/ui/SessionPicker";
import { ErrorBanner, Loading, PageHeader } from "@/components/ui/common";
import type { Column } from "@/components/ui/DataTable";
import { api } from "@/lib/api";
import { formatBitRate, formatBytes, formatDateTime, formatNumber, formatPercent } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { ProtocolStat } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const statColumns: Column<ProtocolStat>[] = [
  { key: "name", header: "Protocol", cell: (r) => r.name, mono: true },
  { key: "bytes", header: "Bytes", cell: (r) => formatBytes(r.bytes), align: "right", mono: true },
  { key: "sb", header: "Share of bytes", cell: (r) => formatPercent(r.share_bytes), align: "right", mono: true },
  { key: "packets", header: "Packets", cell: (r) => formatNumber(r.packets), align: "right", mono: true },
  { key: "sp", header: "Share of packets", cell: (r) => formatPercent(r.share_packets), align: "right", mono: true },
];

function toBars(stats: ProtocolStat[], metric: "bytes" | "packets") {
  return [...stats]
    .sort((a, b) => b[metric] - a[metric])
    .slice(0, 15)
    .map((s) => ({
      key: s.name,
      label: s.name,
      value: s[metric],
      detail:
        metric === "bytes"
          ? `${formatPercent(s.share_bytes)} of bytes · ${formatNumber(s.packets)} packets`
          : `${formatPercent(s.share_packets)} of packets · ${formatBytes(s.bytes)}`,
    }));
}

const formatBits = (v: number) => formatBitRate(v / 8);

export function ProtocolsPage() {
  const { captureVersion, capture } = useLive();
  const [sessionId, setSessionId] = useState<number | null>(null);
  const [metric, setMetric] = useState<"bytes" | "packets">("bytes");
  const fetchProtocols = useCallback((s: AbortSignal) => api.protocols(sessionId, s), [sessionId]);
  const fetchHistory = useCallback((s: AbortSignal) => api.trafficHistory({ session_id: sessionId }, s), [sessionId]);
  const poll = capture.active ? 5000 : undefined;
  const protocols = useApi(`protocols-${sessionId}-${captureVersion}`, fetchProtocols, { pollMs: poll });
  const history = useApi(`phistory-${sessionId}-${captureVersion}`, fetchHistory, { pollMs: poll });
  const chart = useMemo(() => (history.data ? historySeries(history.data) : null), [history.data]);

  const fmt = metric === "bytes" ? formatBytes : (v: number) => formatNumber(v);
  const data = protocols.data;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Protocol Analytics"
        subtitle="Which protocols carry the traffic, by highest decoded layer and by transport"
      />
      <div className="flex flex-wrap items-center gap-4">
        <SessionPicker value={sessionId} onChange={setSessionId} />
        <div role="group" aria-label="Measure" className="flex rounded border border-ns-border text-xs">
          {(["bytes", "packets"] as const).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={metric === m}
              onClick={() => setMetric(m)}
              className={`px-2.5 py-1 capitalize ${metric === m ? "bg-ns-raised text-ns-text" : "text-ns-faint hover:text-ns-text"}`}
            >
              {m}
            </button>
          ))}
        </div>
      </div>
      {protocols.error && !data && <ErrorBanner error={protocols.error} />}
      {protocols.loading && <Loading />}
      {data && data.session_id === null && <NoData what="sessions" />}
      {data && data.session_id !== null && (
        <>
          <div className="grid gap-4 xl:grid-cols-2">
            <ChartCard
              title="Application protocols"
              subtitle={`Highest decoded layer · by ${metric} · session #${data.session_id}`}
              columns={statColumns}
              rows={data.application}
              rowKey={(r) => r.name}
              dim={protocols.loading}
            >
              <BarList items={toBars(data.application, metric)} formatValue={fmt} label="Application protocols" />
            </ChartCard>
            <ChartCard
              title="Transport"
              subtitle={`TCP, UDP, ICMP and non-IP traffic · by ${metric}`}
              columns={statColumns}
              rows={data.transport}
              rowKey={(r) => r.name}
              dim={protocols.loading}
            >
              <BarList items={toBars(data.transport, metric)} formatValue={fmt} label="Transport protocols" />
            </ChartCard>
          </div>
          {chart && history.data && chart.protocols.length > 0 && (
            <ChartCard
              title="Protocols over time"
              subtitle={`${history.data.bucket_seconds} s buckets · bits per second · top ${chart.protocols.length} series`}
              dim={history.loading}
              columns={[
                { key: "t", header: "Bucket start", cell: (r: { t: number; i: number }) => formatDateTime(r.t), mono: true },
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
                formatAxis={(v) => formatBits(v).replace("bit/s", "b/s")}
                height={260}
              />
            </ChartCard>
          )}
          <p className="text-[11px] text-ns-faint">
            Application names come from decoded headers (DNS, TLS, HTTP, DHCP, ARP, ICMP…) or, where nothing was decoded,
            from the well-known port. Encrypted payloads are not inspected.
          </p>
        </>
      )}
    </div>
  );
}
