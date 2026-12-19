"use client";

import { useCallback, useEffect, useState } from "react";

import { RULE_LABELS } from "@/components/alerts/AlertsPage";
import { BarList } from "@/components/charts/BarList";
import { ChartCard } from "@/components/charts/ChartCard";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { NoData } from "@/components/ui/NoData";
import { KeyValue, Panel } from "@/components/ui/Panel";
import { SessionPicker } from "@/components/ui/SessionPicker";
import {
  ErrorBanner,
  Loading,
  PageHeader,
  SessionStatusBadge,
  SeverityBadge,
  StatTile,
  buttonClass,
} from "@/components/ui/common";
import { api } from "@/lib/api";
import {
  formatBitRate,
  formatBytes,
  formatCompact,
  formatDateTime,
  formatDuration,
  formatNumber,
  formatPercent,
} from "@/lib/format";
import { useLive } from "@/lib/live";
import type { Alert, Conversation, Device, NameStat, ProtocolStat, SessionReport, Talker } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const talkerColumns: Column<Talker>[] = [
  { key: "ip", header: "Address", cell: (t) => t.ip, mono: true },
  { key: "name", header: "Name", cell: (t) => t.hostname ?? "—", className: "max-w-56 truncate text-ns-muted" },
  { key: "scope", header: "Scope", cell: (t) => (t.is_local ? "Local" : "Remote"), className: "text-ns-muted" },
  { key: "out", header: "Sent", cell: (t) => formatBytes(t.bytes_out), align: "right", mono: true },
  { key: "in", header: "Received", cell: (t) => formatBytes(t.bytes_in), align: "right", mono: true },
  { key: "p", header: "Packets", cell: (t) => formatNumber(t.packets_in + t.packets_out), align: "right", mono: true },
];

const convColumns: Column<Conversation>[] = [
  { key: "c", header: "Client", cell: (c) => c.client, mono: true },
  { key: "s", header: "Server", cell: (c) => c.server, mono: true },
  {
    key: "svc",
    header: "Service",
    cell: (c) => `${c.proto}/${c.port}${c.service ? ` (${c.service})` : ""}`,
    mono: true,
  },
  { key: "p", header: "Packets", cell: (c) => formatNumber(c.packets), align: "right", mono: true },
  { key: "b", header: "Bytes", cell: (c) => formatBytes(c.bytes), align: "right", mono: true },
];

const nameColumns: Column<NameStat>[] = [
  { key: "n", header: "Name", cell: (n) => n.name, mono: true, className: "max-w-72 truncate" },
  { key: "src", header: "Seen in", cell: (n) => n.sources.join(", "), className: "text-ns-muted" },
  { key: "c", header: "Count", cell: (n) => formatNumber(n.count), align: "right", mono: true },
];

const deviceColumns: Column<Device>[] = [
  { key: "h", header: "Hostname", cell: (d) => d.hostname ?? "—" },
  { key: "ip", header: "IPv4", cell: (d) => d.ipv4 ?? "—", mono: true },
  { key: "mac", header: "MAC", cell: (d) => d.mac, mono: true },
  { key: "src", header: "Learnt from", cell: (d) => d.sources.join(", "), className: "text-ns-muted" },
];

const alertColumns: Column<Alert>[] = [
  { key: "sev", header: "Severity", cell: (a) => <SeverityBadge severity={a.severity} /> },
  { key: "t", header: "Alert", cell: (a) => a.title },
  { key: "r", header: "Rule", cell: (a) => RULE_LABELS[a.rule] ?? a.rule, className: "text-ns-muted" },
  { key: "s", header: "Subject", cell: (a) => a.subject, mono: true },
  { key: "n", header: "Count", cell: (a) => formatNumber(a.count), align: "right", mono: true },
];

const statColumns: Column<ProtocolStat>[] = [
  { key: "n", header: "Protocol", cell: (r) => r.name, mono: true },
  { key: "b", header: "Bytes", cell: (r) => formatBytes(r.bytes), align: "right", mono: true },
  { key: "s", header: "Share", cell: (r) => formatPercent(r.share_bytes), align: "right", mono: true },
  { key: "p", header: "Packets", cell: (r) => formatNumber(r.packets), align: "right", mono: true },
];

function bars(stats: ProtocolStat[]) {
  return stats.slice(0, 12).map((s) => ({
    key: s.name,
    label: s.name,
    value: s.bytes,
    detail: `${formatPercent(s.share_bytes)} of bytes · ${formatNumber(s.packets)} packets`,
  }));
}

function downloadJson(report: SessionReport) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `netscope-session-${report.session.id}-report.json`;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Report({ report }: { report: SessionReport }) {
  const s = report.session;
  const sum = report.summary;
  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile label="Packets" value={formatCompact(sum.packets)} caption={`${formatNumber(s.malformed)} malformed`} />
        <StatTile label="Bytes" value={formatBytes(sum.bytes)} caption={`over ${formatDuration(sum.duration_seconds)} of traffic`} />
        <StatTile label="Average throughput" value={formatBitRate(sum.avg_bytes_per_second)} caption={`${formatCompact(sum.avg_packets_per_second)} packets/s`} />
        <StatTile label="Peak (1 s)" value={formatBitRate(sum.peak_bytes_per_second)} />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Session">
          <dl>
            <KeyValue k="Session" v={`#${s.id}`} mono />
            <KeyValue k="Source" v={s.kind === "file" ? `File · ${s.source_label ?? s.source}` : `Interface · ${s.source}`} />
            {s.filter && <KeyValue k="Filter" v={s.filter} mono />}
            <KeyValue k="Status" v={<SessionStatusBadge status={s.status} />} />
            <KeyValue k="Started" v={formatDateTime(s.started_at)} mono />
            <KeyValue k="First / last packet" v={`${formatDateTime(s.first_packet_at)} → ${formatDateTime(s.last_packet_at)}`} mono />
            <KeyValue k="Link type" v={s.link_type ?? "—"} mono />
            <KeyValue
              k="Dropped"
              v={`${formatNumber(s.dropped_kernel)} by the capture driver · ${formatNumber(s.dropped_queue)} by the engine queue`}
            />
            <KeyValue k="Packet summaries stored" v={`${formatNumber(s.packets_stored)}${s.packets_purged ? " (since purged by retention)" : ""}`} />
            <KeyValue k="Report generated" v={formatDateTime(report.generated_at)} mono />
          </dl>
        </Panel>
        <ChartCard title="Application protocols" subtitle="By bytes" columns={statColumns} rows={sum.protocols} rowKey={(r) => r.name}>
          <BarList items={bars(sum.protocols)} formatValue={formatBytes} label="Application protocols by bytes" />
        </ChartCard>
      </div>
      {report.notes.length > 0 && (
        <Panel title="Notes">
          <ul className="list-inside list-disc space-y-1 text-sm text-ns-muted">
            {report.notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </Panel>
      )}
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Top talkers">
          <DataTable columns={talkerColumns} rows={report.top_talkers} rowKey={(t) => t.ip} dense empty="No endpoints recorded." />
        </Panel>
        <Panel title="Top names">
          <DataTable columns={nameColumns} rows={report.top_domains} rowKey={(n) => n.name} dense empty="No DNS, SNI or HTTP host names seen." />
        </Panel>
      </div>
      <Panel title="Conversations">
        <DataTable
          columns={convColumns}
          rows={report.conversations}
          rowKey={(c) => `${c.client}-${c.server}-${c.proto}-${c.port}`}
          dense
          empty="No conversations recorded."
        />
      </Panel>
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Devices seen">
          <DataTable columns={deviceColumns} rows={report.devices} rowKey={(d) => d.id} dense empty="No local devices discovered." />
        </Panel>
        <Panel title="Alerts">
          <DataTable columns={alertColumns} rows={report.alerts} rowKey={(a) => a.id} dense empty="No alerts were raised in this session." />
        </Panel>
      </div>
    </div>
  );
}

export function ReportsPage() {
  const { captureVersion } = useLive();
  const [sessionId, setSessionId] = useState<number | null>(null);

  // Deep link from the Capture page: /reports?session=12 (read once, no Suspense needed).
  useEffect(() => {
    const raw = new URLSearchParams(window.location.search).get("session");
    const id = raw ? Number(raw) : NaN;
    if (Number.isInteger(id) && id > 0) setSessionId(id);
  }, []);

  // Resolve "most recent" to an id, since the report endpoint needs one.
  const fetchLatest = useCallback((s: AbortSignal) => api.sessions({ limit: 1 }, s), []);
  const latest = useApi(sessionId === null ? `latest-${captureVersion}` : null, fetchLatest);
  const effectiveId = sessionId ?? latest.data?.items[0]?.id ?? null;

  const fetchReport = useCallback(
    (s: AbortSignal) => api.sessionReport(effectiveId as number, 20, s),
    [effectiveId],
  );
  const report = useApi(effectiveId === null ? null : `report-${effectiveId}-${captureVersion}`, fetchReport);

  const noSessions = sessionId === null && latest.data !== null && latest.data.items.length === 0;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Historical Reports"
        subtitle="A summary of one capture session: totals, protocols, talkers, names, devices and alerts"
        actions={
          report.data && (
            <>
              <button type="button" className={buttonClass} onClick={() => window.print()}>
                Print / save as PDF
              </button>
              <button type="button" className={buttonClass} onClick={() => report.data && downloadJson(report.data)}>
                Download JSON
              </button>
            </>
          )
        }
      />
      <div className="print:hidden">
        <SessionPicker value={sessionId} onChange={setSessionId} />
      </div>
      {latest.error && !latest.data && <ErrorBanner error={latest.error} />}
      {noSessions && <NoData what="sessions" />}
      {report.error && <ErrorBanner error={report.error} title="Could not build the report" />}
      {effectiveId !== null && report.loading && <Loading text="Building report…" />}
      {report.data && <Report report={report.data} />}
    </div>
  );
}
