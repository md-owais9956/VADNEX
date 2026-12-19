"use client";

import { useCallback, useEffect, useState } from "react";

import { DataTable, type Column } from "@/components/ui/DataTable";
import { NoData } from "@/components/ui/NoData";
import { KeyValue, Panel } from "@/components/ui/Panel";
import { ErrorBanner, PageHeader, buttonClass, inputClass } from "@/components/ui/common";
import { api } from "@/lib/api";
import { formatBytes, formatDateTime, formatNumber, formatRelative } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { Device, NetEndpoint } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const PAGE = 100;

/** Debounced copy of a value (search boxes). */
function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return v;
}

function Pager({
  offset,
  total,
  count,
  onChange,
}: {
  offset: number;
  total: number;
  count: number;
  onChange: (offset: number) => void;
}) {
  if (total <= PAGE) return null;
  return (
    <div className="mt-3 flex items-center gap-3 text-xs text-ns-faint">
      <button type="button" className={buttonClass} disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - PAGE))}>
        Previous
      </button>
      <span>
        {formatNumber(offset + 1)}–{formatNumber(offset + count)} of {formatNumber(total)}
      </span>
      <button type="button" className={buttonClass} disabled={offset + count >= total} onClick={() => onChange(offset + PAGE)}>
        Next
      </button>
    </div>
  );
}

const SOURCE_LABEL: Record<string, string> = {
  arp: "ARP",
  ndp: "IPv6 neighbor discovery",
  dhcp: "DHCP",
  ip: "Local IP traffic",
};

function DeviceDetail({ device }: { device: Device }) {
  return (
    <Panel title={device.hostname ?? device.mac}>
      <dl>
        <KeyValue k="MAC" v={device.mac} mono />
        {device.locally_administered && (
          <KeyValue k="Address type" v="Locally administered (often a randomized, private MAC)" />
        )}
        <KeyValue k="Hostname" v={device.hostname ?? "—"} mono />
        <KeyValue k="IPv4" v={device.ipv4 ?? "—"} mono />
        <KeyValue k="IPv6" v={device.ipv6 ?? "—"} mono />
        {device.addresses.length > 0 && <KeyValue k="All addresses" v={device.addresses.join(", ")} mono />}
        <KeyValue k="Learnt from" v={device.sources.map((s) => SOURCE_LABEL[s] ?? s).join(", ") || "—"} />
        <KeyValue k="First seen" v={formatDateTime(device.first_seen)} mono />
        <KeyValue k="Last seen" v={formatDateTime(device.last_seen)} mono />
        <KeyValue k="Packets" v={formatNumber(device.packets)} mono />
      </dl>
    </Panel>
  );
}

export function DevicesPage() {
  const { captureVersion } = useLive();
  const [q, setQ] = useState("");
  const [sort, setSort] = useState("last_seen");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Device | null>(null);
  const query = useDebounced(q);
  const fetcher = useCallback(
    (s: AbortSignal) => api.devices({ q: query || undefined, sort, limit: PAGE, offset }, s),
    [query, sort, offset],
  );
  const { data, error } = useApi(`devices-${query}-${sort}-${offset}-${captureVersion}`, fetcher);

  useEffect(() => setOffset(0), [query, sort]);

  const columns: Column<Device>[] = [
    { key: "host", header: "Hostname", cell: (d) => d.hostname ?? <span className="text-ns-faint">unknown</span> },
    { key: "ipv4", header: "IPv4", cell: (d) => d.ipv4 ?? "—", mono: true },
    { key: "mac", header: "MAC", cell: (d) => (
      <span>
        {d.mac}
        {d.locally_administered && (
          <span className="ml-1.5 rounded border border-ns-border-strong px-1 text-[10px] text-ns-faint" title="Locally administered MAC">
            private
          </span>
        )}
      </span>
    ), mono: true },
    { key: "ipv6", header: "IPv6", cell: (d) => d.ipv6 ?? "—", mono: true, className: "max-w-56 truncate text-ns-muted" },
    { key: "src", header: "Learnt from", cell: (d) => d.sources.map((s) => SOURCE_LABEL[s] ?? s).join(", "), className: "text-ns-muted" },
    { key: "last", header: "Last seen", cell: (d) => <span title={formatDateTime(d.last_seen)}>{formatRelative(d.last_seen)}</span> },
    { key: "packets", header: "Packets", cell: (d) => formatNumber(d.packets), align: "right", mono: true },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Devices"
        subtitle="Hosts on the local network, learnt passively from ARP, neighbor discovery, DHCP and local traffic"
      />
      <div className="flex flex-wrap items-center gap-2">
        <input
          className={`${inputClass} w-72`}
          placeholder="Search hostname, IP or MAC"
          aria-label="Search devices"
          value={q}
          maxLength={200}
          onChange={(e) => setQ(e.target.value)}
        />
        <label className="flex items-center gap-2 text-xs text-ns-muted">
          Sort
          <select className={inputClass} value={sort} onChange={(e) => setSort(e.target.value)}>
            <option value="last_seen">Last seen</option>
            <option value="first_seen">First seen</option>
            <option value="packets">Packets</option>
            <option value="hostname">Hostname</option>
            <option value="ip">IPv4 address</option>
          </select>
        </label>
      </div>
      {error && !data && <ErrorBanner error={error} />}
      {data && data.total === 0 && !query ? (
        <NoData what="devices" />
      ) : (
        <div className="grid gap-4 2xl:grid-cols-[1fr_22rem]">
          <Panel title="Devices" aside={data && <span className="text-[11px] text-ns-faint">{formatNumber(data.total)} total</span>}>
            <DataTable
              columns={columns}
              rows={data?.items ?? []}
              rowKey={(d) => d.id}
              dense
              onRowClick={setSelected}
              selectedKey={selected?.id ?? null}
              empty={data ? "No devices match." : "Loading…"}
            />
            {data && <Pager offset={offset} total={data.total} count={data.items.length} onChange={setOffset} />}
          </Panel>
          {selected ? (
            <DeviceDetail device={selected} />
          ) : (
            <Panel title="Details">
              <p className="text-sm text-ns-muted">Select a device for its addresses and history.</p>
              <p className="mt-2 text-[11px] text-ns-faint">
                Discovery is passive: NetScope never sends probes. A device appears only after it has sent traffic the
                capture could see.
              </p>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}

export function EndpointsPage() {
  const { captureVersion } = useLive();
  const [q, setQ] = useState("");
  const [scope, setScope] = useState<"all" | "local" | "remote">("all");
  const [sort, setSort] = useState("bytes");
  const [offset, setOffset] = useState(0);
  const query = useDebounced(q);
  const fetcher = useCallback(
    (s: AbortSignal) => api.endpoints({ q: query || undefined, scope, sort, limit: PAGE, offset }, s),
    [query, scope, sort, offset],
  );
  const { data, error } = useApi(`endpoints-${query}-${scope}-${sort}-${offset}-${captureVersion}`, fetcher);

  useEffect(() => setOffset(0), [query, scope, sort]);

  const columns: Column<NetEndpoint>[] = [
    { key: "ip", header: "Address", cell: (e) => e.ip, mono: true },
    { key: "host", header: "Name", cell: (e) => e.hostname ?? <span className="text-ns-faint">—</span>, className: "max-w-64 truncate" },
    { key: "scope", header: "Scope", cell: (e) => (e.is_local ? "Local" : "Remote"), className: "text-ns-muted" },
    { key: "out", header: "Sent", cell: (e) => formatBytes(e.bytes_out), align: "right", mono: true },
    { key: "in", header: "Received", cell: (e) => formatBytes(e.bytes_in), align: "right", mono: true },
    {
      key: "packets",
      header: "Packets",
      cell: (e) => formatNumber(e.packets_in + e.packets_out),
      align: "right",
      mono: true,
    },
    { key: "sessions", header: "Sessions", cell: (e) => formatNumber(e.sessions), align: "right", mono: true },
    { key: "last", header: "Last seen", cell: (e) => <span title={formatDateTime(e.last_seen)}>{formatRelative(e.last_seen)}</span> },
  ];

  return (
    <div className="space-y-4">
      <PageHeader title="Endpoints" subtitle="IP addresses seen in traffic, across all sessions" />
      <div className="flex flex-wrap items-center gap-2">
        <input
          className={`${inputClass} w-72`}
          placeholder="Search IP, name or MAC"
          aria-label="Search endpoints"
          value={q}
          maxLength={200}
          onChange={(e) => setQ(e.target.value)}
        />
        <div role="group" aria-label="Scope" className="flex rounded border border-ns-border text-xs">
          {(["all", "local", "remote"] as const).map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={scope === s}
              onClick={() => setScope(s)}
              className={`px-2.5 py-1 capitalize ${scope === s ? "bg-ns-raised text-ns-text" : "text-ns-faint hover:text-ns-text"}`}
            >
              {s}
            </button>
          ))}
        </div>
        <label className="flex items-center gap-2 text-xs text-ns-muted">
          Sort
          <select className={inputClass} value={sort} onChange={(e) => setSort(e.target.value)}>
            <option value="bytes">Bytes</option>
            <option value="packets">Packets</option>
            <option value="last_seen">Last seen</option>
            <option value="first_seen">First seen</option>
            <option value="ip">Address</option>
          </select>
        </label>
      </div>
      {error && !data && <ErrorBanner error={error} />}
      {data && data.total === 0 && !query && scope === "all" ? (
        <NoData what="endpoints" />
      ) : (
        <Panel title="Endpoints" aside={data && <span className="text-[11px] text-ns-faint">{formatNumber(data.total)} total</span>}>
          <DataTable columns={columns} rows={data?.items ?? []} rowKey={(e) => e.id} dense empty={data ? "No endpoints match." : "Loading…"} />
          {data && <Pager offset={offset} total={data.total} count={data.items.length} onChange={setOffset} />}
          <p className="mt-3 text-[11px] text-ns-faint">
            Names come from DNS answers, TLS SNI, HTTP Host headers and DHCP seen in the captured traffic. Byte counts
            include only endpoints the engine reported in its per-second top lists, so very small talkers may be missing.
          </p>
        </Panel>
      )}
    </div>
  );
}
