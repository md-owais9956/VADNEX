"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";

import { DataTable, type Column } from "@/components/ui/DataTable";
import { NoData } from "@/components/ui/NoData";
import { KeyValue, Panel } from "@/components/ui/Panel";
import { SessionPicker } from "@/components/ui/SessionPicker";
import { ErrorBanner, Loading, PageHeader, buttonClass, inputClass, primaryButtonClass } from "@/components/ui/common";
import { ApiError, api } from "@/lib/api";
import { formatDateTime, formatHostPort, formatNumber, formatTime } from "@/lib/format";
import type { Packet, PacketQuery } from "@/lib/types";

interface Filters {
  protocol: string;
  ip: string;
  port: string;
  q: string;
  malformed: "" | "true" | "false";
}

const EMPTY: Filters = { protocol: "", ip: "", port: "", q: "", malformed: "" };
const PAGE = 100;

export function toQuery(sessionId: number | null, f: Filters): PacketQuery {
  const port = f.port.trim() === "" ? undefined : Number(f.port);
  return {
    session_id: sessionId ?? undefined,
    protocol: f.protocol.trim() || undefined,
    ip: f.ip.trim() || undefined,
    port: port !== undefined && Number.isInteger(port) && port >= 0 && port <= 65535 ? port : undefined,
    q: f.q.trim() || undefined,
    malformed: f.malformed === "" ? undefined : f.malformed === "true",
  };
}

function PacketDetail({ packet }: { packet: Packet }) {
  return (
    <Panel title={`Packet #${packet.id}`}>
      <dl>
        <KeyValue k="Captured" v={`${formatDateTime(packet.ts)}.${String(new Date(packet.ts).getMilliseconds()).padStart(3, "0")}`} mono />
        <KeyValue k="Length" v={`${formatNumber(packet.length)} B on wire · ${formatNumber(packet.caplen)} B captured`} mono />
        <KeyValue k="Layers" v={[packet.network, packet.transport, packet.app].filter(Boolean).join(" › ") || "—"} mono />
        <KeyValue k="Source" v={formatHostPort(packet.src, packet.sport)} mono />
        <KeyValue k="Destination" v={formatHostPort(packet.dst, packet.dport)} mono />
        {(packet.src_mac || packet.dst_mac) && (
          <KeyValue k="MAC" v={`${packet.src_mac ?? "—"} → ${packet.dst_mac ?? "—"}`} mono />
        )}
        {packet.vlan !== null && <KeyValue k="VLAN" v={packet.vlan} mono />}
        {packet.ttl !== null && <KeyValue k="TTL / hop limit" v={packet.ttl} mono />}
        {packet.flags && <KeyValue k="TCP flags" v={packet.flags} mono />}
        {packet.name && <KeyValue k="Name" v={packet.name} mono />}
        <KeyValue k="Info" v={packet.info} />
        {packet.truncated && <KeyValue k="Truncated" v="Captured length is shorter than the wire length" />}
        {packet.malformed && <KeyValue k="Malformed" v={`${packet.malformed} layer failed validation`} />}
      </dl>
      <p className="mt-3 text-[11px] text-ns-faint">
        NetScope keeps header metadata only. Payload bytes are never stored, so there is no hex view.
      </p>
    </Panel>
  );
}

export function PacketsPage() {
  const [sessionId, setSessionId] = useState<number | null>(null);
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [items, setItems] = useState<Packet[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const [total, setTotal] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | null>(null);
  const [selected, setSelected] = useState<Packet | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const load = useCallback(
    async (before: number | null, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const page = await api.packets({ ...toQuery(sessionId, filters), before_id: before ?? undefined, limit: PAGE }, signal);
        setItems((cur) => (before === null ? page.items : [...cur, ...page.items]));
        setNext(page.next_before_id);
        if (before === null) setTotal(page.total_estimate);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err : new ApiError(String(err), null));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [sessionId, filters],
  );

  useEffect(() => {
    const controller = new AbortController();
    setSelected(null);
    void load(null, controller.signal);
    return () => controller.abort();
  }, [load, reloadKey]);

  const apply = (e: FormEvent) => {
    e.preventDefault();
    setFilters(draft);
  };

  const columns: Column<Packet>[] = [
    { key: "id", header: "#", cell: (p) => p.id, mono: true, className: "text-ns-faint" },
    { key: "ts", header: "Time", cell: (p) => formatTime(p.ts, true), mono: true, className: "text-ns-muted" },
    { key: "proto", header: "Protocol", cell: (p) => p.proto, mono: true },
    { key: "src", header: "Source", cell: (p) => formatHostPort(p.src, p.sport), mono: true },
    { key: "dst", header: "Destination", cell: (p) => formatHostPort(p.dst, p.dport), mono: true },
    { key: "len", header: "Length", cell: (p) => formatNumber(p.length), align: "right", mono: true },
    {
      key: "info",
      header: "Info",
      cell: (p) => (
        <span className="flex items-center gap-1.5">
          {p.malformed && (
            <span className="rounded border border-ns-error/50 px-1 text-[10px] text-ns-error" title="Malformed">
              malformed
            </span>
          )}
          {p.truncated && (
            <span className="rounded border border-ns-border-strong px-1 text-[10px] text-ns-faint" title="Truncated">
              truncated
            </span>
          )}
          <span className="truncate">{p.info}</span>
        </span>
      ),
      className: "max-w-xl text-ns-muted",
    },
  ];

  const csvUrl = api.packetsCsvUrl(toQuery(sessionId, filters));
  const field = (key: keyof Filters) => ({
    value: draft[key],
    onChange: (e: { target: { value: string } }) => setDraft((d) => ({ ...d, [key]: e.target.value })),
  });
  const empty = !loading && !error && items.length === 0;
  const noFilters = Object.values(filters).every((v) => v === "");

  return (
    <div className="space-y-4">
      <PageHeader
        title="Packet Explorer"
        subtitle="Stored packet summaries (sampled at the configured rate), newest first"
        actions={
          <>
            <button type="button" className={buttonClass} onClick={() => setReloadKey((k) => k + 1)}>
              Refresh
            </button>
            <a className={buttonClass} href={csvUrl} download>
              Export CSV
            </a>
          </>
        }
      />
      <form onSubmit={apply} className="flex flex-wrap items-end gap-2" aria-label="Packet filters">
        <SessionPicker value={sessionId} onChange={setSessionId} />
        <label className="text-xs text-ns-muted">
          <span className="sr-only">Protocol</span>
          <input className={`${inputClass} w-28`} placeholder="Protocol" maxLength={32} {...field("protocol")} />
        </label>
        <label className="text-xs text-ns-muted">
          <span className="sr-only">Address</span>
          <input className={`${inputClass} w-40 font-mono`} placeholder="IP address" maxLength={64} {...field("ip")} />
        </label>
        <label className="text-xs text-ns-muted">
          <span className="sr-only">Port</span>
          <input className={`${inputClass} w-20 font-mono`} placeholder="Port" inputMode="numeric" maxLength={5} {...field("port")} />
        </label>
        <label className="text-xs text-ns-muted">
          <span className="sr-only">Search</span>
          <input className={`${inputClass} w-48`} placeholder="Search info, name, MAC" maxLength={200} {...field("q")} />
        </label>
        <label className="text-xs text-ns-muted">
          <span className="sr-only">Malformed</span>
          <select className={inputClass} {...field("malformed")}>
            <option value="">All packets</option>
            <option value="true">Malformed only</option>
            <option value="false">Well-formed only</option>
          </select>
        </label>
        <button type="submit" className={primaryButtonClass}>
          Apply
        </button>
        {!noFilters && (
          <button
            type="button"
            className={buttonClass}
            onClick={() => {
              setDraft(EMPTY);
              setFilters(EMPTY);
            }}
          >
            Clear
          </button>
        )}
      </form>
      {error && <ErrorBanner error={error} />}
      {empty && noFilters && sessionId === null ? (
        <NoData what="packets" />
      ) : (
        <div className="grid gap-4 2xl:grid-cols-[1fr_24rem]">
          <Panel
            title="Packets"
            aside={
              <span className="text-[11px] text-ns-faint">
                {formatNumber(items.length)} shown
                {total !== null ? ` of ${formatNumber(total)} stored` : ""}
              </span>
            }
          >
            <DataTable
              columns={columns}
              rows={items}
              rowKey={(p) => p.id}
              dense
              maxHeight={640}
              onRowClick={setSelected}
              selectedKey={selected?.id ?? null}
              empty={loading ? "Loading…" : "No packets match these filters."}
            />
            <div className="mt-3 flex items-center gap-3">
              {next !== null && (
                <button type="button" className={buttonClass} disabled={loading} onClick={() => void load(next)}>
                  {loading ? "Loading…" : "Load older packets"}
                </button>
              )}
              {loading && items.length === 0 && <Loading />}
            </div>
          </Panel>
          {selected ? (
            <PacketDetail packet={selected} />
          ) : (
            <Panel title="Details">
              <p className="text-sm text-ns-muted">Select a packet to see its decoded header fields.</p>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
